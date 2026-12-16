"""
Selo de integridade das linhas recebidas: prova de que ninguém mexeu no log depois que ele chegou.

Cada linha guardada leva um selo = HMAC-SHA256(chave, selo da linha anterior + a linha + quando e
de onde chegou). A chave sai da LA_SECRET_KEY, então quem só tem acesso ao banco não consegue
refazer os selos: alterar, apagar ou inserir uma linha no meio quebra a cadeia dali em diante.

As linhas mais antigas saem quando a aplicação passa do limite; o selo da última que saiu fica
em apps.chain_base, e a conferência começa dele. O começo, o fim e a quantidade de linhas da
cadeia também são assinados (apps.chain_mac): tirar linhas do começo ou do fim é percebido.
Uma verificação diária de todas as aplicações abre o alerta "Log adulterado" se algo não fechar.

Limite: quem tiver a LA_SECRET_KEY e o banco ao mesmo tempo (o servidor do Log Analyzer inteiro)
consegue refazer tudo. Contra isso valem os backups cifrados guardados fora dele.
"""

from __future__ import annotations

import hashlib
import hmac
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Flask, current_app

from .crypto import server_keys
from .db import get_db

CHECK_EVERY = 24 * 3600          # cada aplicação é conferida sozinha uma vez por dia


def _keys() -> list[bytes]:
    return [HKDF(algorithm=hashes.SHA256(), length=32, salt=b"log-analyzer", info=b"log-chain").derive(k.encode())
            for k in server_keys()]


def seal(key: bytes, previous: str, line: str, source: str, received_at: str) -> str:
    message = "\x00".join((previous, received_at, source, line)).encode("utf-8", "surrogatepass")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def utc_now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())


def last_seal(db, app_id: int) -> str:
    row = db.execute("SELECT chain FROM log_lines WHERE app_id = ? ORDER BY id DESC LIMIT 1", (app_id,)).fetchone()
    if row is not None:
        return row["chain"] or ""
    base = db.execute("SELECT chain_base FROM apps WHERE id = ?", (app_id,)).fetchone()
    return base["chain_base"] if base and base["chain_base"] else ""


def state_mac(key: bytes, app_id: int, base: str | None, head: str | None, count: int) -> str:
    return hmac.new(key, f"{app_id}|{base or ''}|{head or ''}|{count}".encode(), hashlib.sha256).hexdigest()


def _save_state(db, app_id: int, key: bytes, base: str | None, head: str | None, count: int) -> None:
    db.execute("UPDATE apps SET chain_base = ?, chain_head = ?, chain_count = ?, chain_mac = ? WHERE id = ?",
               (base, head, count, state_mac(key, app_id, base, head, count), app_id))


def _state(db, app_id: int):
    return db.execute("SELECT chain_base, chain_head, chain_count FROM apps WHERE id = ?", (app_id,)).fetchone()


def start(db, app_id: int) -> None:
    """Assina a cadeia vazia de uma aplicação nova: sem assinatura, a conferência acusa adulteração."""
    _save_state(db, app_id, _keys()[0], None, None, 0)


def store(db, app_id: int, lines: list[str], source: str) -> None:
    """Grava as linhas com o selo. Precisa estar numa transação com trava de escrita (BEGIN IMMEDIATE),
    senão dois envios ao mesmo tempo partiriam do mesmo selo anterior."""
    key = _keys()[0]
    previous = last_seal(db, app_id)
    received_at = utc_now()
    rows = []
    for line in lines:
        previous = seal(key, previous, line, source, received_at)
        rows.append((app_id, line, source, received_at, previous))
    db.executemany("INSERT INTO log_lines (app_id, line, source, received_at, chain) VALUES (?, ?, ?, ?, ?)", rows)
    state = _state(db, app_id)
    _save_state(db, app_id, key, state["chain_base"], previous, state["chain_count"] + len(rows))


def trim(db, app_id: int, keep: int) -> None:
    """Apaga as linhas mais antigas além de `keep`, guardando o selo da última que saiu."""
    cut = db.execute("SELECT id, chain FROM log_lines WHERE app_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?",
                     (app_id, keep)).fetchone()
    if cut is not None:
        drop_through(db, app_id, cut["id"])


def drop_through(db, app_id: int, last_id: int) -> int:
    """Apaga as linhas mais antigas, até `last_id`, e começa a cadeia do selo da última que saiu."""
    cut = db.execute("SELECT chain FROM log_lines WHERE id = ? AND app_id = ?", (last_id, app_id)).fetchone()
    if cut is None:
        return 0
    removed = db.execute("DELETE FROM log_lines WHERE app_id = ? AND id <= ?", (app_id, last_id)).rowcount
    state = _state(db, app_id)
    _save_state(db, app_id, _keys()[0], cut["chain"], state["chain_head"], state["chain_count"] - removed)
    return removed


def clear(db, app_id: int) -> None:
    """Apaga todas as linhas; as próximas continuam a cadeia (o apagamento fica registrado no histórico)."""
    head = last_seal(db, app_id) or None
    db.execute("DELETE FROM log_lines WHERE app_id = ?", (app_id,))
    _save_state(db, app_id, _keys()[0], head, head, 0)


def verify(app_id: int) -> dict:
    """Confere a cadeia inteira da aplicação.

    {"ok", "checked", "line": número da primeira linha com problema (como no painel), "problem"}.
    """
    db = get_db()
    keys = _keys()
    app = db.execute("SELECT chain_base, chain_head, chain_count, chain_mac FROM apps WHERE id = ?",
                     (app_id,)).fetchone()
    if not app["chain_mac"] or not any(hmac.compare_digest(
            state_mac(k, app_id, app["chain_base"], app["chain_head"], app["chain_count"]), app["chain_mac"])
            for k in keys):
        return {"ok": False, "checked": 0, "line": 1,
                "problem": "o começo, o fim ou a contagem da cadeia foram mudados direto no banco"}
    previous = app["chain_base"] or ""
    checked = 0
    for checked, row in enumerate(db.execute(
            "SELECT line, source, received_at, chain FROM log_lines WHERE app_id = ? ORDER BY id", (app_id,)), 1):
        if not row["chain"]:
            return {"ok": False, "checked": checked, "line": checked, "problem": "linha sem selo"}
        if not any(hmac.compare_digest(seal(k, previous, row["line"], row["source"], row["received_at"]),
                                       row["chain"]) for k in keys):
            return {"ok": False, "checked": checked, "line": checked,
                    "problem": "a cadeia não fecha nesta linha: ela, ou uma antes dela, foi alterada, apagada "
                               "ou inserida depois de chegar"}
        previous = row["chain"]
    if (checked != app["chain_count"] or (previous or None) != (app["chain_head"] or None)):
        return {"ok": False, "checked": checked, "line": checked,
                "problem": f"esperava {app['chain_count']} linhas terminando no último selo, e há {checked}: "
                           "linhas foram apagadas ou inseridas direto no banco"}
    return {"ok": True, "checked": checked, "line": None, "problem": ""}


def check_due(now: float | None = None) -> int:
    """Verificação diária: abre o alerta "Log adulterado" nas aplicações cuja cadeia não fecha."""
    now = now or time.time()
    db = get_db()
    apps = db.execute("SELECT * FROM apps WHERE chain_checked_at IS NULL OR chain_checked_at < ?",
                      (now - CHECK_EVERY,)).fetchall()
    broken = 0
    for app in apps:
        broken += record(app, verify(app["id"]), "Verificação automática", now)
    return broken


def record(app, result: dict, who: str, now: float | None = None) -> bool:
    """Guarda o resultado da conferência. Na primeira vez que a cadeia quebra, abre o alerta e avisa."""
    from . import notify

    now = now or time.time()
    db = get_db()
    db.execute("UPDATE apps SET chain_checked_at = ?, chain_ok = ? WHERE id = ?", (now, int(result["ok"]), app["id"]))
    db.commit()
    if result["ok"] or app["chain_ok"] == 0:       # avisa quando quebra, não a cada conferência
        return False
    notify.raise_integrity(app, "log_tampered", f"{who}: a cadeia de selos quebrou na linha {result['line']}: "
                                                f"{result['problem']}.", now)
    return True


def init_app(app: Flask) -> None:
    """Sela as linhas de antes do selo existir (bancos antigos), na ordem em que chegaram."""
    with app.app_context():
        db = get_db()
        if db.execute("SELECT backfilled FROM integrity_state").fetchone()[0]:
            return               # já foi feito: uma linha sem selo agora é adulteração, não se sela
        key = _keys()[0]
        apps = [r[0] for r in db.execute("SELECT id FROM apps")]
        for app_id in apps:
            previous, count = "", 0
            for row in db.execute("SELECT id, line, source, received_at FROM log_lines WHERE app_id = ? ORDER BY id",
                                  (app_id,)).fetchall():
                previous = seal(key, previous, row["line"], row["source"], row["received_at"])
                db.execute("UPDATE log_lines SET chain = ? WHERE id = ?", (previous, row["id"]))
                count += 1
            _save_state(db, app_id, key, None, previous or None, count)
        db.execute("UPDATE integrity_state SET backfilled = 1")
        db.commit()
        if apps:
            current_app.logger.info("Selo de integridade aplicado às linhas de %d aplicação(ões).", len(apps))
