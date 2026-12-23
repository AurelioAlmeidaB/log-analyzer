"""
Análise das linhas guardadas de cada aplicação.

Cada vez que chegam linhas novas, apps.version muda. A análise daquela versão é
feita uma vez e guardada (analysis_cache), junto com o resumo da lista de
aplicações e os alertas de triagem. Abrir o painel de novo só lê o resultado.

Quando o agente envia linhas, a análise roda em segundo plano: quem abre o
painel nesse meio-tempo vê a versão anterior com um aviso, em vez de esperar.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
import time
import zlib
from pathlib import Path

from flask import current_app

from . import notify
from .db import get_db

# O analisador fica na raiz do projeto, um nível acima deste pacote.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
from dashboard import analyze_lines  # noqa: E402

REOPEN_NOTE = "O ataque voltou a acontecer depois da resolução."
GROUPED_SEVERITIES = {"baixo"}   # varreduras: um alerta por aplicação, não um por IP
GROUP_ABOVE_IPS = 100            # ataque não crítico de mais IPs que isso (botnet): um alerta só
DEBOUNCE_SECONDS = 1.5           # junta envios seguidos do agente numa análise só
STALE_NOTICE = ("Chegaram linhas novas e a análise está sendo atualizada em segundo plano. "
                "Clique em Atualizar em alguns segundos.")


# --- Linhas e cache ---------------------------------------------------------------------


def load_lines(app_id: int) -> tuple[list[str], list[int]]:
    """Linhas na ordem em que chegaram e o id de cada uma (a linha N do painel é ids[N-1])."""
    rows = get_db().execute("SELECT id, line FROM log_lines WHERE app_id = ? ORDER BY id", (app_id,)).fetchall()
    return [r["line"] for r in rows], [r["id"] for r in rows]


def _load_cache(app_id: int):
    row = get_db().execute("SELECT version, data FROM analysis_cache WHERE app_id = ?", (app_id,)).fetchone()
    if row is None:
        return None, None
    return row["version"], json.loads(zlib.decompress(row["data"]))


def _store_cache(app_id: int, version: int, data: dict) -> None:
    blob = zlib.compress(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode(), 6)
    get_db().execute(
        "INSERT INTO analysis_cache (app_id, version, data, created_at) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(app_id) DO UPDATE SET version = excluded.version, data = excluded.data, "
        "created_at = excluded.created_at", (app_id, version, blob, time.time()))


def refresh(app) -> dict:
    """Analisa a versão atual e guarda tudo de uma vez: cache, resumo e alertas."""
    lines, ids = load_lines(app["id"])
    data = analyze_lines(lines, kind=app["kind"], threshold=app["threshold"], source=app["name"])
    sync_alerts(app, data, ids)
    from . import logins

    logins.learn(app, data, ids)
    summary_json = json.dumps({
        "level": data["verdict"]["level"],
        "title": data["verdict"]["title"],
        "lines": data["totals"]["lines"],
        "ips": data["totals"]["ips"],
        "findings": [f["title"] for f in data["findings"][:3]],
    }, ensure_ascii=False)
    db = get_db()
    db.execute("UPDATE apps SET summary_json = ?, summary_version = ?, alerts_version = ? WHERE id = ?",
               (summary_json, app["version"], app["version"], app["id"]))
    _store_cache(app["id"], app["version"], data)
    db.commit()
    return data


def get_analysis(app, allow_stale: bool = False) -> tuple[dict, bool]:
    """(análise, está em dia?). Com allow_stale, devolve a anterior e agenda a nova."""
    version, data = _load_cache(app["id"])
    if data is not None and version == app["version"]:
        return data, True
    if data is not None and allow_stale and schedule(app["id"]):
        return data, False
    return refresh(app), True


def summary(app) -> dict:
    """Resumo para a lista de aplicações. Se estiver desatualizado, a próxima análise o refaz."""
    current = app["summary_version"] == app["version"] and app["alerts_version"] == app["version"]
    if app["summary_json"] and (current or schedule(app["id"])):
        return json.loads(app["summary_json"])
    refresh(app)
    row = get_db().execute("SELECT summary_json FROM apps WHERE id = ?", (app["id"],)).fetchone()
    return json.loads(row["summary_json"])


def refresh_org(org_id: int) -> None:
    """Põe em dia os alertas de todas as aplicações da organização."""
    for app in get_db().execute("SELECT * FROM apps WHERE org_id = ? AND alerts_version != version", (org_id,)):
        if not schedule(app["id"]):
            refresh(app)


# --- Análise em segundo plano -------------------------------------------------------------

_queue: queue.Queue = queue.Queue()
_pending: set[int] = set()
_lock = threading.Lock()
_worker: threading.Thread | None = None


def schedule(app_id: int) -> bool:
    """Agenda a análise em segundo plano. False se estiver desligada (testes): aí a análise
    acontece na próxima leitura."""
    global _worker
    flask_app = current_app._get_current_object()
    if not flask_app.config.get("ANALYSIS_IN_BACKGROUND"):
        return False
    with _lock:
        if app_id in _pending:
            return True
        _pending.add(app_id)
        if _worker is None or not _worker.is_alive():
            _worker = threading.Thread(target=_run, args=(flask_app,), name="analise", daemon=True)
            _worker.start()
    _queue.put(app_id)
    return True


def _run(flask_app) -> None:
    while True:
        app_id = _queue.get()
        time.sleep(DEBOUNCE_SECONDS)
        with _lock:
            _pending.discard(app_id)       # o que chegar durante a análise agenda outra
        try:
            with flask_app.app_context():
                app = get_db().execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone()
                if app is not None and _load_cache(app_id)[0] != app["version"]:
                    refresh(app)
        except Exception:  # noqa: BLE001 - o worker não pode morrer por causa de uma aplicação
            flask_app.logger.exception("Falha ao analisar a aplicação %s", app_id)


# --- Alertas -------------------------------------------------------------------------------


def _merge(per_ip: dict) -> dict:
    """Junta as ocorrências de vários IPs num alerta só (usado nas varreduras)."""
    infos = sorted(per_ip.items(), key=lambda kv: kv[1]["lines"][0] if kv[1]["lines"] else 0)
    last = max(infos, key=lambda kv: kv[1]["last_line"])[1]
    by_count = sorted(per_ip, key=lambda ip: -per_ip[ip]["count"])
    return {
        "count": sum(p["count"] for _, p in infos),
        "lines": sorted({n for _, p in infos for n in p["lines"][:2]})[:8],
        "first_time": infos[0][1]["first_time"],
        "last_time": last["last_time"],
        "last_line": last["last_line"],
        "ip_count": len(per_ip),
        "ip_list": by_count[:50],
    }


def sync_alerts(app, data: dict, ids: list[int]) -> None:
    """Cria ou atualiza um alerta por (tipo de ataque, IP); varreduras ficam num alerta só.

    Um alerta resolvido volta para "novo" se o ataque acontecer de novo depois
    da decisão. Um falso positivo continua fechado: só os números são atualizados.

    Alerta novo ou reaberto, grave o bastante para a organização e vindo do agente,
    fica com aviso pendente (notify.py manda por e-mail e Telegram).
    """
    db = get_db()
    existing = {(r["type"], r["ip"]): r for r in db.execute("SELECT * FROM alerts WHERE app_id = ?", (app["id"],))}
    min_severity = notify.settings(app["org_id"])["min_severity"]
    pending = False
    to_block: list = []

    def line_id(n: int) -> int | None:
        return ids[n - 1] if 0 < n <= len(ids) else None

    def reason_for(severity: str, last_id: int | None, reason: str) -> str | None:
        nonlocal pending
        if not last_id or not notify.worth_notifying(severity, min_severity):
            return None
        row = db.execute("SELECT source FROM log_lines WHERE id = ?", (last_id,)).fetchone()
        if row is None or row["source"] != "agente":
            return None
        pending = True
        return reason

    for f in data["findings"]:
        if f["severity"] in GROUPED_SEVERITIES or (f["severity"] != "critico" and len(f["per_ip"]) > GROUP_ABOVE_IPS):
            entries = [("*", _merge(f["per_ip"]))]
        else:
            entries = [(ip, dict(info, ip_count=1, ip_list=[ip])) for ip, info in f["per_ip"].items()]
        for ip, info in entries:
            last_id = line_id(info["last_line"])
            evidence = json.dumps([i for i in map(line_id, info["lines"]) if i])
            ip_list = json.dumps(info["ip_list"])
            row = existing.get((f["type"], ip))
            if row is None:
                reason = reason_for(f["severity"], last_id, "novo")
                cur = db.execute(
                    "INSERT INTO alerts (app_id, type, ip, severity, title, occurrences, first_time, last_time, "
                    "last_line_id, evidence_ids, status_line_id, ip_count, ip_list, notify_reason) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (app["id"], f["type"], ip, f["severity"], f["title"], info["count"], info["first_time"],
                     info["last_time"], last_id, evidence, last_id, info["ip_count"], ip_list, reason))
                if reason and ip != "*":                 # chegou pelo agente agora: pode bloquear sozinho
                    to_block.append((f["type"], ip, cur.lastrowid, f["title"]))
                note = f"{info['count']} ocorrência(s) no log"
                note += f", de {info['ip_count']} IPs." if ip == "*" else "."
                db.execute("INSERT INTO alert_events (alert_id, kind, to_status, note) VALUES (?, 'criado', 'novo', ?)",
                           (cur.lastrowid, note))
                continue
            new_activity = last_id is not None and last_id > (row["last_line_id"] or 0)
            db.execute(
                "UPDATE alerts SET severity = ?, title = ?, occurrences = ?, first_time = ?, last_time = ?, "
                "last_line_id = ?, evidence_ids = ?, ip_count = ?, ip_list = ?, "
                "updated_at = CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE updated_at END WHERE id = ?",
                (f["severity"], f["title"], info["count"], info["first_time"], info["last_time"], last_id,
                 evidence, info["ip_count"], ip_list, new_activity, row["id"]))
            if row["status"] == "resolvido" and last_id and last_id > (row["status_line_id"] or 0):
                db.execute("UPDATE alerts SET status = 'novo', status_line_id = ?, "
                           "notify_reason = COALESCE(?, notify_reason) WHERE id = ?",
                           (last_id, reason_for(f["severity"], last_id, "reaberto"), row["id"]))
                db.execute("INSERT INTO alert_events (alert_id, kind, from_status, to_status, note) "
                           "VALUES (?, 'reaberto', 'resolvido', 'novo', ?)", (row["id"], REOPEN_NOTE))
    db.execute("UPDATE apps SET alerts_version = ? WHERE id = ?", (app["version"], app["id"]))
    db.commit()
    from . import blocking

    for kind, ip, alert_id, title in to_block:
        blocking.auto(app, kind, ip, alert_id, title)
    if pending:
        notify.wake()
