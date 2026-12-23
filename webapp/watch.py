"""
Arquivos críticos e iscas: o que os logs não mostram.

Arquivos críticos (agente com --vigiar): o agente manda só o caminho, o tipo de mudança e,
para passwd e authorized_keys, os nomes de conta e as impressões das chaves públicas que
entraram ou saíram. Nunca o conteúdo: o shadow, por exemplo, nunca sai do servidor.

    crítico   /etc/ld.so.preload criado ou mudado (técnica de rootkit), conta nova com UID 0,
              chave nova no authorized_keys do root
    alto      qualquer outra mudança: sudoers, chaves de usuários, cron, serviços, sshd_config...

Iscas: coisas que só um invasor usaria, então qualquer uso é alerta, sem falso positivo.

    credencial  usuário e senha falsos para deixar num arquivo do servidor (ex.: /root/backup.env).
                Alguém tentou entrar com esse usuário (SSH, banco, site): leu o arquivo.  -> crítico
    url         endereço que não existe e não aparece em lugar nenhum, só no robots.txt ou num
                comentário do HTML. Alguém foi até ele: está vasculhando o site.        -> alto
    arquivo     arquivo que ninguém deveria abrir (agente com --isca). Foi aberto.  -> crítico

O texto da isca é aleatório: a chance de aparecer num log por acaso é nula.
"""

from __future__ import annotations

import ipaddress
import re
import secrets

from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, url_for

from . import notify
from .db import get_db
from .security import audit, can, login_required, require

bp = Blueprint("watch", __name__)

CHANGES = {"criado", "alterado", "apagado", "lida", "isca_sumiu"}
DETAIL_KEYS = {"contas_novas", "contas_removidas", "uid0_novas", "chaves_novas", "chaves_removidas",
               "permissoes", "dono", "quando", "erro"}
MAX_CHANGES = 500
KEEP_EVENTS = 500
CANARY_KINDS = {"credencial": "Credencial isca", "url": "Endereço isca"}
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
IP_RE = re.compile(r"(?<![\w.:])(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w.:])")


def _clean(text, size: int = 200) -> str:
    return "".join(c for c in str(text)[:size] if c.isprintable())


# --- Arquivos críticos ----------------------------------------------------------------------------


def classify(change: dict) -> str:
    """"file_critical", "file_changed" ou "canary_file" para uma mudança vinda do agente."""
    detail = change["detail"]
    if change["change"] == "lida":
        return "canary_file"
    if change["path"] == "/etc/ld.so.preload" and change["change"] in ("criado", "alterado"):
        return "file_critical"
    if detail.get("uid0_novas"):
        return "file_critical"
    if change["path"] == "/root/.ssh/authorized_keys" and (detail.get("chaves_novas") or change["change"] == "criado"):
        return "file_critical"
    return "file_changed"


def describe(change: dict) -> str:
    detail = change["detail"]
    labels = {"contas_novas": "contas novas", "contas_removidas": "contas removidas", "uid0_novas": "contas com UID 0",
              "chaves_novas": "chaves novas", "chaves_removidas": "chaves removidas", "permissoes": "permissões",
              "dono": "dono", "quando": "aberta em", "erro": "erro"}
    parts = [f"{labels[k]}: {', '.join(v) if isinstance(v, list) else v}" for k, v in detail.items()]
    return f"{change['path']} ({change['change']})" + (f": {'; '.join(parts)}" if parts else "")


def _parse_changes(payload) -> list[dict] | None:
    if not isinstance(payload, dict) or not isinstance(payload.get("changes", []), list):
        return None
    changes = []
    for item in payload.get("changes", [])[:MAX_CHANGES]:
        if not isinstance(item, dict) or item.get("change") not in CHANGES or not isinstance(item.get("path"), str):
            return None
        detail = {}
        for key, value in (item.get("detail") or {}).items():
            if key not in DETAIL_KEYS:
                continue
            detail[key] = [_clean(v) for v in value[:20]] if isinstance(value, list) else _clean(value)
        changes.append({"path": _clean(item["path"], 1024), "change": item["change"], "detail": detail})
    return changes


@bp.route("/api/arquivos", methods=["POST"])
def report_files():
    """O agente conta o que mudou nos arquivos críticos e nas iscas. Mesma chave do /api/ingest."""
    from .monitor import app_for_key

    app = app_for_key(request.headers.get("Authorization", ""))
    if app is None:
        return jsonify(erro="chave inválida"), 401
    from . import agentlimit

    wait = agentlimit.take(app, 0)
    if wait:
        agentlimit.flood(app)
        return jsonify(erro="limite de envio da chave passou", espere=wait), 429, {"Retry-After": str(int(wait + 0.999))}
    payload = request.get_json(silent=True)
    changes = _parse_changes(payload)
    if changes is None:
        return jsonify(erro="formato inválido"), 400
    db = get_db()
    watched = payload.get("watched") if isinstance(payload.get("watched"), int) else 0
    canaries = payload.get("canaries") if isinstance(payload.get("canaries"), int) else 0
    db.execute("UPDATE apps SET fim_watched = ?, fim_canaries = ?, fim_at = CURRENT_TIMESTAMP WHERE id = ?",
               (max(0, min(watched, 100_000)), max(0, min(canaries, 1000)), app["id"]))
    for c in changes:
        db.execute("INSERT INTO file_events (app_id, path, change, detail) VALUES (?, ?, ?, ?)",
                   (app["id"], c["path"], c["change"], describe(c)[:1000]))
    db.execute("DELETE FROM file_events WHERE app_id = ? AND id <= (SELECT id FROM file_events WHERE app_id = ? "
               "ORDER BY id DESC LIMIT 1 OFFSET ?)", (app["id"], app["id"], KEEP_EVENTS))
    db.commit()
    by_kind: dict[str, list[str]] = {}
    for c in changes:
        by_kind.setdefault(classify(c), []).append(describe(c))
    for kind, notes in by_kind.items():
        notify.raise_alert(app, kind, notify.INTEGRITY_IP, "; ".join(notes)[:1900])
    return jsonify(recebidas=len(changes))


# --- Iscas -----------------------------------------------------------------------------------------


def _random(size: int) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(size))


def new_canary(kind: str) -> tuple[str, str]:
    """(texto que dispara a isca, senha falsa). O texto é aleatório: não aparece num log por acaso."""
    if kind == "credencial":
        return f"svc-{_random(7)}", secrets.token_urlsafe(15)
    return f"/interno-{_random(10)}/", ""


def line_ip(line: str) -> str:
    """O primeiro IP de verdade da linha (de onde veio o pedido), ou "-"."""
    for candidate in IP_RE.findall(line):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not address.is_loopback and not address.is_unspecified:
            return str(address)
    return notify.INTEGRITY_IP


def check_lines(app, rows: list) -> int:
    """Procura as iscas da organização nas linhas que acabaram de chegar. Devolve quantas dispararam."""
    db = get_db()
    canaries = db.execute("SELECT * FROM canaries WHERE org_id = ?", (app["org_id"],)).fetchall()
    if not canaries:
        return 0
    fired = 0
    for row in rows:
        for canary in canaries:
            if canary["token"] not in row["line"]:
                continue
            kind = "canary_credential" if canary["kind"] == "credencial" else "canary_url"
            ip = line_ip(row["line"])
            what = "tentou usar a credencial isca" if canary["kind"] == "credencial" else "visitou o endereço isca"
            # Sem o texto da isca na nota: o histórico é visto por toda a equipe (e o aviso sai
            # para fora); quem precisa do texto o encontra na página de iscas, só para admins.
            alert_id = notify.raise_alert(app, kind, ip, f"Isca \"{canary['label']}\": {ip} {what}.",
                                          line_id=row["id"])
            if ip != notify.INTEGRITY_IP:
                from . import blocking

                blocking.auto(app, kind, ip, alert_id, f"isca {canary['label']}")
            db.execute("UPDATE canaries SET triggered = triggered + 1, last_triggered_at = CURRENT_TIMESTAMP "
                       "WHERE id = ?", (canary["id"],))
            db.commit()
            fired += 1
    return fired


@bp.route("/iscas")
@login_required
def canaries_page():
    require("view")
    rows = get_db().execute("SELECT canaries.*, users.email FROM canaries LEFT JOIN users ON users.id = created_by "
                            "WHERE org_id = ? ORDER BY canaries.id DESC", (g.org["id"],)).fetchall()
    return render_template("watch/canaries.html", canaries=rows, kinds=CANARY_KINDS,
                           can_manage=can("manage_apps"))


@bp.route("/iscas", methods=["POST"])
@login_required
def create_canary():
    require("manage_apps")
    kind = request.form.get("kind", "")
    label = request.form.get("label", "").strip()[:80]
    if kind not in CANARY_KINDS or not label:
        flash("Escolha o tipo e dê um nome à isca (ex.: \"backup.env no servidor web\").", "error")
        return redirect(url_for("watch.canaries_page"))
    token, secret = new_canary(kind)
    db = get_db()
    db.execute("INSERT INTO canaries (org_id, kind, label, token, secret, created_by) VALUES (?, ?, ?, ?, ?, ?)",
               (g.org["id"], kind, label, token, secret, g.user["id"]))
    audit("isca_criada", f"{CANARY_KINDS[kind]}: {label}")
    db.commit()
    flash("Isca criada. Siga as instruções abaixo para colocá-la no lugar.")
    return redirect(url_for("watch.canaries_page"))


@bp.route("/iscas/<int:canary_id>/excluir", methods=["POST"])
@login_required
def delete_canary(canary_id: int):
    require("manage_apps")
    db = get_db()
    row = db.execute("SELECT * FROM canaries WHERE id = ? AND org_id = ?", (canary_id, g.org["id"])).fetchone()
    if row is None:
        abort(404)
    from .auth import confirmation_problem
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("watch.canaries_page"))
    db.execute("DELETE FROM canaries WHERE id = ?", (canary_id,))
    audit("isca_excluida", row["label"])
    db.commit()
    flash("Isca excluída. Lembre de tirar o arquivo ou o endereço do servidor.")
    return redirect(url_for("watch.canaries_page"))

