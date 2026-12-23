"""
Bloqueio pelo painel: um clique bloqueia o IP em todos os servidores da organização.

O servidor guarda só a LISTA de IPs bloqueados de cada organização (com versão). O agente
com --bloquear recebe essa lista na resposta do sinal de vida e a aplica numa tabela
própria do nftables (inet log_analyzer), numa transação só. Ele nunca recebe comandos:
só IPs, que confere antes de usar. Desbloquear é tirar da lista.

Proteções contra bloquear quem não devia:
- IP da rede interna ou local é recusado (derrubaria sistemas seus);
- o IP de onde você usa o Log Analyzer, e o de qualquer pessoa da equipe conectada, é recusado;
- o agente nunca bloqueia o próprio Log Analyzer (senão não receberia o desbloqueio);
- bloqueio tem prazo (24 h por padrão) e sai sozinho;
- no servidor, `sudo nft delete table inet log_analyzer` desfaz tudo na hora.

Bloqueio automático (desligado por padrão): invasão confirmada ou provável e iscas, vindas do
agente, bloqueiam o IP por 7 dias sozinhas.
"""

from __future__ import annotations

import time

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .evidence import valid_ip
from .security import audit, can, client_ip, login_required, require

bp = Blueprint("blocking", __name__)

DURATIONS = {"24h": (86400, "24 horas"), "7d": (7 * 86400, "7 dias"), "30d": (30 * 86400, "30 dias"),
             "sempre": (None, "até alguém desbloquear")}
MAX_BLOCKS = 5000
AUTO_SECONDS = 7 * 86400
AUTO_TYPES = {"ssh_compromise", "ssh_persistence", "web_login_compromise", "db_compromise", "web_webshell",
              "web_sensitive_exposed", "canary_credential", "canary_url"}


def refusal(org_id: int, ip: str, me: str | None) -> str | None:
    """Por que esse IP não pode ser bloqueado, ou None."""
    import db_log_analyzer

    if valid_ip(ip) is None:
        return "Isso não é um IP válido."
    if not db_log_analyzer.from_internet(ip):
        return ("É um IP da rede interna ou local: bloquear pode derrubar sistemas seus. Se tiver certeza, "
                "bloqueie direto no servidor.")
    if me and valid_ip(me) == valid_ip(ip):
        return "É o IP de onde você está usando o Log Analyzer agora: você ficaria sem acesso aos servidores."
    team = get_db().execute(
        "SELECT 1 FROM user_sessions s JOIN memberships m ON m.user_id = s.user_id "
        "WHERE m.org_id = ? AND s.ip = ? AND s.last_seen > ? LIMIT 1", (org_id, ip, time.time() - 12 * 3600)).fetchone()
    if team:
        return "Alguém da equipe está usando o Log Analyzer desse IP: bloquear tiraria o acesso dessa pessoa."
    return None


def _bump(org_id: int) -> None:
    get_db().execute("UPDATE orgs SET block_version = block_version + 1 WHERE id = ?", (org_id,))


def add(org_id: int, ip: str, reason: str, seconds: int | None, user_id: int | None,
        alert_id: int | None = None, me: str | None = None) -> str | None:
    """Bloqueia (ou renova). Devolve o motivo da recusa, ou None se bloqueou."""
    problem = refusal(org_id, ip, me)
    if problem:
        return problem
    db = get_db()
    count = db.execute("SELECT COUNT(*) FROM blocks WHERE org_id = ?", (org_id,)).fetchone()[0]
    if count >= MAX_BLOCKS:
        return f"A organização já tem {MAX_BLOCKS} IPs bloqueados, o limite. Desbloqueie os antigos."
    expires = time.time() + seconds if seconds else None
    db.execute("INSERT INTO blocks (org_id, ip, reason, alert_id, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?) "
               "ON CONFLICT(org_id, ip) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at, "
               "alert_id = COALESCE(excluded.alert_id, alert_id)",
               (org_id, valid_ip(ip), reason[:200], alert_id, user_id, expires))
    _bump(org_id)
    return None


def expire(now: float | None = None) -> int:
    """Tira da lista os bloqueios vencidos (o agente desbloqueia no próximo sinal)."""
    now = now or time.time()
    db = get_db()
    orgs = [r[0] for r in db.execute("SELECT DISTINCT org_id FROM blocks WHERE expires_at IS NOT NULL AND expires_at < ?",
                                     (now,))]
    if not orgs:
        return 0
    removed = db.execute("DELETE FROM blocks WHERE expires_at IS NOT NULL AND expires_at < ?", (now,)).rowcount
    for org_id in orgs:
        _bump(org_id)
    db.commit()
    return removed


def auto(app, alert_type: str, ip: str, alert_id: int | None, title: str) -> bool:
    """Bloqueio automático, se a organização ligou: só invasões e iscas, por 7 dias."""
    db = get_db()
    org = db.execute("SELECT auto_block FROM orgs WHERE id = ?", (app["org_id"],)).fetchone()
    if not org or not org["auto_block"] or alert_type not in AUTO_TYPES:
        return False
    if db.execute("SELECT 1 FROM blocks WHERE org_id = ? AND ip = ?", (app["org_id"], ip)).fetchone():
        return False
    if add(app["org_id"], ip, f"Automático: {title} em {app['name']}", AUTO_SECONDS, None, alert_id) is not None:
        return False
    db.execute("INSERT INTO audit_events (org_id, user_id, action, detail) VALUES (?, NULL, 'ip_bloqueado', ?)",
               (app["org_id"], f"{ip} automaticamente, por 7 dias ({title})"))
    db.commit()
    return True


def desired(org_id: int) -> tuple[int, list[str]]:
    db = get_db()
    version = db.execute("SELECT block_version FROM orgs WHERE id = ?", (org_id,)).fetchone()[0]
    ips = [r[0] for r in db.execute("SELECT ip FROM blocks WHERE org_id = ? AND (expires_at IS NULL OR expires_at > ?) "
                                    "ORDER BY id", (org_id, time.time()))]
    return version, ips


def agent_exchange(app, applied_header: str | None, status_header: str | None) -> dict:
    """Parte do /api/ingest: guarda o que o agente aplicou e, se a lista mudou, manda a nova."""
    if applied_header is None:                 # agente sem --bloquear
        return {}
    try:
        applied = int(applied_header)
    except ValueError:
        applied = -1
    status = "".join(c for c in (status_header or "")[:200] if c.isprintable())
    db = get_db()
    db.execute("UPDATE apps SET block_applied = ?, block_status = ?, block_seen_at = ? WHERE id = ?",
               (applied, status, time.time(), app["id"]))
    db.commit()
    version, ips = desired(app["org_id"])
    return {} if applied == version else {"bloqueios": {"versao": version, "ips": ips}}


# --- Páginas --------------------------------------------------------------------------------------


def block_for(ip: str):
    """O bloqueio ativo desse IP na organização atual (para os templates), ou None."""
    if not g.get("org") or valid_ip(ip) is None:
        return None
    return get_db().execute("SELECT * FROM blocks WHERE org_id = ? AND ip = ? AND (expires_at IS NULL OR expires_at > ?)",
                            (g.org["id"], valid_ip(ip), time.time())).fetchone()


def epoch_text(epoch: float) -> str:
    from .notify import local_time
    return local_time(epoch)


def init_app(app) -> None:
    app.jinja_env.globals["block_for"] = block_for
    app.jinja_env.filters["epoch_text"] = epoch_text


def agent_state(app, version: int) -> tuple[str, str]:
    if app["block_seen_at"] is None or time.time() - app["block_seen_at"] > 600:
        return "medio", "agente sem --bloquear (ou desligado)"
    if app["block_status"].startswith("erro"):
        return "critico", app["block_status"]
    if app["block_applied"] == version:
        return "baixo", "lista aplicada"
    return "medio", "aplicando a lista nova (até 1 min)"


@bp.route("/bloqueios")
@login_required
def page():
    require("view")
    db = get_db()
    org = db.execute("SELECT * FROM orgs WHERE id = ?", (g.org["id"],)).fetchone()
    blocks = db.execute("SELECT blocks.*, users.email FROM blocks LEFT JOIN users ON users.id = blocks.created_by "
                        "WHERE org_id = ? ORDER BY blocks.id DESC", (g.org["id"],)).fetchall()
    apps = db.execute("SELECT * FROM apps WHERE org_id = ? ORDER BY name COLLATE NOCASE", (g.org["id"],)).fetchall()
    return render_template("blocking/index.html", blocks=blocks, org=org, durations=DURATIONS, now=time.time(),
                           agents=[(a, agent_state(a, org["block_version"])) for a in apps],
                           can_block=can("triage"), can_manage=can("manage_apps"), me=client_ip())


@bp.route("/bloqueios", methods=["POST"])
@login_required
def create():
    require("triage")
    ip = request.form.get("ip", "").strip()
    duration = request.form.get("duracao", "24h")
    if duration not in DURATIONS:
        abort(400)
    alert_id = request.form.get("alert_id", type=int)
    alert = get_db().execute(
        "SELECT alerts.title, apps.name FROM alerts JOIN apps ON apps.id = alerts.app_id "
        "WHERE alerts.id = ? AND apps.org_id = ?", (alert_id, g.org["id"])).fetchone() if alert_id else None
    if alert_id and alert is None:
        abort(404)
    reason = request.form.get("motivo", "").strip() or (f"{alert['title']} em {alert['name']}" if alert else "Manual")
    problem = add(g.org["id"], ip, reason, DURATIONS[duration][0], g.user["id"], alert_id, me=client_ip())
    back = request.form.get("voltar", "")
    target = back if back.startswith("/") and not back.startswith("//") and "\\" not in back \
        else url_for("blocking.page")
    if problem:
        flash(problem, "error")
        return redirect(target)
    audit("ip_bloqueado", f"{valid_ip(ip)} por {DURATIONS[duration][1]} ({reason})")
    get_db().commit()
    flash(f"{valid_ip(ip)} bloqueado em todos os servidores com o agente de bloqueio, por "
          f"{DURATIONS[duration][1]}. Os agentes aplicam em até 1 minuto.")
    return redirect(target)


@bp.route("/bloqueios/<int:block_id>/desbloquear", methods=["POST"])
@login_required
def remove(block_id: int):
    require("triage")
    db = get_db()
    row = db.execute("SELECT * FROM blocks WHERE id = ? AND org_id = ?", (block_id, g.org["id"])).fetchone()
    if row is None:
        abort(404)
    db.execute("DELETE FROM blocks WHERE id = ?", (block_id,))
    _bump(g.org["id"])
    audit("ip_desbloqueado", row["ip"])
    db.commit()
    flash(f"{row['ip']} desbloqueado. Os agentes tiram o bloqueio em até 1 minuto.")
    return redirect(url_for("blocking.page"))


@bp.route("/bloqueios/automatico", methods=["POST"])
@login_required
def toggle_auto():
    require("manage_apps")
    on = request.form.get("auto") == "1"
    if on:                                # ligar dá ao sistema o poder de bloquear sozinho
        from .auth import confirmation_problem

        problem = confirmation_problem()
        if problem:
            flash(problem, "error")
            return redirect(url_for("blocking.page"))
    db = get_db()
    db.execute("UPDATE orgs SET auto_block = ? WHERE id = ?", (int(on), g.org["id"]))
    audit("bloqueio_automatico", "ligado" if on else "desligado")
    db.commit()
    flash("Bloqueio automático ligado: invasões e iscas bloqueiam o IP por 7 dias sozinhas." if on
          else "Bloqueio automático desligado.")
    return redirect(url_for("blocking.page"))
