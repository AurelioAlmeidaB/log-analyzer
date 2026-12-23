"""
Dados da organização (LGPD): por quanto tempo os logs ficam, exportar tudo e excluir tudo.

Logs têm dados pessoais (IPs, nomes de usuário). Cada organização escolhe a retenção: as
linhas mais antigas que o prazo saem sozinhas (com o selo de integridade em dia). O
administrador pode baixar todos os dados da organização num .zip e excluir a organização
inteira, com a senha dele confirmando.
"""

from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from flask import Blueprint, Response, flash, g, redirect, request, session, url_for

from . import integrity
from .db import get_db
from .security import audit, login_required, require

bp = Blueprint("privacy", __name__)

RETENTION_CHOICES = {0: "Sem prazo", 30: "30 dias", 90: "90 dias",
                     180: "180 dias", 365: "1 ano"}
RETENTION_EVERY = 3600       # a limpeza roda no máximo uma vez por hora

_last_run = 0.0


def apply_retention(now: float | None = None, force: bool = False) -> int:
    """Apaga as linhas mais antigas que o prazo de cada organização. Devolve quantas saíram."""
    global _last_run
    now = now or time.time()
    if not force and now - _last_run < RETENTION_EVERY:
        return 0
    _last_run = now
    db = get_db()
    prune(now)
    removed = 0
    for app in db.execute("SELECT apps.id, orgs.retention_days FROM apps JOIN orgs ON orgs.id = apps.org_id "
                          "WHERE orgs.retention_days > 0").fetchall():
        cutoff = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(now - app["retention_days"] * 86400))
        last_old = db.execute("SELECT MAX(id) FROM log_lines WHERE app_id = ? AND received_at < ?",
                              (app["id"], cutoff)).fetchone()[0]
        if last_old is None:
            continue
        db.execute("BEGIN IMMEDIATE")
        count = integrity.drop_through(db, app["id"], last_old)
        db.execute("UPDATE apps SET version = version + 1 WHERE id = ?", (app["id"],))
        db.commit()
        removed += count
    return removed


AUDIT_KEEP_DAYS = 365


def prune(now: float) -> None:
    """Minimização (LGPD): apaga o que já não serve para nada e tem IP ou e-mail de alguém."""
    from .security import SESSION_IDLE, SESSION_MAX

    db = get_db()
    db.execute("DELETE FROM auth_failures WHERE at < ?", (now - 86400,))           # o limite olha 1 h para trás
    db.execute("DELETE FROM user_sessions WHERE last_seen < ? OR created_at < ?",
               (now - SESSION_IDLE, now - SESSION_MAX))                               # sessões vencidas
    db.execute("DELETE FROM password_resets WHERE expires_at < ? OR used_at IS NOT NULL", (now - 86400,))
    db.execute("DELETE FROM invitations WHERE accepted_at IS NULL AND expires_at < ?", (now - 30 * 86400,))
    db.execute("DELETE FROM audit_events WHERE at < datetime(?, 'unixepoch', ?)", (now, f"-{AUDIT_KEEP_DAYS} days"))
    from . import logins

    logins.prune(now)
    db.execute("DELETE FROM login_alerts WHERE expires_at < ?", (now - 86400,))
    db.execute("DELETE FROM login_devices WHERE last_seen < ?", (now - 365 * 86400,))
    db.commit()
    db.commit()


@bp.route("/organizacao/retencao", methods=["POST"])
@login_required
def retention():
    require("manage_team")
    days = request.form.get("retention_days", type=int)
    if days not in RETENTION_CHOICES:
        flash("Escolha um dos prazos.", "error")
        return redirect(url_for("team.index"))
    db = get_db()
    db.execute("UPDATE orgs SET retention_days = ? WHERE id = ?", (days, g.org["id"]))
    audit("retencao_alterada", RETENTION_CHOICES[days])
    db.commit()
    removed = apply_retention(force=True)
    flash(f"Retenção: {RETENTION_CHOICES[days]}." + (f" {removed} linha(s) antigas apagadas agora." if removed else ""))
    return redirect(url_for("team.index"))


def _rows(sql: str, *params) -> list[dict]:
    return [dict(r) for r in get_db().execute(sql, params)]


@bp.route("/organizacao/exportar")
@login_required
def export():
    require("manage_team")
    org_id = g.org["id"]
    db = get_db()
    data = {
        "organizacao": _rows("SELECT id, name, created_at, retention_days FROM orgs WHERE id = ?", org_id)[0],
        "membros": _rows("SELECT users.email, m.role, m.created_at, m.notify_email FROM memberships m "
                         "JOIN users ON users.id = m.user_id WHERE m.org_id = ?", org_id),
        "convites": _rows("SELECT email, role, created_at, accepted_at FROM invitations WHERE org_id = ?", org_id),
        "aplicacoes": _rows("SELECT id, name, kind, threshold, created_at, last_received_at FROM apps WHERE org_id = ?",
                            org_id),
        "alertas": _rows("SELECT alerts.* FROM alerts JOIN apps ON apps.id = alerts.app_id WHERE apps.org_id = ?",
                         org_id),
        "historico_dos_alertas": _rows(
            "SELECT alert_events.alert_id, alert_events.kind, alert_events.from_status, alert_events.to_status, "
            "alert_events.note, alert_events.at, users.email FROM alert_events "
            "JOIN alerts ON alerts.id = alert_events.alert_id JOIN apps ON apps.id = alerts.app_id "
            "LEFT JOIN users ON users.id = alert_events.user_id WHERE apps.org_id = ?", org_id),
        "atividade": _rows("SELECT audit_events.action, audit_events.detail, audit_events.ip, audit_events.at, "
                           "users.email FROM audit_events LEFT JOIN users ON users.id = audit_events.user_id "
                           "WHERE org_id = ?", org_id),
        "avisos": _rows("SELECT min_severity, email_enabled, telegram_name, silence_minutes FROM notify_settings "
                        "WHERE org_id = ?", org_id),
        "entregas_de_avisos": _rows("SELECT channel, ok, summary, error, at FROM notify_log WHERE org_id = ?", org_id),
    }
    buffer = io.BytesIO()
    stamp = datetime.now(timezone.utc)
    folder = f"dados-{g.org['id']}-{stamp:%Y%m%d-%H%M}"
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{folder}/dados.json", json.dumps(data, ensure_ascii=False, indent=2, default=str))
        for app in data["aplicacoes"]:
            lines = db.execute("SELECT received_at, source, line FROM log_lines WHERE app_id = ? ORDER BY id",
                               (app["id"],))
            z.writestr(f"{folder}/logs/aplicacao-{app['id']}.log",
                       "".join(f"{r['received_at']}\t{r['source']}\t{r['line']}\n" for r in lines))
        z.writestr(f"{folder}/LEIA-ME.txt", EXPORT_README.format(org=g.org["name"], now=f"{stamp:%Y-%m-%d %H:%M} UTC"))
    audit("dados_exportados", g.org["name"])
    db.commit()
    return Response(buffer.getvalue(), mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{folder}.zip"'})


EXPORT_README = """Dados da organização {org}, exportados do Log Analyzer em {now}.

dados.json        organização, membros, convites, aplicações (sem as chaves), alertas e o histórico
                  deles, registro de atividade e configuração dos avisos (sem o token do Telegram)
logs/             as linhas guardadas de cada aplicação: hora de chegada (UTC), origem e a linha
"""


@bp.route("/organizacao/excluir", methods=["POST"])
@login_required
def delete():
    from .auth import _check_password

    require("manage_team")
    org = g.org
    if request.form.get("confirm_name", "").strip() != org["name"]:
        flash("Digite o nome da organização exatamente como está para excluir.", "error")
        return redirect(url_for("team.index"))
    if not _check_password(g.user["password_hash"], request.form.get("password", "")):
        flash("Senha incorreta. A organização não foi excluída.", "error")
        return redirect(url_for("team.index"))
    from .auth import confirmation_problem
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("team.index"))
    db = get_db()
    apps = db.execute("SELECT COUNT(*) FROM apps WHERE org_id = ?", (org["id"],)).fetchone()[0]
    db.execute("DELETE FROM orgs WHERE id = ?", (org["id"],))     # apaga em cascata: apps, logs, alertas...
    audit("organizacao_excluida", f"{org['name']} ({apps} aplicação(ões), com logs e alertas)", org_id=None)
    db.commit()
    session.pop("org_id", None)
    flash(f"Organização {org['name']} excluída, com todos os logs, alertas e o histórico dela.")
    return redirect(url_for("monitor.index"))
