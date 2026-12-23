"""
Resumo semanal: toda segunda às 8h (no fuso de LA_FUSO), o que aconteceu na semana.

Serve para quem não abre o painel: mostra que o monitoramento está vivo mesmo quando nada
acontece ("semana tranquila"), e o que precisa de atenção quando acontece. Vai por e-mail
para quem recebe avisos e pelo Telegram da organização.

Só números, títulos e nomes das aplicações: nada de IP, conta, chave ou linha de log.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import Blueprint, current_app, flash, g, redirect, render_template, url_for

from . import notify
from .db import get_db
from .security import login_required, record_failure, require, retry_after

bp = Blueprint("weekly", __name__)

SEND_WEEKDAY = 0          # segunda-feira
SEND_HOUR = 8
SEVERITY_NAMES = {"critico": "crítico(s)", "alto": "alto(s)", "medio": "médio(s)", "baixo": "baixo(s)"}


def _zone():
    try:
        return ZoneInfo(current_app.config["TIMEZONE"])
    except (ZoneInfoNotFoundError, ValueError):
        return timezone.utc


def current_slot(now: float) -> float:
    """O horário de envio desta semana (segunda 8h local) que já passou, em epoch."""
    local = datetime.fromtimestamp(now, _zone())
    slot = (local - timedelta(days=(local.weekday() - SEND_WEEKDAY) % 7)).replace(
        hour=SEND_HOUR, minute=0, second=0, microsecond=0)
    if slot > local:
        slot -= timedelta(days=7)
    return slot.timestamp()


def _utc(epoch: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(epoch))


def build(org_id: int, now: float | None = None) -> tuple[str, str]:
    """(assunto, texto) do resumo dos últimos 7 dias."""
    from .incident import readiness

    now = now or time.time()
    since = _utc(now - 7 * 86400)
    db = get_db()
    org = db.execute("SELECT name FROM orgs WHERE id = ?", (org_id,)).fetchone()["name"]
    apps = db.execute("SELECT * FROM apps WHERE org_id = ? ORDER BY name COLLATE NOCASE", (org_id,)).fetchall()
    new = dict(db.execute("SELECT severity, COUNT(*) FROM alerts JOIN apps ON apps.id = alerts.app_id "
                          "WHERE apps.org_id = ? AND alerts.created_at >= ? GROUP BY severity", (org_id, since)).fetchall())
    critical = db.execute("SELECT alerts.title, apps.name AS app, alerts.status FROM alerts JOIN apps "
                          "ON apps.id = alerts.app_id WHERE apps.org_id = ? AND alerts.severity = 'critico' "
                          "AND alerts.created_at >= ? ORDER BY alerts.id LIMIT 10", (org_id, since)).fetchall()
    open_now = dict(db.execute("SELECT severity, COUNT(*) FROM alerts JOIN apps ON apps.id = alerts.app_id "
                               "WHERE apps.org_id = ? AND alerts.status IN ('novo', 'em_analise') GROUP BY severity",
                               (org_id,)).fetchall())
    resolved = db.execute("SELECT COUNT(*) FROM alert_events JOIN alerts ON alerts.id = alert_events.alert_id "
                          "JOIN apps ON apps.id = alerts.app_id WHERE apps.org_id = ? AND alert_events.to_status = "
                          "'resolvido' AND alert_events.at >= ?", (org_id, since)).fetchone()[0]
    silences = db.execute("SELECT COUNT(*) FROM alert_events JOIN alerts ON alerts.id = alert_events.alert_id "
                          "JOIN apps ON apps.id = alerts.app_id WHERE apps.org_id = ? AND alerts.type = 'agent_silent' "
                          "AND alert_events.kind IN ('criado', 'ocorrencia', 'reaberto') AND alert_events.at >= ?",
                          (org_id, since)).fetchone()[0]
    blocked = db.execute("SELECT COUNT(*) FROM blocks WHERE org_id = ? AND (expires_at IS NULL OR expires_at > ?)",
                         (org_id, now)).fetchone()[0]
    checks = readiness(org_id)

    total_new = sum(new.values())
    if critical:
        headline = f"{len(critical)} invasão(ões) ou ataque(s) crítico(s) na semana: veja abaixo."
    elif total_new:
        headline = "Semana com ataques, nenhum grave: nada indica que alguém entrou."
    else:
        headline = "Semana tranquila: nenhum alerta novo."
    subject = f"[Log Analyzer] Resumo da semana de {org}: " + (
        f"{len(critical)} crítico(s)" if critical else "nenhum crítico" if total_new else "semana tranquila")

    parts = [headline, ""]
    parts.append("Alertas novos: " + (", ".join(f"{new[s]} {SEVERITY_NAMES[s]}" for s in SEVERITY_NAMES if new.get(s))
                                      or "nenhum") + f". Resolvidos na semana: {resolved}.")
    for c in critical:
        parts.append(f"  🔴 {c['title']} · {c['app']} · {'resolvido' if c['status'] == 'resolvido' else 'aberto'}")
    parts.append("Abertos agora: " + (", ".join(f"{open_now[s]} {SEVERITY_NAMES[s]}" for s in SEVERITY_NAMES
                                                if open_now.get(s)) or "nenhum") + ".")
    parts.append(f"IPs bloqueados agora: {blocked}.")
    parts.append("")
    parts.append("Aplicações:")
    for app in apps:
        lines = db.execute("SELECT COUNT(*) FROM log_lines WHERE app_id = ? AND received_at >= ?",
                           (app["id"], since)).fetchone()[0]
        signal = ("agente sem sinal agora" if app["silence_since"] is not None
                  else "agente ligado" if app["agent_heartbeat"] else "sem agente")
        seal = " · selo QUEBRADO" if app["chain_ok"] == 0 else ""
        parts.append(f"  • {app['name']}: {lines} linha(s) recebida(s), {signal}{seal}")
    if not apps:
        parts.append("  nenhuma aplicação cadastrada")
    if silences:
        parts.append(f"O agente ficou sem sinal {silences} vez(es) na semana.")
    todo = [c["title"] for c in checks if not c["ok"]]
    parts.append("")
    parts.append(f"Prontidão: {len(checks) - len(todo)} de {len(checks)}." + (
        " Falta: " + "; ".join(todo[:4]) + "." if todo else " Tudo pronto."))
    link = notify._link("incident.guide")
    if link:
        parts.append(f"Guia e prontidão: {link}")
    parts.append("")
    parts.append(f"Organização: {org}. Para parar de receber o resumo, desligue em Avisos.")
    return subject, "\n".join(parts)


def send_due(now: float | None = None) -> int:
    """Manda o resumo das organizações que ainda não receberam o desta semana."""
    now = now or time.time()
    slot = current_slot(now)
    db = get_db()
    sent = 0
    for (org_id,) in db.execute("SELECT DISTINCT org_id FROM apps").fetchall():
        cfg = notify.settings(org_id)
        if not cfg.get("weekly", 1) or cfg.get("weekly_sent_at", 0) >= slot:
            continue
        db.execute("INSERT OR IGNORE INTO notify_settings (org_id) VALUES (?)", (org_id,))
        if not cfg.get("weekly_sent_at"):
            # Primeira vez: só marca o começo. O primeiro resumo sai na próxima segunda, com uma
            # semana inteira de dados (e não logo depois de instalar).
            db.execute("UPDATE notify_settings SET weekly_sent_at = ? WHERE org_id = ? AND weekly_sent_at = 0",
                       (now, org_id))
            db.commit()
            continue
        cur = db.execute("UPDATE notify_settings SET weekly_sent_at = ? WHERE org_id = ? AND weekly_sent_at < ?",
                         (now, org_id, slot))
        db.commit()
        if cur.rowcount != 1:            # outro processo já mandou
            continue
        subject, text = build(org_id, now)
        notify.deliver(org_id, notify.settings(org_id), subject, text, now=now)
        db.commit()
        sent += 1
    return sent


@bp.route("/avisos/resumo")
@login_required
def preview():
    require("view")
    subject, text = build(g.org["id"])
    return render_template("notify/weekly.html", subject=subject, text=text)


@bp.route("/avisos/resumo/enviar", methods=["POST"])
@login_required
def send_me():
    """Manda o resumo agora, só para quem pediu (por e-mail)."""
    from . import mailer

    require("view")
    key = f"weekly-me:{g.user['id']}"
    if retry_after(key, 3, 3600):
        flash("Você já pediu o resumo algumas vezes nesta hora. Tente mais tarde.", "error")
        return redirect(url_for("weekly.preview"))
    record_failure(key)
    subject, text = build(g.org["id"])
    if mailer.send(g.user["email"], subject, text):
        flash(f"Resumo enviado para {g.user['email']}.")
    else:
        flash("O e-mail não saiu: o envio de e-mail não está configurado no servidor.", "error")
    return redirect(url_for("weekly.preview"))
