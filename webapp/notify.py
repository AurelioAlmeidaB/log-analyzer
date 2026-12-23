"""
Avisos imediatos: e-mail e Telegram quando algo grave acontece.

O que gera aviso:
  - alerta novo (ou reaberto) com gravidade igual ou acima da escolhida pela
    organização (padrão: só crítico, ou seja, invasão provável), quando a
    evidência chegou pelo agente. Arquivo enviado à mão não avisa: quem enviou
    já está vendo o resultado.
  - o agente parou de dar sinal de vida (padrão: 30 min) e quando ele volta;
  - o log foi zerado ou apagado no servidor monitorado.

Os dois últimos são alertas de integridade: entram na fila de triagem como os
outros e sempre avisam, porque sem logs nenhum outro alerta aparece.

Os avisos de uma organização saem juntos, num resumo, no máximo a cada 5
minutos: um ataque com 50 IPs vira uma mensagem, não 50. Se nenhum canal
conseguir entregar, os alertas continuam pendentes e o envio é tentado de novo.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.request
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.fernet import InvalidToken
from flask import Blueprint, Flask, abort, current_app, flash, g, redirect, render_template, request, url_for

from remediation import REMEDIATION

from . import crypto, mailer, telegram
from .db import get_db
from .security import audit, can, client_ip, login_required, record_failure, require, retry_after

bp = Blueprint("notify", __name__)

SEVERITY_RANK = {"critico": 0, "alto": 1, "medio": 2, "baixo": 3}
SEVERITY_LABELS = {"critico": "Crítico", "alto": "Alto", "medio": "Médio", "baixo": "Baixo"}
SEVERITY_CHOICES = {
    "critico": "Só crítico: invasão provável (login depois de brute force, arquivo sensível exposto)",
    "alto": "Alto e crítico: também brute force, SQL injection, RCE e path traversal",
    "medio": "Médio para cima: também XSS, lista de usuários e procura por arquivos sensíveis",
    "baixo": "Tudo, até varreduras (muitas mensagens num servidor exposto)",
}
SILENCE_CHOICES = {10: "10 minutos", 30: "30 minutos", 60: "1 hora", 180: "3 horas", 0: "Não avisar"}
ICONS = {"critico": "🔴", "alto": "🟠", "medio": "🟡", "baixo": "⚪"}
DEFAULTS = {"min_severity": "critico", "email_enabled": 1, "telegram_token": None, "telegram_chat": None,
            "telegram_name": "", "silence_minutes": 30, "last_attempt_at": 0.0, "weekly": 1, "weekly_sent_at": 0.0}
INTEGRITY_TYPES = ("agent_silent", "log_cleared")
INTEGRITY_IP = "-"            # alertas de integridade não têm IP de atacante
# Alertas cujo detalhe (contas, chaves públicas, caminhos, iscas) fica só dentro do sistema.
PRIVATE_DETAIL = {"file_critical", "file_changed", "canary_file", "canary_credential", "canary_url"}
COOLDOWN = 300                # no máximo um resumo a cada 5 min por organização
TICK = 30                     # o verificador roda a cada 30 s (ou na hora, quando chega alerta)
MAX_ITEMS = 10                # alertas detalhados por mensagem; o resto vira "e mais N"
LOG_KEEP = 200                # entregas guardadas por organização
TEST_LIMIT = 5                # testes por organização a cada 10 min
PING_EVERY = 300              # sinal de vida do próprio Log Analyzer (LA_PING_URL) a cada 5 min


# --- Configuração ----------------------------------------------------------------------------


def init_app(app: Flask) -> None:
    import os

    app.config.setdefault("TIMEZONE", os.environ.get("LA_FUSO", "America/Sao_Paulo"))
    app.config.setdefault("NOTIFY_IN_BACKGROUND", app.config["ANALYSIS_IN_BACKGROUND"])
    app.extensions["telegram_outbox"] = []       # mensagens "enviadas" nos testes
    if app.config["NOTIFY_IN_BACKGROUND"]:
        # Começa no primeiro pedido, não aqui: com gunicorn, a thread precisa nascer no
        # processo que atende, depois do fork.
        app.before_request(lambda: ensure_started(app))


def settings(org_id: int) -> dict:
    row = get_db().execute("SELECT * FROM notify_settings WHERE org_id = ?", (org_id,)).fetchone()
    return dict(row) if row else dict(DEFAULTS, org_id=org_id)


def worth_notifying(severity: str, min_severity: str) -> bool:
    return SEVERITY_RANK[severity] <= SEVERITY_RANK[min_severity]


def local_time(epoch: float) -> str:
    try:
        zone = ZoneInfo(current_app.config["TIMEZONE"])
    except (ZoneInfoNotFoundError, ValueError):
        zone = timezone.utc
    return datetime.fromtimestamp(epoch, zone).strftime("%d/%m/%Y %H:%M (%Z)")


def duration(seconds: float) -> str:
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{max(minutes, 1)} min"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes:02d} min" if hours < 48 else f"{hours // 24} dias"


def _link(endpoint: str, **values) -> str | None:
    """Link absoluto para a mensagem. Só com LA_PUBLIC_URL: aqui não há pedido para tirar o endereço."""
    base = current_app.config.get("PUBLIC_URL")
    if not base:
        return None
    return base + current_app.url_map.bind("localhost").build(endpoint, values)


def _telegram(cfg: dict) -> tuple[str, str] | None:
    """(token, conversa) se o Telegram estiver configurado. O token só é decifrado aqui, na hora de enviar."""
    if not cfg["telegram_token"] or not cfg["telegram_chat"]:
        return None
    try:
        return crypto.decrypt(cfg["telegram_token"]), cfg["telegram_chat"]
    except InvalidToken:
        # A chave do servidor mudou sem LA_OLD_SECRET_KEYS: o token não pode mais ser lido.
        return "", cfg["telegram_chat"]


def _email_ready(cfg: dict) -> bool:
    return bool(cfg["email_enabled"]) and (bool(current_app.config["SMTP_HOST"]) or mailer._dev_mode())


def recipients(org_id: int) -> list[str]:
    """Membros que querem os avisos por e-mail e já terminaram o cadastro (2FA ligado)."""
    return [r[0] for r in get_db().execute(
        "SELECT users.email FROM memberships m JOIN users ON users.id = m.user_id "
        "WHERE m.org_id = ? AND m.notify_email = 1 AND users.totp_secret IS NOT NULL ORDER BY users.id", (org_id,))]


# --- Alertas de integridade -------------------------------------------------------------------


def _event(alert_id: int, kind: str, note: str, from_status: str | None = None, to_status: str | None = None):
    get_db().execute("INSERT INTO alert_events (alert_id, kind, from_status, to_status, note) VALUES (?, ?, ?, ?, ?)",
                     (alert_id, kind, from_status, to_status, note))


def raise_integrity(app, kind: str, note: str, now: float | None = None) -> None:
    """Cria (ou repete) o alerta de integridade da aplicação e deixa o aviso pendente."""
    raise_alert(app, kind, INTEGRITY_IP, note, now=now)


def raise_alert(app, kind: str, ip: str, note: str, line_id: int | None = None, now: float | None = None,
                always_notify: bool = True) -> int:
    """Alerta que não vem da análise do log (agente, arquivos, iscas): cria ou repete, e sempre avisa.

    Um resolvido reabre; um falso positivo só registra a ocorrência. Devolve o id do alerta.
    """
    now = now or time.time()
    db = get_db()
    info = REMEDIATION[kind]
    when = local_time(now)
    # Integridade e iscas sempre avisam; o resto respeita a gravidade escolhida pela organização.
    pending = "novo" if always_notify or worth_notifying(info["severity"], settings(app["org_id"])["min_severity"]) \
        else None
    row = db.execute("SELECT * FROM alerts WHERE app_id = ? AND type = ? AND ip = ?", (app["id"], kind, ip)).fetchone()
    if row is None:
        evidence = json.dumps([line_id] if line_id else [])
        cur = db.execute(
            "INSERT INTO alerts (app_id, type, ip, severity, title, occurrences, first_time, last_time, "
            "evidence_ids, ip_count, ip_list, notify_reason, last_line_id, status_line_id) "
            "VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)",
            (app["id"], kind, ip, info["severity"], info["title"], when, when, evidence,
             0 if ip == INTEGRITY_IP else 1, json.dumps([] if ip == INTEGRITY_IP else [ip]), pending, line_id, line_id))
        alert_id = cur.lastrowid
        _event(alert_id, "criado", note, None, "novo")
    else:
        alert_id = row["id"]
        status, reason = row["status"], pending
        if status == "resolvido":
            status, reason = "novo", "reaberto" if pending else None
            _event(alert_id, "reaberto", note, "resolvido", "novo")
        elif status == "falso_positivo":       # a equipe já disse que isso é esperado: só registra
            reason = None
            _event(alert_id, "ocorrencia", note + " (falso positivo: sem aviso)")
        else:
            _event(alert_id, "ocorrencia", note)
        evidence = json.loads(row["evidence_ids"])
        if line_id and line_id not in evidence:
            evidence = (evidence + [line_id])[-8:]
        db.execute("UPDATE alerts SET occurrences = occurrences + 1, last_time = ?, status = ?, evidence_ids = ?, "
                   "updated_at = CURRENT_TIMESTAMP, notify_reason = COALESCE(?, notify_reason) WHERE id = ?",
                   (when, status, json.dumps(evidence), reason, alert_id))
    db.commit()
    wake()
    return alert_id


def agent_back(app, now: float | None = None) -> None:
    """O agente voltou a dar sinal depois de um silêncio que virou alerta."""
    now = now or time.time()
    db = get_db()
    cur = db.execute("UPDATE apps SET silence_since = NULL WHERE id = ? AND silence_since IS NOT NULL", (app["id"],))
    if cur.rowcount != 1:
        return
    row = db.execute("SELECT * FROM alerts WHERE app_id = ? AND type = 'agent_silent' AND ip = ?",
                     (app["id"], INTEGRITY_IP)).fetchone()
    if row is not None:
        gap = duration(now - app["silence_since"])
        _event(row["id"], "voltou", f"O agente voltou a enviar às {local_time(now)}, depois de {gap} sem sinal. "
                                    "As linhas desse período chegam agora: confira o que aconteceu no servidor.")
        if row["status"] != "falso_positivo":
            db.execute("UPDATE alerts SET notify_reason = 'voltou' WHERE id = ?", (row["id"],))
    db.commit()
    wake()


def check_silence(now: float | None = None) -> int:
    """Abre o alerta de agente parado nas aplicações sem sinal há mais tempo que o limite."""
    now = now or time.time()
    db = get_db()
    rows = db.execute(
        "SELECT apps.*, COALESCE(ns.silence_minutes, ?) AS silence_minutes FROM apps "
        "LEFT JOIN notify_settings ns ON ns.org_id = apps.org_id "
        "WHERE apps.agent_heartbeat IS NOT NULL AND apps.agent_seen_at IS NOT NULL AND apps.silence_since IS NULL",
        (DEFAULTS["silence_minutes"],)).fetchall()
    raised = 0
    for app in rows:
        if not app["silence_minutes"]:
            continue
        limit = max(app["silence_minutes"] * 60, 3 * app["agent_heartbeat"])
        quiet = now - app["agent_seen_at"]
        if quiet < limit:
            continue
        # Só um processo marca o silêncio (com gunicorn pode haver mais de um verificador).
        cur = db.execute("UPDATE apps SET silence_since = agent_seen_at WHERE id = ? AND silence_since IS NULL "
                         "AND agent_seen_at = ?", (app["id"], app["agent_seen_at"]))
        db.commit()
        if cur.rowcount == 1:
            raise_integrity(app, "agent_silent", f"Último sinal do agente: {local_time(app['agent_seen_at'])}. "
                                                 f"Nenhum contato há {duration(quiet)}.", now)
            raised += 1
    return raised


# --- Mensagens --------------------------------------------------------------------------------


def _last_note(alert_id: int) -> str:
    row = get_db().execute("SELECT note FROM alert_events WHERE alert_id = ? ORDER BY id DESC LIMIT 1",
                           (alert_id,)).fetchone()
    return row["note"] if row else ""


def _item(alert) -> str:
    # Invasão leva direto à resposta ao incidente (veredito, fases e roteiro); o resto, ao alerta.
    if alert["severity"] == "critico" and alert["notify_reason"] != "voltou":
        link = _link("incident.show", alert_id=alert["id"])
    else:
        link = _link("alerts.detail", alert_id=alert["id"])
    if alert["notify_reason"] == "voltou":
        text = f"✅ {alert['app_name']}: o agente voltou a enviar logs.\n{_last_note(alert['id'])}"
        return text + (f"\n{link}" if link else "")
    head = f"{ICONS[alert['severity']]} {SEVERITY_LABELS[alert['severity']]} · {alert['title']} · {alert['app_name']}"
    if alert["notify_reason"] == "reaberto":
        head += " (reaberto: aconteceu de novo depois de resolvido)"
    if alert["type"] in PRIVATE_DETAIL:
        # Nomes de conta, chaves e iscas não saem para o e-mail nem para o Telegram.
        detail = "Detalhes no Log Analyzer (não vão no aviso para não sair do sistema)."
    elif alert["ip"] == INTEGRITY_IP:
        detail = _last_note(alert["id"])
    else:
        origin = (f"{alert['ip_count']} IPs" if alert["ip"] == "*" else f"IP {alert['ip']}")
        detail = f"{origin} · {alert['occurrences']} ocorrência(s) · último registro no log: {alert['last_time']}"
    fix = REMEDIATION.get(alert["type"])
    parts = [head, detail]
    if fix:
        parts.append(f"O que fazer agora: {fix['steps'][0]}")
    if link:
        parts.append(link)
    return "\n".join(parts)


def build_message(org_name: str, alerts: list) -> tuple[str, str]:
    """(assunto, texto) do resumo. Os mais graves primeiro."""
    alerts = sorted(alerts, key=lambda a: (a["notify_reason"] == "voltou", SEVERITY_RANK[a["severity"]], a["id"]))
    first = alerts[0]
    if len(alerts) == 1 and first["notify_reason"] == "voltou":
        subject = f"Agente de {first['app_name']} voltou a enviar logs"
    elif len(alerts) == 1:
        subject = f"{SEVERITY_LABELS[first['severity']]}: {first['title']} em {first['app_name']}"
    else:
        subject = f"{len(alerts)} alertas em {org_name} (o mais grave: {SEVERITY_LABELS[first['severity']]})"
    blocks = [_item(a) for a in alerts[:MAX_ITEMS]]
    if len(alerts) > MAX_ITEMS:
        queue = _link("alerts.index")
        blocks.append(f"… e mais {len(alerts) - MAX_ITEMS} alerta(s)." + (f" Fila completa: {queue}" if queue else ""))
    settings_link = _link("notify.index")
    footer = (f"Organização: {org_name}. Para mudar o que gera aviso ou deixar de receber, abra Avisos no "
              f"Log Analyzer{': ' + settings_link if settings_link else '.'}")
    from .incident import CONFIRMING

    if any(a["type"] in CONFIRMING for a in alerts):
        subject = "INVASÃO CONFIRMADA · " + subject
    return f"[Log Analyzer] {subject}", "\n\n".join([*blocks, footer])


# --- Entrega ----------------------------------------------------------------------------------


def _log(org_id: int, channel: str, ok: bool, summary: str, error: str = "", now: float | None = None) -> None:
    db = get_db()
    db.execute("INSERT INTO notify_log (org_id, channel, ok, summary, error, at) VALUES (?, ?, ?, ?, ?, ?)",
               (org_id, channel, int(ok), summary[:200], error[:300], now or time.time()))
    db.execute("DELETE FROM notify_log WHERE org_id = ? AND id <= (SELECT id FROM notify_log WHERE org_id = ? "
               "ORDER BY id DESC LIMIT 1 OFFSET ?)", (org_id, org_id, LOG_KEEP))


def _send_telegram(token: str, chat: str, text: str) -> None:
    if current_app.testing:
        current_app.extensions["telegram_outbox"].append({"chat": chat, "text": text})
        return
    telegram.send(token, chat, text)


def deliver(org_id: int, cfg: dict, subject: str, text: str, emails: list[str] | None = None,
            now: float | None = None) -> list[tuple[str, bool]]:
    """Envia por todos os canais configurados. [(canal, entregou?)]; lista vazia: nenhum canal."""
    results = []
    if _email_ready(cfg):
        targets = recipients(org_id) if emails is None else emails
        if targets:
            ok = [mailer.send(to, subject, text) for to in targets]
            sent = sum(ok)
            error = "" if all(ok) else f"{len(ok) - sent} de {len(ok)} e-mail(s) não saíram (veja o log do servidor)"
            _log(org_id, "email", sent > 0, f"{subject} → {sent} pessoa(s)", error, now)
            results.append(("email", sent > 0))
    target = _telegram(cfg)
    if target:
        try:
            if not target[0]:
                raise telegram.TelegramError("o token salvo não pode ser lido com a chave atual do servidor: "
                                             "cole o token do bot de novo")
            _send_telegram(*target, f"{subject}\n\n{text}")
            _log(org_id, "telegram", True, subject, now=now)
            results.append(("telegram", True))
        except telegram.TelegramError as err:
            _log(org_id, "telegram", False, subject, str(err), now)
            results.append(("telegram", False))
    return results


def send_pending(now: float | None = None) -> int:
    """Manda o resumo de cada organização com avisos pendentes. Devolve quantas receberam."""
    now = now or time.time()
    db = get_db()
    org_ids = [r[0] for r in db.execute(
        "SELECT DISTINCT apps.org_id FROM alerts JOIN apps ON apps.id = alerts.app_id "
        "WHERE alerts.notify_reason IS NOT NULL")]
    sent = 0
    for org_id in org_ids:
        cfg = settings(org_id)
        if now - cfg["last_attempt_at"] < COOLDOWN:
            continue
        # Reserva a vez desta organização de forma atômica: dois processos não mandam o mesmo resumo.
        db.execute("INSERT OR IGNORE INTO notify_settings (org_id) VALUES (?)", (org_id,))
        cur = db.execute("UPDATE notify_settings SET last_attempt_at = ? WHERE org_id = ? AND last_attempt_at = ?",
                         (now, org_id, cfg["last_attempt_at"]))
        db.commit()
        if cur.rowcount != 1:
            continue
        alerts = db.execute(
            "SELECT alerts.*, apps.name AS app_name FROM alerts JOIN apps ON apps.id = alerts.app_id "
            "WHERE apps.org_id = ? AND alerts.notify_reason IS NOT NULL", (org_id,)).fetchall()
        org_name = db.execute("SELECT name FROM orgs WHERE id = ?", (org_id,)).fetchone()["name"]
        subject, text = build_message(org_name, alerts)
        results = deliver(org_id, cfg, subject, text, now=now)
        if not results or any(ok for _, ok in results):
            # Entregue, ou nenhum canal configurado (aí não adianta guardar: viraria uma
            # enxurrada quando alguém configurar). Se tudo falhou, tenta de novo depois.
            for a in alerts:
                db.execute("UPDATE alerts SET notify_reason = NULL WHERE id = ? AND notify_reason = ?",
                           (a["id"], a["notify_reason"]))
            sent += bool(results)
        db.commit()
    return sent


def run_once(now: float | None = None) -> None:
    now = now or time.time()
    from . import integrity

    check_silence(now)
    send_pending(now)
    integrity.check_due(now)          # depois dos avisos: a verificação diária não atrasa nenhum
    from . import blocking, weekly

    blocking.expire(now)
    weekly.send_due(now)
    from . import privacy

    privacy.apply_retention(now)
    ping(now)


_last_ping = 0.0


def ping(now: float | None = None) -> bool:
    """Avisa o serviço externo (ex.: Healthchecks.io) que o site, o banco e os avisos funcionam.

    Se o sinal parar (servidor fora do ar, processo travado), é o serviço externo que avisa
    você: o Log Analyzer não tem como avisar que ele mesmo caiu.
    """
    global _last_ping
    url = current_app.config.get("PING_URL")
    now = now or time.time()
    if not url or not url.startswith(("https://", "http://")) or now - _last_ping < PING_EVERY:
        return False
    _last_ping = now
    try:
        with urllib.request.urlopen(url, timeout=10) as response:   # noqa: S310 - endereço do administrador
            return 200 <= response.status < 300
    except OSError as err:
        current_app.logger.warning("LA_PING_URL não respondeu: %s", err)
        return False


# --- Verificador em segundo plano ---------------------------------------------------------------

_wake = threading.Event()
_lock = threading.Lock()
_thread: threading.Thread | None = None


def wake() -> None:
    """Chegou alerta: o verificador roda agora, em vez de esperar a próxima volta."""
    _wake.set()


def ensure_started(flask_app: Flask) -> None:
    global _thread
    if _thread is not None and _thread.is_alive():
        return
    with _lock:
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_loop, args=(flask_app,), name="avisos", daemon=True)
            _thread.start()


def _loop(flask_app: Flask) -> None:
    while True:
        _wake.wait(TICK)
        _wake.clear()
        time.sleep(1)              # alertas que chegam juntos saem na mesma mensagem
        try:
            with flask_app.app_context():
                run_once()
        except Exception:  # noqa: BLE001 - o verificador não pode morrer
            flask_app.logger.exception("Falha ao verificar ou enviar avisos")


# --- Páginas ------------------------------------------------------------------------------------


@bp.route("/avisos")
@login_required
def index():
    db = get_db()
    cfg = settings(g.org["id"])
    me = db.execute("SELECT notify_email FROM memberships WHERE org_id = ? AND user_id = ?",
                    (g.org["id"], g.user["id"])).fetchone()
    log = db.execute("SELECT * FROM notify_log WHERE org_id = ? ORDER BY id DESC LIMIT 15", (g.org["id"],)).fetchall()
    return render_template(
        "notify/index.html", cfg=cfg, my_email=bool(me["notify_email"]), log=log,
        email_ready=_email_ready(cfg), smtp_missing=not (current_app.config["SMTP_HOST"] or mailer._dev_mode()),
        public_url=current_app.config.get("PUBLIC_URL"), recipients=recipients(g.org["id"]),
        severity_choices=SEVERITY_CHOICES, silence_choices=SILENCE_CHOICES, can_manage=can("manage_notify"))


@bp.route("/avisos/meu-email", methods=["POST"])
@login_required
def my_email():
    wants = request.form.get("notify_email") == "1"
    get_db().execute("UPDATE memberships SET notify_email = ? WHERE org_id = ? AND user_id = ?",
                     (int(wants), g.org["id"], g.user["id"]))
    get_db().commit()
    flash("Você vai receber os avisos por e-mail." if wants else "Você não recebe mais os avisos por e-mail.")
    return redirect(url_for("notify.index"))


def _save(**fields) -> None:
    db = get_db()
    db.execute("INSERT OR IGNORE INTO notify_settings (org_id) VALUES (?)", (g.org["id"],))
    assignments = ", ".join(f"{name} = ?" for name in fields)
    db.execute(f"UPDATE notify_settings SET {assignments} WHERE org_id = ?", (*fields.values(), g.org["id"]))


@bp.route("/avisos/config", methods=["POST"])
@login_required
def configure():
    """Quem calar os avisos (subir a gravidade, desligar o e-mail) precisa confirmar com o 2FA."""
    from .auth import confirmation_problem

    require("manage_notify")
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("notify.index"))
    severity = request.form.get("min_severity", "")
    silence = request.form.get("silence_minutes", type=int)
    if severity not in SEVERITY_CHOICES or silence not in SILENCE_CHOICES:
        abort(400)
    email = request.form.get("email_enabled") == "1"
    weekly = request.form.get("weekly") == "1"
    _save(min_severity=severity, silence_minutes=silence, email_enabled=int(email), weekly=int(weekly))
    audit("avisos_configurados", f"gravidade mínima {SEVERITY_LABELS[severity]}, agente parado: "
                                 f"{SILENCE_CHOICES[silence]}, e-mail {'ligado' if email else 'desligado'}")
    get_db().commit()
    flash("Avisos atualizados.")
    return redirect(url_for("notify.index"))


@bp.route("/avisos/telegram", methods=["POST"])
@login_required
def telegram_token():
    from .auth import confirmation_problem

    require("manage_notify")
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("notify.index"))
    token = request.form.get("token", "").strip()
    if not telegram.TOKEN_RE.match(token):
        flash("Esse não parece um token do @BotFather (algo como 123456789:AAE…). Copie o token inteiro.", "error")
        return redirect(url_for("notify.index"))
    _save(telegram_token=crypto.encrypt(token), telegram_chat=None, telegram_name="")
    audit("telegram_configurado", "token do bot salvo")
    get_db().commit()
    return _find_chat(token)


@bp.route("/avisos/telegram/conversa", methods=["POST"])
@login_required
def telegram_chat():
    from .auth import confirmation_problem

    require("manage_notify")
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("notify.index"))
    cfg = settings(g.org["id"])
    if not cfg["telegram_token"]:
        flash("Primeiro cole o token do bot.", "error")
        return redirect(url_for("notify.index"))
    token = _telegram(dict(cfg, telegram_chat="-"))[0]
    if not token:
        flash("O token salvo não pode ser lido com a chave atual do servidor. Cole o token do bot de novo.", "error")
        return redirect(url_for("notify.index"))
    return _find_chat(token)


def _find_chat(token: str):
    try:
        chat, name = telegram.find_chat(token)
    except telegram.TelegramError as err:
        flash(f"Token salvo, falta a conversa: {err}.", "warn")
        return redirect(url_for("notify.index"))
    _save(telegram_chat=chat, telegram_name=name)
    audit("telegram_configurado", f"conversa {name}")
    get_db().commit()
    flash(f"Telegram pronto: os avisos vão para {name}. Use Enviar teste para conferir.")
    return redirect(url_for("notify.index"))


@bp.route("/avisos/telegram/remover", methods=["POST"])
@login_required
def telegram_remove():
    from .auth import confirmation_problem

    require("manage_notify")
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("notify.index"))
    _save(telegram_token=None, telegram_chat=None, telegram_name="")
    audit("telegram_removido")
    get_db().commit()
    flash("Telegram desligado. O token foi apagado.")
    return redirect(url_for("notify.index"))


@bp.route("/avisos/teste", methods=["POST"])
@login_required
def test():
    require("manage_notify")
    key = f"notify-test:{g.org['id']}"
    wait = retry_after(key, TEST_LIMIT, 600)
    if wait:
        flash("Muitos testes seguidos. Espere alguns minutos.", "error")
        return redirect(url_for("notify.index"))
    record_failure(key)
    cfg = settings(g.org["id"])
    subject = "[Log Analyzer] Teste de aviso"
    text = (f"Este é um teste dos avisos de {g.org['name']}, pedido por {g.user['email']} ({client_ip()}).\n"
            "Se chegou, os alertas graves vão chegar por aqui também.")
    # O e-mail de teste vai só para quem pediu; o Telegram vai para a conversa configurada.
    results = deliver(g.org["id"], cfg, subject, text, emails=[g.user["email"]])
    audit("aviso_teste")
    get_db().commit()
    if not results:
        flash("Nenhum canal configurado: ligue o e-mail ou configure o Telegram.", "error")
    else:
        names = {"email": "e-mail", "telegram": "Telegram"}
        ok = [names[c] for c, good in results if good]
        bad = [names[c] for c, good in results if not good]
        if ok:
            flash(f"Teste enviado por {' e '.join(ok)}. Confira se chegou.")
        if bad:
            flash(f"Falhou: {' e '.join(bad)}. O motivo está em Entregas recentes.", "error")
    return redirect(url_for("notify.index"))

