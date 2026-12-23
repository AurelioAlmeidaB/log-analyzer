"""
Aviso de login novo na SUA conta do Log Analyzer: o mesmo alerta de IP novo, aplicado a você.

A conta que entra em todas as organizações é o alvo mais valioso. Quando ela entra de um
lugar (rede) ou navegador nunca visto, ou com um código de recuperação, sai um e-mail com
a hora, o IP e o navegador, e um link "Não fui eu" que derruba todas as sessões na hora.

O primeiro login depois do cadastro só ensina. O link vale 7 dias, uma vez, e o token fica
guardado só como hash; ao abrir, ele sai do endereço (vai para a sessão), como o de nova senha.
"""

from __future__ import annotations

import secrets
import time

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for

from . import mailer
from .db import get_db
from .logins import network
from .security import client_ip, token_hash

bp = Blueprint("devices", __name__)

LINK_TTL = 7 * 86400
BROWSERS = [("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")]
SYSTEMS = [("Android", "Android"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows", "Windows"),
           ("Mac OS X", "macOS"), ("Linux", "Linux")]

LOGIN_EMAIL = """Sua conta do Log Analyzer acabou de entrar {why}.

  Quando:    {when}
  IP:        {ip}
  Navegador: {browser}

Se foi você, não precisa fazer nada.

Se NÃO foi você, alguém tem sua senha e o seu segundo fator. Abra o link abaixo para derrubar
na hora todas as sessões da conta (ele vale 7 dias, uma vez) e depois troque a senha e o app
autenticador:
{link}
"""


def browser_name(user_agent: str) -> str:
    """"Firefox no Linux": o suficiente para a pessoa reconhecer, sem guardar a identificação inteira."""
    browser = next((name for mark, name in BROWSERS if mark in user_agent), None)
    system = next((name for mark, name in SYSTEMS if mark in user_agent), None)
    if not browser and not system:
        return "navegador desconhecido"
    return f"{browser or 'navegador'} no {system or 'sistema desconhecido'}"


def check_login(user, first: bool = False, recovery: bool = False) -> bool:
    """Registra o aparelho do login e avisa por e-mail se for novo. Devolve se avisou."""
    db = get_db()
    ip = client_ip()
    net = str(network(ip) or ip)
    browser = browser_name(request.headers.get("User-Agent", ""))
    now = time.time()
    known = db.execute("SELECT net, browser FROM login_devices WHERE user_id = ?", (user["id"],)).fetchall()
    seen = any(r["net"] == net and r["browser"] == browser for r in known)
    if seen:
        db.execute("UPDATE login_devices SET last_seen = ? WHERE user_id = ? AND net = ? AND browser = ?",
                   (now, user["id"], net, browser))
    else:
        db.execute("INSERT OR IGNORE INTO login_devices (user_id, net, browser, first_seen, last_seen) "
                   "VALUES (?, ?, ?, ?, ?)", (user["id"], net, browser, now, now))
    db.commit()
    if first or (seen and not recovery) or (not known and not recovery):
        return False
    reasons = []
    if not any(r["net"] == net for r in known):
        reasons.append("de um lugar (rede) novo")
    if not any(r["browser"] == browser for r in known):
        reasons.append("num navegador novo")
    if recovery:
        reasons.append("com um código de recuperação")
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO login_alerts (user_id, token_hash, ip, browser, created_at, expires_at) "
               "VALUES (?, ?, ?, ?, ?, ?)", (user["id"], token_hash(token), ip, browser, now, now + LINK_TTL))
    db.execute("INSERT INTO audit_events (org_id, user_id, action, detail, ip) VALUES (NULL, ?, 'login_novo', ?, ?)",
               (user["id"], " e ".join(reasons), ip))
    db.commit()
    link = mailer.external_url("devices.not_me_link", token=token)
    if not link:
        return False
    from .notify import local_time

    mailer.send_later(user["email"], "Novo login na sua conta do Log Analyzer",
                      LOGIN_EMAIL.format(why=" e ".join(reasons), when=local_time(now), ip=ip, browser=browser,
                                         link=link))
    return True


@bp.route("/conta/nao-fui-eu/<token>")
def not_me_link(token: str):
    session["not_me"] = token[:200]                 # tira o token do endereço
    return redirect(url_for("devices.not_me"))


def _pending():
    token = session.get("not_me", "")
    if not token:
        return None
    return get_db().execute("SELECT login_alerts.*, users.email FROM login_alerts JOIN users ON users.id = user_id "
                            "WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
                            (token_hash(token), time.time())).fetchone()


@bp.route("/conta/nao-fui-eu", methods=["GET", "POST"])
def not_me():
    alert = _pending()
    if alert is None:
        return render_template("auth/not_me.html", invalid=True), 400
    if request.method == "POST":
        db = get_db()
        cur = db.execute("UPDATE login_alerts SET used_at = CURRENT_TIMESTAMP WHERE id = ? AND used_at IS NULL",
                         (alert["id"],))
        if cur.rowcount == 1:
            sessions = db.execute("DELETE FROM user_sessions WHERE user_id = ?", (alert["user_id"],)).rowcount
            db.execute("DELETE FROM login_devices WHERE user_id = ? AND net = ? AND browser = ?",
                       (alert["user_id"], str(network(alert["ip"]) or alert["ip"]), alert["browser"]))
            db.execute("INSERT INTO audit_events (org_id, user_id, action, detail, ip) VALUES "
                       "(NULL, ?, 'nao_fui_eu', ?, ?)", (alert["user_id"], f"{sessions} sessão(ões) encerrada(s)",
                                                       client_ip()))
            db.commit()
            current_app.logger.warning("Conta %s: \"não fui eu\", %d sessão(ões) derrubada(s).",
                                       mailer.masked(alert["email"]), sessions)
        session.clear()
        flash("Todas as sessões da conta foram encerradas. Agora troque a senha (Esqueci minha senha) e, se puder, "
              "o app autenticador: quem entrou tinha os dois.", "warn")
        return redirect(url_for("auth.login"))
    return render_template("auth/not_me.html", invalid=False, alert=alert)

