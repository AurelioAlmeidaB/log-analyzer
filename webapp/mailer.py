"""
Envio de e-mail por SMTP (só biblioteca padrão).

Configuração por variáveis de ambiente:
    LA_SMTP_HOST      servidor (ex.: smtp.gmail.com). Sem ele, nenhum e-mail sai.
    LA_SMTP_PORT      587 (STARTTLS, padrão) ou 465 (TLS direto)
    LA_SMTP_USER      usuário
    LA_SMTP_PASSWORD  senha (no Gmail, uma "senha de app")
    LA_SMTP_FROM      remetente (padrão: o usuário)
    LA_MAIL_CONSOLE=1 em desenvolvimento, mostra os e-mails no terminal em vez de enviar
    LA_PUBLIC_URL     endereço público do site (ex.: https://logs.exemplo.com), usado nos
                      links dos e-mails. Obrigatório com SMTP real: sem ele, os links seriam
                      montados com o cabeçalho Host do pedido, que o atacante controla
                      (envenenamento do link de nova senha).

Os e-mails levam links de uso único (convite, nova senha). Por isso eles só
aparecem no terminal quando isso foi pedido; em produção sem SMTP, o log diz que
o e-mail não saiu, mas nunca mostra o link.
"""

from __future__ import annotations

import smtplib
import ssl
import threading
from email.message import EmailMessage

from flask import Flask, current_app


def init_app(app: Flask) -> None:
    import os

    app.config.setdefault("SMTP_HOST", os.environ.get("LA_SMTP_HOST", ""))
    app.config.setdefault("SMTP_PORT", int(os.environ.get("LA_SMTP_PORT", "587")))
    app.config.setdefault("SMTP_USER", os.environ.get("LA_SMTP_USER", ""))
    app.config.setdefault("SMTP_PASSWORD", os.environ.get("LA_SMTP_PASSWORD", ""))
    app.config.setdefault("SMTP_FROM", os.environ.get("LA_SMTP_FROM", "") or app.config["SMTP_USER"])
    app.config.setdefault("MAIL_CONSOLE", os.environ.get("LA_MAIL_CONSOLE") == "1")
    app.config.setdefault("PUBLIC_URL", os.environ.get("LA_PUBLIC_URL", "").rstrip("/"))
    if app.config["SMTP_HOST"] and not app.config["PUBLIC_URL"]:
        app.logger.warning("LA_SMTP_HOST definido sem LA_PUBLIC_URL: e-mails com links ficam desligados.")
    app.extensions["outbox"] = []          # o que foi "enviado" nos testes e no modo console


def masked(address: str) -> str:
    """ana@exemplo.com -> a***@exemplo.com: o log do servidor não guarda o e-mail das pessoas."""
    name, _, domain = address.partition("@")
    return f"{name[:1]}***@{domain}" if domain else "***"


def _dev_mode() -> bool:
    return current_app.testing or current_app.config["MAIL_CONSOLE"] or current_app.debug


def available() -> bool:
    """Há como entregar e-mails com links seguros (SMTP + endereço público, ou desenvolvimento)?"""
    cfg = current_app.config
    return bool(cfg["SMTP_HOST"] and cfg["PUBLIC_URL"]) or _dev_mode()


def external_url(endpoint: str, **values) -> str | None:
    """Link absoluto para pôr num e-mail, ou None se não houver endereço público seguro."""
    from flask import url_for

    if current_app.config["PUBLIC_URL"]:
        return current_app.config["PUBLIC_URL"] + url_for(endpoint, **values)
    if _dev_mode():
        return url_for(endpoint, _external=True, **values)
    return None


def send_later(to: str, subject: str, body: str) -> None:
    """Envia em segundo plano. Para respostas que não podem demorar mais quando o e-mail sai:
    no "esqueci a senha", conversar com o SMTP só para contas que existem revelaria quem tem conta."""
    if _dev_mode():
        send(to, subject, body)
        return
    app = current_app._get_current_object()

    def run():
        with app.app_context():
            send(to, subject, body)

    threading.Thread(target=run, name="email", daemon=True).start()


def send(to: str, subject: str, body: str) -> bool:
    """Envia o e-mail. Devolve True se saiu (ou foi para o console/testes)."""
    cfg = current_app.config
    message = EmailMessage()
    try:
        message["From"] = cfg["SMTP_FROM"] or "log-analyzer@localhost"
        message["To"] = to
        message["Subject"] = subject
    except ValueError:                       # quebra de linha no endereço: injeção de cabeçalho
        current_app.logger.warning("E-mail recusado: endereço com caracteres inválidos.")
        return False
    message.set_content(body)

    if not cfg["SMTP_HOST"]:
        if current_app.testing or cfg["MAIL_CONSOLE"]:
            current_app.extensions["outbox"].append(message)
            if cfg["MAIL_CONSOLE"]:
                print(f"\n----- e-mail para {to} -----\nAssunto: {subject}\n\n{body}\n-----\n", flush=True)
            return True
        current_app.logger.warning("E-mail para %s não enviado: SMTP não configurado (LA_SMTP_HOST).", masked(to))
        return False

    try:
        context = ssl.create_default_context()
        if cfg["SMTP_PORT"] == 465:
            server = smtplib.SMTP_SSL(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=15, context=context)
        else:
            server = smtplib.SMTP(cfg["SMTP_HOST"], cfg["SMTP_PORT"], timeout=15)
            server.starttls(context=context)
        with server:
            if cfg["SMTP_USER"]:
                server.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
            server.send_message(message)
        return True
    except (smtplib.SMTPException, OSError) as err:
        current_app.logger.error("Falha ao enviar e-mail para %s: %s", masked(to), type(err).__name__)
        return False
