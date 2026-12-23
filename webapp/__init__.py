"""
Aplicação web do Log Analyzer: contas com senha + 2FA, aplicações monitoradas,
envio de logs (agente ou upload) e o painel de ataques de cada aplicação.

Rodar em desenvolvimento, na pasta do projeto:
    flask --app webapp run

Variáveis de ambiente (todas opcionais):
    LA_SECRET_KEY     chave das sessões (sem ela, uma é gerada em instance/secret_key)
    LA_DATABASE       caminho do banco SQLite (padrão: instance/log_analyzer.db)
    LA_HTTPS=1        marque quando estiver atrás de HTTPS: cookie Secure + HSTS
    LA_BEHIND_PROXY=1 atrás de nginx/proxy: confia em X-Forwarded-For para o IP real
    LA_ALLOW_SIGNUP=0 fecha o cadastro aberto: só entra quem recebeu convite
                      (primeira: só a primeira conta se cadastra sozinha; padrão em produção)
    LA_PRODUCAO=1     confere a configuração ao iniciar e recusa subir se estiver insegura
    LA_PING_URL       endereço avisado a cada 5 min (ex.: Healthchecks.io): se parar, ele avisa você
    LA_FUSO           fuso dos horários nos avisos (padrão: America/Sao_Paulo)
"""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from flask import Flask


def _load_or_create_secret(instance_path: str) -> str:
    path = os.path.join(instance_path, "secret_key")
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except FileNotFoundError:
        key = secrets.token_hex(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(key)
        return key


def create_app(config: dict | None = None) -> Flask:
    from flask import Flask, render_template   # aqui dentro: o analisador e os testes rodam sem Flask

    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, mode=0o700, exist_ok=True)

    app.config.update(
        DATABASE=os.environ.get("LA_DATABASE", os.path.join(app.instance_path, "log_analyzer.db")),
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,           # upload de até 10 MB
        SESSION_COOKIE_NAME="la_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("LA_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        PRODUCTION=os.environ.get("LA_PRODUCAO") == "1",
        PING_URL=os.environ.get("LA_PING_URL", ""),
    )
    signup = os.environ.get("LA_ALLOW_SIGNUP", "primeira" if app.config["PRODUCTION"] else "1")
    app.config["ALLOW_SIGNUP"] = "primeira" if signup == "primeira" else signup == "1"
    if config:
        app.config.update(config)
    # Análise em segundo plano quando o agente envia linhas; nos testes, tudo síncrono.
    app.config.setdefault("ANALYSIS_IN_BACKGROUND", not app.testing and os.environ.get("LA_ANALYSIS_SYNC") != "1")
    old_keys = [k.strip() for k in os.environ.get("LA_OLD_SECRET_KEYS", "").split(",") if k.strip()]
    if not app.config.get("SECRET_KEY_FALLBACKS"):
        app.config["SECRET_KEY_FALLBACKS"] = old_keys          # sessões e segredos com a chave antiga
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = os.environ.get("LA_SECRET_KEY")
    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = _load_or_create_secret(app.instance_path)
        app.config["SECRET_KEY_GENERATED"] = True

    if os.environ.get("LA_BEHIND_PROXY") == "1":
        from werkzeug.middleware.proxy_fix import ProxyFix

        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    from . import alerts, auth, db, mailer, monitor, notify, security, team

    mailer.init_app(app)
    from . import checks

    checks.enforce(app)                  # produção insegura não sobe
    app.jinja_env.globals["mail_available"] = mailer.available
    db.init_app(app)
    from . import crypto

    crypto.init_app(app)                 # cifra segredos antigos do 2FA guardados em texto
    from . import integrity

    integrity.init_app(app)              # sela as linhas de bancos de antes do selo
    security.init_app(app)
    notify.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(monitor.bp)
    app.register_blueprint(team.bp)
    app.register_blueprint(alerts.bp)
    app.register_blueprint(notify.bp)
    from . import evidence

    app.register_blueprint(evidence.bp)
    from . import privacy

    app.register_blueprint(privacy.bp)
    from . import incident

    app.register_blueprint(incident.bp)
    from . import watch

    app.register_blueprint(watch.bp)
    from . import blocking

    app.register_blueprint(blocking.bp)
    blocking.init_app(app)
    from . import weekly

    app.register_blueprint(weekly.bp)
    from . import devices

    app.register_blueprint(devices.bp)
    app.jinja_env.globals["block_commands"] = evidence.block_commands
    app.jinja_env.filters["ago"] = monitor.time_ago
    app.jinja_env.filters["ago_epoch"] = monitor.epoch_ago

    @app.errorhandler(403)
    def forbidden(_):
        from flask import g

        role = security.ROLE_LABELS.get(g.get("role"), "")
        return render_template(
            "error.html", title="Sem permissão",
            message=(f"Seu papel nesta organização ({role}) não permite esta ação. "
                     "Peça a um administrador." if role else "Você não tem permissão para esta ação.")), 403

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", title="Página não encontrada",
                               message="O endereço não existe ou você não tem acesso a ele."), 404

    @app.errorhandler(400)
    def bad_request(err):
        return render_template("error.html", title="Pedido inválido",
                               message=getattr(err, "description", "") or "Recarregue a página e tente de novo."), 400

    @app.errorhandler(405)
    def method_not_allowed(_):
        return render_template("error.html", title="Ação não disponível",
                               message="Esse endereço não aceita esse tipo de acesso. Use os botões da página."), 405

    @app.errorhandler(500)
    def server_error(_):
        return render_template("error.html", title="Algo deu errado",
                               message="O erro foi registrado. Tente de novo; se continuar, avise o administrador."), 500

    @app.errorhandler(413)
    def too_large(_):
        return render_template("error.html", title="Arquivo grande demais",
                               message="O limite de upload é 10 MB. Para logs maiores, use o agente."), 413

    return app
