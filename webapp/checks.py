"""
Autoverificação da instalação de produção (LA_PRODUCAO=1, ligada no docker-compose).

Problemas que deixariam o site inseguro impedem a inicialização, com a lista do
que falta: é melhor não subir do que subir aberto. O que só reduz a proteção
vira aviso no log.
"""

from __future__ import annotations

from flask import Flask

MIN_SECRET = 32


class InsecureConfig(RuntimeError):
    pass


def problems(app: Flask) -> tuple[list[str], list[str]]:
    """(erros que impedem subir, avisos)."""
    cfg = app.config
    errors, warnings = [], []
    if cfg.get("SECRET_KEY_GENERATED") or len(cfg.get("SECRET_KEY") or "") < MIN_SECRET:
        errors.append(f"LA_SECRET_KEY ausente ou curta (mínimo {MIN_SECRET} caracteres). "
                      "Gere com: python3 -c \"import secrets; print(secrets.token_hex(32))\"")
    if not cfg.get("SESSION_COOKIE_SECURE"):
        errors.append("LA_HTTPS=1 é obrigatório: sem ele o cookie de sessão viaja sem HTTPS.")
    if not str(cfg.get("PUBLIC_URL", "")).startswith("https://"):
        errors.append("LA_PUBLIC_URL precisa começar com https:// (é o endereço dos links dos e-mails e avisos).")
    if cfg.get("MAIL_CONSOLE"):
        errors.append("LA_MAIL_CONSOLE=1 escreve no log os links de nova senha e convite: desligue em produção.")
    if cfg.get("DEBUG"):
        errors.append("Modo debug ligado: ele permite executar código pelo navegador.")
    if cfg.get("ALLOW_SIGNUP") is True:
        warnings.append("Cadastro aberto (LA_ALLOW_SIGNUP=1): qualquer pessoa na internet pode criar conta.")
    if not cfg.get("SMTP_HOST"):
        warnings.append("Sem e-mail (LA_SMTP_HOST): avisos só pelo Telegram, e ninguém recupera a senha sozinho.")
    if not cfg.get("PING_URL"):
        warnings.append("Sem LA_PING_URL: se o próprio Log Analyzer cair, ninguém é avisado (veja DEPLOY.md).")
    return errors, warnings


def enforce(app: Flask) -> None:
    if not app.config.get("PRODUCTION"):
        return
    errors, warnings = problems(app)
    for warning in warnings:
        app.logger.warning("Configuração: %s", warning)
    if errors:
        raise InsecureConfig("O Log Analyzer não subiu porque a configuração de produção está insegura:\n"
                             + "\n".join(f"  - {e}" for e in errors))
