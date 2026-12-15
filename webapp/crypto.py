"""
Cifra dos segredos guardados no banco: o do 2FA e o token do bot do Telegram.

Usa Fernet (AES-128-CBC + HMAC-SHA256, da biblioteca cryptography) com uma chave
derivada por HKDF da chave do servidor (LA_SECRET_KEY). Quem copiar só o banco
não consegue gerar os códigos de 6 dígitos de ninguém nem mandar mensagens pelo bot.

Trocar a chave do servidor: coloque a antiga em LA_OLD_SECRET_KEYS (separadas por
vírgula). Na inicialização, todos os segredos são recifrados com a chave nova;
depois de um tempo, a antiga pode sair da lista.
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import Flask, current_app

PREFIX = "enc:"     # valor cifrado; sem o prefixo é texto de uma versão antiga


def _derive(secret_key: str) -> Fernet:
    raw = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"log-analyzer", info=b"totp-secret").derive(
        secret_key.encode())
    return Fernet(base64.urlsafe_b64encode(raw))


def server_keys() -> list[str]:
    """Chave atual primeiro, depois as antigas ainda aceitas."""
    return [current_app.config["SECRET_KEY"], *(current_app.config.get("SECRET_KEY_FALLBACKS") or [])]


def _fernet() -> MultiFernet:
    return MultiFernet([_derive(k) for k in server_keys()])


def encrypt(value: str | None) -> str | None:
    if value is None:
        return None
    return PREFIX + _fernet().encrypt(value.encode()).decode()


def decrypt(value: str | None) -> str | None:
    """Texto do segredo. Lança InvalidToken se o valor foi alterado ou a chave não confere."""
    if value is None:
        return None
    if not value.startswith(PREFIX):
        return value
    return _fernet().decrypt(value[len(PREFIX):].encode()).decode()


# Tabela, chave primária e colunas cifradas.
ENCRYPTED = (("users", "id", ("totp_secret", "totp_pending")),
             ("notify_settings", "org_id", ("telegram_token",)))


def init_app(app: Flask) -> None:
    """Cifra segredos antigos em texto e recifra com a chave atual os que usam uma chave antiga."""
    from .db import get_db

    with app.app_context():
        db = get_db()
        fernet = _fernet()
        for table, key, columns in ENCRYPTED:
            present = " OR ".join(f"{c} IS NOT NULL" for c in columns)
            rows = db.execute(f"SELECT {key}, {', '.join(columns)} FROM {table} WHERE {present}").fetchall()
            for row in rows:
                updated = {}
                for column in columns:
                    value = row[column]
                    if value is None:
                        continue
                    if not value.startswith(PREFIX):
                        updated[column] = encrypt(value)
                    elif len(server_keys()) > 1:
                        updated[column] = PREFIX + fernet.rotate(value[len(PREFIX):].encode()).decode()
                if updated:
                    assignments = ", ".join(f"{column} = ?" for column in updated)
                    db.execute(f"UPDATE {table} SET {assignments} WHERE {key} = ?", (*updated.values(), row[key]))
        db.commit()
