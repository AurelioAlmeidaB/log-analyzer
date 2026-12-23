#!/usr/bin/env python3
"""
Assina o agent.py para a atualização automática dos agentes. Só quem publica o Log Analyzer roda.

    python deploy/assinar_agente.py --gerar-chave   uma vez: cria a chave privada FORA do repositório
                                                    e põe a chave pública no agent.py
    python deploy/assinar_agente.py                 depois de mudar o agent.py: grava o agent.py.sig
    python deploy/assinar_agente.py --conferir      na CI: o agent.py.sig confere com o agent.py?

A chave privada fica em ~/.config/log-analyzer/assinatura-agente.pem (ou em LA_CHAVE_ASSINATURA),
só para o dono. Guarde uma cópia num gerenciador de senhas: sem ela, nenhuma versão nova do
agente pode ser publicada para quem já instalou (seria preciso reinstalar com uma chave nova).
Nunca ponha essa chave no servidor nem no repositório: é ela que impede um agente falso.
"""

from __future__ import annotations

import base64
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = os.path.join(ROOT, "agent.py")
SIGNATURE = AGENT + ".sig"
KEY_PATH = os.environ.get("LA_CHAVE_ASSINATURA",
                          os.path.join(os.path.expanduser("~"), ".config", "log-analyzer", "assinatura-agente.pem"))


def _public_b64(private) -> str:
    from cryptography.hazmat.primitives import serialization

    raw = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def _load():
    from cryptography.hazmat.primitives import serialization

    with open(KEY_PATH, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def generate() -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if os.path.exists(KEY_PATH):
        print(f"Já existe uma chave em {KEY_PATH}: não sobrescrevo.", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(KEY_PATH), mode=0o700, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    public = _public_b64(private)
    with open(AGENT, encoding="utf-8") as f:
        text = f.read()
    text, n = re.subn(r'^AGENT_SIGNING_KEY = "[^"]*"$', f'AGENT_SIGNING_KEY = "{public}"', text, flags=re.M)
    if n != 1:
        print("Não achei AGENT_SIGNING_KEY no agent.py.", file=sys.stderr)
        return 1
    with open(AGENT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"Chave privada em {KEY_PATH} (só sua). Chave pública no agent.py: {public}")
    print("Guarde uma cópia da chave privada num lugar seguro e rode de novo sem --gerar-chave para assinar.")
    return 0


def sign() -> int:
    private = _load()
    sys.path.insert(0, ROOT)
    import agent

    if _public_b64(private) != agent.AGENT_SIGNING_KEY:
        print("Essa chave privada não é a do agent.py (AGENT_SIGNING_KEY): nada foi assinado.", file=sys.stderr)
        return 1
    with open(AGENT, "rb") as f:
        data = f.read()
    with open(SIGNATURE, "w", encoding="ascii") as f:
        f.write(base64.b64encode(private.sign(data)).decode() + "\n")
    print(f"agent.py {agent.AGENT_VERSION} assinado em agent.py.sig.")
    return 0


def check() -> int:
    """Só biblioteca padrão: usa a mesma verificação que o agente usa para se atualizar."""
    sys.path.insert(0, ROOT)
    import agent

    try:
        with open(AGENT, "rb") as f:
            data = f.read()
        with open(SIGNATURE, encoding="ascii") as f:
            signature = base64.b64decode(f.read().strip(), validate=True)
    except (OSError, ValueError) as err:
        print(f"Sem assinatura válida: {err}", file=sys.stderr)
        return 1
    if not agent.ed25519_verify(base64.b64decode(agent.AGENT_SIGNING_KEY), data, signature):
        print("O agent.py mudou depois de assinado: rode deploy/assinar_agente.py com a chave privada.",
              file=sys.stderr)
        return 1
    print(f"agent.py {agent.AGENT_VERSION}: assinatura confere.")
    return 0


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    sys.exit({"--gerar-chave": generate, "--conferir": check, "": sign}.get(command, lambda: 2)())
