"""
Envio de avisos pelo Telegram (só biblioteca padrão).

Cada organização cria o próprio bot no @BotFather e cola o token no Log
Analyzer. O token fica cifrado no banco e nunca volta para a tela.

O endereço da API é fixo e o token é validado antes de entrar na URL: não dá
para usar este módulo para fazer o servidor acessar outro endereço (SSRF).
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request

API = "https://api.telegram.org"
TOKEN_RE = re.compile(r"^\d{5,16}:[A-Za-z0-9_-]{30,64}$")
CHAT_RE = re.compile(r"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")
MAX_TEXT = 4000          # o Telegram aceita até 4096 caracteres por mensagem


class TelegramError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _call(token: str, method: str, payload: dict) -> dict:
    """Chama a API do Telegram. Lança TelegramError com uma explicação em português."""
    if not TOKEN_RE.match(token):
        raise TelegramError("token em formato inválido")
    request = urllib.request.Request(
        f"{API}/bot{token}/{method}", data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with _OPENER.open(request, timeout=10) as response:
            data = json.load(response)
    except urllib.error.HTTPError as err:
        try:
            description = json.load(err).get("description", "")
        except (ValueError, OSError):
            description = ""
        raise TelegramError(_explain(err.code, description)) from None
    except (urllib.error.URLError, OSError, ValueError) as err:
        raise TelegramError(f"sem conexão com o Telegram ({getattr(err, 'reason', err)})") from None
    if not data.get("ok"):
        raise TelegramError(_explain(0, data.get("description", "")))
    return data


def _explain(code: int, description: str) -> str:
    if code == 401:
        return "token recusado pelo Telegram: confira se copiou o token inteiro do @BotFather"
    if code == 403:
        return "o bot não pode escrever nessa conversa: mande /start para ele ou adicione-o ao grupo"
    if code == 400 and "chat not found" in description.lower():
        return "conversa não encontrada: mande uma mensagem para o bot e clique em Encontrar conversa"
    if code == 429:
        return "o Telegram pediu para esperar (muitas mensagens seguidas)"
    return f"o Telegram recusou a mensagem ({code or 'erro'}: {description[:120] or 'sem detalhes'})"


def send(token: str, chat: str, text: str) -> None:
    if not CHAT_RE.match(chat or ""):
        raise TelegramError("conversa em formato inválido")
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT - 2] + "\n…"
    _call(token, "sendMessage", {"chat_id": chat, "text": text, "disable_web_page_preview": True})


def find_chat(token: str) -> tuple[str, str]:
    """(id, nome) da conversa mais recente com o bot: a pessoa manda uma mensagem e clica em Encontrar."""
    updates = _call(token, "getUpdates", {"limit": 20, "allowed_updates": ["message", "my_chat_member"]})
    for update in reversed(updates.get("result", [])):
        message = update.get("message") or update.get("my_chat_member") or {}
        chat = message.get("chat") or {}
        if "id" in chat:
            name = chat.get("title") or " ".join(filter(None, [chat.get("first_name"), chat.get("last_name")]))
            name = name or chat.get("username") or str(chat["id"])
            return str(chat["id"]), name[:80]
    raise TelegramError("nenhuma mensagem para o bot ainda: abra o bot no Telegram, mande /start e tente de novo")
