"""
Limite por chave do agente: uma chave vazada não inunda o sistema.

Cada aplicação tem um balde: até `max_lines_per_min` linhas (60 mil por padrão, ajustável na
página da aplicação) e 600 envios por minuto. Passou disso, a resposta é 429 com o tempo para
esperar: o agente de verdade espera e manda de novo, sem perder linha. E vira alerta, no máximo
uma vez por hora, porque o mais provável é a chave ter vazado (ou um tráfego fora do normal).
"""

from __future__ import annotations

import threading
import time

LIMIT_CHOICES = {10_000: "10 mil", 60_000: "60 mil (padrão)", 300_000: "300 mil", 1_000_000: "1 milhão"}
REQUESTS_PER_MIN = 600
ALERT_EVERY = 3600

_buckets: dict[tuple, list[float]] = {}      # (banco, app) -> [linhas disponíveis, envios disponíveis, quando]
_lock = threading.Lock()


def take(app, lines: int, now: float | None = None) -> float:
    """Tira do balde. Devolve 0 se pode, ou quantos segundos esperar."""
    from flask import current_app

    now = now or time.monotonic()
    limit = max(int(app["max_lines_per_min"] or 60_000), 1)
    key = (current_app.config["DATABASE"], app["id"])
    with _lock:
        tokens, requests, last = _buckets.get(key, [limit, REQUESTS_PER_MIN, now])
        elapsed = max(now - last, 0)
        tokens = min(limit, tokens + elapsed * limit / 60)
        requests = min(REQUESTS_PER_MIN, requests + elapsed * REQUESTS_PER_MIN / 60)
        if lines > tokens or requests < 1:
            _buckets[key] = [tokens, requests, now]
            missing = max(lines - tokens, 0) * 60 / limit if lines > tokens else (1 - requests) * 60 / REQUESTS_PER_MIN
            return max(1.0, min(missing, 60.0))
        _buckets[key] = [tokens - lines, requests - 1, now]
        return 0.0


def reset() -> None:
    with _lock:
        _buckets.clear()


def flood(app) -> None:
    """Abre (no máximo uma vez por hora) o alerta de envio fora do normal."""
    from . import notify
    from .db import get_db

    db = get_db()
    now = time.time()
    cur = db.execute("UPDATE apps SET flood_alert_at = ? WHERE id = ? AND (flood_alert_at IS NULL OR flood_alert_at < ?)",
                     (now, app["id"], now - ALERT_EVERY))
    db.commit()
    if cur.rowcount == 1:
        notify.raise_alert(app, "agent_flood", notify.INTEGRITY_IP,
                           f"A chave passou do limite de {int(app['max_lines_per_min']):,} linhas ou de "
                           f"{REQUESTS_PER_MIN} envios por minuto. Os envios a mais foram recusados (o agente de "
                           "verdade espera e manda de novo, sem perder linhas).".replace(",", "."))
