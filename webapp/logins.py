"""
Primeira vez de um IP numa conta: pega senha vazada, mesmo sem brute force.

Cada login aceito (SSH, banco de dados, formulário do site) ensina de onde aquela conta
costuma entrar. Quando a mesma conta entra com sucesso de um lugar novo, vira alerta:

    root, admin, postgres, sa...   alto   (conta que manda no servidor)
    as outras                       médio

Para não virar barulho:
- a primeira análise de uma aplicação só aprende (sem alerta), e o que chega por upload também;
- IP da mesma rede de um já conhecido (/24 no IPv4, /48 no IPv6) não conta como novo: o IP
  de casa muda dentro da mesma operadora;
- login que já virou "login depois de brute force" não gera um segundo alerta, e o IP do
  atacante nunca vira um lugar "conhecido" da conta.
"""

from __future__ import annotations

import ipaddress
import time
from collections import defaultdict

from . import notify
from .db import get_db

PRIVILEGED = {"root", "admin", "administrator", "administrador", "postgres", "sa", "mysql", "sysadmin"}
ACCESS_FINDINGS = {"ssh_compromise", "web_login_compromise", "db_compromise"}
KEEP_DAYS = 365          # IP que não aparece há um ano é esquecido (minimização de dados)


def network(ip: str):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return ipaddress.ip_network(f"{ip}/{24 if address.version == 4 else 48}", strict=False)


def same_network(ip: str, known: set[str]) -> bool:
    net = network(ip)
    return net is not None and any(network(k) == net for k in known)


def learn(app, data: dict, ids: list[int]) -> int:
    """Aprende os logins da análise e alerta os de IP novo. Devolve quantos alertas criou."""
    logins = data.get("logins") or []
    if not logins:
        return 0
    db = get_db()
    known: dict[str, set[str]] = defaultdict(set)
    for row in db.execute("SELECT account, ip FROM known_logins WHERE app_id = ?", (app["id"],)):
        known[row["account"]].add(row["ip"])
    baseline = not known                 # primeira vez: só aprende
    compromised = {ip for f in data.get("findings", []) if f["type"] in ACCESS_FINDINGS for ip in f["ips"]}
    now = time.time()
    created = 0
    for login in logins:
        account, ip = login["user"][:80], login["ip"]
        line_id = ids[login["line"] - 1] if 0 < login["line"] <= len(ids) else None
        if ip in compromised:
            continue                     # login de invasão não ensina: o IP do atacante não vira "conhecido"
        if ip in known[account]:
            db.execute("UPDATE known_logins SET last_seen = ?, seen_at = ?, count = count + 1 "
                       "WHERE app_id = ? AND account = ? AND ip = ?", (login["time"], now, app["id"], account, ip))
            continue
        if (not baseline and known[account] and not same_network(ip, known[account])
                and line_id and _from_agent(line_id)):
            kind = "new_login_ip_privileged" if account.lower() in PRIVILEGED else "new_login_ip"
            before = ", ".join(sorted(known[account])[:5])
            notify.raise_alert(app, kind, ip, f"A conta {account} entrou de {ip} ({login['time']}), um lugar novo "
                                              f"para ela. Antes, só de: {before}.", line_id=line_id,
                               always_notify=False)
            created += 1
        db.execute("INSERT OR IGNORE INTO known_logins (app_id, account, ip, first_seen, last_seen, seen_at) "
                   "VALUES (?, ?, ?, ?, ?, ?)", (app["id"], account, ip, login["time"], login["time"], now))
        known[account].add(ip)
    db.commit()
    return created


def _from_agent(line_id: int) -> bool:
    row = get_db().execute("SELECT source FROM log_lines WHERE id = ?", (line_id,)).fetchone()
    return row is not None and row["source"] == "agente"


def prune(now: float) -> None:
    get_db().execute("DELETE FROM known_logins WHERE seen_at < ?", (now - KEEP_DAYS * 86400,))
