"""
db_log_analyzer.py - logs de banco de dados: MySQL, MariaDB e PostgreSQL.

Transforma as tentativas de login em eventos no mesmo formato do SSH, então valem as
mesmas regras: brute force, várias contas testadas e o mais importante, login aceito
depois de várias senhas erradas. Também aponta banco aceitando conexões da internet.

O que cada banco precisa gravar:
  MySQL 8     log_error_verbosity = 3 (grava "Access denied")
  MariaDB     log_warnings = 2 (padrão nas versões novas)
  PostgreSQL  log_connections = on (grava de onde veio cada conexão e as que entraram)
  Logins aceitos no MySQL/MariaDB só aparecem no general log ("Connect").

Python puro (só biblioteca padrão). Use apenas em logs seus ou de laboratório.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

# Datas: MySQL 8 "2026-11-22T02:47:03.123456Z", MariaDB "2026-11-22  2:47:03" ou "161122  2:47:03",
# PostgreSQL "2026-11-22 02:47:03.123 UTC" (ou "-03", "+0300").
TIME_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}|\d{6})[T ]\s*(?P<hms>\d{1,2}:\d{2}:\d{2})(?:\.\d+)?"
    r"(?:\s*(?P<tz>Z|UTC|GMT|[+-]\d{2}(?::?\d{2})?))?(?![\d:])"
)

# MySQL/MariaDB: senha errada (error log ou general log).
MYSQL_DENIED_RE = re.compile(r"Access denied for user '(?P<user>[^']{0,80})'@'(?P<ip>[0-9A-Fa-f:.]+)'")
# MySQL/MariaDB general log: conexão aceita. "Connect\troot@203.0.113.5 on banco using TCP/IP"
MYSQL_CONNECT_RE = re.compile(r"\bConnect\s+(?P<user>[^@\s]{1,80})@(?P<ip>[0-9A-Fa-f:.]+) on ")

# PostgreSQL. O IP vem na linha "connection received" (log_connections) ou no prefixo (%h / %r).
PG_PID_RE = re.compile(r"\[(?P<pid>\d+)(?:-\d+)?\]")
PG_RECEIVED_RE = re.compile(r"connection received: host=(?P<ip>[0-9A-Fa-f:.]+)")
PG_PREFIX_IP_RE = re.compile(r"\]\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:]+)\(\d+\)")
PG_FAILED_RE = re.compile(r'FATAL:\s+password authentication failed for user "(?P<user>[^"]{0,80})"')
PG_NO_ROLE_RE = re.compile(r'FATAL:\s+role "(?P<user>[^"]{0,80})" does not exist')
PG_HBA_RE = re.compile(r'FATAL:\s+no pg_hba\.conf entry for host "(?P<ip>[0-9A-Fa-f:.]+)", user "(?P<user>[^"]{0,80})"')
PG_AUTHORIZED_RE = re.compile(r"connection authorized: user=(?P<user>\S{1,80})")


def iso_time(line: str) -> str | None:
    """A data da linha no formato ISO, que o resto do analisador entende."""
    m = TIME_RE.match(line)
    if not m:
        return None
    date = m["date"]
    if len(date) == 6:                                  # 161122 = 2016-11-22 (MariaDB antigo)
        date = f"20{date[:2]}-{date[2:4]}-{date[4:]}"
    hour, minute, second = m["hms"].split(":")
    tz = m["tz"] or ""
    if tz in ("Z", "UTC", "GMT"):
        tz = "+00:00"
    elif tz:
        digits = tz[1:].replace(":", "")
        tz = f"{tz[0]}{digits[:2]}:{digits[2:4] or '00'}"
    return f"{date}T{int(hour):02d}:{minute}:{second}{tz}"


def engine(lines: Iterable[str], sample: int = 300) -> str | None:
    """"MySQL", "PostgreSQL" ou None, olhando as primeiras linhas."""
    mysql = pg = 0
    for i, line in enumerate(lines):
        if i >= sample:
            break
        if MYSQL_DENIED_RE.search(line) or MYSQL_CONNECT_RE.search(line) or "[MY-" in line or "mysqld" in line:
            mysql += 1
        elif "connection received: host=" in line or "FATAL:  " in line or "connection authorized:" in line:
            pg += 1
    if not mysql and not pg:
        return None
    return "MySQL" if mysql >= pg else "PostgreSQL"


def parse_line(line: str, pid_ip: dict) -> tuple[str, dict | None]:
    """(tipo da linha para o painel, evento de login ou None). `pid_ip` liga o processo do PostgreSQL ao IP."""
    time = iso_time(line)
    if (m := MYSQL_DENIED_RE.search(line)):
        return "failed", {"time": time, "user": m["user"], "ip": m["ip"], "status": "failed", "invalid": False}
    if (m := MYSQL_CONNECT_RE.search(line)):
        return "accepted", {"time": time, "user": m["user"], "ip": m["ip"], "status": "accepted", "invalid": False}
    pid = PG_PID_RE.search(line)
    pid = pid["pid"] if pid else None
    if (m := PG_RECEIVED_RE.search(line)):
        if pid:
            pid_ip[pid] = m["ip"]
        return "connection", {"ip": m["ip"], "time": time}
    prefix = PG_PREFIX_IP_RE.search(line)
    if prefix and pid:
        pid_ip.setdefault(pid, prefix["ip"])
    ip = pid_ip.get(pid) if pid else (prefix["ip"] if prefix else None)
    if (m := PG_HBA_RE.search(line)):
        return "failed", {"time": time, "user": m["user"], "ip": m["ip"], "status": "failed", "invalid": False}
    for pattern, invalid in ((PG_FAILED_RE, False), (PG_NO_ROLE_RE, True)):
        if (m := pattern.search(line)):
            if not ip:
                return "failed", None                   # sem log_connections não dá para saber de onde veio
            return ("invalid_user" if invalid else "failed"), {
                "time": time, "user": m["user"], "ip": ip, "status": "failed", "invalid": invalid}
    if (m := PG_AUTHORIZED_RE.search(line)) and ip:
        return "accepted", {"time": time, "user": m["user"], "ip": ip, "status": "accepted", "invalid": False}
    return "other", None


def events_from_lines(lines: Iterable[str]) -> list[dict]:
    """Tentativas de login na ordem do log, no formato dos eventos do SSH (para o relatório do terminal)."""
    pid_ip: dict = {}
    events = []
    for n, line in enumerate(lines, 1):
        _, event = parse_line(line, pid_ip)
        if event and "status" in event:
            events.append(dict(event, line=n))
    return events


# Redes internas: conexão daqui é esperada. O resto chegou pela internet.
INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10")]


def from_internet(ip: str) -> bool:
    """O IP não é de rede interna (nem loopback): a conexão veio de fora."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    return not any(address in network for network in INTERNAL_NETWORKS if network.version == address.version)
