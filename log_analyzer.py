#!/usr/bin/env python3
"""
log_analyzer.py - analisador de logs de autenticação SSH (auth.log).

Responde três perguntas:
  1. Alguém está tentando adivinhar senhas? (brute force)
  2. Quais contas estão sendo atacadas?
  3. Algum atacante conseguiu entrar?  <- a mais importante

Uso:
    python log_analyzer.py sample_auth.log
    python log_analyzer.py sample_auth.log --html dashboard.html
    python log_analyzer.py sample_access.log            # nginx/Apache: detectado sozinho
    python log_analyzer.py sample_auth.log --limite 10 --json

Python puro (só biblioteca padrão). Use apenas em logs seus ou de laboratório.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime
from typing import Iterable

DEFAULT_THRESHOLD = 5
# "message repeated N times" vem do log: sem teto, uma linha de 120 bytes com
# N = 50 milhões criaria 50 milhões de eventos e esgotaria a memória.
MAX_REPEAT = 10_000
# Brute force: o limite de falhas dentro de 1 hora, ou 4x o limite no total. Quem erra a senha
# duas vezes por dia não vira atacante numa semana de log; o atacante lento de propósito, sim.
BRUTE_WINDOW_SECONDS = 3600
SLOW_FACTOR = 4
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

# --- Passo 1: regex -----------------------------------------------------------

# Data no começo da linha, nos dois formatos que o syslog usa:
#   clássico:  "Nov 22 02:47:03"
#   RFC 3339:  "2026-11-22T02:47:03.123456-03:00"   (Ubuntu 24.04 em diante)
TIMESTAMP = (
    r"(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)

# "<data> <host> sshd[<pid>]: "  (no OpenSSH 9.8+ o processo é "sshd-session")
SSHD_PREFIX = TIMESTAMP + r"\s+(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s+"

# Linha de tentativa de login, por exemplo:
#   Failed password for invalid user admin from 203.0.113.5 port 40110 ssh2
#   Accepted password for root from 203.0.113.5 port 40128 ssh2
# O rsyslog junta linhas iguais seguidas em
#   message repeated 3 times: [ Failed password for root from ... ]
# por isso o trecho opcional "message repeated".
LOGIN_RE = re.compile(
    SSHD_PREFIX
    + r"(?:message repeated (?P<repeat>\d+) times: \[\s*)?"
    + r"(?P<status>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive/pam)"
    + r" for (?P<invalid>invalid user )?(?P<user>\S+)"
    + r" from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)"
)


def parse_line(line: str) -> dict | None:
    """Transforma uma linha do log em evento, ou None se não for tentativa de login.

    Evento: {"time", "user", "ip", "status"}, com status "failed" ou "accepted".
    """
    match = LOGIN_RE.search(line)
    if not match:
        return None
    return {
        "time": match["time"],
        "user": match["user"],
        "ip": match["ip"],
        "status": match["status"].lower(),
    }


def repeat_count(line: str) -> int:
    """Quantas tentativas a linha representa (>1 em "message repeated N times")."""
    match = LOGIN_RE.search(line)
    return min(int(match["repeat"]), MAX_REPEAT) if match and match["repeat"] else 1


# --- Passo 2: carregar eventos ------------------------------------------------


def events_from_lines(lines: Iterable[str]) -> list[dict]:
    """Eventos de login NA ORDEM em que aparecem nas linhas."""
    events = []
    for line in lines:
        event = parse_line(line)
        if event is None:
            continue
        for _ in range(repeat_count(line)):
            events.append(dict(event))
    return events


def load_events(path: str) -> list[dict]:
    """Lê o arquivo na ordem e devolve a lista de eventos de login."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return events_from_lines(f)


# --- Datas -------------------------------------------------------------------


def to_datetime(ts: str) -> datetime | None:
    """Converte as datas dos logs. O formato clássico do syslog não tem ano; só as diferenças importam."""
    try:
        if ts[:2].isdigit() and ts[2:3] == "/":            # 27/Nov/2026:03:10:01 -0300 (nginx)
            day, month, rest = ts.split("/", 2)
            year, hms = rest.split(":", 1)
            hour, minute, second = map(int, hms.split()[0].split(":"))
            return datetime(int(year), MONTHS[month], int(day), hour, minute, second)
        if ts[0].isdigit():                                 # 2026-11-22T02:47:03.123-03:00
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))
        month, day, hms = ts.split()                        # Nov 22 02:47:03
        hour, minute, second = map(int, hms.split(":"))
        return datetime(2000, MONTHS[month], int(day), hour, minute, second)
    except (ValueError, KeyError, IndexError):
        return None


def to_datetimes(timestamps: list[str]) -> list[datetime | None]:
    """Converte uma sequência de datas do log, deduzindo o ano do formato clássico do syslog.

    "Nov 22 02:47:03" não tem ano. Como o log é lido na ordem, quando o mês volta
    (dezembro -> janeiro) é porque o ano virou: sem isso, 31/12 23:59 -> 01/01 00:00
    daria um intervalo negativo.
    """
    result = []
    year, last_month = 2000, None
    for ts in timestamps:
        if ts and ts[0].isalpha():
            month = MONTHS.get(ts[:3])
            if month and last_month and month < last_month:
                year += 1
            last_month = month or last_month
            try:
                month_name, day, hms = ts.split()
                hour, minute, second = map(int, hms.split(":"))
                day = int(day)
                if month == 2 and day == 29 and not (year % 4 == 0 and (year % 100 or year % 400 == 0)):
                    day = 28                    # 29/02 num ano deduzido que não é bissexto
                result.append(datetime(year, month, day, hour, minute, second))
            except (ValueError, TypeError):
                result.append(None)
        else:
            result.append(to_datetime(ts) if ts else None)
    return result


# --- Passo 3: contagens -------------------------------------------------------


def count_failures_by_ip(events: list[dict]) -> Counter:
    return Counter(e["ip"] for e in events if e["status"] == "failed")


def count_failures_by_user(events: list[dict]) -> Counter:
    return Counter(e["user"] for e in events if e["status"] == "failed")


# --- Passo 4: detecções -------------------------------------------------------


def _peak(times: list, window: float) -> int:
    """Maior número de datas dentro de uma janela de `window` segundos."""
    best, start = 0, 0
    for end in range(len(times)):
        while (times[end] - times[start]).total_seconds() > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def detect_bruteforce(failures_by_ip: Counter, threshold: int = DEFAULT_THRESHOLD,
                      events: list[dict] | None = None) -> list[tuple[str, int]]:
    """IPs com falhas >= limite, do mais ativo para o menos ativo.

    Com os eventos, a hora conta: o limite precisa acontecer dentro de 1 hora, ou o total
    chegar a 4x o limite. Datas que não dão para ler contam como seguidas (na dúvida, alerta).
    """
    candidates = [(ip, n) for ip, n in failures_by_ip.most_common() if n >= threshold]
    if events is None:
        return candidates
    failed = [e for e in events if e["status"] == "failed"]
    times_by_ip: dict[str, list] = {}
    for event, when in zip(failed, to_datetimes([e["time"] for e in failed])):
        times_by_ip.setdefault(event["ip"], []).append(when)
    result = []
    for ip, n in candidates:
        times = times_by_ip.get(ip, [])
        if n >= SLOW_FACTOR * threshold or None in times:
            result.append((ip, n))
            continue
        try:
            burst = _peak(sorted(times), BRUTE_WINDOW_SECONDS)
        except TypeError:                 # datas com e sem fuso misturadas
            burst = n
        if burst >= threshold:
            result.append((ip, n))
    return result


def detect_success_after_failures(events: list[dict], threshold: int = DEFAULT_THRESHOLD) -> list[dict]:
    """Logins aceitos depois de >= limite falhas SEGUIDAS do mesmo IP. Severidade: crítica.

    Os eventos precisam estar na ordem do log: só a contagem total não diz se
    o sucesso veio antes ou depois das falhas. O contador volta a zero a cada
    login aceito; senão um usuário que erra a senha duas vezes por dia viraria
    "atacante" no terceiro dia de um log longo.
    """
    failures_since_success = Counter()
    alerts = []
    for event in events:
        ip = event["ip"]
        if event["status"] == "failed":
            failures_since_success[ip] += 1
            continue
        if failures_since_success[ip] >= threshold:
            alerts.append({
                "ip": ip,
                "user": event["user"],
                "failures": failures_since_success[ip],
                "time": event["time"],
            })
        failures_since_success[ip] = 0
    return alerts


def group_alerts_by_ip(alerts: list[dict]) -> list[dict]:
    """Junta os alertas do mesmo IP: {"ip", "count", "users", "max_failures", "first", "last"}."""
    grouped = {}
    for a in alerts:
        g = grouped.setdefault(a["ip"], {
            "ip": a["ip"], "count": 0, "users": [], "max_failures": 0,
            "first": a["time"], "last": a["time"],
        })
        g["count"] += 1
        g["max_failures"] = max(g["max_failures"], a["failures"])
        g["last"] = a["time"]
        if a["user"] not in g["users"]:
            g["users"].append(a["user"])
    return list(grouped.values())


# --- Passo 5: relatório -------------------------------------------------------


def build_report(events: list[dict], threshold: int = DEFAULT_THRESHOLD, top: int = 5) -> str:
    failures_by_ip = count_failures_by_ip(events)
    failures_by_user = count_failures_by_user(events)
    total_failures = sum(failures_by_ip.values())

    lines = [
        "=== RELATÓRIO DE ANÁLISE DE LOG ===",
        f"Eventos de login: {len(events)}  |  Falhas: {total_failures}",
        "",
    ]

    alerts = detect_success_after_failures(events, threshold)
    if alerts:
        lines.append("🚨 ALERTA: login aceito após falhas")
        for g in group_alerts_by_ip(alerts):
            users = ", ".join(f'"{u}"' for u in g["users"])
            if g["count"] == 1:
                lines.append(f'   {g["ip"]}  ({g["max_failures"]} falhas, depois sucesso como {users} em {g["last"]})')
            else:
                lines.append(
                    f'   {g["ip"]}  ({g["count"]} logins aceitos após falhas, até {g["max_failures"]} '
                    f'falhas seguidas, como {users}; último em {g["last"]})'
                )
    else:
        lines.append("✅ Nenhum login aceito após falhas")
    lines.append("")

    lines.append(f"⚠️  Possível brute force (>= {threshold} falhas em 1 hora, ou >= {SLOW_FACTOR * threshold} no total)")
    suspects = detect_bruteforce(failures_by_ip, threshold, events)
    for ip, n in suspects:
        lines.append(f"   {ip:<15} {n:>3} falhas")
    if not suspects:
        lines.append("   nenhum IP atingiu o limite")
    lines.append("")

    lines.append("🎯 Contas mais atacadas")
    for user, n in failures_by_user.most_common(top):
        lines.append(f"   {user:<10} {n:>3}")
    if len(failures_by_user) > top:
        lines.append(f"   ... (+{len(failures_by_user) - top} contas)")
    if not failures_by_user:
        lines.append("   nenhuma falha de login")

    return "\n".join(lines)


# --- Tipo do log ----------------------------------------------------------------


def detect_kind(lines: Iterable[str], sample: int = 300) -> str:
    """"ssh" (auth.log), "web" (access.log do nginx/Apache) ou "db" (MySQL/MariaDB/PostgreSQL)."""
    from db_log_analyzer import engine
    from web_log_analyzer import parse_request_line

    lines = list(lines)[:sample]
    ssh = web = 0
    for line in lines:
        if "sshd" in line:
            ssh += 1
        elif parse_request_line(line):
            web += 1
    if not ssh and not web and engine(lines):
        return "db"
    return "web" if web > ssh else "ssh"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analisa logs de autenticação SSH (auth.log) e de servidores web.")
    parser.add_argument("logfile", help="arquivo de log, ex.: /var/log/auth.log ou /var/log/nginx/access.log")
    parser.add_argument("--html", metavar="ARQUIVO", help="gera também um dashboard HTML")
    parser.add_argument("--tipo", choices=["auto", "ssh", "web", "db"], default="auto",
                        help="formato do log (padrão: detectar sozinho)")
    parser.add_argument("--limite", type=int, default=DEFAULT_THRESHOLD, metavar="N",
                        help=f"falhas para considerar brute force (padrão: {DEFAULT_THRESHOLD})")
    parser.add_argument("--json", action="store_true", help="imprime a análise completa em JSON")
    args = parser.parse_args(argv)
    if args.limite < 1:
        parser.error("--limite precisa ser 1 ou mais")

    # Evita erro de encoding com os emojis quando a saída vai para um arquivo no Windows.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError as err:
        print(f"Erro ao ler {args.logfile}: {err}", file=sys.stderr)
        return 1

    kind = detect_kind(lines) if args.tipo == "auto" else args.tipo
    if args.tipo != "auto" and lines and detect_kind(lines) != kind:
        print(f"Aviso: o arquivo parece ser um log {detect_kind(lines).upper()}, mas foi pedido --tipo {kind}.",
              file=sys.stderr)

    if args.json:
        from dashboard import analyze_lines

        data = analyze_lines(lines, kind=kind, threshold=args.limite, source=args.logfile)
        data.pop("lines")
        print(json.dumps(data, ensure_ascii=False, indent=2))
    elif kind == "web":
        from web_log_analyzer import build_web_report

        print(build_web_report(lines, args.limite))
    elif kind == "db":
        from db_log_analyzer import events_from_lines as db_events

        print(build_report(db_events(lines), args.limite))
    else:
        print(build_report(events_from_lines(lines), args.limite))

    if args.html:
        from dashboard import write_dashboard

        write_dashboard(args.logfile, args.html, threshold=args.limite, kind=kind)
        if not args.json:
            print(f"\n📊 Dashboard salvo em {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
