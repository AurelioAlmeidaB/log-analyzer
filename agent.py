#!/usr/bin/env python3
"""
agent.py - envia as linhas novas de um log para o Log Analyzer.

Roda no servidor que você quer monitorar. Só biblioteca padrão (Python 3.11+).

    export LA_CHAVE="la_..."    # chave da aplicação, mostrada uma vez no painel
    python3 agent.py --servidor https://seu-log-analyzer --arquivo /var/log/auth.log
    python3 agent.py --servidor https://seu-log-analyzer --journald     # sem auth.log (Fedora, Arch...)

- Guarda até onde já enviou (em ~/.local/state/log-analyzer-agent/), então pode
  parar e iniciar de novo sem duplicar nem perder linhas.
- Percebe rotação do log (logrotate) e recomeça do início do arquivo novo.
- Se o servidor cair, tenta de novo com espera crescente, sem perder linhas.
- Dá sinal de vida a cada minuto, mesmo sem linhas novas: se o agente parar (ou
  for parado por um invasor), o Log Analyzer avisa a equipe.
- Avisa quando o log é zerado ou apagado, o jeito mais comum de esconder uma invasão.
- Com --journald, lê o journal do systemd (sshd, sudo, su, useradd...) em vez de um
  arquivo: serve para distribuições que não gravam /var/log/auth.log.

Prefira passar a chave pela variável LA_CHAVE: um argumento na linha de comando
aparece para outros usuários em `ps`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime
import urllib.error
import urllib.request
from urllib.parse import urlparse

BATCH_BYTES = 512 * 1024        # até ~512 KB por envio
MAX_LINES_PER_BATCH = 5_000     # o servidor aceita até 10 mil
MAX_LINE_BYTES = 8_192          # o servidor guarda no máximo isso de cada linha
HEARTBEAT_SECONDS = 60          # sinal de vida quando não há linhas novas
MISSING_ALERT_SECONDS = 120     # arquivo sumido por mais que isso não é rotação: avisa
USER_AGENT = "log-analyzer-agent/1.2"
# journald: os programas que importam para o SSH (os mesmos que o auth.log reúne).
JOURNAL_IDENTIFIERS = ("sshd", "sshd-session", "sudo", "su", "useradd", "usermod", "userdel", "passwd",
                       "chpasswd", "gpasswd")
JOURNAL_SINCE = "-7d"           # na primeira vez, a última semana (com --do-fim, só o que vier depois)


class InvalidKey(Exception):
    pass


class RedirectRefused(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Não segue redirecionamentos: o urllib repassaria o cabeçalho Authorization,
    com a chave, para o endereço novo, mesmo que seja outro servidor."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def state_file(server: str, path: str) -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    ident = hashlib.sha256(f"{server}|{os.path.abspath(path)}".encode()).hexdigest()[:16]
    return os.path.join(base, "log-analyzer-agent", f"{ident}.json")


def load_state(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_state(path: str, state: dict) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, path)       # troca atômica: nunca fica meio escrito


def truncation(log_path: str, state: dict) -> str | None:
    """Descrição do problema se o arquivo encolheu sem rotação (mesmo inode, menor que o já lido).

    Rotação normal cria um arquivo novo (inode novo). O mesmo arquivo ficar menor quer
    dizer que alguém apagou o conteúdo, ex.: `> /var/log/auth.log` (ou logrotate com copytruncate).
    """
    st = os.stat(log_path)
    offset = state.get("offset", 0)
    if state.get("inode") == st.st_ino and st.st_size < offset:
        return f"{os.path.abspath(log_path)} tinha {offset} bytes lidos e agora tem {st.st_size}"
    return None


def read_new_lines(log_path: str, state: dict) -> tuple[list[str], dict]:
    """Linhas completas depois do ponto salvo, e o novo ponto. Não avança em linha pela metade.

    Uma linha maior que o lote inteiro (512 KB) é enviada cortada e o resto dela é
    pulado; sem isso o agente ficaria parado nela para sempre.
    """
    st = os.stat(log_path)
    offset = state.get("offset", 0)
    skipping = state.get("skip", False)
    if state.get("inode") != st.st_ino or st.st_size < offset:
        offset, skipping = 0, False          # arquivo novo (rotação) ou truncado
    with open(log_path, "rb") as f:
        f.seek(offset)
        data = f.read(BATCH_BYTES)
    if skipping:                             # ainda no meio da linha gigante: pula até o fim dela
        newline = data.find(b"\n")
        if newline == -1:
            return [], {"inode": st.st_ino, "offset": offset + len(data), "skip": len(data) > 0}
        offset += newline + 1
        data = data[newline + 1:]
    end = data.rfind(b"\n")
    if end == -1:
        if len(data) == BATCH_BYTES:         # linha maior que o lote: manda o começo e pula o resto
            cut = data[:MAX_LINE_BYTES].decode("utf-8", errors="replace") + " [linha cortada pelo agente]"
            return [cut], {"inode": st.st_ino, "offset": offset + len(data), "skip": True}
        return [], {"inode": st.st_ino, "offset": offset}
    raw = data[:end].split(b"\n")[:MAX_LINES_PER_BATCH]
    consumed = sum(len(line) + 1 for line in raw)
    lines = [line.decode("utf-8", errors="replace").rstrip("\r") for line in raw]
    return lines, {"inode": st.st_ino, "offset": offset + consumed}


# --- journald --------------------------------------------------------------------------------


class JournalError(Exception):
    pass


def journal_line(entry: dict) -> str | None:
    """A entrada do journal no formato do syslog (data RFC 3339): o analisador do SSH já entende."""
    message = entry.get("MESSAGE")
    if isinstance(message, list):                 # bytes que não são UTF-8 vêm como lista de números
        message = bytes(message).decode("utf-8", errors="replace")
    if not message:
        return None
    try:
        when = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1_000_000).astimezone()
    except (KeyError, ValueError, OverflowError, OSError):
        return None
    ident = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "-"
    pid = entry.get("SYSLOG_PID") or entry.get("_PID")
    text = " ".join(str(message).split("\n"))
    line = f"{when.isoformat(timespec='microseconds')} {entry.get('_HOSTNAME', '-')} {ident}"
    line += f"[{pid}]: {text}" if pid else f": {text}"
    return line[:MAX_LINE_BYTES]


def _journalctl(args: list[str]) -> subprocess.Popen:
    try:
        return subprocess.Popen(["journalctl", "-o", "json", "--no-pager", *args],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except FileNotFoundError:
        raise JournalError("journalctl não encontrado: este servidor não usa systemd. Use --arquivo.") from None


def _filters(identifiers) -> list[str]:
    return [f"--identifier={i}" for i in identifiers]


def journal_tail(identifiers) -> dict:
    """Estado que começa no fim do journal (para --do-fim)."""
    proc = _journalctl(["-n", "1", *_filters(identifiers)])
    out, _ = proc.communicate(timeout=60)
    for raw in reversed(out.splitlines()):
        if raw.strip():
            return {"cursor": json.loads(raw)["__CURSOR"]}
    return {"since": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")}


def read_journal(state: dict, identifiers) -> tuple[list[str], dict]:
    """Entradas depois do cursor salvo, até MAX_LINES_PER_BATCH, e o novo estado.

    O cursor só avança no estado devolvido: se o envio falhar, a próxima leitura repete as mesmas.
    """
    if state.get("cursor"):
        position = [f"--after-cursor={state['cursor']}"]
    else:
        position = [f"--since={state.get('since', JOURNAL_SINCE)}"]
    proc = _journalctl([*position, *_filters(identifiers)])
    lines, cursor = [], state.get("cursor")
    try:
        for raw in proc.stdout:
            try:
                entry = json.loads(raw)
            except ValueError:
                continue
            cursor = entry.get("__CURSOR", cursor)
            line = journal_line(entry)
            if line:
                lines.append(line)
            if len(lines) >= MAX_LINES_PER_BATCH:
                break
    finally:
        proc.kill()
        _, err = proc.communicate()
    if proc.returncode not in (0, -9) and not lines and "cursor" in (err or "").lower():
        raise JournalError(f"o journal não aceitou o cursor salvo ({err.strip()})")
    if "not seeing messages" in (err or ""):
        print("Aviso: sem permissão para ler o journal do sistema. Coloque o usuário no grupo systemd-journal: "
              "sudo usermod -aG systemd-journal $USER", file=sys.stderr)
    new_state = {"cursor": cursor} if cursor else dict(state)
    return lines, new_state


def send(server: str, key: str, lines: list[str], timeout: float = 20,
         event: tuple[str, str] | None = None, heartbeat: int | None = None) -> int:
    """Envia as linhas (pode ser nenhuma: vira só sinal de vida). event: (tipo, detalhe) do arquivo."""
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "text/plain; charset=utf-8",
               "User-Agent": USER_AGENT}
    if heartbeat:
        headers["X-LA-Heartbeat"] = str(heartbeat)
    if event:
        headers["X-LA-Event"] = event[0]
        headers["X-LA-Event-Detail"] = event[1].encode("ascii", "replace").decode()[:200]
    request = urllib.request.Request(
        server.rstrip("/") + "/api/ingest",
        data="\n".join(lines).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            return json.load(response).get("recebidas", 0)
    except urllib.error.HTTPError as err:
        if err.code == 401:
            raise InvalidKey from err
        if 300 <= err.code < 400:
            raise RedirectRefused(err.headers.get("Location", "?")) from err
        raise


def run(server: str, key: str, log_path: str | None, interval: float, once: bool, from_end: bool,
        journald: tuple[str, ...] | None = None) -> int:
    """Lê o arquivo `log_path`, ou o journal (journald = identificadores) se ele for dado."""
    source = "journald:" + ",".join(journald) if journald else log_path
    state_path = state_file(server, source)
    state = load_state(state_path)
    if not state and from_end:
        if journald:
            state = journal_tail(journald)
        else:
            st = os.stat(log_path)
            state = {"inode": st.st_ino, "offset": st.st_size}
        save_state(state_path, state)
    backoff = interval
    heartbeat = None if once else HEARTBEAT_SECONDS
    last_contact = float("-inf")    # dá sinal logo ao começar
    missing_since, missing_reported = None, False
    event = None                    # (tipo, detalhe) ainda não entregue ao servidor
    while True:
        try:
            try:
                if journald:
                    shrunk = None
                    lines, new_state = read_journal(state, journald)
                else:
                    shrunk = truncation(log_path, state)
                    lines, new_state = read_new_lines(log_path, state)
                missing_since, missing_reported = None, False
            except FileNotFoundError:
                if once:
                    raise
                now = time.monotonic()
                if missing_since is None:
                    missing_since = now
                    print(f"{log_path} não existe (rotação em andamento?). Tentando de novo.", file=sys.stderr)
                elif not missing_reported and now - missing_since >= MISSING_ALERT_SECONDS:
                    event = event or ("missing", f"{os.path.abspath(log_path)} sumiu há {now - missing_since:.0f} s")
                    missing_reported = True
                shrunk, lines, new_state = None, [], state
            if shrunk:
                event = event or ("truncated", shrunk)
                print(f"Atenção: {shrunk}. Avisando o Log Analyzer.", file=sys.stderr)
            if lines or event or (heartbeat and time.monotonic() - last_contact >= heartbeat):
                received = send(server, key, lines, event=event, heartbeat=heartbeat)
                last_contact, event = time.monotonic(), None
                if lines:
                    noun = "linha enviada" if received == 1 else "linhas enviadas"
                    print(f"{time.strftime('%H:%M:%S')}  {received} {noun}", flush=True)
            state = new_state
            save_state(state_path, state)
            backoff = interval
            if lines and not once:
                continue        # ainda pode ter mais: envia logo
            if once and not lines:
                return 0
            if once:
                continue
        except JournalError as err:
            print(f"journald: {err}", file=sys.stderr)
            return 1
        except InvalidKey:
            print("Chave inválida. Confira LA_CHAVE ou gere uma nova chave no painel.", file=sys.stderr)
            return 2
        except RedirectRefused as err:
            print(f"O servidor pediu redirecionamento para {err}. Por segurança o agente não segue: "
                  "use o endereço final (com https://) em --servidor.", file=sys.stderr)
            return 2
        except FileNotFoundError:
            print(f"{log_path} não existe.", file=sys.stderr)
            return 1
        except PermissionError:
            print(f"Sem permissão para ler {log_path}. Para o auth.log: sudo usermod -aG adm $USER",
                  file=sys.stderr)
            return 1
        except (urllib.error.URLError, OSError, ValueError) as err:
            print(f"Falha ao enviar ({err}). Tentando de novo em {backoff:.0f} s.", file=sys.stderr)
            if once:
                return 1
            time.sleep(backoff)
            backoff = min(backoff * 2, 300)
            continue
        time.sleep(interval)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Envia as linhas novas de um log para o Log Analyzer.")
    parser.add_argument("--servidor", required=True, help="endereço do Log Analyzer, ex.: https://logs.exemplo.com")
    parser.add_argument("--arquivo", help="log a monitorar, ex.: /var/log/auth.log")
    parser.add_argument("--journald", action="store_true",
                        help="lê o journal do systemd (sshd, sudo, su, useradd...) em vez de um arquivo")
    parser.add_argument("--identificador", action="append", metavar="NOME",
                        help="com --journald: programa a ler (repita para vários; padrão: os do SSH)")
    parser.add_argument("--chave", help="chave da aplicação (prefira a variável LA_CHAVE)")
    parser.add_argument("--intervalo", type=float, default=5, help="segundos entre verificações (padrão: 5)")
    parser.add_argument("--uma-vez", action="store_true", help="envia o que houver de novo e sai")
    parser.add_argument("--do-fim", action="store_true",
                        help="na primeira execução, ignora o que já está no arquivo e envia só o que chegar depois")
    args = parser.parse_args(argv)

    if bool(args.arquivo) == bool(args.journald):
        parser.error("informe --arquivo ou --journald (um dos dois)")
    if args.intervalo < 1:
        parser.error("--intervalo precisa ser de pelo menos 1 segundo")
    key = args.chave or os.environ.get("LA_CHAVE", "")
    if not key:
        parser.error("informe a chave em LA_CHAVE (ou --chave)")
    parsed = urlparse(args.servidor)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        parser.error("--servidor precisa começar com http:// ou https://")
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        print("Aviso: sem HTTPS, a chave e os logs viajam sem criptografia.", file=sys.stderr)

    try:
        journald = tuple(args.identificador or JOURNAL_IDENTIFIERS) if args.journald else None
        return run(args.servidor, key, args.arquivo, args.intervalo, args.uma_vez, args.do_fim, journald)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
