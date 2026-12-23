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
- Com --vigiar, confere a cada 5 min os arquivos que um invasor mexe para voltar depois
  (passwd, shadow, sudoers, chaves SSH, cron, serviços, ld.so.preload) e avisa o que mudou.
  Só saem o caminho, o hash e o que mudou de nomes de conta e de chaves públicas: nunca o
  conteúdo dos arquivos (o shadow, por exemplo, nunca sai do servidor).
- Com --isca, vigia um arquivo isca: quem o abrir (um invasor procurando senhas) é avisado.
- Com --atualizar (um timer do systemd roda todo dia), troca-se pela versão nova publicada, só
  se ela estiver assinada com a chave Ed25519 embutida aqui e for mais nova que esta.
- Com --bloquear, aplica no firewall (nftables, tabela própria "inet log_analyzer") a lista de
  IPs bloqueados pelo painel. Recebe só a lista, nunca comandos, e confere cada IP; nunca
  bloqueia o próprio Log Analyzer nem endereços locais. Desfazer: nft delete table inet log_analyzer.

Prefira passar a chave pela variável LA_CHAVE: um argumento na linha de comando
aparece para outros usuários em `ps`.
"""

from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import ipaddress
import json
import os
import re
import socket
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
AGENT_VERSION = "1.3"
USER_AGENT = f"log-analyzer-agent/{AGENT_VERSION}"
# journald: os programas que importam para o SSH (os mesmos que o auth.log reúne).
JOURNAL_IDENTIFIERS = ("sshd", "sshd-session", "sudo", "su", "useradd", "usermod", "userdel", "passwd",
                       "chpasswd", "gpasswd")
JOURNAL_SINCE = "-7d"           # na primeira vez, a última semana (com --do-fim, só o que vier depois)
FIM_SECONDS = 300               # arquivos críticos conferidos a cada 5 min
MAX_HASH_BYTES = 5 * 1024 * 1024
# O que um invasor muda para continuar entrando (persistência) ou esconder o que faz (rootkit).
WATCH_DEFAULT = (
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*",
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
    "/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/etc/ld.so.preload", "/etc/rc.local",
    "/etc/systemd/system/*.service", "/etc/profile.d/*", "/etc/pam.d/sshd", "/etc/hosts",
)


class InvalidKey(Exception):
    pass


class RedirectRefused(Exception):
    pass


class Throttled(Exception):
    """O servidor pediu para esperar (limite de envio da chave): as linhas não se perdem."""

    def __init__(self, seconds: float):
        super().__init__(seconds)
        self.seconds = seconds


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
    """Grava o estado só para o dono: ele guarda nomes de conta e chaves públicas vigiadas."""
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.chmod(tmp, 0o600)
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


# --- Arquivos críticos e iscas -----------------------------------------------------------------


def _key_fingerprints(text: str) -> dict[str, str]:
    """{impressão SHA256 da chave pública: comentário} de um authorized_keys (como o ssh-keygen -l mostra)."""
    keys = {}
    for line in text.splitlines():
        parts = line.strip().split()
        for i, part in enumerate(parts):
            if part.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(parts):
                try:
                    blob = base64.b64decode(parts[i + 1], validate=True)
                except ValueError:
                    break
                fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
                keys[fingerprint] = " ".join(parts[i + 2:])[:80]
                break
    return keys


def _passwd_users(text: str) -> dict[str, int]:
    users = {}
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 3 and fields[2].isdigit():
            users[fields[0]] = int(fields[2])
    return users


def _expand(patterns) -> list[tuple[str, bool]]:
    """(caminho, é de um padrão com *). Caminhos fixos entram mesmo sem existir: o aparecimento conta."""
    paths = []
    for pattern in patterns:
        if glob.has_magic(pattern):
            paths += [(p, True) for p in sorted(glob.glob(pattern))]
        else:
            paths.append((pattern, False))
    return paths


def file_snapshot(patterns, skip=()) -> dict:
    """Retrato dos arquivos: hash, tamanho, dono e permissões. O conteúdo nunca sai daqui."""
    snapshot = {}
    for path, _ in _expand(patterns):
        if path in skip:
            continue
        try:
            st = os.stat(path)
        except FileNotFoundError:
            snapshot[path] = {"missing": True}
            continue
        except PermissionError:
            snapshot[path] = {"noaccess": True}
            continue
        if not os.path.isfile(path):
            continue
        entry = {"size": st.st_size, "mtime": int(st.st_mtime), "mode": oct(st.st_mode & 0o7777), "uid": st.st_uid}
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_HASH_BYTES)
            entry["h"] = hashlib.sha256(data).hexdigest()
            text = data.decode("utf-8", errors="replace")
            name = os.path.basename(path)
            if path == "/etc/passwd" or name == "passwd":
                entry["users"] = _passwd_users(text)
            elif name == "authorized_keys":
                entry["keys"] = _key_fingerprints(text)
        except PermissionError:
            entry["noread"] = True           # sem permissão: confere pelo tamanho e pela data
        snapshot[path] = entry
    return snapshot


def file_changes(old: dict, new: dict) -> list[dict]:
    """O que mudou entre dois retratos: arquivo criado, apagado ou alterado, com os detalhes úteis."""
    changes = []
    for path in sorted(set(old) | set(new)):
        before, after = old.get(path), new.get(path)
        gone_before = before is None or before.get("missing")
        gone_after = after is None or after.get("missing")
        if (before or {}).get("noaccess") or (after or {}).get("noaccess"):
            continue
        if gone_before and gone_after:
            continue
        if gone_before:
            changes.append({"path": path, "change": "criado", "detail": _describe(None, after)})
        elif gone_after:
            changes.append({"path": path, "change": "apagado", "detail": {}})
        elif _differs(before, after):
            changes.append({"path": path, "change": "alterado", "detail": _describe(before, after)})
    return changes


def _differs(before: dict, after: dict) -> bool:
    if before.get("h") and after.get("h"):
        return before["h"] != after["h"] or before["mode"] != after["mode"] or before["uid"] != after["uid"]
    return any(before.get(k) != after.get(k) for k in ("size", "mtime", "mode", "uid"))


def _describe(before: dict | None, after: dict) -> dict:
    """Nomes de conta e chaves públicas que entraram ou saíram, dono e permissões: nunca o conteúdo."""
    before = before or {}
    detail = {}
    if "users" in after:
        old_users = before.get("users", {})
        detail["contas_novas"] = sorted(set(after["users"]) - set(old_users))[:20]
        detail["contas_removidas"] = sorted(set(old_users) - set(after["users"]))[:20]
        detail["uid0_novas"] = sorted(u for u, uid in after["users"].items()
                                      if uid == 0 and old_users.get(u) != 0)[:20]
    if "keys" in after:
        old_keys = before.get("keys", {})
        detail["chaves_novas"] = [f"{fp} {c}".strip() for fp, c in after["keys"].items() if fp not in old_keys][:20]
        detail["chaves_removidas"] = [f"{fp} {c}".strip() for fp, c in old_keys.items() if fp not in after["keys"]][:20]
    if before and before.get("mode") != after.get("mode"):
        detail["permissoes"] = f"{before.get('mode')} → {after.get('mode')}"
    if before and before.get("uid") != after.get("uid"):
        detail["dono"] = f"uid {before.get('uid')} → {after.get('uid')}"
    return {k: v for k, v in detail.items() if v}


def _noatime(path: str) -> bool:
    """O sistema de arquivos do caminho foi montado com noatime (aí a leitura da isca não aparece)?"""
    try:
        with open("/proc/mounts", encoding="utf-8") as f:
            mounts = [line.split() for line in f]
    except OSError:
        return False
    best, options = "", ""
    for fields in mounts:
        if len(fields) >= 4 and os.path.abspath(path).startswith(fields[1].rstrip("/") + "/") \
                and len(fields[1]) > len(best):
            best, options = fields[1], fields[3]
    return "noatime" in options.split(",")


def canary_reads(paths, state: dict) -> tuple[list[dict], dict]:
    """Iscas lidas desde a última conferência, pelo horário de acesso (atime) do arquivo.

    Com o relatime (padrão do Linux), a primeira leitura depois de o arquivo ser criado ou
    modificado atualiza o atime. Depois de investigar, rearme a isca com `touch ARQUIVO`.
    """
    events, new_state = [], {}
    for path in paths:
        try:
            st = os.stat(path)
        except OSError as err:
            events.append({"path": path, "change": "isca_sumiu", "detail": {"erro": err.strerror or str(err)}})
            continue
        new_state[path] = st.st_atime_ns
        previous = state.get(path)
        if previous is not None and st.st_atime_ns > previous and st.st_atime_ns > st.st_mtime_ns:
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_atime))
            events.append({"path": path, "change": "lida", "detail": {"quando": when}})
    return events, new_state


def post_json(server: str, key: str, path: str, payload: dict, timeout: float = 20) -> dict:
    request = urllib.request.Request(
        server.rstrip("/") + path, data=json.dumps(payload).encode(), method="POST",
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as err:
        if err.code == 401:
            raise InvalidKey from err
        if err.code == 429:
            try:
                seconds = float(err.headers.get("Retry-After", "5"))
            except ValueError:
                seconds = 5.0
            raise Throttled(min(max(seconds, 1.0), 60.0)) from err
        if 300 <= err.code < 400:
            raise RedirectRefused(err.headers.get("Location", "?")) from err
        raise


class FileWatch:
    """Vigia arquivos críticos e iscas, e manda as mudanças ao Log Analyzer (só depois de entregar avança)."""

    def __init__(self, server: str, key: str, patterns, canaries):
        self.server, self.key = server, key
        self.patterns, self.canaries = tuple(patterns), tuple(canaries)
        self.state_path = state_file(server, "arquivos:" + ",".join(self.patterns + self.canaries))
        self.state = load_state(self.state_path)
        self.last = float("-inf")
        for path in self.canaries:
            if _noatime(path):
                print(f"Aviso: {path} está num disco montado com noatime: a leitura da isca não fica registrada.",
                      file=sys.stderr)

    def due(self) -> bool:
        return time.monotonic() - self.last >= FIM_SECONDS

    def check(self) -> int:
        """Confere e envia. Devolve quantas mudanças foram avisadas."""
        snapshot = file_snapshot(self.patterns, skip=self.canaries) if self.patterns else {}
        baseline = "files" not in self.state
        changes = [] if baseline else file_changes(self.state["files"], snapshot)
        reads, canary_state = canary_reads(self.canaries, self.state.get("canaries", {}))
        changes += reads
        post_json(self.server, self.key, "/api/arquivos",
                  {"changes": changes, "watched": len([e for e in snapshot.values() if not e.get("missing")]),
                   "canaries": len(self.canaries), "baseline": baseline})
        self.state = {"files": snapshot, "canaries": canary_state}
        save_state(self.state_path, self.state)
        self.last = time.monotonic()
        for change in changes:
            print(f"Atenção: {change['path']} {change['change']}. Avisando o Log Analyzer.", file=sys.stderr)
        return len(changes)


# --- Atualização assinada --------------------------------------------------------------------------
#
# O agente se atualiza sozinho (--atualizar, rodado por um timer do systemd como root), mas só
# aceita um agent.py assinado com a chave Ed25519 abaixo e de versão MAIS NOVA. A chave privada
# fica com quem publica o Log Analyzer, fora do servidor: mesmo quem invadir o servidor não
# consegue mandar um agente falso para os servidores dos outros. Trocar de chave é publicar uma
# versão nova, assinada com a chave antiga, que traz a chave nova aqui.

AGENT_SIGNING_KEY = "f0pz9efZVp4U5ywQXEl0I5galyJV8HDkFcs9Swn8/AI="
MAX_AGENT_BYTES = 2 * 1024 * 1024

# Verificação Ed25519 de referência da RFC 8032 (seção 6), só biblioteca padrão. Só verifica:
# não há segredo aqui, então tempo constante não importa.
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


_D = -121665 * _inv(121666) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _add(a, b):
    p1 = (a[1] - a[0]) * (b[1] - b[0]) % _P
    p2 = (a[1] + a[0]) * (b[1] + b[0]) % _P
    c = 2 * a[3] * b[3] * _D % _P
    d = 2 * a[2] * b[2] % _P
    e, f, g, h = p2 - p1, d - c, d + c, p2 + p1
    return (e * f, g * h, f * g, e * h)


def _mul(s: int, point):
    result = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            result = _add(result, point)
        point = _add(point, point)
        s >>= 1
    return result


def _equal(a, b) -> bool:
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _decompress(data: bytes):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """A assinatura `signature` de `message` foi feita pela chave privada de `public`?"""
    if len(public) != 32 or len(signature) != 64:
        return False
    point_a = _decompress(public)
    point_r = _decompress(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _Q
    return _equal(_mul(s, _G), _add(point_r, _mul(h, point_a)))


class UpdateError(Exception):
    pass


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _download(url: str, limit: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with _OPENER.open(request, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise UpdateError("arquivo grande demais")
    return data


def update_self(server: str, path: str | None = None, signing_key: str | None = None) -> str:
    """Baixa o agente do Log Analyzer e troca este arquivo, se a assinatura e a versão conferirem."""
    path = path or os.path.abspath(__file__)
    key = base64.b64decode(signing_key or AGENT_SIGNING_KEY)
    base = server.rstrip("/")
    try:
        new = _download(base + "/agent.py", MAX_AGENT_BYTES)
        signature = base64.b64decode(_download(base + "/agent.py.sig", 1024).strip(), validate=True)
    except (urllib.error.URLError, OSError, ValueError) as err:
        raise UpdateError(f"não deu para baixar a atualização ({err})") from None
    if not ed25519_verify(key, new, signature):
        raise UpdateError("assinatura inválida: a atualização foi recusada (o arquivo não é o publicado)")
    found = re.search(rb'^AGENT_VERSION = "([0-9.]{1,20})"$', new, re.M)
    if not found:
        raise UpdateError("o arquivo assinado não diz a versão")
    new_version = found[1].decode()
    if version_tuple(new_version) <= version_tuple(AGENT_VERSION):
        return f"já está na versão mais nova ({AGENT_VERSION})"     # nem a mesma, nem uma mais velha
    tmp = path + ".novo"
    with open(tmp, "wb") as f:
        f.write(new)
    os.chmod(tmp, os.stat(path).st_mode & 0o777)
    os.replace(tmp, path)
    return f"atualizado de {AGENT_VERSION} para {new_version}"


# --- Bloqueio pelo painel ------------------------------------------------------------------------

NFT_TABLE = "log_analyzer"


class FirewallError(Exception):
    pass


def nft_script(ips, protect=()) -> tuple[str, list[str]]:
    """(script do nft, IPs recusados). Tudo numa transação: ou a lista inteira entra, ou nada muda.

    Só IPs de verdade entram (o servidor não consegue mandar outra coisa para o firewall), e
    nunca loopback, multicast, link-local ou o endereço do próprio Log Analyzer (`protect`).
    """
    v4, v6, refused = [], [], []
    protected = {ipaddress.ip_address(p) for p in protect}
    for raw in ips:
        try:
            address = ipaddress.ip_address(str(raw))
        except ValueError:
            refused.append(str(raw)[:60])
            continue
        if address.is_loopback or address.is_multicast or address.is_link_local or address.is_unspecified \
                or address in protected:
            refused.append(str(address))
            continue
        (v4 if address.version == 4 else v6).append(str(address))
    t = f"inet {NFT_TABLE}"
    lines = [
        f"add table {t}",
        f"add set {t} bloqueados4 {{ type ipv4_addr; }}",
        f"add set {t} bloqueados6 {{ type ipv6_addr; }}",
        # input: o servidor; forward: contêineres (Docker publica portas pelo forward).
        f"add chain {t} entrada {{ type filter hook input priority -10; policy accept; }}",
        f"add chain {t} repasse {{ type filter hook forward priority -10; policy accept; }}",
        f"flush chain {t} entrada",
        f"flush chain {t} repasse",
        f"add rule {t} entrada ip saddr @bloqueados4 drop",
        f"add rule {t} entrada ip6 saddr @bloqueados6 drop",
        f"add rule {t} repasse ip saddr @bloqueados4 drop",
        f"add rule {t} repasse ip6 saddr @bloqueados6 drop",
        f"flush set {t} bloqueados4",
        f"flush set {t} bloqueados6",
    ]
    if v4:
        lines.append(f"add element {t} bloqueados4 {{ {', '.join(v4)} }}")
    if v6:
        lines.append(f"add element {t} bloqueados6 {{ {', '.join(v6)} }}")
    return "\n".join(lines) + "\n", refused


def apply_blocks(ips, protect=()) -> list[str]:
    """Aplica a lista no firewall. Devolve os IPs recusados. Lança FirewallError se o nft falhar."""
    script, refused = nft_script(ips, protect)
    try:
        result = subprocess.run(["nft", "-f", "-"], input=script, text=True, capture_output=True, timeout=30)
    except FileNotFoundError:
        raise FirewallError("nft não encontrado: instale o pacote nftables") from None
    except subprocess.TimeoutExpired:
        raise FirewallError("o nft demorou demais") from None
    if result.returncode != 0:
        first = (result.stderr or "erro desconhecido").strip().splitlines()[0][:150]
        hint = " (o agente precisa de CAP_NET_ADMIN: use o serviço com bloqueio)" if "ermission" in first else ""
        raise FirewallError(first + hint)
    return refused


def server_addresses(server: str) -> tuple[str, ...]:
    """Os IPs do próprio Log Analyzer: nunca entram no bloqueio (o desbloqueio vem dele)."""
    host = urlparse(server).hostname or ""
    try:
        return tuple({info[4][0].split("%")[0] for info in socket.getaddrinfo(host, None)})
    except OSError:
        return ()


class Blocker:
    """Guarda a versão aplicada e o estado, que vão em cada envio ao servidor."""

    def __init__(self, server: str):
        self.protect = server_addresses(server)
        self.applied, self.status = -1, "iniciando"

    def headers(self) -> dict:
        return {"X-LA-Block-Applied": str(self.applied), "X-LA-Block-Status": self.status}

    def handle(self, reply: dict) -> None:
        wanted = reply.get("bloqueios") if isinstance(reply, dict) else None
        if not isinstance(wanted, dict) or not isinstance(wanted.get("ips"), list):
            return
        try:
            refused = apply_blocks(wanted["ips"][:10_000], self.protect)
        except FirewallError as err:
            self.status = f"erro: {err}"
            print(f"Bloqueio: {err}", file=sys.stderr)
            return
        self.applied = int(wanted.get("versao", -1))
        self.status = f"ok ({len(wanted['ips']) - len(refused)} IPs)" + (
            f"; recusados: {', '.join(refused[:5])}" if refused else "")
        print(f"{time.strftime('%H:%M:%S')}  bloqueio: {self.status}", flush=True)


def send(server: str, key: str, lines: list[str], timeout: float = 20,
         event: tuple[str, str] | None = None, heartbeat: int | None = None,
         extra_headers: dict | None = None) -> dict:
    """Envia as linhas (pode ser nenhuma: vira só sinal de vida). event: (tipo, detalhe) do arquivo."""
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "text/plain; charset=utf-8",
               "User-Agent": USER_AGENT}
    if heartbeat:
        headers["X-LA-Heartbeat"] = str(heartbeat)
    headers.update(extra_headers or {})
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
            reply = json.load(response)
            return reply if isinstance(reply, dict) else {}
    except urllib.error.HTTPError as err:
        if err.code == 401:
            raise InvalidKey from err
        if err.code == 429:
            try:
                seconds = float(err.headers.get("Retry-After", "5"))
            except ValueError:
                seconds = 5.0
            raise Throttled(min(max(seconds, 1.0), 60.0)) from err
        if 300 <= err.code < 400:
            raise RedirectRefused(err.headers.get("Location", "?")) from err
        raise


def run(server: str, key: str, log_path: str | None, interval: float, once: bool, from_end: bool,
        journald: tuple[str, ...] | None = None, watch: tuple[str, ...] = (), canaries: tuple[str, ...] = (),
        block: bool = False) -> int:
    """Lê o arquivo `log_path`, ou o journal (journald = identificadores) se ele for dado.
    Com `watch` ou `canaries`, também vigia arquivos críticos e iscas (FileWatch)."""
    files = FileWatch(server, key, watch, canaries) if watch or canaries else None
    blocker = Blocker(server) if block else None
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
            if files and files.due():
                files.check()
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
                reply = send(server, key, lines, event=event, heartbeat=heartbeat,
                             extra_headers=blocker.headers() if blocker else None)
                received = reply.get("recebidas", 0)
                last_contact, event = time.monotonic(), None
                if blocker:
                    blocker.handle(reply)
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
        except Throttled as err:
            print(f"O Log Analyzer pediu para esperar {err.seconds:.0f} s (limite da chave). Nada se perde.",
                  file=sys.stderr)
            if once:
                return 1
            time.sleep(err.seconds)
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
    parser.add_argument("--vigiar", action="store_true",
                        help="confere a cada 5 min arquivos críticos (passwd, sudoers, chaves SSH, cron...)")
    parser.add_argument("--vigiar-arquivo", action="append", metavar="CAMINHO",
                        help="mais um arquivo (ou padrão com *) para vigiar; repita para vários")
    parser.add_argument("--isca", action="append", metavar="CAMINHO",
                        help="arquivo isca: quem o abrir é avisado (crie o arquivo antes; rearme com touch)")
    parser.add_argument("--bloquear", action="store_true",
                        help="aplica no firewall (nftables) os IPs bloqueados pelo painel; precisa de CAP_NET_ADMIN")
    parser.add_argument("--atualizar", action="store_true",
                        help="baixa o agente do Log Analyzer e se troca por ele, se a assinatura e a versão conferirem")
    parser.add_argument("--versao", action="version", version=f"log-analyzer-agent {AGENT_VERSION}")
    parser.add_argument("--chave", help="chave da aplicação (prefira a variável LA_CHAVE)")
    parser.add_argument("--intervalo", type=float, default=5, help="segundos entre verificações (padrão: 5)")
    parser.add_argument("--uma-vez", action="store_true", help="envia o que houver de novo e sai")
    parser.add_argument("--do-fim", action="store_true",
                        help="na primeira execução, ignora o que já está no arquivo e envia só o que chegar depois")
    args = parser.parse_args(argv)

    if args.atualizar:
        parsed = urlparse(args.servidor)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            parser.error("--servidor precisa começar com http:// ou https://")
        try:
            print(update_self(args.servidor))
            return 0
        except (UpdateError, OSError) as err:
            print(f"Atualização: {err}", file=sys.stderr)
            return 1
    if bool(args.arquivo) == bool(args.journald):
        parser.error("informe --arquivo ou --journald (um dos dois)")
    if args.intervalo < 1:
        parser.error("--intervalo precisa ser de pelo menos 1 segundo")
    if args.chave:
        print("Aviso: a chave em --chave aparece para outros usuários em `ps`. Prefira a variável LA_CHAVE.",
              file=sys.stderr)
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
        watch = (WATCH_DEFAULT if args.vigiar else ()) + tuple(args.vigiar_arquivo or ())
        return run(args.servidor, key, args.arquivo, args.intervalo, args.uma_vez, args.do_fim, journald,
                   watch, tuple(os.path.abspath(p) for p in args.isca or ()), args.bloquear)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
