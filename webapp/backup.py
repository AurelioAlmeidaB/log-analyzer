"""
Backup cifrado do banco: pode ficar fora da VPS (outro computador, um bucket) sem risco.

    python -m webapp.backup criar      > backup.labk    retrato consistente, com o site no ar
    python -m webapp.backup verificar  < backup.labk    decifra e confere a integridade do banco
    python -m webapp.backup restaurar  < backup.labk    troca o banco pelo do backup (site parado)

Lê LA_DATABASE, LA_SECRET_KEY e LA_OLD_SECRET_KEYS do ambiente (no Docker já estão lá).

Cifra: AES-256-GCM em blocos de 1 MiB, com chave derivada por HKDF da LA_SECRET_KEY e
um sal novo por backup. Cada bloco leva o número dele e a marca de último no dado
autenticado: alterar, trocar de ordem, tirar ou cortar blocos é percebido. Sem a chave do
servidor o arquivo é ilegível, e com ela também se entra no 2FA: guarde as duas coisas.
"""

from __future__ import annotations

import os
import sqlite3
import struct
import sys
import tempfile
import zlib
from typing import BinaryIO, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"LABK1\n"
SALT_SIZE = 16
NONCE_SIZE = 12
CHUNK = 1024 * 1024
MAX_SEALED = CHUNK + 1024 * 64        # bloco comprimido que cresceu + etiqueta do GCM


class BackupError(Exception):
    pass


def _key(secret: str, salt: bytes) -> AESGCM:
    raw = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"log-analyzer-backup").derive(secret.encode())
    return AESGCM(raw)


def _aad(index: int, last: bool) -> bytes:
    return struct.pack(">Q?", index, last)


def encrypt_stream(source: BinaryIO, out: BinaryIO, secret: str) -> int:
    """Cifra `source` em `out`. Devolve quantos bytes do banco foram lidos."""
    salt = os.urandom(SALT_SIZE)
    aes = _key(secret, salt)
    out.write(MAGIC + salt)
    total, index = 0, 0
    block = source.read(CHUNK)
    while True:
        following = source.read(CHUNK)
        last = not following
        nonce = os.urandom(NONCE_SIZE)
        sealed = aes.encrypt(nonce, zlib.compress(block, 6), _aad(index, last))
        out.write(struct.pack(">I", len(sealed)) + nonce + sealed)
        total += len(block)
        if last:
            return total
        block, index = following, index + 1


def _blocks(data: BinaryIO) -> Iterator[tuple[bytes, bytes]]:
    while True:
        head = data.read(4)
        if not head:
            return
        if len(head) < 4:
            raise BackupError("backup cortado no meio")
        (size,) = struct.unpack(">I", head)
        if size > MAX_SEALED:
            raise BackupError("bloco grande demais: o arquivo não é um backup válido")
        nonce, sealed = data.read(NONCE_SIZE), data.read(size)
        if len(sealed) < size:
            raise BackupError("backup cortado no meio")
        yield nonce, sealed


def decrypt_stream(data: BinaryIO, out: BinaryIO, secrets: list[str]) -> None:
    """Decifra para `out`, conferindo cada bloco. Tenta a chave atual e as antigas."""
    if data.read(len(MAGIC)) != MAGIC:
        raise BackupError("o arquivo não é um backup do Log Analyzer")
    salt = data.read(SALT_SIZE)
    keys = [_key(s, salt) for s in secrets if s]
    aes, index, finished = None, 0, False
    for nonce, sealed in _blocks(data):
        if finished:
            raise BackupError("há dados depois do último bloco: o arquivo foi alterado")
        plain = None
        for last in (False, True):
            for candidate in ([aes] if aes else keys):
                try:
                    plain = candidate.decrypt(nonce, sealed, _aad(index, last))
                except InvalidTag:
                    continue
                aes, finished = candidate, last
                break
            if plain is not None:
                break
        if plain is None:
            if index == 0:
                raise BackupError("não deu para decifrar: a LA_SECRET_KEY não é a do backup, ou o arquivo foi alterado")
            raise BackupError(f"o bloco {index} foi alterado, trocado de lugar ou está corrompido")
        out.write(zlib.decompress(plain))
        index += 1
    if not finished:
        raise BackupError("faltam blocos no fim: o backup está incompleto")


# --- Banco ------------------------------------------------------------------------------------


def _private_temp(directory: str) -> str:
    fd, path = tempfile.mkstemp(prefix=".backup-", suffix=".db", dir=directory)
    os.close(fd)
    os.chmod(path, 0o600)
    return path


def create(database: str, out: BinaryIO, secret: str) -> int:
    """Retrato consistente do banco (API de backup do SQLite, com o site no ar), cifrado."""
    snapshot = _private_temp(os.path.dirname(os.path.abspath(database)))
    try:
        source, copy = sqlite3.connect(database), sqlite3.connect(snapshot)
        with copy:
            source.backup(copy)
        copy.execute("PRAGMA journal_mode = DELETE")     # um arquivo só, sem -wal
        copy.close()
        source.close()
        with open(snapshot, "rb") as f:
            return encrypt_stream(f, out, secret)
    finally:
        os.remove(snapshot)


def _check(path: str) -> dict:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        result = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if result != "ok":
            raise BackupError(f"o banco dentro do backup está corrompido: {result}")
        counts = {}
        for table in ("users", "orgs", "apps", "log_lines", "alerts"):
            try:
                counts[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608 - nomes fixos
            except sqlite3.OperationalError:
                counts[table] = 0
        counts["versao"] = conn.execute("PRAGMA user_version").fetchone()[0]
        return counts
    finally:
        conn.close()


def verify(data: BinaryIO, secrets: list[str], workdir: str) -> dict:
    """Decifra num arquivo temporário e confere o banco. Devolve as contagens."""
    path = _private_temp(workdir)
    try:
        with open(path, "wb") as f:
            decrypt_stream(data, f, secrets)
        return _check(path)
    finally:
        os.remove(path)


def restore(data: BinaryIO, database: str, secrets: list[str]) -> dict:
    """Só troca o banco depois de decifrar e conferir o backup inteiro."""
    path = _private_temp(os.path.dirname(os.path.abspath(database)))
    try:
        with open(path, "wb") as f:
            decrypt_stream(data, f, secrets)
        counts = _check(path)
        source, target = sqlite3.connect(path), sqlite3.connect(database)
        with target:
            source.backup(target)
        target.close()
        source.close()
        os.chmod(database, 0o600)
        return counts
    finally:
        os.remove(path)


def _summary(counts: dict) -> str:
    return (f"{counts['users']} contas, {counts['orgs']} organizações, {counts['apps']} aplicações, "
            f"{counts['log_lines']} linhas de log, {counts['alerts']} alertas (esquema v{counts['versao']})")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in ("criar", "verificar", "restaurar"):
        print(__doc__, file=sys.stderr)
        return 2
    secret = os.environ.get("LA_SECRET_KEY", "")
    if not secret:
        print("LA_SECRET_KEY não está definida: sem ela o backup não pode ser cifrado nem lido.", file=sys.stderr)
        return 2
    secrets = [secret, *(k.strip() for k in os.environ.get("LA_OLD_SECRET_KEYS", "").split(",") if k.strip())]
    database = os.environ.get("LA_DATABASE", os.path.join("instance", "log_analyzer.db"))
    os.umask(0o077)
    try:
        if argv[0] == "criar":
            if sys.stdout.isatty():
                print("Redirecione a saída para um arquivo: ... criar > backup.labk", file=sys.stderr)
                return 2
            size = create(database, sys.stdout.buffer, secret)
            sys.stdout.buffer.flush()
            print(f"Backup criado: banco de {size / 1_048_576:.1f} MB, cifrado.", file=sys.stderr)
        elif argv[0] == "verificar":
            counts = verify(sys.stdin.buffer, secrets, os.path.dirname(os.path.abspath(database)))
            print(f"Backup íntegro: {_summary(counts)}.", file=sys.stderr)
        else:
            counts = restore(sys.stdin.buffer, database, secrets)
            print(f"Banco restaurado: {_summary(counts)}.", file=sys.stderr)
    except (BackupError, sqlite3.DatabaseError, zlib.error) as err:
        print(f"Falhou: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
