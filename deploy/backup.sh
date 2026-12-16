#!/bin/sh
# Backup cifrado do Log Analyzer. Rode na pasta do projeto (onde está o docker-compose.yml):
#   sh deploy/backup.sh
#
# 1. cria backups/log-analyzer-AAAA-MM-DD-HHMM.labk com o site no ar (cifrado com a LA_SECRET_KEY)
# 2. decifra e confere o banco do backup antes de dar como feito
# 3. copia para fora da VPS, se LA_BACKUP_DESTINO estiver no .env:
#      /mnt/disco/backups            outra pasta ou disco montado
#      usuario@maquina:/backups      outro computador, por scp (com chave SSH)
#      rclone:remoto:pasta           bucket S3, Backblaze, Google Drive... (rclone configurado)
# 4. avisa LA_PING_URL_BACKUP (ex.: Healthchecks.io): se o backup parar de rodar, ele avisa você
# 5. apaga os backups locais de mais de 14 dias
#
# Todo dia às 3h:  crontab -e  ->  0 3 * * * cd /caminho/log-analyzer && sh deploy/backup.sh
# O backup só serve com a LA_SECRET_KEY: guarde o .env num lugar seguro, fora da VPS.
set -eu
umask 077
env_value() { grep -E "^$1=" .env 2>/dev/null | tail -1 | cut -d= -f2- || true; }

mkdir -p backups
name="backups/log-analyzer-$(date +%Y-%m-%d-%H%M).labk"
docker compose exec -T app python -m webapp.backup criar > "$name.parcial"
docker compose exec -T app python -m webapp.backup verificar < "$name.parcial"
mv "$name.parcial" "$name"

dest=$(env_value LA_BACKUP_DESTINO)
case "$dest" in
    "") echo "Aviso: sem LA_BACKUP_DESTINO no .env, o backup ficou só nesta VPS." >&2 ;;
    rclone:*) rclone copy "$name" "${dest#rclone:}" ;;
    *:*) scp -q "$name" "$dest" ;;
    *) cp "$name" "$dest/" ;;
esac
[ -n "$dest" ] && echo "Copiado para $dest"

ping=$(env_value LA_PING_URL_BACKUP)
[ -n "$ping" ] && curl -fsS -m 10 --retry 3 "$ping" >/dev/null || true

find backups -name 'log-analyzer-*.labk' -mtime +14 -delete
echo "Backup salvo e conferido: $name"
