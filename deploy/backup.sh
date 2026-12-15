#!/bin/sh
# Backup do banco do Log Analyzer. Rode na pasta do projeto (onde está o docker-compose.yml):
#   sh deploy/backup.sh
# Cria backups/log-analyzer-AAAA-MM-DD-HHMM.db (só o dono lê) e apaga os de mais de 14 dias.
# Para todo dia às 3h:  crontab -e  ->  0 3 * * * cd /caminho/log-analyzer && sh deploy/backup.sh
#
# Guarde uma cópia fora do servidor, junto com o .env (a LA_SECRET_KEY): sem a chave,
# o backup não serve para entrar, porque o 2FA de todo mundo é cifrado com ela.
set -eu
umask 077
mkdir -p backups
name="backups/log-analyzer-$(date +%Y-%m-%d-%H%M).db"
# A API de backup do SQLite copia um retrato consistente com o site no ar.
docker compose exec -T app python -c "import sqlite3; s = sqlite3.connect('/data/log_analyzer.db'); d = sqlite3.connect('/data/backup.db'); s.backup(d); d.close()"
docker compose cp app:/data/backup.db "$name" >/dev/null 2>&1
docker compose exec -T app rm /data/backup.db
chmod 600 "$name"
find backups -name 'log-analyzer-*.db' -mtime +14 -delete
echo "Backup salvo em $name"
