#!/bin/sh
# Restaura um backup feito por deploy/backup.sh. Rode na pasta do projeto:
#   sh deploy/restaurar.sh backups/log-analyzer-AAAA-MM-DD-HHMM.db
# O .env precisa ter a mesma LA_SECRET_KEY de quando o backup foi feito.
set -eu
if [ ! -f "${1:-}" ]; then
    echo "Uso: sh deploy/restaurar.sh backups/arquivo.db" >&2
    exit 1
fi
printf 'Isso troca TODOS os dados atuais pelo backup %s. Digite sim para continuar: ' "$1"
read -r answer
[ "$answer" = "sim" ] || { echo "Nada foi mudado."; exit 1; }
docker compose stop app
trap 'docker compose start app' EXIT        # o site volta mesmo se a restauração falhar
# O backup entra pela entrada padrão (ele é só do dono: o contêiner não lê o arquivo direto).
docker compose run --rm --no-deps -T app python -c "
import shutil, sqlite3, sys
with open('/tmp/backup.db', 'wb') as f:
    shutil.copyfileobj(sys.stdin.buffer, f)
s = sqlite3.connect('/tmp/backup.db')
d = sqlite3.connect('/data/log_analyzer.db')
s.backup(d)
d.close()
" < "$1"
echo "Backup restaurado."
