#!/bin/sh
# Restaura um backup feito por deploy/backup.sh. Rode na pasta do projeto:
#   sh deploy/restaurar.sh backups/log-analyzer-AAAA-MM-DD-HHMM.labk
# O .env precisa ter a LA_SECRET_KEY de quando o backup foi feito (ou ela em LA_OLD_SECRET_KEYS).
# O backup inteiro é decifrado e conferido antes: se algo estiver errado, nada muda.
set -eu
if [ ! -f "${1:-}" ]; then
    echo "Uso: sh deploy/restaurar.sh backups/arquivo.labk" >&2
    exit 1
fi
docker compose run --rm --no-deps -T app python -m webapp.backup verificar < "$1"
printf 'Isso troca TODOS os dados atuais pelo backup %s. Digite sim para continuar: ' "$1"
read -r answer || answer=""
[ "$answer" = "sim" ] || { echo "Nada foi mudado."; exit 1; }
docker compose stop app
trap 'docker compose start app' EXIT        # o site volta mesmo se a restauração falhar
docker compose run --rm --no-deps -T app python -m webapp.backup restaurar < "$1"
echo "Backup restaurado."
