# Log Analyzer para produção: só o código do site, sem root, banco no volume /data.
# Use com o docker-compose.yml, que põe o Caddy na frente com HTTPS automático.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LA_DATABASE=/data/log_analyzer.db

WORKDIR /app
COPY requirements.txt requirements-prod.txt ./
RUN pip install -r requirements-prod.txt

COPY log_analyzer.py web_log_analyzer.py db_log_analyzer.py remediation.py dashboard.py dashboard_template.html agent.py agent.py.sig ./
COPY webapp ./webapp

# Usuário sem privilégios. /app/instance existe só porque o Flask a cria ao iniciar;
# com LA_SECRET_KEY definida nada é gravado lá (o sistema de arquivos fica só leitura).
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin logan \
 && mkdir -p /data /app/instance \
 && chown logan:logan /data /app/instance \
 && chmod 700 /data /app/instance
USER logan
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/saude', timeout=4).status != 200)"]

# Um processo com várias threads: o SQLite e as tarefas de fundo (análise e avisos)
# ficam num lugar só. Dá conta de dezenas de servidores monitorados.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "8", "--timeout", "120", \
     "--graceful-timeout", "30", "webapp:create_app()"]
