"""
Aplicações monitoradas: cadastro, chave de API, envio de logs (upload ou agente),
o painel de ataques e o relatório em JSON.

Cada aplicação pertence a uma organização. Toda consulta junta a aplicação com
a participação da pessoa naquela organização: quem não é membro recebe 404
(nem descobre que a aplicação existe) e quem não tem o papel exigido recebe 403.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from datetime import datetime, timezone

from flask import (Blueprint, Response, abort, current_app, flash, g, get_flashed_messages, jsonify, redirect,
                   render_template, request, send_file, url_for)

from . import agentlimit, analysis, integrity, notify
from .analysis import PROJECT_ROOT
from .db import get_db
from .auth import confirmation_problem
from .security import audit, csp_nonce, login_required, require, switch_org

from agent import AGENT_SIGNING_KEY, AGENT_VERSION  # noqa: E402
from dashboard import KIND_NAMES, render_html  # noqa: E402  (a raiz do projeto entra no sys.path em analysis)
from log_analyzer import detect_kind  # noqa: E402

bp = Blueprint("monitor", __name__)

STATUS_LABELS = {"novo": "Novo", "em_analise": "Em análise", "resolvido": "Resolvido", "falso_positivo": "Falso positivo"}
SEVERITY_SQL = "CASE severity WHEN 'critico' THEN 0 WHEN 'alto' THEN 1 WHEN 'medio' THEN 2 ELSE 3 END"

KINDS = {"ssh": "Servidor Linux (SSH / auth.log)", "web": "Site ou API (nginx / Apache)",
         "db": "Banco de dados (MySQL / MariaDB / PostgreSQL)"}
LOG_HINT = {"ssh": "/var/log/auth.log", "web": "/var/log/nginx/access.log", "db": "/var/log/mysql/error.log"}
MAX_LINES_PER_APP = 200_000      # guarda só as mais recentes
MAX_LINE_LENGTH = 8_192
MAX_INGEST_LINES = 10_000        # por requisição do agente
AGENT_ONLINE_SECONDS = 120       # recebeu algo nos últimos 2 min: agente ativo
# O que o agente percebe no arquivo e informa no cabeçalho X-LA-Event.
LOG_EVENTS = {
    "truncated": "O arquivo de log diminuiu de tamanho sem ser uma rotação: alguém apagou o conteúdo.",
    "missing": "O arquivo de log sumiu e não voltou: alguém pode ter apagado o log.",
}


def _new_api_key() -> tuple[str, str, str]:
    """(chave, hash para o banco, dica para mostrar). Só o hash é guardado."""
    key = "la_" + secrets.token_urlsafe(32)
    return key, hashlib.sha256(key.encode()).hexdigest(), key[:7] + "…" + key[-4:]


def _get_app(app_id: int, action: str = "view"):
    """A aplicação, se a pessoa for membro da organização dela e o papel permitir `action`."""
    row = get_db().execute(
        "SELECT apps.*, m.role AS my_role FROM apps "
        "JOIN memberships m ON m.org_id = apps.org_id AND m.user_id = ? WHERE apps.id = ?",
        (g.user["id"], app_id)).fetchone()
    if row is None:
        abort(404)
    if row["org_id"] != g.org["id"]:       # link de outra organização da pessoa: troca para ela
        switch_org(row["org_id"])
    require(action, row["my_role"])
    return row


def _store_lines(app_id: int, lines: list[str], source: str) -> int:
    db = get_db()
    clean = [line[:MAX_LINE_LENGTH] for line in lines if line.strip()]
    if not clean:
        return 0
    if not db.in_transaction:
        db.execute("BEGIN IMMEDIATE")       # trava a escrita já: a cadeia de selos não pode bifurcar
    before = db.execute("SELECT COALESCE(MAX(id), 0) FROM log_lines").fetchone()[0]
    integrity.store(db, app_id, clean, source)
    integrity.trim(db, app_id, MAX_LINES_PER_APP)
    db.execute("UPDATE apps SET version = version + 1, last_received_at = CURRENT_TIMESTAMP WHERE id = ?", (app_id,))
    db.commit()
    from . import watch

    new_rows = db.execute("SELECT id, line FROM log_lines WHERE app_id = ? AND id > ? ORDER BY id",
                          (app_id, before)).fetchall()
    watch.check_lines(db.execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone(), new_rows)
    return len(clean)


def _summary(app) -> dict:
    return analysis.summary(app)


def seconds_since(utc_text: str | None) -> float | None:
    if not utc_text:
        return None
    then = datetime.strptime(utc_text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - then).total_seconds()


def time_ago(utc_text: str | None) -> str:
    """"há 3 min": funciona em qualquer fuso, ao contrário de mostrar a hora UTC."""
    return _ago(seconds_since(utc_text))


def epoch_ago(epoch: float | None) -> str:
    return _ago(None if epoch is None else datetime.now(timezone.utc).timestamp() - epoch)


def _ago(seconds: float | None) -> str:
    if seconds is None:
        return "nunca"
    if seconds < 60:
        return "agora há pouco"
    for size, one, many in ((86400, "dia", "dias"), (3600, "hora", "horas"), (60, "min", "min")):
        if seconds >= size:
            n = int(seconds // size)
            return f"há {n} {one if n == 1 else many}"
    return "agora há pouco"


def agent_status(app) -> tuple[str, str]:
    """(nível do badge, texto) sobre o agente: o sinal de vida, ou o último envio de linhas."""
    if app["agent_heartbeat"] and app["agent_seen_at"]:
        quiet = time.time() - app["agent_seen_at"]
        if app["silence_since"] is not None or quiet > 3 * app["agent_heartbeat"]:
            return "alto", f"Agente sem sinal {epoch_ago(app['agent_seen_at'])}"
        return "baixo", "Agente conectado"
    seconds = seconds_since(app["last_received_at"])
    if seconds is None:
        return "medio", "Nenhum log recebido ainda"
    if seconds <= AGENT_ONLINE_SECONDS:
        return "baixo", "Recebendo logs"
    return "medio", f"Último log {time_ago(app['last_received_at'])}"


def _detail(app, new_key: str | None = None):
    db = get_db()
    count = db.execute("SELECT COUNT(*) FROM log_lines WHERE app_id = ?", (app["id"],)).fetchone()[0]
    summary = _summary(app) if count else None
    open_alerts = db.execute(
        "SELECT * FROM alerts WHERE app_id = ? AND status IN ('novo', 'em_analise') "
        f"ORDER BY {SEVERITY_SQL}, updated_at DESC LIMIT 6", (app["id"],)).fetchall()
    # O endereço vai para comandos que rodam como root no servidor monitorado: usa o
    # configurado (LA_PUBLIC_URL) e só cai no do pedido em desenvolvimento.
    server = current_app.config.get("PUBLIC_URL") or request.host_url.rstrip("/")
    return render_template("apps/detail.html", app=app, kinds=KINDS, line_count=count, new_key=new_key,
                           server=server, log_hint=LOG_HINT[app["kind"]],
                           summary=summary, status=agent_status(app), open_alerts=open_alerts,
                           agent_version=AGENT_VERSION, outdated=agent_outdated(app),
                           self_updates=agent_self_updates(app),
                           signing_key=AGENT_SIGNING_KEY, limit_choices=agentlimit.LIMIT_CHOICES,
                           file_events=db.execute("SELECT * FROM file_events WHERE app_id = ? ORDER BY id DESC LIMIT 10",
                                                  (app["id"],)).fetchall(),
                           status_labels=STATUS_LABELS)


@bp.route("/")
@login_required
def index():
    apps = get_db().execute("SELECT * FROM apps WHERE org_id = ? ORDER BY created_at DESC, id DESC",
                            (g.org["id"],)).fetchall()
    from .incident import open_incidents

    return render_template("apps/index.html", apps=[(a, _summary(a), agent_status(a)) for a in apps], kinds=KINDS,
                           incidents=open_incidents(g.org["id"]))


@bp.route("/apps/nova", methods=["GET", "POST"])
@login_required
def new_app():
    require("manage_apps")
    error = None
    form = {"name": "", "kind": "ssh", "threshold": "5"}
    if request.method == "POST":
        form = {k: request.form.get(k, "").strip() for k in form}
        try:
            threshold = int(form["threshold"])
        except ValueError:
            threshold = 0
        if not 1 <= len(form["name"]) <= 80:
            error = "Dê um nome de 1 a 80 caracteres."
        elif form["kind"] not in KINDS:
            error = "Escolha o tipo de log."
        elif not 1 <= threshold <= 100:
            error = "O limite precisa ser um número de 1 a 100."
        else:
            key, key_hash, hint = _new_api_key()
            db = get_db()
            cur = db.execute(
                "INSERT INTO apps (user_id, org_id, name, kind, threshold, api_key_hash, api_key_hint) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (g.user["id"], g.org["id"], form["name"], form["kind"], threshold, key_hash, hint))
            integrity.start(db, cur.lastrowid)
            audit("app_criada", form["name"])
            db.commit()
            return _detail(_get_app(cur.lastrowid, "manage_apps"), new_key=key)
    return render_template("apps/new.html", kinds=KINDS, form=form, error=error)


@bp.route("/apps/<int:app_id>")
@login_required
def detail(app_id: int):
    return _detail(_get_app(app_id))


@bp.route("/apps/<int:app_id>/painel")
@login_required
def dashboard(app_id: int):
    app = _get_app(app_id)
    data, fresh = analysis.get_analysis(app, allow_stale=True)
    if not fresh:
        data["notice"] = analysis.STALE_NOTICE
    # O painel é uma página à parte: as mensagens do upload precisam ir junto, senão
    # só apareceriam depois, em outra página.
    data["messages"] = [{"category": c, "text": m} for c, m in get_flashed_messages(with_categories=True)]
    # Status de triagem de cada (ataque, IP), para o painel mostrar e levar ao alerta.
    data["triage"] = {
        f"{r['type']}|{r['ip']}": {"status": r["status"], "label": STATUS_LABELS[r["status"]],
                                   "href": url_for("alerts.detail", alert_id=r["id"])}
        for r in get_db().execute("SELECT id, type, ip, status FROM alerts WHERE app_id = ?", (app["id"],))
    }
    nav = {"href": url_for("monitor.detail", app_id=app_id), "label": "Voltar para " + app["name"],
           "title": f"{g.org['name']} · {app['name']}", "refresh": True,
           "alerts": url_for("alerts.index", app=app_id)}
    return render_html(data, nonce=csp_nonce(), nav=nav)


@bp.route("/apps/<int:app_id>/relatorio.json")
@login_required
def report(app_id: int):
    app = _get_app(app_id, "export")
    data, _ = analysis.get_analysis(app)
    data.pop("lines", None)                  # o relatório leva a análise, não o log cru
    filename = f"relatorio-{app['id']}-{datetime.now():%Y%m%d-%H%M}.json"
    return Response(json.dumps(data, ensure_ascii=False, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@bp.route("/apps/<int:app_id>/upload", methods=["POST"])
@login_required
def upload(app_id: int):
    app = _get_app(app_id, "upload")
    file = request.files.get("logfile")
    if not file or not file.filename:
        flash("Escolha um arquivo de log.", "error")
        return redirect(url_for("monitor.detail", app_id=app_id))
    lines = [line[:MAX_LINE_LENGTH] for line in file.read().decode("utf-8", errors="replace").splitlines()
             if line.strip()]
    if not lines:
        flash("O arquivo estava vazio.", "error")
        return redirect(url_for("monitor.detail", app_id=app_id))
    # Reenviar o mesmo log (ou um que continua o anterior) não pode duplicar linhas:
    # dobraria as ocorrências e reabriria alertas já resolvidos.
    stored = {r[0] for r in get_db().execute("SELECT line FROM log_lines WHERE app_id = ?", (app["id"],))}
    new_lines = [line for line in lines if line not in stored]
    count = _store_lines(app["id"], new_lines, "upload")
    skipped = len(lines) - len(new_lines)
    if not count:
        flash("Todas as linhas desse arquivo já estavam guardadas; nada mudou.", "warn")
        return redirect(url_for("monitor.dashboard", app_id=app_id))
    if skipped:
        flash(f"{count} linhas novas guardadas; {skipped} já estavam aqui e foram ignoradas.")
    audit("logs_enviados", f"{app['name']} ({count} linhas)")
    get_db().commit()
    data = analysis.refresh(_get_app(app_id, "upload"))     # quem enviou está esperando: analisa já
    uploaded_kind = detect_kind(lines)
    if uploaded_kind != app["kind"]:
        flash(f"Esse arquivo parece ser um log {KIND_NAMES[uploaded_kind]}, mas esta aplicação é de "
              f"{KIND_NAMES[app['kind']]}. As linhas foram guardadas, mas quase nada nelas vai ser reconhecido: "
              "crie uma aplicação do tipo certo para esse log.", "warn")
    elif data.get("format_warning"):
        flash(data["format_warning"], "warn")
    return redirect(url_for("monitor.dashboard", app_id=app_id))


@bp.route("/apps/<int:app_id>/chave", methods=["POST"])
@login_required
def rotate_key(app_id: int):
    app = _get_app(app_id, "manage_apps")
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("monitor.detail", app_id=app_id))
    key, key_hash, hint = _new_api_key()
    db = get_db()
    db.execute("UPDATE apps SET api_key_hash = ?, api_key_hint = ? WHERE id = ?", (key_hash, hint, app["id"]))
    audit("chave_trocada", app["name"])
    db.commit()
    return _detail(_get_app(app_id), new_key=key)


@bp.route("/apps/<int:app_id>/limpar", methods=["POST"])
@login_required
def clear_lines(app_id: int):
    app = _get_app(app_id, "manage_apps")
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("monitor.detail", app_id=app_id))
    db = get_db()
    integrity.clear(db, app["id"])
    db.execute("UPDATE apps SET version = version + 1 WHERE id = ?", (app["id"],))
    audit("logs_apagados", app["name"])
    db.commit()
    flash("Linhas apagadas.")
    return redirect(url_for("monitor.detail", app_id=app_id))


@bp.route("/apps/<int:app_id>/excluir", methods=["POST"])
@login_required
def delete_app(app_id: int):
    app = _get_app(app_id, "manage_apps")
    if request.form.get("confirm_name", "").strip() != app["name"]:
        flash("Digite o nome da aplicação exatamente como está para excluir.", "error")
        return redirect(url_for("monitor.detail", app_id=app_id))
    problem = confirmation_problem()
    if problem:
        flash(problem, "error")
        return redirect(url_for("monitor.detail", app_id=app_id))
    db = get_db()
    db.execute("DELETE FROM apps WHERE id = ?", (app["id"],))
    audit("app_excluida", app["name"])
    db.commit()
    flash(f"Aplicação {app['name']} excluída.")
    return redirect(url_for("monitor.index"))


@bp.route("/agent.py")
def agent_script():
    """O agente é código aberto; servir daqui facilita instalar com um curl."""
    return send_file(PROJECT_ROOT / "agent.py", mimetype="text/x-python", as_attachment=True,
                     download_name="agent.py")


def app_for_key(auth: str):
    """A aplicação dona da chave do cabeçalho "Authorization: Bearer <chave>", ou None."""
    key = auth[7:].strip() if auth.startswith("Bearer ") else ""
    if not key:
        return None
    key_hash = hashlib.sha256(key.encode()).hexdigest()
    app = get_db().execute("SELECT * FROM apps WHERE api_key_hash = ?", (key_hash,)).fetchone()
    return app if app is not None and hmac.compare_digest(app["api_key_hash"], key_hash) else None


@bp.route("/agent.py.sig")
def agent_signature():
    """Assinatura Ed25519 do agent.py: o atualizador do agente só aceita o arquivo se ela conferir."""
    return send_file(PROJECT_ROOT / "agent.py.sig", mimetype="text/plain")


def agent_outdated(app) -> bool:
    from agent import version_tuple

    try:
        return bool(app["agent_version"]) and version_tuple(app["agent_version"]) < version_tuple(AGENT_VERSION)
    except ValueError:
        return True


def agent_self_updates(app) -> bool:
    """A versão instalada já tem o atualizador assinado (1.3 em diante)?"""
    from agent import version_tuple

    try:
        return bool(app["agent_version"]) and version_tuple(app["agent_version"]) >= (1, 3)
    except ValueError:
        return False


@bp.route("/apps/<int:app_id>/limite", methods=["POST"])
@login_required
def set_limit(app_id: int):
    app = _get_app(app_id, "manage_apps")
    limit = request.form.get("max_lines_per_min", type=int)
    if limit not in agentlimit.LIMIT_CHOICES:
        abort(400)
    db = get_db()
    db.execute("UPDATE apps SET max_lines_per_min = ? WHERE id = ?", (limit, app["id"]))
    audit("limite_alterado", f"{app['name']}: {agentlimit.LIMIT_CHOICES[limit]} linhas por minuto")
    db.commit()
    flash(f"Limite da chave: {agentlimit.LIMIT_CHOICES[limit]} linhas por minuto.")
    return redirect(url_for("monitor.detail", app_id=app_id))


@bp.route("/api/ingest", methods=["POST"])
def ingest():
    """Recebe linhas do agente. Autenticação: Authorization: Bearer <chave da aplicação>."""
    app = app_for_key(request.headers.get("Authorization", ""))
    if app is None:
        return jsonify(erro="chave inválida"), 401
    lines = request.get_data(cache=False).decode("utf-8", errors="replace").splitlines()
    if len(lines) > MAX_INGEST_LINES:
        return jsonify(erro=f"no máximo {MAX_INGEST_LINES} linhas por envio"), 413
    wait = agentlimit.take(app, len(lines))
    if wait:
        agentlimit.flood(app)
        return jsonify(erro="limite de envio da chave passou: espere e mande de novo", espere=wait), 429, \
            {"Retry-After": str(int(wait + 0.999))}
    version = re.match(r"log-analyzer-agent/([\d.]{1,20})$", request.headers.get("User-Agent", ""))
    # Sinal de vida: o agente manda um envio vazio de tempos em tempos, e o intervalo no
    # cabeçalho. Sem sinal por muito tempo, notify.check_silence abre um alerta.
    heartbeat = request.headers.get("X-LA-Heartbeat", type=int)
    heartbeat = min(max(heartbeat, 10), 3600) if heartbeat else None
    db = get_db()
    db.execute("UPDATE apps SET agent_seen_at = ?, agent_heartbeat = COALESCE(?, agent_heartbeat), "
               "agent_version = COALESCE(?, agent_version) WHERE id = ?",
               (time.time(), heartbeat, version[1] if version else None, app["id"]))
    db.commit()
    received = _store_lines(app["id"], lines, "agente")
    if received:
        analysis.schedule(app["id"])          # analisa em segundo plano; o agente não espera
    if app["silence_since"] is not None:
        notify.agent_back(app)
    event = request.headers.get("X-LA-Event", "")
    if event in LOG_EVENTS:
        detail = "".join(c for c in request.headers.get("X-LA-Event-Detail", "")[:200] if c.isprintable())
        notify.raise_integrity(app, "log_cleared", LOG_EVENTS[event] + (f" Agente: {detail}." if detail else ""))
    from . import blocking

    reply = blocking.agent_exchange(app, request.headers.get("X-LA-Block-Applied"),
                                    request.headers.get("X-LA-Block-Status"))
    return jsonify(recebidas=received, **reply)


@bp.route("/saude")
def health():
    """Para o Docker e o monitoramento externo saberem se o site e o banco respondem."""
    get_db().execute("SELECT 1").fetchone()
    return jsonify(ok=True)
