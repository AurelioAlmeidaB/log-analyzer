"""
Resposta a incidentes: a página que diz, sem rodeios, se houve invasão e o que fazer agora.

- Veredito: invasão confirmada, provável, log adulterado ou só tentativa, com os sinais
  que levaram a ele e os que pedem cautela (pode ser alarme falso?).
- Fases do ataque: reconhecimento, tentativas, acesso e o que fez depois de entrar, com
  as linhas do log de cada uma e um gráfico das tentativas no tempo.
- Roteiro de resposta (playbooks.py): passos para marcar como feitos, com quem e quando.
- Revisão pós-incidente: causa raiz e lições; uma invasão só é resolvida com ela.
- Relatório para imprimir ou salvar em PDF, para o dono do servidor e para registro.
- Guia da organização: prontidão (o que já está pronto para o dia do ataque) e boas práticas.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from log_analyzer import to_datetimes
from remediation import REMEDIATION

from . import analysis, playbooks
from .alerts import SEVERITY_LABELS, STATUS_LABELS, _get_alert, alert_ip
from .db import get_db
from .evidence import block_commands, valid_ip
from .security import audit, can, login_required, require

bp = Blueprint("incident", __name__)

ACCESS_TYPES = {"ssh_compromise", "web_login_compromise", "db_compromise"}
# Achados que provam que o atacante entrou e fez algo: não é mais "provável".
CONFIRMING = {
    "ssh_persistence": "Depois de entrar, mexeu em contas do servidor (conta criada, sudo, senha trocada ou root).",
    "web_webshell": "Um script do atacante rodou no servidor (webshell na pasta de uploads).",
    "web_sensitive_exposed": "O arquivo sensível foi entregue ao atacante (resposta 2xx com conteúdo).",
    "file_critical": "Um arquivo do sistema mudou do jeito que um invasor faz para voltar (UID 0, chave do root, "
                     "ld.so.preload).",
    "canary_credential": "A credencial isca, que só existe num arquivo do servidor, foi usada: alguém leu o arquivo.",
    "canary_file": "O arquivo isca foi aberto: alguém vasculhou o servidor atrás de senhas.",
}
LEVELS = {
    "confirmada": ("Invasão confirmada", "Há prova de que o atacante entrou e agiu. Siga o roteiro de resposta agora."),
    "provavel": ("Invasão provável", "O login foi aceito depois de várias senhas erradas do mesmo IP. "
                                     "Trate como invasão até provar o contrário."),
    "adulteracao": ("Log adulterado", "Alguém mexeu nas linhas guardadas aqui. Trate como incidente no próprio "
                                      "Log Analyzer."),
    "tentativa": ("Tentativa de ataque", "Nenhum sinal de que o atacante entrou. Corrija para não virar invasão."),
}
DATA_EXPOSED = {"sim": "Sim, dados pessoais foram expostos", "nao": "Não", "nao_sei": "Ainda não se sabe"}
MAX_TEXT = 4000
BINS = 40


# --- O que se sabe do ataque ------------------------------------------------------------------


def related_alerts(alert) -> list:
    """Outros alertas do mesmo IP na organização (todas as aplicações)."""
    if alert["ip"] in ("-", "*"):
        return []
    return get_db().execute(
        "SELECT alerts.*, apps.name AS app_name FROM alerts JOIN apps ON apps.id = alerts.app_id "
        "WHERE apps.org_id = ? AND alerts.ip = ? AND alerts.id != ? ORDER BY alerts.id",
        (alert["org_id"], alert["ip"], alert["id"])).fetchall()


def attacker_profile(alert) -> dict | None:
    """O perfil do IP na análise da aplicação (ferramenta, ritmo, sequência, sessões)."""
    if alert["ip"] in ("-", "*"):
        return None
    app = get_db().execute("SELECT * FROM apps WHERE id = ?", (alert["app_id"],)).fetchone()
    data, _ = analysis.get_analysis(app, allow_stale=True)
    return next((a for a in data.get("attackers", []) if a["ip"] == alert["ip"]), None)


def level_of(types: set[str]) -> str:
    if types & CONFIRMING.keys():
        return "confirmada"
    if "log_tampered" in types:
        return "adulteracao"
    if types & ACCESS_TYPES:
        return "provavel"
    return "tentativa"


def assess(alert, related: list, attacker: dict | None) -> dict:
    """Veredito com os sinais a favor e os que pedem cautela."""
    same_app = [r for r in related if r["app_id"] == alert["app_id"] and r["status"] != "falso_positivo"]
    types = {alert["type"]} | {r["type"] for r in same_app}
    level = level_of(types)
    signs, doubts = [], []
    for kind, text in CONFIRMING.items():
        if kind in types:
            signs.append(text)
    if types & ACCESS_TYPES:
        signs.append("Login aceito depois de várias senhas erradas seguidas, do mesmo IP.")
    if attacker:
        if attacker["failed"]:
            signs.append(f"{attacker['failed']} tentativa(s) maliciosa(s) ou senha(s) errada(s) desse IP.")
        gap = attacker.get("median_gap")
        if attacker.get("machine_pace") and gap is not None:
            pace = f"{gap:.1f}".replace(".", ",")
            signs.append(f"Ritmo de máquina: uma tentativa a cada {pace} s. Ninguém digita senha tão rápido.")
        elif gap and gap > 3:
            doubts.append(f"Ritmo humano (uma tentativa a cada {gap:.0f} s): pode ser alguém que esqueceu a senha.")
        if attacker.get("tool") not in (None, "Desconhecida", "Navegador", "Cliente interativo"):
            signs.append(f"Ferramenta de ataque: {attacker['tool']} ({attacker.get('tool_basis', '')}).")
        if len(attacker.get("users", [])) >= 3:
            signs.append(f"Testou {len(attacker['users'])} contas diferentes, típico de lista pronta.")
        for s in attacker.get("sessions", [])[:2]:
            signs.append(f"Abriu sessão como {s['user']} ({s['time']}).")
    other_apps = sorted({r["app_name"] for r in related if r["app_id"] != alert["app_id"]})
    if other_apps:
        signs.append("O mesmo IP também aparece em: " + ", ".join(other_apps) + ".")
    ip = valid_ip(alert["ip"]) if alert["ip"] not in ("-", "*") else None
    if ip:
        import db_log_analyzer
        if not db_log_analyzer.from_internet(ip):
            doubts.append("O IP é da rede interna: pode ser alguém da equipe ou um sistema seu.")
    if alert["status"] == "falso_positivo":
        doubts.append("A equipe marcou este alerta como falso positivo.")
    title, text = LEVELS[level]
    return {"level": level, "title": title, "text": text, "signs": signs, "doubts": doubts}


def _line_numbers(app_id: int, ids: list[int]) -> list[dict]:
    db = get_db()
    out = []
    for line_id in ids:
        row = db.execute("SELECT line, received_at, (SELECT COUNT(*) FROM log_lines WHERE app_id = ? AND id <= ?) AS n "
                         "FROM log_lines WHERE id = ? AND app_id = ?", (app_id, line_id, line_id, app_id)).fetchone()
        if row:
            out.append({"n": row["n"], "time": row["received_at"] + " UTC", "label": row["line"], "crit": True})
    return out


def attack_phases(alert, attacker: dict | None, related: list) -> list[dict]:
    """As fases do ataque, na ordem: reconhecimento, tentativas, acesso, depois de entrar."""
    seq = attacker["sequence"] if attacker else []
    phases = {
        "recon": [s for s in seq if s["k"] == "recon"],
        "tentativas": [s for s in seq if s["k"] in ("failed", "warn") and not s.get("crit")],
        "acesso": [s for s in seq if s.get("crit")],
        "depois": [],
    }
    for r in [alert, *related]:
        if r["app_id"] == alert["app_id"] and r["type"] in ("ssh_persistence", "web_webshell"):
            phases["depois"] += _line_numbers(r["app_id"], json.loads(r["evidence_ids"]))
    if not attacker and alert["type"] in ("ssh_persistence", "web_webshell"):
        phases["depois"] = _line_numbers(alert["app_id"], json.loads(alert["evidence_ids"]))
    titles = {"recon": ("Reconhecimento", "Mapeou o alvo: portas, páginas, versões."),
              "tentativas": ("Tentativas", "Senhas erradas e ataques que não deram certo."),
              "acesso": ("Acesso", "O momento em que entrou (ou levou o que queria)."),
              "depois": ("Depois de entrar", "O que fez lá dentro: contas, root, scripts.")}
    result = []
    for key, items in phases.items():
        items = sorted(items, key=lambda s: s["n"])
        result.append({"key": key, "title": titles[key][0], "sub": titles[key][1], "count": len(items),
                       "first": items[0]["time"] if items else None, "last": items[-1]["time"] if items else None,
                       "items": items[:8], "more": max(0, len(items) - 8)})
    return result


def activity_chart(attacker: dict | None) -> dict | None:
    """Barras com as tentativas no tempo e um marcador em cada acesso: a "subida" seguida do login."""
    if not attacker:
        return None
    seq = [s for s in attacker["sequence"] if s["k"] in ("failed", "warn", "accepted")]
    times = to_datetimes([s["time"] for s in seq])
    points = [(t, s) for t, s in zip(times, seq) if t is not None]
    if len(points) < 2:
        return None
    try:
        start, end = min(t for t, _ in points), max(t for t, _ in points)
    except TypeError:                     # datas com e sem fuso misturadas
        return None
    span = max((end - start).total_seconds(), 1)
    width, height, pad = 600, 120, 4
    bins = [0] * BINS
    marks = []
    for t, s in points:
        i = min(int((t - start).total_seconds() / span * BINS), BINS - 1)
        if s["k"] == "accepted":
            marks.append({"x": round(pad + (i + 0.5) * (width - 2 * pad) / BINS, 1), "crit": bool(s.get("crit")),
                          "n": s["n"], "label": s["label"]})
        else:
            bins[i] += 1
    top = max(bins) or 1
    bar_w = (width - 2 * pad) / BINS
    bars = [{"x": round(pad + i * bar_w + 1, 1), "w": round(bar_w - 2, 1),
             "h": round(c / top * (height - 30), 1), "y": round(height - 18 - c / top * (height - 30), 1), "c": c}
            for i, c in enumerate(bins) if c]
    return {"width": width, "height": height, "bars": bars, "marks": marks, "top": top,
            "start": points[0][1]["time"], "end": points[-1][1]["time"], "span": span}


def progress(alert_id: int, playbook: dict) -> tuple[int, int]:
    keys = {s["key"] for s in playbooks.steps(playbook)}
    done = {r[0] for r in get_db().execute("SELECT step FROM incident_steps WHERE alert_id = ?", (alert_id,))}
    return len(keys & done), len(keys)


def open_incidents(org_id: int, app_id: int | None = None) -> list[dict]:
    """Invasões ainda abertas na organização, para o topo das filas: a mais grave primeiro."""
    db = get_db()
    sql = ("SELECT alerts.*, apps.name AS app_name FROM alerts JOIN apps ON apps.id = alerts.app_id "
           "WHERE apps.org_id = ? AND alerts.severity = 'critico' AND alerts.status IN ('novo', 'em_analise')")
    params: list = [org_id]
    if app_id:
        sql += " AND alerts.app_id = ?"
        params.append(app_id)
    rows = db.execute(sql + " ORDER BY alerts.created_at, alerts.id", params).fetchall()
    # Login aceito e conta criada pelo mesmo IP são uma invasão só: um item por (aplicação, IP),
    # ancorado no primeiro alerta (onde o roteiro é seguido).
    groups: dict = {}
    for r in rows:
        key = (r["app_id"], r["ip"]) if r["ip"] not in ("-", "*") else ("alerta", r["id"])
        groups.setdefault(key, r)
    result = []
    for r in groups.values():
        types = {r["type"]} | {x[0] for x in db.execute(
            "SELECT type FROM alerts WHERE app_id = ? AND ip = ? AND status != 'falso_positivo'", (r["app_id"], r["ip"]))}
        _, book = playbooks.for_alert(r["type"])
        done, total = progress(r["id"], book)
        result.append({"alert": r, "level": level_of(types), "title": LEVELS[level_of(types)][0],
                       "done": done, "total": total})
    order = {"confirmada": 0, "adulteracao": 1, "provavel": 2, "tentativa": 3}
    return sorted(result, key=lambda i: order[i["level"]])


# --- Páginas --------------------------------------------------------------------------------------


def _context(alert):
    related = related_alerts(alert)
    attacker = attacker_profile(alert)
    name, book = playbooks.for_alert(alert["type"])
    db = get_db()
    done = {r["step"]: r for r in db.execute(
        "SELECT incident_steps.*, users.email FROM incident_steps LEFT JOIN users ON users.id = incident_steps.user_id "
        "WHERE alert_id = ?", (alert["id"],))}
    reviewer = db.execute("SELECT email FROM users WHERE id = ?", (alert["reviewed_by"],)).fetchone() \
        if alert["reviewed_by"] else None
    count, total = progress(alert["id"], book)
    exported = db.execute("SELECT detail, at FROM audit_events WHERE action = 'evidencias_exportadas' "
                          "AND detail LIKE ? ORDER BY id DESC LIMIT 1", (f"#{alert['id']} %",)).fetchone()
    return {
        "alert": alert, "related": related, "attacker": attacker, "assessment": assess(alert, related, attacker),
        "phases": attack_phases(alert, attacker, related), "chart": activity_chart(attacker),
        "playbook": book, "playbook_name": name, "phases_def": playbooks.PHASES, "done": done,
        "progress": (count, total), "block": block_commands(alert["ip"]), "fix": REMEDIATION.get(alert["type"]),
        "status_labels": STATUS_LABELS, "data_exposed_labels": DATA_EXPOSED, "severities": SEVERITY_LABELS,
        "reviewer": reviewer["email"] if reviewer else None, "exported": exported,
        "can_triage": can("triage", alert["my_role"]),
    }


@bp.route("/incidentes/<int:alert_id>")
@login_required
def show(alert_id: int):
    return render_template("incident/show.html", **_context(_get_alert(alert_id)))


@bp.route("/incidentes/<int:alert_id>/passos", methods=["POST"])
@login_required
def mark_step(alert_id: int):
    alert = _get_alert(alert_id, "triage")
    _, book = playbooks.for_alert(alert["type"])
    keys = {s["key"]: s for s in playbooks.steps(book)}
    key = request.form.get("step", "")
    if key not in keys:
        abort(400)
    db = get_db()
    label = f"#{alert['id']} {alert['title']} ({alert_ip(alert)}): {keys[key]['text'][:80]}"
    if request.form.get("done") == "1":
        note = request.form.get("note", "").strip()[:500]
        db.execute("INSERT OR REPLACE INTO incident_steps (alert_id, step, user_id, note) VALUES (?, ?, ?, ?)",
                   (alert_id, key, g.user["id"], note))
        audit("incidente_passo", label)
        if alert["status"] == "novo":       # quem começa a responder assume o alerta
            db.execute("UPDATE alerts SET status = 'em_analise', assignee_id = COALESCE(assignee_id, ?) WHERE id = ?",
                       (g.user["id"], alert_id))
            db.execute("INSERT INTO alert_events (alert_id, user_id, kind, from_status, to_status, note) "
                       "VALUES (?, ?, 'status', 'novo', 'em_analise', 'Resposta ao incidente começou.')",
                       (alert_id, g.user["id"]))
    else:
        db.execute("DELETE FROM incident_steps WHERE alert_id = ? AND step = ?", (alert_id, key))
        audit("incidente_passo_desfeito", label)
    db.commit()
    return redirect(url_for("incident.show", alert_id=alert_id) + f"#passo-{key}")


@bp.route("/incidentes/<int:alert_id>/revisao", methods=["POST"])
@login_required
def review(alert_id: int):
    alert = _get_alert(alert_id, "triage")
    root_cause = request.form.get("root_cause", "").strip()[:MAX_TEXT]
    lessons = request.form.get("lessons", "").strip()[:MAX_TEXT]
    exposed = request.form.get("data_exposed", "")
    if not root_cause or exposed not in DATA_EXPOSED:
        flash("Preencha a causa raiz e diga se houve dados pessoais expostos.", "error")
        return redirect(url_for("incident.show", alert_id=alert_id) + "#revisao")
    db = get_db()
    db.execute("UPDATE alerts SET root_cause = ?, lessons = ?, data_exposed = ?, reviewed_by = ?, "
               "reviewed_at = CURRENT_TIMESTAMP WHERE id = ?", (root_cause, lessons, exposed, g.user["id"], alert_id))
    db.execute("INSERT INTO alert_events (alert_id, user_id, kind, note) VALUES (?, ?, 'nota', ?)",
               (alert_id, g.user["id"], f"Revisão do incidente: {root_cause[:300]}"))
    audit("incidente_revisado", f"#{alert['id']} {alert['title']} ({alert_ip(alert)})")
    db.commit()
    flash("Revisão salva. Agora o alerta pode ser marcado como resolvido.")
    return redirect(url_for("incident.show", alert_id=alert_id) + "#revisao")


@bp.route("/incidentes/<int:alert_id>/relatorio")
@login_required
def report(alert_id: int):
    alert = _get_alert(alert_id, "export")
    ctx = _context(alert)
    db = get_db()
    ctx["history"] = db.execute(
        "SELECT alert_events.*, users.email FROM alert_events LEFT JOIN users ON users.id = alert_events.user_id "
        "WHERE alert_id = ? ORDER BY alert_events.id", (alert_id,)).fetchall()
    ctx["generated"] = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")
    audit("incidente_relatorio", f"#{alert['id']} {alert['title']} ({alert_ip(alert)})")
    db.commit()
    return render_template("incident/report.html", **ctx)


# --- Guia: prontidão e boas práticas ----------------------------------------------------------------


def readiness(org_id: int) -> list[dict]:
    """O que já está pronto para o dia do ataque, conferido nos dados da organização."""
    from . import notify

    db = get_db()
    cfg = notify.settings(org_id)
    recipients = notify.recipients(org_id) if notify._email_ready(cfg) else []
    telegram = bool(cfg["telegram_token"] and cfg["telegram_chat"])
    apps = db.execute("SELECT * FROM apps WHERE org_id = ?", (org_id,)).fetchall()
    log = db.execute("SELECT * FROM notify_log WHERE org_id = ? ORDER BY id DESC LIMIT 50", (org_id,)).fetchall()
    tested = any(r["ok"] and "Teste de aviso" in r["summary"] for r in log)
    silent = [a["name"] for a in apps if a["agent_heartbeat"] and a["silence_since"] is not None]
    no_agent = [a["name"] for a in apps if not a["agent_heartbeat"]]
    broken = [a["name"] for a in apps if a["chain_ok"] == 0]
    stale = db.execute(
        "SELECT COUNT(*) FROM alerts JOIN apps ON apps.id = alerts.app_id WHERE apps.org_id = ? "
        "AND alerts.severity = 'critico' AND alerts.status = 'novo' AND alerts.created_at < datetime('now', '-1 day')",
        (org_id,)).fetchone()[0]
    unreviewed = db.execute(
        "SELECT COUNT(*) FROM alerts JOIN apps ON apps.id = alerts.app_id WHERE apps.org_id = ? "
        "AND alerts.severity = 'critico' AND alerts.status = 'resolvido' AND alerts.root_cause = ''",
        (org_id,)).fetchone()[0]
    servers = [a for a in apps if a["kind"] == "ssh"]
    unwatched = [a["name"] for a in servers if not a["fim_at"]]
    canaries = db.execute("SELECT COUNT(*) FROM canaries WHERE org_id = ?", (org_id,)).fetchone()[0]
    from .monitor import agent_outdated

    outdated = [a["name"] for a in apps if agent_outdated(a)]
    checks = [
        ("Os avisos chegam a alguém", bool(recipients or telegram),
         f"{len(recipients)} pessoa(s) por e-mail" + (" e Telegram" if telegram else "")
         if recipients or telegram else "nenhum canal: ninguém fica sabendo de uma invasão", "notify.index"),
        ("Mais de uma pessoa recebe os avisos", len(recipients) >= 2 or telegram,
         "férias e celular sem bateria acontecem" if not (len(recipients) >= 2 or telegram) else "ok", "notify.index"),
        ("Um teste de aviso já foi feito", tested, "ok" if tested else "use Enviar teste na página Avisos",
         "notify.index"),
        ("Todas as aplicações têm agente dando sinal", bool(apps) and not no_agent and not silent,
         "sem aplicações ainda" if not apps else
         ("sem sinal: " + ", ".join(silent) if silent else "sem agente (só upload): " + ", ".join(no_agent))
         if (silent or no_agent) else f"{len(apps)} aplicação(ões)", "monitor.index"),
        ("Selo de integridade intacto", not broken, "quebrado em: " + ", ".join(broken) if broken else "ok",
         "monitor.index"),
        ("Nenhuma invasão esperando há mais de 1 dia", not stale,
         f"{stale} alerta(s) crítico(s) ainda sem ninguém" if stale else "ok", "alerts.index"),
        ("Toda invasão resolvida tem revisão", not unreviewed,
         f"{unreviewed} sem causa raiz registrada" if unreviewed else "ok", "alerts.index"),
        ("Arquivos críticos vigiados nos servidores", bool(servers) and not unwatched,
         "sem servidores SSH" if not servers else
         ("sem --vigiar: " + ", ".join(unwatched) if unwatched else f"{len(servers)} servidor(es)"), "monitor.index"),
        ("Agentes na versão mais nova", not outdated,
         "desatualizados: " + ", ".join(outdated) if outdated else "ok", "monitor.index"),
        ("Pelo menos uma isca no lugar", canaries > 0,
         f"{canaries} isca(s)" if canaries else "a isca é o alerta mais certeiro de invasão", "watch.canaries_page"),
    ]
    return [{"title": t, "ok": ok, "detail": d, "endpoint": e} for t, ok, d, e in checks]


@bp.route("/guia")
@login_required
def guide():
    require("view")
    checks = readiness(g.org["id"])
    return render_template("incident/guide.html", checks=checks, score=sum(c["ok"] for c in checks),
                           incidents=open_incidents(g.org["id"]), levels=LEVELS)


def ago_text(created_at: str) -> str:
    then = datetime.strptime(created_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    hours = (datetime.now(timezone.utc) - then).total_seconds() / 3600
    return f"{hours:.0f} h" if hours >= 1 else f"{max(hours * 60, 1):.0f} min"


@bp.app_template_filter("since")
def since(created_at: str) -> str:
    return ago_text(created_at)

