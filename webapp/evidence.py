"""
Investigação de incidentes: pacote de evidências, linha do tempo de um IP, conferência do selo
e comandos prontos para bloquear o atacante.

O pacote de evidências é um .zip com o alerta, o histórico da triagem, as linhas do atacante com
o selo de cada uma e o resultado da conferência da cadeia, mais o SHA256SUMS dos arquivos. O hash
do pacote fica no registro de atividade: depois dá para provar qual pacote saiu daqui e quando.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import re
import zipfile
from datetime import datetime, timezone

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, url_for

from remediation import REMEDIATION

from . import integrity
from .alerts import STATUS_LABELS, _get_alert, alert_ip
from .db import get_db
from .monitor import _get_app
from .security import audit, login_required, require

bp = Blueprint("evidence", __name__)

MAX_LINES = 20_000          # linhas do atacante no pacote
TIMELINE_LINES = 500        # linhas na linha do tempo de um IP
INTEGRITY_CONTEXT = 2_000   # alerta do agente: as últimas linhas antes dele


def valid_ip(text: str) -> str | None:
    """O IP normalizado, ou None. O IP vem do log (o atacante escreve ali): só entra em comando validado."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def ip_pattern(ip: str) -> re.Pattern:
    """O IP como palavra inteira: 1.2.3.4 não pode casar com 11.2.3.45 nem com 1.2.3.40."""
    if ":" in ip:
        return re.compile(r"(?<![0-9A-Fa-f:])" + re.escape(ip) + r"(?![0-9A-Fa-f:])")
    return re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?!\d|\.\d)")


def _numbered(rows: list) -> list[dict]:
    """Acrescenta o número da linha no painel (a N-ésima linha guardada da aplicação)."""
    db = get_db()
    positions = {}
    out = []
    for row in rows:
        if row["app_id"] not in positions:
            ids = [r[0] for r in db.execute("SELECT id FROM log_lines WHERE app_id = ? ORDER BY id", (row["app_id"],))]
            positions[row["app_id"]] = {line_id: n for n, line_id in enumerate(ids, 1)}
        out.append(dict(row, n=positions[row["app_id"]].get(row["id"])))
    return out


def lines_with_ips(app_ids: list[int], ips: list[str], limit: int) -> list[dict]:
    """Linhas guardadas que citam algum dos IPs, na ordem em que chegaram (as mais recentes, até `limit`)."""
    if not ips or not app_ids:
        return []
    patterns = [ip_pattern(ip) for ip in ips]
    likes = " OR ".join("line LIKE ?" for _ in ips)
    rows = get_db().execute(
        f"SELECT id, app_id, line, source, received_at, chain FROM log_lines "
        f"WHERE app_id IN ({','.join('?' * len(app_ids))}) AND ({likes}) ORDER BY id DESC",
        [*app_ids, *(f"%{ip}%" for ip in ips)])
    found = []
    for row in rows:
        if any(p.search(row["line"]) for p in patterns):
            found.append(row)
            if len(found) >= limit:
                break
    return _numbered(list(reversed(found)))


def block_commands(ip: str) -> list[str]:
    ip = valid_ip(ip)
    if ip is None:
        return []
    v6 = ":" in ip
    return [
        f"sudo ufw insert 1 deny from {ip}                       # firewall do Ubuntu",
        f"sudo {'ip6tables' if v6 else 'iptables'} -I INPUT -s {ip} -j DROP     # sem ufw",
        f"sudo fail2ban-client set sshd banip {ip}               # se usa fail2ban",
        f"deny {ip};   # nginx: dentro do server {{ }}, depois: sudo nginx -s reload",
    ]


# --- Pacote de evidências ------------------------------------------------------------------------


def _alert_lines(alert) -> list:
    if alert["ip"] == "-":       # alerta do agente: o que chegou logo antes dele
        rows = get_db().execute(
            "SELECT id, app_id, line, source, received_at, chain FROM log_lines "
            "WHERE app_id = ? AND received_at <= ? ORDER BY id DESC LIMIT ?",
            (alert["app_id"], alert["updated_at"], INTEGRITY_CONTEXT)).fetchall()
        return _numbered(list(reversed(rows)))
    ips = json.loads(alert["ip_list"])[:50] if alert["ip"] == "*" else [alert["ip"]]
    return lines_with_ips([alert["app_id"]], [ip for ip in ips if valid_ip(ip)], MAX_LINES)


def build_package(alert) -> tuple[bytes, str]:
    """(zip, sha256 do zip)."""
    db = get_db()
    stamp = datetime.now(timezone.utc)
    now = stamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    history = db.execute(
        "SELECT alert_events.*, users.email FROM alert_events LEFT JOIN users ON users.id = alert_events.user_id "
        "WHERE alert_id = ? ORDER BY alert_events.id", (alert["id"],)).fetchall()
    lines = _alert_lines(alert)
    check = integrity.verify(alert["app_id"])
    fix = REMEDIATION.get(alert["type"], {})
    info = {
        "gerado_em": now,
        "gerado_por": g.user["email"],
        "organizacao": g.org["name"],
        "aplicacao": alert["app_name"],
        "alerta": {k: alert[k] for k in ("id", "type", "title", "severity", "ip", "ip_count", "status",
                                          "occurrences", "first_time", "last_time", "created_at", "updated_at")},
        "status": STATUS_LABELS[alert["status"]],
        "responsavel": alert["assignee_email"],
        "ips": json.loads(alert["ip_list"]),
        "como_corrigir": {"por_que": fix.get("why", ""), "passos": fix.get("steps", []),
                          "comandos": fix.get("commands", [])},
        "historico": [{"quando_utc": h["at"], "quem": h["email"] or "sistema", "o_que": h["kind"],
                       "de": h["from_status"], "para": h["to_status"], "nota": h["note"]} for h in history],
    }
    files = {
        "alerta.json": json.dumps(info, ensure_ascii=False, indent=2),
        "linhas.log": "".join(f"{r['line']}\n" for r in lines),
        "selos.csv": "linha_no_painel,recebida_em_utc,origem,selo\n" + "".join(
            f"{r['n']},{r['received_at']},{r['source']},{r['chain']}\n" for r in lines),
        "integridade.json": json.dumps({
            "conferido_em": now, "linhas_conferidas": check["checked"], "cadeia_intacta": check["ok"],
            "primeira_linha_com_problema": check["line"], "problema": check["problem"]},
            ensure_ascii=False, indent=2),
        "LEIA-ME.txt": README.format(id=alert["id"], title=alert["title"], ip=alert_ip(alert), app=alert["app_name"],
                                     org=g.org["name"], now=now, lines=len(lines),
                                     chain="intacta" if check["ok"] else f"QUEBRADA na linha {check['line']}"),
    }
    sums = "".join(f"{hashlib.sha256(body.encode()).hexdigest()}  {name}\n" for name, body in files.items())
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in {**files, "SHA256SUMS": sums}.items():
            z.writestr(zipfile.ZipInfo(f"evidencias-alerta-{alert['id']}/{name}", date_time=stamp.timetuple()[:6]),
                       body, compress_type=zipfile.ZIP_DEFLATED)
    data = buffer.getvalue()
    return data, hashlib.sha256(data).hexdigest()


README = """Pacote de evidências do Log Analyzer
=====================================

Alerta #{id}: {title}
Origem: {ip}
Aplicação: {app} (organização {org})
Gerado em: {now}

Arquivos:
  alerta.json       o alerta, quem cuidou, o histórico completo da triagem e como corrigir
  linhas.log        {lines} linha(s) do log ligadas ao alerta, como chegaram ao Log Analyzer
  selos.csv         para cada linha: o número no painel, quando chegou e o selo de integridade
  integridade.json  a conferência da cadeia de selos da aplicação no momento da exportação
  SHA256SUMS        o hash de cada arquivo acima

Cadeia de selos da aplicação: {chain}.

Conferir que nada mudou desde a exportação (na pasta deste pacote):
  sha256sum -c SHA256SUMS

Cada selo é um HMAC-SHA256 encadeado com o da linha anterior, com uma chave que só o servidor
do Log Analyzer tem: alterar, apagar ou inserir linhas no banco quebra a cadeia. O hash do .zip
inteiro foi registrado na Atividade da organização no momento da exportação.
"""


@bp.route("/alertas/<int:alert_id>/evidencias")
@login_required
def package(alert_id: int):
    alert = _get_alert(alert_id, "export")
    data, digest = build_package(alert)
    audit("evidencias_exportadas", f"#{alert['id']} {alert['title']} ({alert_ip(alert)}) sha256 {digest}")
    get_db().commit()
    return Response(data, mimetype="application/zip", headers={
        "Content-Disposition": f'attachment; filename="evidencias-alerta-{alert_id}.zip"',
        "X-Evidence-SHA256": digest})


# --- Linha do tempo de um IP -----------------------------------------------------------------------


@bp.route("/ip/<path:ip>")
@login_required
def timeline(ip: str):
    require("view")
    ip = valid_ip(ip)
    if ip is None:
        abort(404)
    db = get_db()
    apps = {a["id"]: a["name"] for a in db.execute("SELECT id, name FROM apps WHERE org_id = ?", (g.org["id"],))}
    alerts = [a for a in db.execute(
        "SELECT alerts.*, apps.name AS app_name FROM alerts JOIN apps ON apps.id = alerts.app_id "
        "WHERE apps.org_id = ? AND (alerts.ip = ? OR (alerts.ip = '*' AND alerts.ip_list LIKE ?)) "
        "ORDER BY alerts.created_at, alerts.id", (g.org["id"], ip, f'%"{ip}"%'))]
    lines = lines_with_ips(list(apps), [ip], TIMELINE_LINES)
    return render_template("evidence/timeline.html", ip=ip, alerts=alerts, lines=lines, apps=apps,
                           commands=block_commands(ip), status_labels=STATUS_LABELS, limit=TIMELINE_LINES)


# --- Conferir o selo ---------------------------------------------------------------------------------


@bp.route("/apps/<int:app_id>/integridade", methods=["POST"])
@login_required
def check_app(app_id: int):
    app = _get_app(app_id)
    result = integrity.verify(app["id"])
    integrity.record(app, result, f"Conferência pedida por {g.user['email']}")
    db = get_db()
    audit("integridade_conferida", f"{app['name']}: " + ("intacta" if result["ok"] else f"quebrada na linha "
                                                          f"{result['line']}"))
    db.commit()
    if result["ok"]:
        flash(f"Selo conferido: as {result['checked']} linhas guardadas estão como chegaram.")
    else:
        flash(f"A cadeia de selos quebrou na linha {result['line']}: {result['problem']}.", "error")
    return redirect(url_for("monitor.detail", app_id=app_id))
