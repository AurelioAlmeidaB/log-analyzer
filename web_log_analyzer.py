"""
web_log_analyzer.py - analisador de access.log do nginx/Apache (formato "combined").

Detecta por requisição:
  - SQL injection, XSS, path traversal e execução de comandos (inclui Log4Shell e Shellshock)
  - procura por arquivos sensíveis (.env, .git, backups) e se algum respondeu 200
  - brute force no formulário de login e login aceito depois dele
  - varredura (muitos 404) e a ferramenta usada, pelo user-agent
  - WordPress: descoberta de usuários, brute force pelo XML-RPC, procura de plugins
    vulneráveis e script PHP executado na pasta de uploads (webshell)

Python puro. Use apenas em logs seus ou de laboratório.
"""

from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from typing import Iterable
from urllib.parse import unquote_plus

# 203.0.113.9 - - [27/Nov/2026:03:10:01 -0300] "GET /p.php?id=1 HTTP/1.1" 200 512 "-" "sqlmap/1.8"
ACCESS_RE = re.compile(
    r'^(?P<ip>[0-9A-Fa-f:.]+) \S+ (?P<authuser>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)

# Assinaturas de ataque, da mais grave para a menos grave. Testadas no texto já
# normalizado (ver normalize): sem codificação de URL, entidades HTML, \uXXXX nem
# comentários SQL no meio das palavras. A de RCE, SQLi e XSS também no user-agent.
# O texto vem do atacante: nenhuma regex pode ter repetição ambígua (ReDoS).
# Ex.: "/\*.*?\*/" dentro de (...)+ levava mais de 10 s em "union/**/ /**/ ..." de 8 KB.
_CMD = r"(?:cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|nslookup|python3?|perl|php)"
ATTACK_PATTERNS = [
    ("rce", re.compile(
        r"\$\{jndi:|\$\{\$\{|\$\{(?:lower|upper|env|sys|::-)|\(\)\s*\{\s*:;\s*\};"     # Log4Shell (até ofuscado), Shellshock
        r"|(?:[;|`\n]|&&|\|\|)\s*" + _CMD + r"\b(?!\s*=)"                                # ;cat, |id, &&whoami
        r"|\$\(\s*" + _CMD + r"\b|/bin/(?:ba|z|da)?sh\b|cmd(?:\.exe)?\s*/c\b|powershell"
        r"|\b(?:system|exec|passthru|shell_exec|popen|proc_open|eval|assert)\s*\(|base64_decode\s*\("
        r"|<\?php|\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}",            # PHP e SSTI {{7*7}}
        re.I)),
    ("sqli", re.compile(
        r"union\s+(?:all\s+|distinct\s+)?select|'\s*(?:or|and|\|\|)\s+'?\w+'?\s*(?:=|like)\s*'?\w"
        r"|\b(?:or|and)\s+\d+\s*=\s*\d+|\b(?:or|and)\s+'[^']{0,20}'\s*=\s*'"
        r"|sleep\s*\(\s*\d+|pg_sleep\s*\(|benchmark\s*\(|waitfor\s+delay|information_schema"
        r"|sys\.(?:tables|objects|columns)|@@version|\b(?:extractvalue|updatexml|load_file)\s*\("
        r"|into\s+(?:out|dump)file|;\s*(?:drop|delete|insert|shutdown)\s|'\s*(?:--|#|;)|=\d+'(?:&|$)"
        r"|\border\s+by\s+\d+\s*(?:--|#)|\bchar\s*\(\s*\d+\s*(?:,\s*\d+\s*){2,}\)",
        re.I)),
    ("traversal", re.compile(
        r"\.\.[/\;]|/etc/(?:passwd|shadow|hosts|group)\b|win\.ini|boot\.ini|/proc/self/"
        r"|c:[\\/]windows|\bfile://|php://(?:filter|input)|expect://",
        re.I)),
    ("xss", re.compile(
        r"<\s*(?:script|iframe|svg|math|object|embed|details|base)\b|<\s*(?:img|body|video|audio|input)\b[^>]{0,200}\bon\w+\s*="
        r"|javascript\s*:|vbscript\s*:|\bon(?:error|load|mouseover|focus|toggle|begin|animationstart)\s*="
        r"|srcdoc\s*=|\b(?:alert|prompt|confirm)\s*\(|document\.(?:cookie|domain|location)|String\.fromCharCode",
        re.I)),
]
# Traversal com UTF-8 malformado ou byte nulo: só aparece antes de decodificar.
RAW_TRAVERSAL_RE = re.compile(r"\.\.%(?:c0%af|e0%80%af|c1%9c|c0%9v|25c0%25af)|%00", re.I)
# Arquivos que nunca deveriam estar públicos (testado só no caminho, sem a query).
SENSITIVE_RE = re.compile(
    r"/\.env(?:\.\w+)?$|/\.git(?:/|$)|/\.svn/|/\.hg/|/\.aws/|/\.ssh/|/\.docker/|/\.kube/|/\.npmrc$|/\.DS_Store$"
    r"|id_rsa|/\.ht(?:access|passwd)$|wp-config\.php|/web\.config$|/config\.(?:json|ya?ml|php)$"
    r"|\.(?:bak|old|orig|swp|sql|tar\.gz|tgz|zip|7z|rar|dump|sqlite3?)$|/phpinfo\.php$|/server-status$"
    r"|/actuator/(?:env|heapdump)|/debug/pprof",
    re.I,
)
ATTACK_LABELS = {
    "rce": "Execução de comando",
    "sqli": "SQL injection",
    "traversal": "Path traversal",
    "xss": "XSS",
    "sensitive": "Arquivo sensível",
}

# Formulários de login comuns. POST com redirecionamento (3xx) = entrou; 200/4xx = errou.
# Em APIs (/api/...) é o contrário: 2xx = entrou, 4xx = errou.
LOGIN_PATH_RE = re.compile(
    r"^/(?:wp-login\.php|xmlrpc\.php|login|signin|sign-in|entrar|user/login|admin/login|accounts/login"
    r"|api/(?:v\d+/)?(?:auth|login|token))(?:/|$)",
    re.I,
)

SCAN_404_THRESHOLD = 20  # 404s do mesmo IP para chamar de varredura

# WordPress (e outros sites em PHP). Testadas no caminho já decodificado.
WP_USER_ENUM_RE = re.compile(r"^/(?:\?|index\.php\?)(?:[^#]*&)?author=\d+(?:&|$)"
                             r"|^/wp-json/wp/v2/users\b|[?&]rest_route=/wp/v2/users\b", re.I)
WP_PLUGIN_PROBE_RE = re.compile(r"^/wp-content/(?:plugins|themes)/[^/?]+/"
                                r"(?:readme\.(?:txt|md)|changelog\.(?:txt|md)|style\.css)$", re.I)
# PHP executado dentro da pasta de uploads: lá só deveria haver imagens. Responder 2xx = webshell rodando.
WEBSHELL_RE = re.compile(r"^/(?:wp-content/)?uploads/[^?]*\.(?:php\d?|phtml|phar)$", re.I)
XMLRPC_RE = re.compile(r"^/xmlrpc\.php$", re.I)
WP_PLUGIN_SCAN_THRESHOLD = 5   # plugins/temas diferentes sondados pelo mesmo IP

# user-agent -> (ferramenta, explicação, é ferramenta de ataque/varredura?)
UA_TOOLS = [
    (re.compile(r"sqlmap", re.I), "sqlmap", "ferramenta automática de SQL injection", True),
    (re.compile(r"nikto", re.I), "Nikto", "scanner de vulnerabilidades web", True),
    (re.compile(r"nuclei", re.I), "Nuclei", "scanner de vulnerabilidades por templates", True),
    (re.compile(r"wpscan", re.I), "WPScan", "scanner de WordPress", True),
    (re.compile(r"gobuster", re.I), "Gobuster", "descobre pastas testando uma lista de nomes", True),
    (re.compile(r"dirbuster", re.I), "DirBuster", "descobre pastas testando uma lista de nomes", True),
    (re.compile(r"\bffuf\b|Fuzz Faster U Fool", re.I), "ffuf", "fuzzer de URLs", True),
    (re.compile(r"wfuzz", re.I), "Wfuzz", "fuzzer de URLs", True),
    (re.compile(r"Nmap Scripting Engine", re.I), "Nmap (NSE)", "scripts HTTP do Nmap", True),
    (re.compile(r"masscan", re.I), "Masscan", "scanner de portas em massa", True),
    (re.compile(r"zgrab", re.I), "ZGrab", "scanner de internet", True),
    (re.compile(r"\bhydra\b", re.I), "Hydra", "brute force de formulários de login", True),
    (re.compile(r"python-requests|python-urllib|aiohttp|httpx", re.I), "Script Python",
     "biblioteca HTTP do Python", False),
    (re.compile(r"Go-http-client", re.I), "Programa em Go", "cliente HTTP padrão do Go, comum em bots", False),
    (re.compile(r"^(?:curl|Wget)/", re.I), "curl / Wget", "ferramenta de linha de comando", False),
    (re.compile(r"Mozilla/5\.0", re.I), "Navegador", "user-agent de navegador (pode ser falsificado)", False),
]

_HEX_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9A-Fa-f]{4})|%u([0-9A-Fa-f]{4})")
_SQL_COMMENT_RE = re.compile(r"/\*[^*]*\*+(?:[^/*][^*]*\*+)*/")   # /* ... */ sem ambiguidade
_MYSQL_EXEC_COMMENT_RE = re.compile(r"/\*!\d{0,6}")                # /*!50000UNION*/ executa o conteúdo


def _decode(text: str) -> str:
    """Desfaz \\x22 do nginx e até três camadas de codificação de URL (%252527)."""
    text = _HEX_ESCAPE_RE.sub(lambda m: chr(int(m[1], 16)), text)
    for _ in range(3):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text


def normalize(text: str) -> str:
    """O texto como o servidor vai interpretá-lo, sem os disfarces mais comuns:
    codificação de URL, \\uXXXX, entidades HTML (&#x3C;), bytes nulos e comentários
    SQL no lugar de espaços (UNION/**/SELECT, /*!50000UNION*/ SELECT)."""
    text = _decode(text)
    text = _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m[1] or m[2], 16)), text)
    text = html.unescape(text).replace("\x00", "")
    text = _MYSQL_EXEC_COMMENT_RE.sub(" ", text)
    return _SQL_COMMENT_RE.sub(" ", text).replace("*/", " ")


def parse_request_line(line: str) -> dict | None:
    """Transforma uma linha do access.log em requisição, ou None se não for desse formato."""
    m = ACCESS_RE.match(line)
    if not m:
        return None
    parts = m["request"].split(" ")
    method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("-", m["request"])
    return {
        "time": m["time"],
        "ip": m["ip"],
        "method": method,
        "path": path,
        "status": int(m["status"]),
        "size": 0 if m["size"] == "-" else int(m["size"]),
        "ua": _decode(m["ua"] or ""),
    }


MAX_INSPECT = 8_192   # caracteres analisados por requisição: limita o custo de linhas enormes


def classify_request(req: dict) -> str | None:
    """Tipo de ataque da requisição ("sqli", "xss", ...) ou None."""
    raw = req["path"][:MAX_INSPECT]
    text = normalize(raw)
    ua = normalize(req["ua"][:MAX_INSPECT])
    for kind, pattern in ATTACK_PATTERNS:
        if pattern.search(text) or (kind != "traversal" and pattern.search(ua)):
            return kind
        if kind == "traversal" and RAW_TRAVERSAL_RE.search(raw):
            return kind
    if SENSITIVE_RE.search(_decode(raw).split("?", 1)[0]):
        return "sensitive"
    return None


def login_result(req: dict) -> str | None:
    """"fail", "success" ou None (não é tentativa de login)."""
    path = req["path"].split("?", 1)[0]
    if req["method"] != "POST" or not LOGIN_PATH_RE.match(path):
        return None
    status = req["status"]
    if path.lower().startswith("/api/"):
        return "success" if 200 <= status < 300 else "fail"
    return "success" if 300 <= status < 400 else "fail"


def wordpress_signal(req: dict) -> str | None:
    """"webshell", "user_enum", "plugin_probe", "xmlrpc" ou None."""
    decoded = _decode(req["path"][:MAX_INSPECT])
    path = decoded.split("?", 1)[0]
    if WEBSHELL_RE.match(path) and 200 <= req["status"] < 300:
        return "webshell"
    if WP_USER_ENUM_RE.search(decoded):
        return "user_enum"
    if WP_PLUGIN_PROBE_RE.match(path):
        return "plugin_probe"
    if XMLRPC_RE.match(path) and req["method"] == "POST":
        return "xmlrpc"
    return None


def detect_tool(ua: str) -> tuple[str, str, bool] | None:
    for pattern, tool, why, offensive in UA_TOOLS:
        if pattern.search(ua):
            return tool, why, offensive
    return None


def web_events_from_lines(lines: Iterable[str]) -> list[dict]:
    """Requisições na ordem do log, com o tipo de ataque e o resultado de login já marcados."""
    events = []
    for n, line in enumerate(lines, 1):
        req = parse_request_line(line)
        if req is None:
            continue
        req["n"] = n
        req["attack"] = classify_request(req)
        req["login"] = login_result(req)
        req["wp"] = wordpress_signal(req)
        events.append(req)
    return events


def is_exposed(req: dict) -> bool:
    """Arquivo sensível que respondeu 2xx com conteúdo: vazou."""
    return req["attack"] == "sensitive" and 200 <= req["status"] < 300 and req["size"] > 0


def detect_login_compromise(events: list[dict], threshold: int) -> list[dict]:
    """Login aceito depois de >= limite falhas seguidas do mesmo IP (mesma regra do SSH)."""
    since_success = Counter()
    alerts = []
    for e in events:
        if e["login"] == "fail":
            since_success[e["ip"]] += 1
        elif e["login"] == "success":
            if since_success[e["ip"]] >= threshold:
                alerts.append({"ip": e["ip"], "path": e["path"], "failures": since_success[e["ip"]],
                               "time": e["time"], "n": e["n"]})
            since_success[e["ip"]] = 0
    return alerts


def build_web_report(lines: list[str], threshold: int = 5, top: int = 5) -> str:
    events = web_events_from_lines(lines)
    attacks = [e for e in events if e["attack"] or e["login"] == "fail"]
    out = [
        "=== RELATÓRIO DE ANÁLISE DE LOG (WEB) ===",
        f"Requisições: {len(events)}  |  Ataques: {len(attacks)}  |  IPs: {len({e['ip'] for e in events})}",
        "",
    ]

    critical = [f'   {e["ip"]:<15} {e["method"]} {e["path"]} respondeu {e["status"]} (arquivo sensível exposto)'
                for e in events if is_exposed(e)]
    critical += [f'   {a["ip"]:<15} login aceito em {a["path"]} depois de {a["failures"]} falhas ({a["time"]})'
                 for a in detect_login_compromise(events, threshold)]
    if critical:
        out.append("🚨 ALERTA: ataque com sucesso")
        out += critical
    else:
        out.append("✅ Nenhum ataque com sucesso confirmado")
    out.append("")

    by_type = defaultdict(set)
    count_type = Counter()
    for e in events:
        kind = e["attack"] or ("login" if e["login"] == "fail" else None)
        if kind:
            count_type[kind] += 1
            by_type[kind].add(e["ip"])
    out.append("⚠️  Ataques por tipo")
    labels = {**ATTACK_LABELS, "login": "Senha errada no login"}
    for kind, n in count_type.most_common():
        out.append(f"   {labels[kind]:<22} {n:>4}   ({', '.join(sorted(by_type[kind]))})")
    if not count_type:
        out.append("   nenhum")
    out.append("")

    not_found = Counter(e["ip"] for e in events if e["status"] == 404)
    scanners = [(ip, n) for ip, n in not_found.most_common() if n >= SCAN_404_THRESHOLD]
    if scanners:
        out.append(f"🔎 Varredura (>= {SCAN_404_THRESHOLD} respostas 404)")
        out += [f"   {ip:<15} {n:>4} x 404" for ip, n in scanners]
        out.append("")

    tools = {}
    for e in events:
        found = detect_tool(e["ua"])
        if found and found[2]:
            tools.setdefault(e["ip"], found[0])
    if tools:
        out.append("🛠️  Ferramentas de ataque (pelo user-agent)")
        out += [f"   {ip:<15} {tool}" for ip, tool in tools.items()]
        out.append("")

    paths = Counter(e["path"].split("?", 1)[0] for e in attacks)
    out.append("🎯 Caminhos mais atacados")
    for path, n in paths.most_common(top):
        out.append(f"   {path[:40]:<40} {n:>4}")
    if not paths:
        out.append("   nenhum")
    return "\n".join(out)
