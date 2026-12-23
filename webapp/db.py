"""
Banco SQLite: usuários, organizações (equipes), papéis, aplicações e linhas de log.

O esquema evolui por migrações numeradas (PRAGMA user_version), então um banco
criado numa versão antiga é atualizado sozinho, sem perder dados.
"""

from __future__ import annotations

import os
import sqlite3

from flask import Flask, current_app, g

# Versão 1: o esquema original, de quando cada aplicação pertencia a uma pessoa.
SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY,
    email          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash  TEXT NOT NULL,
    totp_secret    TEXT,                       -- NULL até a pessoa configurar o 2FA
    totp_pending   TEXT,                       -- segredo mostrado no QR, antes de ser confirmado
    totp_last_step INTEGER NOT NULL DEFAULT 0, -- impede reusar o mesmo código de 6 dígitos
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id        INTEGER PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   TEXT
);

-- Tentativas erradas de login e de 2FA, para bloquear brute force no próprio sistema.
CREATE TABLE IF NOT EXISTS auth_failures (
    id  INTEGER PRIMARY KEY,
    key TEXT NOT NULL,
    at  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_failures_key ON auth_failures(key, at);

CREATE TABLE IF NOT EXISTS apps (
    id               INTEGER PRIMARY KEY,
    user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,  -- quem criou
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('ssh', 'web')),
    threshold        INTEGER NOT NULL DEFAULT 5,
    api_key_hash     TEXT NOT NULL UNIQUE,     -- só o hash: a chave aparece uma vez para a pessoa
    api_key_hint     TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_received_at TEXT,
    version          INTEGER NOT NULL DEFAULT 0,   -- muda a cada envio de linhas
    summary_json     TEXT,                         -- resumo da última análise
    summary_version  INTEGER NOT NULL DEFAULT -1
);

CREATE TABLE IF NOT EXISTS log_lines (
    id          INTEGER PRIMARY KEY,
    app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    line        TEXT NOT NULL,
    source      TEXT NOT NULL,
    received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_log_lines_app ON log_lines(app_id, id);
"""

MIGRATIONS = {
    # Versão 2: aplicações passam a pertencer a organizações, com papéis por membro;
    # sessões ficam no servidor (podem ser revogadas); registro de atividade.
    2: """
    CREATE TABLE orgs (
        id         INTEGER PRIMARY KEY,
        name       TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE memberships (
        org_id     INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role       TEXT NOT NULL CHECK (role IN ('admin', 'analyst')),
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (org_id, user_id)
    );
    CREATE INDEX idx_memberships_user ON memberships(user_id);

    CREATE TABLE invitations (
        id          INTEGER PRIMARY KEY,
        org_id      INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
        email       TEXT NOT NULL COLLATE NOCASE,
        role        TEXT NOT NULL CHECK (role IN ('admin', 'analyst')),
        token_hash  TEXT NOT NULL UNIQUE,
        invited_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
        created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        expires_at  REAL NOT NULL,
        accepted_at TEXT
    );

    CREATE TABLE user_sessions (
        id         INTEGER PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        created_at REAL NOT NULL,
        last_seen  REAL NOT NULL,
        ip         TEXT,
        user_agent TEXT
    );
    CREATE INDEX idx_user_sessions_user ON user_sessions(user_id);

    CREATE TABLE audit_events (
        id      INTEGER PRIMARY KEY,
        org_id  INTEGER REFERENCES orgs(id) ON DELETE CASCADE,   -- NULL: evento só da conta
        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        action  TEXT NOT NULL,
        detail  TEXT NOT NULL DEFAULT '',
        ip      TEXT,
        at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX idx_audit_org ON audit_events(org_id, id);

    ALTER TABLE apps ADD COLUMN org_id INTEGER REFERENCES orgs(id) ON DELETE CASCADE;
    CREATE INDEX idx_apps_org ON apps(org_id);

    -- Códigos antigos usavam SHA-256 puro; os novos usam HMAC com a chave do servidor.
    ALTER TABLE recovery_codes ADD COLUMN scheme TEXT NOT NULL DEFAULT 'sha256';

    -- Cada pessoa que já existia ganha uma organização própria, como administradora,
    -- e as aplicações dela vão para essa organização.
    INSERT INTO orgs (id, name)
        SELECT id, 'Organização de ' || substr(email, 1, instr(email, '@') - 1) FROM users;
    INSERT INTO memberships (org_id, user_id, role) SELECT id, id, 'admin' FROM users;
    UPDATE apps SET org_id = user_id;
    """,
    # Versão 3: triagem de alertas. Um alerta é um tipo de ataque vindo de um IP
    # numa aplicação; o analista SOC assume, investiga e fecha com uma nota.
    3: """
    CREATE TABLE alerts (
        id             INTEGER PRIMARY KEY,
        app_id         INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
        type           TEXT NOT NULL,                -- chave de remediation.REMEDIATION
        ip             TEXT NOT NULL,
        severity       TEXT NOT NULL,
        title          TEXT NOT NULL,
        status         TEXT NOT NULL DEFAULT 'novo'
                       CHECK (status IN ('novo', 'em_analise', 'resolvido', 'falso_positivo')),
        assignee_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
        occurrences    INTEGER NOT NULL DEFAULT 0,
        first_time     TEXT,                         -- horários como estão no log
        last_time      TEXT,
        last_line_id   INTEGER,                      -- log_lines.id da última ocorrência
        evidence_ids   TEXT NOT NULL DEFAULT '[]',
        status_line_id INTEGER,                      -- última ocorrência vista quando o status mudou
        created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,   -- última ocorrência nova
        UNIQUE (app_id, type, ip)
    );
    CREATE INDEX idx_alerts_app_status ON alerts(app_id, status);

    CREATE TABLE alert_events (
        id          INTEGER PRIMARY KEY,
        alert_id    INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
        user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,   -- NULL: o próprio sistema
        kind        TEXT NOT NULL,          -- criado, status, nota, atribuido, liberado, reaberto
        from_status TEXT,
        to_status   TEXT,
        note        TEXT NOT NULL DEFAULT '',
        at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX idx_alert_events_alert ON alert_events(alert_id, id);

    ALTER TABLE apps ADD COLUMN alerts_version INTEGER NOT NULL DEFAULT -1;
    """,
    # Versão 4: alertas de gravidade baixa agrupados, cache da análise e recuperação de senha.
    4: """
    -- Varreduras viram um alerta só por aplicação (ip = '*'), com a lista de IPs.
    ALTER TABLE alerts ADD COLUMN ip_count INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE alerts ADD COLUMN ip_list TEXT NOT NULL DEFAULT '[]';
    DELETE FROM alerts WHERE severity = 'baixo' AND ip != '*' AND status = 'novo'
        AND id NOT IN (SELECT alert_id FROM alert_events WHERE user_id IS NOT NULL);
    UPDATE apps SET alerts_version = -1;

    -- Resultado da análise guardado por versão: abrir o painel não refaz o trabalho.
    CREATE TABLE analysis_cache (
        app_id     INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
        version    INTEGER NOT NULL,
        data       BLOB NOT NULL,              -- JSON comprimido com zlib
        created_at REAL NOT NULL
    );

    -- Recuperação de senha por e-mail: link de uso único, guardado só como hash.
    CREATE TABLE password_resets (
        id         INTEGER PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        expires_at REAL NOT NULL,
        used_at    TEXT
    );
    """,
    # Versão 5: avisos imediatos (e-mail e Telegram) e integridade do envio de logs.
    5: """
    -- Configuração dos avisos de cada organização. Sem linha aqui, valem os padrões.
    CREATE TABLE notify_settings (
        org_id          INTEGER PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
        min_severity    TEXT NOT NULL DEFAULT 'critico'
                        CHECK (min_severity IN ('critico', 'alto', 'medio', 'baixo')),
        email_enabled   INTEGER NOT NULL DEFAULT 1,
        telegram_token  TEXT,                      -- cifrado, como o segredo do 2FA
        telegram_chat   TEXT,
        telegram_name   TEXT NOT NULL DEFAULT '',  -- nome da conversa, só para mostrar
        silence_minutes INTEGER NOT NULL DEFAULT 30,   -- 0: não avisa quando o agente para
        last_attempt_at REAL NOT NULL DEFAULT 0
    );

    -- Cada aviso enviado (ou que falhou), para conferir a entrega.
    CREATE TABLE notify_log (
        id      INTEGER PRIMARY KEY,
        org_id  INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
        channel TEXT NOT NULL,          -- email, telegram
        ok      INTEGER NOT NULL,
        summary TEXT NOT NULL,
        error   TEXT NOT NULL DEFAULT '',
        at      REAL NOT NULL
    );
    CREATE INDEX idx_notify_log_org ON notify_log(org_id, id);

    -- Cada pessoa escolhe se recebe os avisos da organização por e-mail.
    ALTER TABLE memberships ADD COLUMN notify_email INTEGER NOT NULL DEFAULT 1;

    -- Aviso pendente do alerta: novo, reaberto ou voltou (o agente voltou a enviar).
    -- Alertas que já existiam ficam sem aviso: atualizar não dispara uma enxurrada.
    ALTER TABLE alerts ADD COLUMN notify_reason TEXT;
    CREATE INDEX idx_alerts_notify ON alerts(notify_reason) WHERE notify_reason IS NOT NULL;

    -- Sinal de vida do agente, mesmo sem linhas novas, para perceber quando ele para.
    ALTER TABLE apps ADD COLUMN agent_seen_at REAL;
    ALTER TABLE apps ADD COLUMN agent_heartbeat INTEGER;   -- o agente dá sinal a cada N segundos
    ALTER TABLE apps ADD COLUMN silence_since REAL;        -- agent_seen_at quando o silêncio virou alerta
    """,
    # Versão 6: selo de integridade das linhas (integrity.py).
    6: """
    ALTER TABLE log_lines ADD COLUMN chain TEXT;           -- HMAC encadeado com a linha anterior
    ALTER TABLE apps ADD COLUMN chain_base TEXT;           -- selo da última linha que já saiu (limite)
    ALTER TABLE apps ADD COLUMN chain_checked_at REAL;     -- última verificação automática
    ALTER TABLE apps ADD COLUMN chain_ok INTEGER;          -- resultado dela (NULL: nunca verificada)
    -- Começo, fim e tamanho da cadeia, assinados: apagar linhas do começo ou do fim também é percebido.
    ALTER TABLE apps ADD COLUMN chain_head TEXT;
    ALTER TABLE apps ADD COLUMN chain_count INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE apps ADD COLUMN chain_mac TEXT;
    -- As linhas de antes do selo são seladas uma vez só: uma linha sem selo depois disso é adulteração.
    CREATE TABLE integrity_state (backfilled INTEGER NOT NULL);
    INSERT INTO integrity_state VALUES (0);
    """,
    # Versão 7: retenção dos logs por organização (privacy.py). 0: sem prazo.
    7: """
    ALTER TABLE orgs ADD COLUMN retention_days INTEGER NOT NULL DEFAULT 0;
    """,
}

APP_KINDS = ("ssh", "web", "db")


def _rebuild_apps_with_kinds(db: sqlite3.Connection) -> None:
    """Versão 8: aplicações de banco de dados (kind = 'db').

    O SQLite não muda um CHECK com ALTER TABLE: a tabela é recriada com o mesmo
    esquema e os mesmos dados, como manda a documentação dele (12 passos), com as
    chaves estrangeiras desligadas para as linhas de log e alertas não irem junto.
    """
    sql = db.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'apps'").fetchone()[0]
    old_check = "CHECK (kind IN ('ssh', 'web'))"
    if old_check not in sql:
        return
    kinds = ", ".join(f"'{k}'" for k in APP_KINDS)
    new_sql = sql.replace(old_check, f"CHECK (kind IN ({kinds}))").replace("CREATE TABLE apps", "CREATE TABLE apps_v8", 1)
    indexes = [r[0] for r in db.execute("SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'apps' "
                                        "AND sql IS NOT NULL")]
    columns = ", ".join(r[1] for r in db.execute("PRAGMA table_info(apps)"))
    db.execute("PRAGMA foreign_keys = OFF")
    try:
        db.executescript(f"BEGIN;\n{new_sql};\nINSERT INTO apps_v8 ({columns}) SELECT {columns} FROM apps;\n"
                         "DROP TABLE apps;\nALTER TABLE apps_v8 RENAME TO apps;\n"
                         + "".join(f"{i};\n" for i in indexes) + "PRAGMA user_version = 8;\nCOMMIT;")
        problems = db.execute("PRAGMA foreign_key_check").fetchall()
        if problems:
            raise sqlite3.IntegrityError(f"migração 8 deixou referências quebradas: {problems[:3]}")
    finally:
        db.execute("PRAGMA foreign_keys = ON")


MIGRATIONS[8] = _rebuild_apps_with_kinds

# Versão 9: resposta a incidentes (incident.py): passos do roteiro feitos e a revisão pós-incidente.
MIGRATIONS[9] = """
CREATE TABLE incident_steps (
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    step     TEXT NOT NULL,                                  -- chave do passo em playbooks.py
    user_id  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    note     TEXT NOT NULL DEFAULT '',
    done_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (alert_id, step)
);
ALTER TABLE alerts ADD COLUMN root_cause TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN lessons TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN data_exposed TEXT NOT NULL DEFAULT '';   -- sim, nao, nao_sei
ALTER TABLE alerts ADD COLUMN reviewed_by INTEGER REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE alerts ADD COLUMN reviewed_at TEXT;
"""

# Versão 10: arquivos críticos vigiados pelo agente e iscas (watch.py).
MIGRATIONS[10] = """
CREATE TABLE file_events (
    id     INTEGER PRIMARY KEY,
    app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    path   TEXT NOT NULL,
    change TEXT NOT NULL,                 -- criado, alterado, apagado, lida, isca_sumiu
    detail TEXT NOT NULL DEFAULT '',      -- só nomes de conta e chaves públicas: nunca o conteúdo
    at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_file_events_app ON file_events(app_id, id);
ALTER TABLE apps ADD COLUMN fim_watched INTEGER NOT NULL DEFAULT 0;
ALTER TABLE apps ADD COLUMN fim_canaries INTEGER NOT NULL DEFAULT 0;
ALTER TABLE apps ADD COLUMN fim_at TEXT;

CREATE TABLE canaries (
    id                INTEGER PRIMARY KEY,
    org_id            INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL CHECK (kind IN ('credencial', 'url')),
    label             TEXT NOT NULL,
    token             TEXT NOT NULL UNIQUE,     -- o texto que dispara a isca
    secret            TEXT NOT NULL DEFAULT '',  -- senha falsa da credencial isca (não protege nada)
    created_by        INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    triggered         INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT
);
"""

# Versão 11: IPs de onde cada conta costuma entrar (logins.py), bloqueios pelo painel (blocking.py)
# e o resumo semanal (weekly.py).
MIGRATIONS[11] = """
CREATE TABLE known_logins (
    app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    account    TEXT NOT NULL,
    ip         TEXT NOT NULL,
    first_seen TEXT,                      -- data no log
    last_seen  TEXT,
    count      INTEGER NOT NULL DEFAULT 1,
    seen_at    REAL NOT NULL,             -- quando o Log Analyzer viu por último (para esquecer)
    PRIMARY KEY (app_id, account, ip)
);

CREATE TABLE blocks (
    id         INTEGER PRIMARY KEY,
    org_id     INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    ip         TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    alert_id   INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,   -- NULL: bloqueio automático
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at REAL,                                              -- NULL: até alguém desbloquear
    UNIQUE (org_id, ip)
);
ALTER TABLE orgs ADD COLUMN block_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orgs ADD COLUMN auto_block INTEGER NOT NULL DEFAULT 0;
ALTER TABLE apps ADD COLUMN block_applied INTEGER;               -- versão da lista que o agente aplicou
ALTER TABLE apps ADD COLUMN block_status TEXT NOT NULL DEFAULT '';
ALTER TABLE apps ADD COLUMN block_seen_at REAL;

ALTER TABLE notify_settings ADD COLUMN weekly INTEGER NOT NULL DEFAULT 1;
ALTER TABLE notify_settings ADD COLUMN weekly_sent_at REAL NOT NULL DEFAULT 0;
"""

# Versão 12: aparelhos de onde cada pessoa entra no Log Analyzer (devices.py), limite por chave do
# agente e a versão do agente de cada aplicação.
MIGRATIONS[12] = """
CREATE TABLE login_devices (
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    net        TEXT NOT NULL,             -- rede do IP (/24 ou /48), não o IP exato
    browser    TEXT NOT NULL,             -- "Firefox no Linux"
    first_seen REAL NOT NULL,
    last_seen  REAL NOT NULL,
    PRIMARY KEY (user_id, net, browser)
);
CREATE TABLE login_alerts (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,      -- link "não fui eu", só o hash
    ip         TEXT NOT NULL,
    browser    TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used_at    TEXT
);
ALTER TABLE apps ADD COLUMN max_lines_per_min INTEGER NOT NULL DEFAULT 60000;
ALTER TABLE apps ADD COLUMN flood_alert_at REAL;
ALTER TABLE apps ADD COLUMN agent_version TEXT;
"""


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA synchronous = NORMAL")   # seguro com WAL e bem mais rápido para o agente
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def migrate(db: sqlite3.Connection) -> int:
    db.executescript(SCHEMA_V1)
    version = db.execute("PRAGMA user_version").fetchone()[0]
    for number in sorted(MIGRATIONS):
        if number > version:
            if callable(MIGRATIONS[number]):        # migração que precisa de Python (ver a função)
                MIGRATIONS[number](db)
                db.execute(f"PRAGMA user_version = {number}")
            else:
                # Tudo numa transação: ou a migração inteira entra, ou nada muda.
                db.executescript(f"BEGIN;\n{MIGRATIONS[number]}\nPRAGMA user_version = {number};\nCOMMIT;")
            version = number
    return version


def init_app(app: Flask) -> None:
    app.teardown_appcontext(close_db)
    with app.app_context():
        db = get_db()
        db.execute("PRAGMA journal_mode = WAL")   # o agente grava enquanto alguém lê o painel
        migrate(db)
        db.commit()
    # Senhas (em hash), segredos do 2FA e logs: só o dono do processo lê o arquivo.
    # O SQLite cria os arquivos -wal e -shm novos com a mesma permissão do banco.
    for suffix in ("", "-wal", "-shm"):
        path = app.config["DATABASE"] + suffix
        if os.path.exists(path):
            os.chmod(path, 0o600)
