"""Aplicações de banco de dados na aplicação web e a migração que as permite. Precisam do Flask."""

import os
import sqlite3
import tempfile
import unittest
from unittest import mock

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt") from None

from webapp import create_app
from webapp import db as webdb

from tests.test_notify import NotifyTestCase
from tests.test_webapp import ROOT


class TestDatabaseApp(NotifyTestCase):
    def setUp(self):
        super().setUp()
        self.db_app, self.db_key = self.new_app("Banco da loja", kind="db", client=self.admin)

    def test_agent_sends_mysql_log_and_the_team_is_warned(self):
        with open(os.path.join(ROOT, "sample_mysql.log")) as f:
            self.ingest(f.read().splitlines(), key=self.db_key)
        types = {r[0] for r in self.db().execute("SELECT type FROM alerts WHERE app_id = ?", (self.db_app,))}
        self.assertTrue({"db_compromise", "db_bruteforce", "db_exposed", "db_spraying"} <= types)
        self.run_notifier()
        self.assertIn("Login no banco aceito depois de brute force", self.outbox[-1]["Subject"])
        html = self.admin.get(f"/apps/{self.db_app}/painel").get_data(as_text=True)
        self.assertIn("MySQL", html)
        detail = self.admin.get(f"/apps/{self.db_app}").get_data(as_text=True)
        self.assertIn("log_connections = on", detail)

    def test_wrong_log_type_warns(self):
        with open(os.path.join(ROOT, "sample_auth.log"), "rb") as f:
            html = self.post(f"/apps/{self.db_app}/upload", {"logfile": (f, "auth.log")},
                             content_type="multipart/form-data", follow_redirects=True).get_data(as_text=True)
        self.assertIn("parece ser um log SSH", html)

    def test_list_shows_the_kind(self):
        self.assertIn('<span class="tag">Banco</span>', self.admin.get("/").get_data(as_text=True))


class TestMigrationToDatabaseApps(unittest.TestCase):
    """Um banco da versão 7 ganha o tipo 'db' sem perder aplicações, linhas, alertas nem as ligações entre eles."""

    def test_upgrade_keeps_everything(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "v7.db")
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA foreign_keys = ON")
        with mock.patch.dict(webdb.MIGRATIONS, {k: v for k, v in webdb.MIGRATIONS.items() if k <= 7}, clear=True):
            self.assertEqual(webdb.migrate(conn), 7)
        conn.executescript("""
            INSERT INTO users (email, password_hash) VALUES ('a@exemplo.com', 'x');
            INSERT INTO orgs (name) VALUES ('Loja');
            INSERT INTO apps (user_id, org_id, name, kind, api_key_hash, api_key_hint, chain_count)
                VALUES (1, 1, 'web01', 'ssh', 'h', 'h', 1);
            INSERT INTO log_lines (app_id, line, source) VALUES (1, 'linha', 'agente');
            INSERT INTO alerts (app_id, type, ip, severity, title, occurrences, first_time, last_time)
                VALUES (1, 'ssh_bruteforce', '1.2.3.4', 'alto', 't', 5, 'a', 'b');
        """)
        conn.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO apps (user_id, org_id, name, kind, api_key_hash, api_key_hint) "
                         "VALUES (1, 1, 'x', 'db', 'h2', 'h')")
        conn.rollback()
        conn.close()

        create_app({"TESTING": True, "DATABASE": path, "SECRET_KEY": "x"})       # migra para a última versão
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA foreign_keys = ON")
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], max(webdb.MIGRATIONS))
        self.assertEqual(conn.execute("SELECT name, kind, chain_count FROM apps").fetchall(), [("web01", "ssh", 1)])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM log_lines").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
        conn.execute("INSERT INTO apps (user_id, org_id, name, kind, api_key_hash, api_key_hint) "
                     "VALUES (1, 1, 'banco', 'db', 'h3', 'h')")
        self.assertIn("idx_apps_org", [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")])
        self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        conn.execute("DELETE FROM apps WHERE name = 'web01'")                    # a cascata continua valendo
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM log_lines").fetchone()[0], 0)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 0)
        conn.close()


if __name__ == "__main__":
    unittest.main()
