"""Dados da organização: retenção dos logs, exportar tudo e excluir tudo. Precisam do Flask."""

import io
import json
import time
import unittest
import zipfile
from unittest import mock

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt") from None

from webapp import integrity, privacy

from tests.test_notify import TOKEN, NotifyTestCase, compromise
from tests.test_webapp import PASSWORD


class TestRetention(NotifyTestCase):
    def ingest_at(self, lines, days_ago):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - days_ago * 86400))
        with mock.patch.object(integrity, "utc_now", return_value=stamp):
            self.ingest(lines)

    def count(self):
        return self.db().execute("SELECT COUNT(*) FROM log_lines WHERE app_id = ?", (self.app_id,)).fetchone()[0]

    def test_old_lines_leave_and_the_seal_still_closes(self):
        self.post(f"/apps/{self.app_id}/limpar")
        self.ingest_at([f"antiga {i}" for i in range(5)], days_ago=40)
        self.ingest_at(compromise("203.0.113.5"), days_ago=10)
        alerts_before = self.db().execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        html = self.post("/organizacao/retencao", {"retention_days": "30"}, follow_redirects=True).get_data(as_text=True)
        self.assertIn("5 linha(s) antigas apagadas agora", html)
        self.assertEqual(self.count(), 7)
        with self.app.app_context():
            self.assertTrue(integrity.verify(self.app_id)["ok"])
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM alerts").fetchone()[0], alerts_before)

    def test_no_deadline_keeps_everything(self):
        self.ingest_at(["muito antiga"], days_ago=900)
        before = self.count()
        with self.app.app_context():
            self.assertEqual(privacy.apply_retention(force=True), 0)
        self.assertEqual(self.count(), before)

    def test_runs_at_most_once_an_hour(self):
        with self.app.app_context(), mock.patch.object(privacy, "_last_run", time.time()):
            self.assertEqual(privacy.apply_retention(), 0)

    def test_invalid_choice(self):
        html = self.post("/organizacao/retencao", {"retention_days": "7"}, follow_redirects=True).get_data(as_text=True)
        self.assertIn("Escolha um dos prazos", html)


class TestExportAndDelete(NotifyTestCase):
    def setUp(self):
        super().setUp()
        self.connect_telegram()
        self.ingest(compromise("203.0.113.5"))

    def test_export_has_everything_but_secrets(self):
        response = self.admin.get("/organizacao/exportar")
        self.assertEqual(response.status_code, 200)
        z = zipfile.ZipFile(io.BytesIO(response.data))
        names = z.namelist()
        data = json.loads(z.read(next(n for n in names if n.endswith("dados.json"))))
        self.assertEqual(data["membros"][0]["email"], "alice@exemplo.com")
        self.assertTrue(data["alertas"])
        self.assertEqual(data["avisos"][0]["telegram_name"], "Equipe SOC")
        raw = response.data + b"".join(z.read(n) for n in names)
        for secret in (TOKEN.encode(), b"api_key_hash", b"password_hash", b"totp", b"enc:"):
            self.assertNotIn(secret, raw)
        log = z.read(next(n for n in names if n.endswith(f"aplicacao-{self.app_id}.log"))).decode()
        self.assertIn("Accepted password for root from 203.0.113.5", log)

    def test_analyst_cannot(self):
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com"), bob)
        self.assertEqual(bob.get("/organizacao/exportar").status_code, 403)
        self.assertEqual(self.post("/organizacao/retencao", {"retention_days": "30"}, client=bob).status_code, 403)
        org = self.db().execute("SELECT name FROM orgs WHERE id = ?", (self.org_of("alice@exemplo.com"),)).fetchone()[0]
        self.assertEqual(self.post("/organizacao/excluir", {"confirm_name": org, "password": PASSWORD},
                                   client=bob).status_code, 403)

    def test_delete_needs_name_and_password_and_removes_everything(self):
        org_id = self.org_of("alice@exemplo.com")
        name = self.db().execute("SELECT name FROM orgs WHERE id = ?", (org_id,)).fetchone()[0]
        eve = self.new_client("eve@exemplo.com")
        eve_app, _ = self.new_app("App da Eve", client=eve)

        self.post("/organizacao/excluir", {"confirm_name": "outro", "password": PASSWORD})
        self.post("/organizacao/excluir", {"confirm_name": name, "password": "senha errada demais"})
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM orgs WHERE id = ?", (org_id,)).fetchone()[0], 1)

        html = self.post("/organizacao/excluir", {"confirm_name": name, "password": PASSWORD},
                         follow_redirects=True).get_data(as_text=True)
        self.assertIn(f"Organização {name} excluída", html)
        db = self.db()
        for table, where in (("orgs", "id = ?"), ("apps", "org_id = ?"), ("notify_settings", "org_id = ?"),
                             ("audit_events", "org_id = ?")):
            self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", (org_id,)).fetchone()[0], 0,
                             table)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM log_lines WHERE app_id = ?", (self.app_id,)).fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts WHERE app_id = ?", (self.app_id,)).fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM apps WHERE id = ?", (eve_app,)).fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_events WHERE action = 'organizacao_excluida' "
                                    "AND org_id IS NULL").fetchone()[0], 1)
        self.assertEqual(self.admin.get("/").status_code, 200, "a conta continua e ganha uma organização nova")


if __name__ == "__main__":
    unittest.main()
