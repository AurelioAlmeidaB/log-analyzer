"""Testes do cache da análise e da análise em segundo plano. Precisam do Flask."""

import time
import unittest
from unittest import mock

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt")

from webapp import analysis, create_app

from tests.test_security import SecurityTestCase

NEW_ATTACK = "\n".join(
    [f"Nov 23 03:00:{s:02d} web01 sshd[9]: Failed password for root from 198.51.100.66 port {s} ssh2" for s in range(6)]
    + ["Nov 23 03:00:10 web01 sshd[9]: Accepted password for root from 198.51.100.66 port 99 ssh2"])


class TestCache(SecurityTestCase):
    def test_panel_reuses_the_analysis(self):
        self.admin.get(f"/apps/{self.app_id}/painel")                 # já analisado no upload
        with mock.patch.object(analysis, "analyze_lines", wraps=analysis.analyze_lines) as spy:
            for _ in range(3):
                self.assertEqual(self.admin.get(f"/apps/{self.app_id}/painel").status_code, 200)
            self.admin.get("/")
            self.admin.get("/alertas")
        self.assertEqual(spy.call_count, 0)

    def test_new_lines_invalidate_the_cache(self):
        self.client.post("/api/ingest", data=NEW_ATTACK, headers={"Authorization": f"Bearer {self.key}"})
        html = self.admin.get(f"/apps/{self.app_id}/painel").get_data(as_text=True)
        self.assertIn("198.51.100.66", html)
        self.assertNotIn("atualizada em segundo plano", html)

    def test_cache_is_compressed(self):
        size = self.db().execute("SELECT LENGTH(data) FROM analysis_cache").fetchone()[0]
        self.assertLess(size, 20_000)


class TestBackground(SecurityTestCase):
    def setUp(self):
        super().setUp()
        self.app.config["ANALYSIS_IN_BACKGROUND"] = True
        self.addCleanup(self.app.config.__setitem__, "ANALYSIS_IN_BACKGROUND", False)

    def wait_until(self, condition, seconds=15):
        deadline = time.time() + seconds
        while time.time() < deadline:
            if condition():
                return True
            time.sleep(0.2)
        return False

    def test_agent_lines_are_analyzed_in_background(self):
        self.client.post("/api/ingest", data=NEW_ATTACK, headers={"Authorization": f"Bearer {self.key}"})
        # Logo depois do envio, o painel abre na hora com a análise anterior e um aviso.
        html = self.admin.get(f"/apps/{self.app_id}/painel").get_data(as_text=True)
        self.assertIn("atualizada em segundo plano", html)
        # Em seguida o worker termina: alerta novo criado sem ninguém abrir nada.
        created = self.wait_until(lambda: self.db().execute(
            "SELECT 1 FROM alerts WHERE ip = '198.51.100.66' AND type = 'ssh_compromise'").fetchone())
        self.assertTrue(created)
        html = self.admin.get(f"/apps/{self.app_id}/painel").get_data(as_text=True)
        self.assertNotIn("atualizada em segundo plano", html)
        self.assertIn("198.51.100.66", html)


class TestDefaults(unittest.TestCase):
    def test_background_is_off_in_tests_and_on_otherwise(self):
        import os
        import tempfile

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = os.path.join(tmp.name, "x.db")
        self.assertFalse(create_app({"TESTING": True, "DATABASE": db, "SECRET_KEY": "x"})
                         .config["ANALYSIS_IN_BACKGROUND"])
        self.assertTrue(create_app({"DATABASE": db, "SECRET_KEY": "x"}).config["ANALYSIS_IN_BACKGROUND"])


if __name__ == "__main__":
    unittest.main()
