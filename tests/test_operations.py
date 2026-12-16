"""Operação segura: autoverificação de produção, backup cifrado e sinal de vida externo. Precisam do Flask."""

import contextlib
import io
import os
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt") from None

from webapp import backup, checks, create_app, notify

from tests.test_webapp import WebAppTestCase

SECRET = "a" * 64


def production(**overrides):
    cfg = {"PRODUCTION": True, "SECRET_KEY": SECRET, "SESSION_COOKIE_SECURE": True,
           "PUBLIC_URL": "https://logs.exemplo.com", "MAIL_CONSOLE": False, "SMTP_HOST": "smtp.exemplo.com",
           "PING_URL": "https://hc.exemplo.com/x", "ALLOW_SIGNUP": "primeira", "ANALYSIS_IN_BACKGROUND": False}
    cfg.update(overrides)
    return cfg


class TestProductionChecks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def make(self, **overrides):
        return create_app({"DATABASE": os.path.join(self.tmp.name, "x.db"), **production(**overrides)})

    def test_good_configuration_starts(self):
        self.assertEqual(self.make().test_client().get("/saude").status_code, 200)

    def test_each_insecure_setting_blocks_startup(self):
        cases = {
            "LA_SECRET_KEY": {"SECRET_KEY": "curta"},
            "LA_HTTPS=1": {"SESSION_COOKIE_SECURE": False},
            "LA_PUBLIC_URL": {"PUBLIC_URL": "http://logs.exemplo.com"},
            "LA_MAIL_CONSOLE": {"MAIL_CONSOLE": True},
            "debug": {"DEBUG": True},
        }
        for expected, override in cases.items():
            with self.subTest(expected), self.assertRaises(checks.InsecureConfig) as ctx:
                self.make(**override)
            self.assertIn(expected, str(ctx.exception))

    def test_generated_secret_is_not_accepted_in_production(self):
        with mock.patch.dict(os.environ, {"LA_SECRET_KEY": ""}), self.assertRaises(checks.InsecureConfig):
            self.make(SECRET_KEY=None)

    def test_weaker_settings_only_warn(self):
        app = self.make()
        app.config.update(ALLOW_SIGNUP=True, SMTP_HOST="", PING_URL="")
        errors, warnings = checks.problems(app)
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 3)

    def test_development_is_not_checked(self):
        app = create_app({"DATABASE": os.path.join(self.tmp.name, "y.db"), "SECRET_KEY": "x", "TESTING": True})
        self.assertFalse(app.config["PRODUCTION"])


class TestFirstAccountOnly(WebAppTestCase):
    def test_only_the_first_account_signs_up_without_invite(self):
        self.app.config["ALLOW_SIGNUP"] = "primeira"
        self.assertEqual(self.client.get("/cadastro").status_code, 200)
        self.signup("dono@exemplo.com")
        stranger = self.app.test_client()
        self.assertEqual(stranger.get("/cadastro").status_code, 404)
        self.assertNotIn("Criar conta", stranger.get("/entrar").get_data(as_text=True))

    def test_production_defaults_to_first_account(self):
        cfg = production()
        del cfg["ALLOW_SIGNUP"], cfg["PRODUCTION"]
        with mock.patch.dict(os.environ, {"LA_PRODUCAO": "1"}):
            os.environ.pop("LA_ALLOW_SIGNUP", None)
            app = create_app({"DATABASE": os.path.join(self.tmp.name, "p.db"), **cfg})
        self.assertEqual(app.config["ALLOW_SIGNUP"], "primeira")
        guest = app.test_client()
        self.assertEqual(guest.get("/cadastro").status_code, 200)


class TestEncryptedBackup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "dados.db")
        app = create_app({"DATABASE": self.db, "SECRET_KEY": SECRET, "TESTING": True})
        with app.app_context():
            pass
        conn = sqlite3.connect(self.db)
        conn.execute("INSERT INTO orgs (name) VALUES ('Loja do João')")
        conn.execute("INSERT INTO users (email, password_hash) VALUES ('a@exemplo.com', 'x')")
        conn.execute("INSERT INTO apps (user_id, org_id, name, kind, api_key_hash, api_key_hint) "
                     "VALUES (1, 1, 'web01', 'ssh', 'h', 'h')")
        # Linhas aleatórias o bastante para o backup ter vários blocos de 1 MiB.
        conn.executemany("INSERT INTO log_lines (app_id, line, source) VALUES (1, ?, 'agente')",
                         [(os.urandom(600).hex(),) for _ in range(3000)])
        conn.commit()
        conn.close()

    def make_backup(self, secret=SECRET) -> bytes:
        out = io.BytesIO()
        backup.create(self.db, out, secret)
        return out.getvalue()

    def test_roundtrip_and_contents_are_unreadable(self):
        data = self.make_backup()
        self.assertNotIn(b"Loja do Jo", data)
        self.assertNotIn(b"a@exemplo.com", data)
        counts = backup.verify(io.BytesIO(data), [SECRET], self.tmp.name)
        self.assertEqual((counts["orgs"], counts["log_lines"]), (1, 3000))

    def test_restore_replaces_database(self):
        data = self.make_backup()
        conn = sqlite3.connect(self.db)
        conn.execute("DELETE FROM log_lines")
        conn.commit()
        conn.close()
        backup.restore(io.BytesIO(data), self.db, [SECRET])
        self.assertEqual(sqlite3.connect(self.db).execute("SELECT COUNT(*) FROM log_lines").fetchone()[0], 3000)
        self.assertEqual(os.stat(self.db).st_mode & 0o777, 0o600)

    def test_tampering_is_detected_and_nothing_changes(self):
        data = bytearray(self.make_backup())
        data[len(data) // 2] ^= 1
        with self.assertRaises(backup.BackupError) as ctx:
            backup.restore(io.BytesIO(bytes(data)), self.db, [SECRET])
        self.assertIn("alterado", str(ctx.exception))
        self.assertEqual(sqlite3.connect(self.db).execute("SELECT COUNT(*) FROM log_lines").fetchone()[0], 3000)

    def test_cut_backup_is_detected(self):
        data = self.make_backup()
        blocks = []
        stream = io.BytesIO(data[len(backup.MAGIC) + backup.SALT_SIZE:])
        for nonce, sealed in backup._blocks(stream):
            blocks.append(len(sealed) + 4 + len(nonce))
        self.assertGreater(len(blocks), 1)
        without_last = data[:len(data) - blocks[-1]]
        with self.assertRaises(backup.BackupError) as ctx:
            backup.verify(io.BytesIO(without_last), [SECRET], self.tmp.name)
        self.assertIn("incompleto", str(ctx.exception))
        with self.assertRaises(backup.BackupError):
            backup.verify(io.BytesIO(data[:-10]), [SECRET], self.tmp.name)

    def test_wrong_key_and_old_key(self):
        data = self.make_backup(secret="chave-antiga")
        with self.assertRaises(backup.BackupError) as ctx:
            backup.verify(io.BytesIO(data), [SECRET], self.tmp.name)
        self.assertIn("LA_SECRET_KEY", str(ctx.exception))
        self.assertEqual(backup.verify(io.BytesIO(data), [SECRET, "chave-antiga"], self.tmp.name)["orgs"], 1)

    def test_not_a_backup(self):
        with self.assertRaises(backup.BackupError):
            backup.verify(io.BytesIO(b"SQLite format 3\x00..."), [SECRET], self.tmp.name)

    def test_command_line(self):
        env = {"LA_SECRET_KEY": SECRET, "LA_DATABASE": self.db}
        out, err = io.BytesIO(), io.StringIO()
        fake_stdout = mock.Mock(buffer=out, isatty=lambda: False)
        with mock.patch.dict(os.environ, env), mock.patch("sys.stdout", fake_stdout), \
                contextlib.redirect_stderr(err):
            self.assertEqual(backup.main(["criar"]), 0)
        with mock.patch.dict(os.environ, env), mock.patch("sys.stdin", mock.Mock(buffer=io.BytesIO(out.getvalue()))), \
                contextlib.redirect_stderr(err):
            self.assertEqual(backup.main(["verificar"]), 0)
        self.assertIn("Backup íntegro: 1 contas, 1 organizações, 1 aplicações, 3000 linhas", err.getvalue())
        with mock.patch.dict(os.environ, {"LA_SECRET_KEY": ""}), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(backup.main(["criar"]), 2)


class TestExternalPing(WebAppTestCase):
    def test_ping_every_five_minutes(self):
        self.app.config["PING_URL"] = "https://hc.exemplo.com/abc"
        response = mock.MagicMock(status=200)
        response.__enter__.return_value = response
        with self.app.app_context(), mock.patch.object(notify, "_last_ping", 0.0), \
                mock.patch("urllib.request.urlopen", return_value=response) as urlopen:
            self.assertTrue(notify.ping(1000.0))
            self.assertFalse(notify.ping(1100.0))
            self.assertTrue(notify.ping(1000.0 + notify.PING_EVERY))
        self.assertEqual(urlopen.call_count, 2)

    def test_ping_failure_is_logged_not_raised(self):
        self.app.config["PING_URL"] = "https://hc.exemplo.com/abc"
        with self.app.app_context(), mock.patch.object(notify, "_last_ping", 0.0), \
                mock.patch("urllib.request.urlopen", side_effect=OSError("sem rede")):
            self.assertFalse(notify.ping(5000.0))


class TestForgotPasswordTiming(unittest.TestCase):
    """Com SMTP de verdade, o e-mail de nova senha sai em segundo plano: a resposta tem o mesmo tempo
    exista a conta ou não (senão o tempo do SMTP revelaria quem tem cadastro)."""

    def test_reset_email_does_not_slow_down_the_answer(self):
        import re
        import threading

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app({"DATABASE": os.path.join(tmp.name, "x.db"), "SECRET_KEY": SECRET, "SMTP_HOST": "smtp.x",
                          "PUBLIC_URL": "https://logs.exemplo.com", "MAIL_CONSOLE": False,
                          "ANALYSIS_IN_BACKGROUND": False, "NOTIFY_IN_BACKGROUND": False})
        conn = sqlite3.connect(os.path.join(tmp.name, "x.db"))
        conn.execute("INSERT INTO users (email, password_hash) VALUES ('existe@exemplo.com', 'x')")
        conn.commit()
        sent = threading.Event()

        def slow_send(to, subject, body):
            time.sleep(0.8)                  # um SMTP lento
            sent.set()
            return True

        client = app.test_client()
        timings = {}
        with mock.patch("webapp.mailer.send", side_effect=slow_send):
            for email in ("existe@exemplo.com", "nao-existe@exemplo.com"):
                token = re.search(r'name="csrf_token" value="([^"]+)"',
                                  client.get("/senha/esqueci").get_data(as_text=True)).group(1)
                start = time.perf_counter()
                client.post("/senha/esqueci", data={"email": email, "csrf_token": token})
                timings[email] = time.perf_counter() - start
            self.assertTrue(sent.wait(3), "o e-mail sai mesmo assim")
        self.assertLess(timings["existe@exemplo.com"], 0.5)
        self.assertLess(abs(timings["existe@exemplo.com"] - timings["nao-existe@exemplo.com"]), 0.3)


if __name__ == "__main__":
    unittest.main()
