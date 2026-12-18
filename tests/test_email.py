"""Testes de e-mail: recuperação de senha, convite e avisos. Precisam do Flask."""

import os
import re
import tempfile
import time
import unittest
from unittest import mock
from urllib.parse import urlparse

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt")

from webapp import create_app, mailer

from tests.test_webapp import PASSWORD, WebAppTestCase

NEW_PASSWORD = "outra frase longa e boa"


class EmailTestCase(WebAppTestCase):
    def setUp(self):
        super().setUp()
        self.signup("maria@exemplo.com")
        self.logout()
        self.outbox().clear()

    def outbox(self):
        return self.app.extensions["outbox"]

    def open_link(self, link, client=None):
        """Abre o link do e-mail: o token vai para a sessão e a página fica sem ele no endereço."""
        response = (client or self.client).get(link)
        self.assertEqual(response.location, "/senha/nova")
        return "/senha/nova"

    def reset_link(self):
        body = self.outbox()[-1].get_content()
        return urlparse(re.search(r"https?://\S+/senha/nova/\S+", body).group(0)).path

    def ask_reset(self, email="maria@exemplo.com", client=None):
        return self.post("/senha/esqueci", {"email": email}, client=client)


class TestPasswordReset(EmailTestCase):
    def test_reset_email_is_sent(self):
        html = self.ask_reset().get_data(as_text=True)
        self.assertIn("Se existir uma conta com esse e-mail", html)
        self.assertEqual(len(self.outbox()), 1)
        self.assertEqual(self.outbox()[0]["To"], "maria@exemplo.com")
        self.assertIn("/senha/nova/", self.outbox()[0].get_content())

    def test_unknown_email_gets_same_answer_and_no_email(self):
        html = self.ask_reset("ninguem@exemplo.com").get_data(as_text=True)
        self.assertIn("Se existir uma conta com esse e-mail", html)
        self.assertEqual(self.outbox(), [])

    def test_link_sets_new_password_once_and_still_requires_2fa(self):
        self.ask_reset()
        link = self.reset_link()
        response = self.post(self.open_link(link), {"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
        self.assertTrue(response.location.endswith("/entrar"))
        self.assertEqual(self.post("/senha/nova", {"password": "mais uma frase longa", "confirm": "mais uma frase longa"})
                         .status_code, 400)                                     # uso único
        old = self.post("/entrar", {"email": "maria@exemplo.com", "password": PASSWORD})
        self.assertIn("E-mail ou senha incorretos", old.get_data(as_text=True))
        new = self.post("/entrar", {"email": "maria@exemplo.com", "password": NEW_PASSWORD})
        self.assertTrue(new.location.endswith("/entrar/codigo"))              # o 2FA continua valendo
        self.assertEqual(self.outbox()[-1]["Subject"], "Sua senha foi alterada")

    def test_reset_ends_all_sessions(self):
        other = self.app.test_client()
        self.login("maria@exemplo.com", client=other, code_offset=1)
        self.assertEqual(other.get("/").status_code, 200)
        self.ask_reset()
        self.post(self.open_link(self.reset_link()), {"password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
        self.assertEqual(other.get("/").status_code, 302)

    def test_expired_link(self):
        self.ask_reset()
        db = self.db()
        db.execute("UPDATE password_resets SET expires_at = ?", (time.time() - 1,))
        db.commit()
        self.assertEqual(self.client.get(self.reset_link(), follow_redirects=True).status_code, 400)

    def test_weak_new_password_rejected(self):
        self.ask_reset()
        html = self.post(self.open_link(self.reset_link()), {"password": "curta", "confirm": "curta"}).get_data(as_text=True)
        self.assertIn('class="alert error', html)

    def test_token_stored_only_as_hash(self):
        self.ask_reset()
        token = self.reset_link().rsplit("/", 1)[1]
        stored = self.db().execute("SELECT token_hash FROM password_resets").fetchone()[0]
        self.assertNotIn(token, stored)

    def test_requests_are_rate_limited(self):
        statuses = [self.ask_reset(f"x{i}@exemplo.com").status_code for i in range(6)]
        self.assertEqual(statuses[-1], 429)

    def test_page_hidden_without_email(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app({"DATABASE": os.path.join(tmp.name, "x.db"), "SECRET_KEY": "x", "SMTP_HOST": "",
                          "MAIL_CONSOLE": False, "ANALYSIS_IN_BACKGROUND": False})
        client = app.test_client()
        self.assertEqual(client.get("/senha/esqueci").status_code, 404)
        self.assertNotIn("Esqueci minha senha", client.get("/entrar").get_data(as_text=True))


class TestOtherEmails(EmailTestCase):
    def test_invite_is_emailed(self):
        self.login("maria@exemplo.com", code_offset=1)
        html = self.post("/equipe/convites", {"email": "joao@exemplo.com", "role": "analyst"}).get_data(as_text=True)
        self.assertIn("Convite enviado por e-mail para joao@exemplo.com", html)
        message = self.outbox()[-1]
        self.assertEqual(message["To"], "joao@exemplo.com")
        self.assertIn("/convite/", message.get_content())
        self.assertIn("Analista SOC", message.get_content())

    def test_password_change_notifies(self):
        self.login("maria@exemplo.com", code_offset=1)
        self.post("/conta/senha", {"current": PASSWORD, "new": NEW_PASSWORD, "confirm": NEW_PASSWORD})
        self.assertEqual(self.outbox()[-1]["Subject"], "Sua senha foi alterada")


class TestSmtp(unittest.TestCase):
    def test_sends_with_starttls_and_login(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app({"TESTING": True, "DATABASE": os.path.join(tmp.name, "x.db"), "SECRET_KEY": "x",
                          "SMTP_HOST": "smtp.exemplo.com", "SMTP_PORT": 587, "SMTP_USER": "eu@exemplo.com",
                          "SMTP_PASSWORD": "segredo", "SMTP_FROM": "eu@exemplo.com"})
        with app.app_context(), mock.patch("smtplib.SMTP") as smtp:
            server = smtp.return_value
            self.assertTrue(mailer.send("voce@exemplo.com", "Assunto", "Corpo"))
        smtp.assert_called_once_with("smtp.exemplo.com", 587, timeout=15)
        server.starttls.assert_called_once()
        server.login.assert_called_once_with("eu@exemplo.com", "segredo")
        sent = server.send_message.call_args[0][0]
        self.assertEqual(sent["To"], "voce@exemplo.com")

    def test_smtp_failure_does_not_break_the_page(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app({"TESTING": True, "DATABASE": os.path.join(tmp.name, "x.db"), "SECRET_KEY": "x",
                          "SMTP_HOST": "smtp.exemplo.com"})
        with app.app_context(), mock.patch("smtplib.SMTP", side_effect=OSError("sem rede")):
            self.assertFalse(mailer.send("voce@exemplo.com", "Assunto", "Corpo"))


if __name__ == "__main__":
    unittest.main()
