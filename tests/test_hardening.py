"""Proteção da conta e dos agentes: 2FA nas ações perigosas, aviso de login novo, limite por chave,
versão do agente e atualização assinada (Ed25519)."""

import base64
import binascii
import contextlib
import io
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import agent

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    flask = None

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:  # pragma: no cover
    Ed25519PrivateKey = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestEd25519(unittest.TestCase):
    """A verificação do agente (só biblioteca padrão) contra a RFC 8032 e contra a biblioteca cryptography."""

    VECTORS = [  # RFC 8032, seção 7.1, testes 1, 2 e 3
        ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    ]

    def test_rfc_vectors(self):
        for pk, msg, sig in self.VECTORS:
            pk, msg, sig = map(binascii.unhexlify, (pk, msg, sig))
            self.assertTrue(agent.ed25519_verify(pk, msg, sig))
            self.assertFalse(agent.ed25519_verify(pk, msg + b"!", sig))
            self.assertFalse(agent.ed25519_verify(pk, msg, sig[:-1] + bytes([sig[-1] ^ 1])))

    def test_malformed_inputs(self):
        pk = binascii.unhexlify(self.VECTORS[0][0])
        self.assertFalse(agent.ed25519_verify(pk[:31], b"", b"\0" * 64))
        self.assertFalse(agent.ed25519_verify(pk, b"", b"\0" * 63))
        self.assertFalse(agent.ed25519_verify(b"\xff" * 32, b"", b"\0" * 64))
        sig = binascii.unhexlify(self.VECTORS[0][2])
        big_s = sig[:32] + (int.from_bytes(sig[32:], "little") + agent._Q).to_bytes(32, "little")
        self.assertFalse(agent.ed25519_verify(pk, b"", big_s), "s >= q é recusado (maleabilidade)")

    @unittest.skipIf(Ed25519PrivateKey is None, "cryptography não instalada")
    def test_matches_the_cryptography_library(self):
        for _ in range(20):
            key = Ed25519PrivateKey.generate()
            public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            message = os.urandom(300)
            self.assertTrue(agent.ed25519_verify(public, message, key.sign(message)))
            self.assertFalse(agent.ed25519_verify(public, message, Ed25519PrivateKey.generate().sign(message)))

    def test_published_agent_is_signed(self):
        with open(os.path.join(ROOT, "agent.py"), "rb") as f:
            data = f.read()
        with open(os.path.join(ROOT, "agent.py.sig")) as f:
            signature = base64.b64decode(f.read())
        self.assertTrue(agent.ed25519_verify(base64.b64decode(agent.AGENT_SIGNING_KEY), data, signature),
                        "mudou o agent.py? rode deploy/assinar_agente.py")


class FakeLogAnalyzer(BaseHTTPRequestHandler):
    files: dict = {}

    def do_GET(self):
        body = self.files.get(self.path)
        self.send_response(200 if body is not None else 404)
        self.end_headers()
        if body is not None:
            self.wfile.write(body)

    def log_message(self, *args):
        pass


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography não instalada")
class TestSignedUpdate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeLogAnalyzer)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = base64.b64encode(self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.installed = os.path.join(self.tmp.name, "agent.py")
        with open(self.installed, "w") as f:
            f.write(f'AGENT_VERSION = "{agent.AGENT_VERSION}"\n# instalado\n')
        os.chmod(self.installed, 0o755)

    def publish(self, version, key=None, tamper=False):
        body = f'AGENT_VERSION = "{version}"\nprint("versao nova")\n'.encode()
        signature = (key or self.key).sign(body)
        FakeLogAnalyzer.files = {"/agent.py": body + (b"# extra" if tamper else b""),
                                 "/agent.py.sig": base64.b64encode(signature) + b"\n"}
        return body

    def update(self):
        return agent.update_self(self.url, path=self.installed, signing_key=self.public)

    def installed_text(self):
        with open(self.installed) as f:
            return f.read()

    def test_newer_signed_version_replaces_the_agent(self):
        body = self.publish("9.0")
        self.assertIn("para 9.0", self.update())
        with open(self.installed, "rb") as f:
            self.assertEqual(f.read(), body)
        self.assertEqual(os.stat(self.installed).st_mode & 0o777, 0o755)

    def test_tampered_or_foreign_signature_is_refused(self):
        self.publish("9.0", tamper=True)
        with self.assertRaises(agent.UpdateError) as ctx:
            self.update()
        self.assertIn("assinatura inválida", str(ctx.exception))
        self.publish("9.0", key=Ed25519PrivateKey.generate())        # assinado por outra chave (servidor invadido)
        with self.assertRaises(agent.UpdateError):
            self.update()
        self.assertIn("# instalado", self.installed_text(), "nada foi trocado")

    def test_old_signed_version_is_not_accepted(self):
        self.publish("1.0")                                          # versão velha, assinada de verdade
        self.assertIn("já está na versão mais nova", self.update())
        self.publish(agent.AGENT_VERSION)
        self.assertIn("já está na versão mais nova", self.update())
        self.assertIn("# instalado", self.installed_text())

    def test_command_line(self):
        self.publish("9.0")
        real = agent.update_self
        with mock.patch.object(agent, "update_self", lambda server: real(server, path=self.installed,
                                                                           signing_key=self.public)), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(agent.main(["--servidor", self.url, "--atualizar"]), 0)
            self.assertIn("atualizado", out.getvalue())
            FakeLogAnalyzer.files = {}
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(agent.main(["--servidor", self.url, "--atualizar"]), 1)


class TestAgentThrottle(unittest.TestCase):
    def test_429_waits_and_keeps_lines(self):
        import urllib.error
        err = urllib.error.HTTPError("http://x", 429, "Too Many", {"Retry-After": "7"}, io.BytesIO(b"{}"))
        with mock.patch.object(agent._OPENER, "open", side_effect=err), self.assertRaises(agent.Throttled) as ctx:
            agent.send("http://x", "k", ["linha"])
        self.assertEqual(ctx.exception.seconds, 7)


@unittest.skipIf(flask is None, "Flask não instalado")
class HardeningCase(unittest.TestCase):
    def setUp(self):
        from tests.test_notify import NotifyTestCase

        class Case(NotifyTestCase):
            def runTest(self):
                pass

        self.c = Case()
        self.c.setUp()
        self.addCleanup(self.c.doCleanups)


class TestStepUp(HardeningCase):
    def test_dangerous_actions_need_the_code(self):
        c = self.c
        wrong = {"code_2fa": "000000", "confirm_name": "Servidor de teste"}
        for url in (f"/apps/{c.app_id}/chave", f"/apps/{c.app_id}/limpar", f"/apps/{c.app_id}/excluir"):
            html = c.post(url, wrong, follow_redirects=True).get_data(as_text=True)
            self.assertIn("Ação protegida", html, url)
        db = c.db()
        self.assertEqual(db.execute("SELECT COUNT(*) FROM apps").fetchone()[0], 1)
        self.assertGreater(db.execute("SELECT COUNT(*) FROM log_lines").fetchone()[0], 0)
        self.assertEqual(c.ingest_status(), 200, "a chave continua a mesma")

    def test_silencing_alerts_needs_the_code(self):
        c = self.c
        c.post("/avisos/config", {"min_severity": "baixo", "silence_minutes": "0", "code_2fa": ""})
        self.assertNotEqual(c.db().execute("SELECT silence_minutes FROM notify_settings").fetchone(), (0,))
        c.post("/avisos/config", {"min_severity": "baixo", "silence_minutes": "0", "email_enabled": "1"})
        self.assertEqual(c.db().execute("SELECT silence_minutes FROM notify_settings").fetchone()[0], 0)

    def test_making_someone_admin_needs_the_code(self):
        c = self.c
        bob = c.new_client("bob@exemplo.com")
        c.accept(c.invite("bob@exemplo.com"), bob)
        bob_id = c.user_id("bob@exemplo.com")
        alice_org = c.org_of("alice@exemplo.com")
        role = lambda: c.db().execute("SELECT role FROM memberships WHERE user_id = ? AND org_id = ?",  # noqa: E731
                                      (bob_id, alice_org)).fetchone()[0]
        c.post(f"/equipe/membros/{bob_id}/papel", {"role": "admin", "code_2fa": "123"})
        self.assertEqual(role(), "analyst")
        c.post(f"/equipe/membros/{bob_id}/papel", {"role": "admin"})            # com o código certo
        self.assertEqual(role(), "admin")
        html = c.post("/equipe/convites", {"email": "eve@exemplo.com", "role": "admin", "code_2fa": ""}).get_data(
            as_text=True)
        self.assertIn("Ação protegida", html)
        c.post("/equipe/convites", {"email": "eve@exemplo.com", "role": "analyst", "code_2fa": ""})
        self.assertEqual(c.db().execute("SELECT COUNT(*) FROM invitations WHERE email = 'eve@exemplo.com'"
                                        ).fetchone()[0], 1, "convidar analista não pede código")

    def test_wrong_codes_are_rate_limited(self):
        c = self.c
        for _ in range(6):
            c.post(f"/apps/{c.app_id}/chave", {"code_2fa": "000000"})
        html = c.post(f"/apps/{c.app_id}/chave", follow_redirects=True).get_data(as_text=True)
        self.assertIn("Muitos códigos errados", html, "nem o código certo passa durante o bloqueio")


class TestLoginAlert(HardeningCase):
    UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"}

    def login_from(self, ip, ua=None):
        c = self.c
        client = c.app.test_client()
        c._who[id(client)] = "alice@exemplo.com"
        env = {"REMOTE_ADDR": ip}
        response = c.post("/entrar", {"email": "alice@exemplo.com", "password": __import__(
            "tests.test_webapp", fromlist=["PASSWORD"]).PASSWORD}, client=client, environ_base=env,
            headers=ua or self.UA)
        self.assertTrue(response.location.endswith("/entrar/codigo"))
        time.sleep(0)
        return c.post("/entrar/codigo", {"code": c.code("alice@exemplo.com", 1)}, client=client, environ_base=env,
                      headers=ua or self.UA), client

    def test_new_place_sends_email_with_not_me_link(self):
        c = self.c
        c.app.config["PUBLIC_URL"] = "https://logs.exemplo.com"
        with c.db() as db:
            db.execute("UPDATE users SET totp_last_step = 0")
        self.login_from("198.51.100.10")
        message = c.outbox[-1]
        self.assertEqual(message["Subject"], "Novo login na sua conta do Log Analyzer")
        body = message.get_content()
        self.assertIn("de um lugar (rede) novo e num navegador novo", body)
        self.assertIn("198.51.100.10", body)
        self.assertIn("Firefox no Linux", body)
        link = body.split("https://logs.exemplo.com")[-1].split()[0]
        sessions_before = c.db().execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0]
        self.assertGreaterEqual(sessions_before, 2)
        anyone = c.app.test_client()
        self.assertEqual(anyone.get(link).location, "/conta/nao-fui-eu")
        page = anyone.get("/conta/nao-fui-eu").get_data(as_text=True)
        self.assertIn("Derrubar todas as sessões agora", page)
        c.post("/conta/nao-fui-eu", client=anyone)
        self.assertEqual(c.db().execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0], 0)
        self.assertEqual(c.admin.get("/").status_code, 302, "a sessão de antes caiu também")
        self.assertEqual(anyone.get(link, follow_redirects=True).status_code, 400, "o link só vale uma vez")

    def test_known_place_is_quiet(self):
        c = self.c
        with c.db() as db:
            db.execute("UPDATE users SET totp_last_step = 0")
        self.login_from("198.51.100.10")
        count = len(c.outbox)
        with c.db() as db:
            db.execute("UPDATE users SET totp_last_step = 0")
        self.login_from("198.51.100.99")                               # mesma rede, mesmo navegador
        self.assertEqual(len(c.outbox), count)

    def test_browser_names(self):
        from webapp.devices import browser_name

        self.assertEqual(browser_name("Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537 Edg/120"), "Edge no Windows")
        self.assertEqual(browser_name("Mozilla/5.0 (iPhone; CPU iPhone OS 17) Safari/604"), "Safari no iPhone")
        self.assertEqual(browser_name("curl/8"), "navegador desconhecido")


class TestKeyLimit(HardeningCase):
    def test_flood_is_refused_without_losing_lines_and_raises_an_alert(self):
        from webapp import agentlimit

        c = self.c
        with c.db() as db:
            db.execute("UPDATE apps SET max_lines_per_min = 100 WHERE id = ?", (c.app_id,))
        headers = {"Authorization": f"Bearer {c.key}"}
        ok = c.client.post("/api/ingest", data="\n".join(["x"] * 80), headers=headers)
        self.assertEqual(ok.status_code, 200)
        flood = c.client.post("/api/ingest", data="\n".join(["y"] * 80), headers=headers)
        self.assertEqual(flood.status_code, 429)
        self.assertGreaterEqual(int(flood.headers["Retry-After"]), 1)
        self.assertEqual(c.db().execute("SELECT COUNT(*) FROM log_lines WHERE line = 'y'").fetchone()[0], 0)
        alert = c.db().execute("SELECT * FROM alerts WHERE type = 'agent_flood'").fetchone()
        self.assertEqual(alert["severity"], "alto")
        c.client.post("/api/ingest", data="z", headers=headers)
        self.assertEqual(c.db().execute("SELECT occurrences FROM alerts WHERE id = ?", (alert["id"],)).fetchone()[0], 1,
                         "um alerta por hora, não um por envio")
        agentlimit.reset()

    def test_limit_setting(self):
        c = self.c
        c.post(f"/apps/{c.app_id}/limite", {"max_lines_per_min": "300000"})
        self.assertEqual(c.db().execute("SELECT max_lines_per_min FROM apps").fetchone()[0], 300000)
        self.assertEqual(c.post(f"/apps/{c.app_id}/limite", {"max_lines_per_min": "7"}).status_code, 400)


class TestAgentVersion(HardeningCase):
    def test_version_is_shown_and_outdated_flagged(self):
        c = self.c
        c.client.post("/api/ingest", data="", headers={"Authorization": f"Bearer {c.key}",
                                                       "User-Agent": "log-analyzer-agent/1.1"})
        html = c.admin.get(f"/apps/{c.app_id}").get_data(as_text=True)
        self.assertIn("versão 1.1: desatualizado", html)
        self.assertIn("reinstale", html)
        self.assertIn("Agentes na versão mais nova", c.admin.get("/guia").get_data(as_text=True))
        c.client.post("/api/ingest", data="", headers={"Authorization": f"Bearer {c.key}",
                                                       "User-Agent": f"log-analyzer-agent/{agent.AGENT_VERSION}"})
        self.assertIn(f"versão {agent.AGENT_VERSION}</span> a mais nova",
                      c.admin.get(f"/apps/{c.app_id}").get_data(as_text=True))

    def test_signature_is_served_and_install_has_the_updater(self):
        c = self.c
        sig = c.client.get("/agent.py.sig")
        self.assertEqual(sig.status_code, 200)
        with open(os.path.join(ROOT, "agent.py.sig")) as f:
            self.assertEqual(sig.get_data(as_text=True).strip(), f.read().strip())
        html = c.admin.get(f"/apps/{c.app_id}").get_data(as_text=True)
        self.assertIn("log-analyzer-atualizador.timer", html)
        self.assertIn(agent.AGENT_SIGNING_KEY, html)


if __name__ == "__main__":
    unittest.main()
