"""Avisos imediatos (e-mail e Telegram), integridade do agente e separação por organização. Precisam do Flask."""

import json
import os
import re
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt") from None

from webapp import create_app, crypto, notify, telegram

from tests.test_security import SecurityTestCase
from tests.test_webapp import PASSWORD, WebAppTestCase

TOKEN = "123456789:AAEabcdefghijklmnopqrstuvwxyz012345"


def compromise(ip: str, failures: int = 6) -> list[str]:
    """Brute force seguido de login aceito: o alerta crítico."""
    lines = [f"Nov 22 10:00:{i:02d} web01 sshd[{900 + i}]: Failed password for root from {ip} port {40000 + i} ssh2"
             for i in range(failures)]
    lines.append(f"Nov 22 10:01:00 web01 sshd[999]: Accepted password for root from {ip} port 41000 ssh2")
    return lines


def bruteforce(ip: str) -> list[str]:
    return compromise(ip)[:-1]


class NotifyTestCase(SecurityTestCase):
    def setUp(self):
        super().setUp()
        self.app.config["PUBLIC_URL"] = "https://logs.exemplo.com"
        self.outbox = self.app.extensions["outbox"]
        self.telegram_box = self.app.extensions["telegram_outbox"]
        self.outbox.clear()

    def ingest(self, lines=(), headers=None, key=None):
        response = self.client.post("/api/ingest", data="\n".join(lines),
                                    headers={"Authorization": f"Bearer {key or self.key}", **(headers or {})})
        self.assertEqual(response.status_code, 200)
        self.admin.get("/alertas")             # nos testes a análise é síncrona: roda na próxima leitura
        return response

    def end_cooldown(self):
        with self.db() as conn:
            conn.execute("UPDATE notify_settings SET last_attempt_at = 0")

    def run_notifier(self, now=None):
        with self.app.app_context():
            notify.run_once(now)

    def pending(self):
        return self.db().execute("SELECT COUNT(*) FROM alerts WHERE notify_reason IS NOT NULL").fetchone()[0]

    def configure(self, client=None, **fields):
        data = {"min_severity": "critico", "silence_minutes": "30", "email_enabled": "1", "weekly": "1", **fields}
        if data["email_enabled"] is None:
            del data["email_enabled"]
        return self.post("/avisos/config", data, client=client)

    def connect_telegram(self):
        updates = {"ok": True, "result": [{"message": {"chat": {"id": -100123, "title": "Equipe SOC"}}}]}
        with mock.patch.object(telegram, "_call", return_value=updates):
            return self.post("/avisos/telegram", {"token": TOKEN}, follow_redirects=True)


class TestAttackNotifications(NotifyTestCase):
    def test_uploaded_file_does_not_notify(self):
        # O setUp enviou o sample_auth.log, que tem um login depois de brute force.
        critical = self.db().execute("SELECT COUNT(*) FROM alerts WHERE severity = 'critico'").fetchone()[0]
        self.assertGreater(critical, 0)
        self.run_notifier()
        self.assertEqual(self.outbox, [])

    def test_compromise_from_agent_sends_email_with_link_and_first_step(self):
        self.ingest(compromise("203.0.113.99"))
        self.run_notifier()
        self.assertEqual(len(self.outbox), 1)
        message = self.outbox[0]
        self.assertEqual(message["To"], "alice@exemplo.com")
        self.assertIn("Crítico: Login aceito depois de brute force", message["Subject"])
        body = message.get_content()
        alert_id = self.db().execute("SELECT id FROM alerts WHERE ip = '203.0.113.99' AND type = 'ssh_compromise'"
                                     ).fetchone()[0]
        self.assertIn(f"https://logs.exemplo.com/incidentes/{alert_id}", body)   # invasão: direto à resposta
        self.assertIn("IP 203.0.113.99", body)
        self.assertIn("O que fazer agora: Isole o servidor", body)
        self.assertEqual(self.pending(), 0)
        log = self.db().execute("SELECT channel, ok FROM notify_log").fetchall()
        self.assertEqual([tuple(r) for r in log], [("email", 1)])

    def test_severity_threshold(self):
        self.ingest(bruteforce("198.51.100.50"))
        self.run_notifier()
        self.assertEqual(self.outbox, [], "brute force é alto; o padrão só avisa crítico")
        self.configure(min_severity="alto")
        self.ingest(bruteforce("198.51.100.51"))
        self.run_notifier()
        self.assertEqual(len(self.outbox), 1)
        self.assertIn("198.51.100.51", self.outbox[0].get_content())
        self.assertNotIn("198.51.100.50", self.outbox[0].get_content(), "o que já existia não vira aviso depois")

    def test_many_alerts_become_one_message_and_respect_cooldown(self):
        lines = [line for n in range(12) for line in compromise(f"198.18.0.{n + 1}")]
        self.ingest(lines)
        now = time.time()
        self.run_notifier(now)
        self.assertEqual(len(self.outbox), 1)
        self.assertIn("12 alertas", self.outbox[0]["Subject"])
        self.assertIn("e mais 2 alerta(s)", self.outbox[0].get_content())

        self.ingest(compromise("192.0.2.200"))
        self.run_notifier(now + 60)
        self.assertEqual(len(self.outbox), 1, "dentro dos 5 min espera para juntar")
        self.run_notifier(now + notify.COOLDOWN + 1)
        self.assertEqual(len(self.outbox), 2)
        self.assertIn("192.0.2.200", self.outbox[1].get_content())

    def test_resolved_alert_that_comes_back_notifies_again(self):
        self.ingest(compromise("203.0.113.77"))
        now = time.time()
        self.run_notifier(now)
        alert_id = self.db().execute("SELECT id FROM alerts WHERE ip = '203.0.113.77' AND severity = 'critico'"
                                     ).fetchone()[0]
        self.post(f"/incidentes/{alert_id}/revisao", {"root_cause": "senha fraca", "data_exposed": "nao"})
        self.post(f"/alertas/{alert_id}", {"action": "atualizar", "status": "resolvido", "note": "senha trocada"})
        self.ingest(compromise("203.0.113.77"))
        self.run_notifier(now + notify.COOLDOWN + 1)
        self.assertEqual(len(self.outbox), 2)
        self.assertIn("reaberto", self.outbox[1].get_content())

    def test_each_member_chooses_email(self):
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com"), bob)
        self.outbox.clear()                    # o e-mail do convite
        self.ingest(compromise("203.0.113.10"))
        now = time.time()
        self.run_notifier(now)
        self.assertEqual(sorted(m["To"] for m in self.outbox), ["alice@exemplo.com", "bob@exemplo.com"])
        self.assertEqual(self.post("/avisos/meu-email", {"notify_email": "0"}, client=bob).status_code, 302)
        self.ingest(compromise("203.0.113.11"))
        self.run_notifier(now + notify.COOLDOWN + 1)
        self.assertEqual(self.outbox[-1]["To"], "alice@exemplo.com")
        self.assertEqual(len(self.outbox), 3)

    def test_no_channel_does_not_pile_up(self):
        self.configure(email_enabled=None)
        self.ingest(compromise("203.0.113.20"))
        self.run_notifier()
        self.assertEqual(self.outbox, [])
        self.assertEqual(self.pending(), 0, "sem canal, não guarda para mandar uma enxurrada depois")


class TestTelegram(NotifyTestCase):
    def test_connect_finds_chat_and_stores_token_encrypted(self):
        html = self.connect_telegram().get_data(as_text=True)
        self.assertIn("Telegram pronto", html)
        self.assertIn("Equipe SOC", html)
        self.assertNotIn(TOKEN, html)
        row = self.db().execute("SELECT telegram_token, telegram_chat FROM notify_settings").fetchone()
        self.assertTrue(row["telegram_token"].startswith("enc:"))
        self.assertNotIn(TOKEN, row["telegram_token"])
        self.assertEqual(row["telegram_chat"], "-100123")

    def test_alert_goes_to_telegram(self):
        self.connect_telegram()
        self.ingest(compromise("203.0.113.30"))
        self.run_notifier()
        self.assertEqual(len(self.telegram_box), 1)
        self.assertEqual(self.telegram_box[0]["chat"], "-100123")
        self.assertIn("🔴 Crítico · Login aceito depois de brute force", self.telegram_box[0]["text"])

    def test_failed_delivery_is_logged_and_retried(self):
        self.connect_telegram()
        self.configure(email_enabled=None)
        self.ingest(compromise("203.0.113.31"))
        now = time.time()
        with mock.patch.object(notify, "_send_telegram", side_effect=telegram.TelegramError("sem rede")):
            self.run_notifier(now)
        self.assertEqual(self.pending(), 1, "nada entregue: continua pendente")
        page = self.admin.get("/avisos").get_data(as_text=True)
        self.assertIn("A última entrega falhou", page)
        self.run_notifier(now + notify.COOLDOWN + 1)
        self.assertEqual(self.pending(), 0)
        self.assertEqual(len(self.telegram_box), 1)

    def test_invalid_token_is_rejected_without_network(self):
        with mock.patch.object(telegram, "_call") as call:
            html = self.post("/avisos/telegram", {"token": "https://evil.example/x"},
                             follow_redirects=True).get_data(as_text=True)
        call.assert_not_called()
        self.assertIn("não parece um token", html)

    def test_token_cannot_reach_another_host(self):
        with self.assertRaises(telegram.TelegramError):
            telegram._call("1/../../evil.example", "getMe", {})

    def test_test_button_sends_to_requester_and_is_rate_limited(self):
        self.connect_telegram()
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com", role="admin"), bob)
        self.outbox.clear()
        html = self.post("/avisos/teste", follow_redirects=True).get_data(as_text=True)
        self.assertIn("Teste enviado por e-mail e Telegram", html)
        self.assertEqual([m["To"] for m in self.outbox], ["alice@exemplo.com"])
        for _ in range(notify.TEST_LIMIT):
            html = self.post("/avisos/teste", follow_redirects=True).get_data(as_text=True)
        self.assertIn("Muitos testes seguidos", html)

    def test_server_key_rotation_keeps_token_readable(self):
        self.connect_telegram()
        app = create_app({"TESTING": True, "DATABASE": self.db_path, "SECRET_KEY": "chave-nova",
                          "SECRET_KEY_FALLBACKS": ["teste"]})
        stored = self.db().execute("SELECT telegram_token FROM notify_settings").fetchone()[0]
        only_new = create_app({"TESTING": True, "DATABASE": self.db_path, "SECRET_KEY": "chave-nova"})
        with only_new.app_context():
            self.assertEqual(crypto.decrypt(stored), TOKEN)
        del app


class TestPermissions(NotifyTestCase):
    def test_analyst_sees_settings_but_cannot_change_them(self):
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com"), bob)
        page = bob.get("/avisos").get_data(as_text=True)
        self.assertIn("Só administradores mudam esta configuração", page)
        self.assertNotIn('name="token"', page)
        for url in ("/avisos/config", "/avisos/telegram", "/avisos/telegram/conversa", "/avisos/telegram/remover",
                    "/avisos/teste"):
            self.assertEqual(self.post(url, {"min_severity": "baixo", "silence_minutes": "0"}, client=bob).status_code,
                             403, url)
        self.assertEqual(self.post("/avisos/meu-email", {"notify_email": "0"}, client=bob).status_code, 302)

    def test_settings_and_deliveries_are_per_organization(self):
        self.connect_telegram()
        self.ingest(compromise("203.0.113.40"))
        self.run_notifier()
        intruder = self.new_client("eve@exemplo.com")
        page = intruder.get("/avisos").get_data(as_text=True)
        self.assertNotIn("Equipe SOC", page)
        self.assertNotIn("203.0.113.40", page)
        self.assertIn("Nenhum aviso enviado ainda", page)

    def test_invalid_choices_are_rejected(self):
        self.assertEqual(self.configure(min_severity="tudo").status_code, 400)
        self.assertEqual(self.configure(silence_minutes="7").status_code, 400)


class TestAgentIntegrity(NotifyTestCase):
    HEARTBEAT = {"X-LA-Heartbeat": "60"}

    def silent_alert(self):
        return self.db().execute("SELECT * FROM alerts WHERE type = 'agent_silent'").fetchone()

    def test_agent_that_stops_raises_alert_and_notifies_when_back(self):
        self.ingest(headers=self.HEARTBEAT)
        now = time.time()
        self.run_notifier(now + 29 * 60)
        self.assertIsNone(self.silent_alert(), "30 min é o padrão")
        self.run_notifier(now + 31 * 60)
        alert = self.silent_alert()
        self.assertEqual((alert["status"], alert["ip"], alert["severity"]), ("novo", "-", "alto"))
        self.assertIn("O agente parou de enviar logs", self.outbox[-1]["Subject"])
        self.assertIn("Nenhum contato há 31 min", self.outbox[-1].get_content())
        self.assertIn("Agente sem sinal", self.admin.get(f"/apps/{self.app_id}").get_data(as_text=True))

        self.run_notifier(now + 60 * 60)
        self.assertEqual(len(self.outbox), 1, "o mesmo silêncio avisa uma vez só")

        self.ingest(headers=self.HEARTBEAT)
        self.end_cooldown()
        self.run_notifier()
        self.assertIn("voltou a enviar logs", self.outbox[-1]["Subject"])
        self.assertIn("sem sinal", self.outbox[-1].get_content())
        self.assertIn("Agente conectado", self.admin.get(f"/apps/{self.app_id}").get_data(as_text=True))
        page = self.admin.get(f"/alertas/{alert['id']}").get_data(as_text=True)
        self.assertIn("o agente voltou a enviar", page)
        self.assertIn("Este alerta vem do agente", page)

    def test_agent_without_heartbeat_is_not_watched(self):
        self.ingest(["linha qualquer"])       # agente antigo: sem o cabeçalho de sinal de vida
        self.run_notifier(time.time() + 24 * 3600)
        self.assertIsNone(self.silent_alert())

    def test_silence_warning_can_be_turned_off(self):
        self.configure(silence_minutes="0")
        self.ingest(headers=self.HEARTBEAT)
        self.run_notifier(time.time() + 24 * 3600)
        self.assertIsNone(self.silent_alert())

    def test_log_wiped_on_server_always_notifies(self):
        self.ingest(headers={**self.HEARTBEAT, "X-LA-Event": "truncated",
                             "X-LA-Event-Detail": "/var/log/auth.log tinha 5000 bytes lidos e agora tem 0\x07"})
        alert = self.db().execute("SELECT * FROM alerts WHERE type = 'log_cleared'").fetchone()
        self.assertEqual(alert["status"], "novo")
        now = time.time()
        self.run_notifier(now)
        self.assertIn("Log apagado ou zerado", self.outbox[-1]["Subject"])
        body = self.outbox[-1].get_content()
        self.assertIn("tinha 5000 bytes lidos e agora tem 0.", body)
        self.assertNotIn("\x07", body)

        # Falso positivo (ex.: logrotate com copytruncate): registra, mas não avisa de novo.
        self.post(f"/alertas/{alert['id']}", {"action": "atualizar", "status": "falso_positivo",
                                              "note": "logrotate usa copytruncate"})
        self.ingest(headers={"X-LA-Event": "truncated"})
        self.run_notifier(now + notify.COOLDOWN + 1)
        self.assertEqual(len(self.outbox), 1)
        alert = self.db().execute("SELECT * FROM alerts WHERE id = ?", (alert["id"],)).fetchone()
        self.assertEqual((alert["status"], alert["occurrences"]), ("falso_positivo", 2))

    def test_resolved_integrity_alert_reopens(self):
        self.ingest(headers={"X-LA-Event": "missing"})
        alert_id = self.db().execute("SELECT id FROM alerts WHERE type = 'log_cleared'").fetchone()[0]
        self.post(f"/alertas/{alert_id}", {"action": "atualizar", "status": "resolvido", "note": "foi o deploy"})
        self.ingest(headers={"X-LA-Event": "missing"})
        row = self.db().execute("SELECT status, notify_reason FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        self.assertEqual(tuple(row), ("novo", "reaberto"))

    def test_unknown_event_is_ignored(self):
        self.ingest(headers={"X-LA-Event": "<script>"})
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM alerts WHERE ip = '-'").fetchone()[0], 0)

    def test_heartbeat_header_is_clamped(self):
        self.ingest(headers={"X-LA-Heartbeat": "1"})
        self.assertEqual(self.db().execute("SELECT agent_heartbeat FROM apps WHERE id = ?",
                                           (self.app_id,)).fetchone()[0], 10)


class TestSeparation(WebAppTestCase):
    """Cadastro só por convite e uma organização por cliente."""

    def setUp(self):
        super().setUp()
        self.signup("admin@exemplo.com")
        self.app.config["ALLOW_SIGNUP"] = False

    def invite_link(self, email):
        html = self.post("/equipe/convites", {"email": email, "role": "admin"}).get_data(as_text=True)
        return re.search(r'id="invite-link" class="key">https?://[^/]+([^<]+)<', html).group(1)

    def test_closed_signup_only_accepts_invited_email(self):
        guest = self.app.test_client()
        self.assertEqual(guest.get("/cadastro").status_code, 404)
        path = self.invite_link("joao@exemplo.com")
        self.assertEqual(guest.get(f"/cadastro?next={path}").status_code, 200)
        self.assertIn("Criar conta", guest.get(f"/entrar?next={path}").get_data(as_text=True))
        wrong = self.post("/cadastro", {"email": "outro@exemplo.com", "password": PASSWORD, "confirm": PASSWORD,
                                        "next": path}, client=guest)
        self.assertIn("use o mesmo e-mail que recebeu o convite", wrong.get_data(as_text=True))
        ok = self.post("/cadastro", {"email": "joao@exemplo.com", "password": PASSWORD, "confirm": PASSWORD,
                                     "next": path}, client=guest)
        self.assertEqual(ok.status_code, 302)

    def test_used_or_fake_invite_does_not_open_signup(self):
        guest = self.app.test_client()
        self.assertEqual(guest.get("/cadastro?next=/convite/inventado").status_code, 404)
        self.assertNotIn("Criar conta", guest.get("/entrar").get_data(as_text=True))

    def test_new_organization_is_separate(self):
        self.new_app("Servidor antigo")
        response = self.post("/organizacoes/nova", {"name": "Loja do João"}, follow_redirects=True)
        html = response.get_data(as_text=True)
        self.assertIn("Organização Loja do João criada", html)
        self.assertNotIn("Servidor antigo", html)
        role = self.db().execute("SELECT m.role FROM memberships m JOIN orgs ON orgs.id = m.org_id "
                                 "WHERE orgs.name = 'Loja do João'").fetchone()[0]
        self.assertEqual(role, "admin")
        self.assertEqual(self.post("/organizacoes/nova", {"name": ""}).status_code, 302)
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM orgs").fetchone()[0], 2)


class FakeTelegram(BaseHTTPRequestHandler):
    """Imita a API do Telegram: o caminho é /bot<token>/<método>."""
    sent = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        token, method = self.path[len("/bot"):].split("/")
        if token != TOKEN:
            return self.reply(401, {"ok": False, "description": "Unauthorized"})
        if method == "getUpdates":
            return self.reply(200, {"ok": True, "result": [
                {"message": {"chat": {"id": 1, "first_name": "Velha"}}},
                {"my_chat_member": {"chat": {"id": -200, "title": "Grupo SOC"}}}]})
        if body.get("chat_id") == "-404":
            return self.reply(400, {"ok": False, "description": "Bad Request: chat not found"})
        if body.get("chat_id") == "-302":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/roubar")
            self.end_headers()
            return None
        FakeTelegram.sent.append(body)
        return self.reply(200, {"ok": True, "result": {}})

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class TestTelegramClient(unittest.TestCase):
    """O cliente do Telegram contra um servidor de mentira (sem internet)."""

    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeTelegram)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.api = mock.patch.object(telegram, "API", f"http://127.0.0.1:{cls.server.server_address[1]}")
        cls.api.start()

    @classmethod
    def tearDownClass(cls):
        cls.api.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeTelegram.sent = []

    def test_find_chat_takes_the_most_recent(self):
        self.assertEqual(telegram.find_chat(TOKEN), ("-200", "Grupo SOC"))

    def test_send_and_long_text_is_cut(self):
        telegram.send(TOKEN, "-200", "x" * 5000)
        self.assertEqual(len(FakeTelegram.sent[0]["text"]), telegram.MAX_TEXT)
        self.assertTrue(FakeTelegram.sent[0]["disable_web_page_preview"])

    def test_errors_are_explained(self):
        cases = [
            (lambda: telegram.send("987654321:" + "B" * 35, "-200", "oi"), "token recusado"),
            (lambda: telegram.send(TOKEN, "-404", "oi"), "conversa não encontrada"),
            (lambda: telegram.send(TOKEN, "-302", "oi"), "recusou"),
            (lambda: telegram.send(TOKEN, "chat; DROP", "oi"), "conversa em formato inválido"),
        ]
        for call, expected in cases:
            with self.assertRaises(telegram.TelegramError) as ctx:
                call()
            self.assertIn(expected, str(ctx.exception))

    def test_no_connection(self):
        with mock.patch.object(telegram, "API", "http://127.0.0.1:1"), self.assertRaises(telegram.TelegramError) as ctx:
            telegram.send(TOKEN, "-200", "oi")
        self.assertIn("sem conexão", str(ctx.exception))


class TestHealth(unittest.TestCase):
    def test_health_endpoint(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app({"TESTING": True, "DATABASE": os.path.join(tmp.name, "x.db"), "SECRET_KEY": "x"})
        response = app.test_client().get("/saude")
        self.assertEqual((response.status_code, response.get_json()), (200, {"ok": True}))


if __name__ == "__main__":
    unittest.main()
