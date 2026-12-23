"""Nada vaza: cada rota da aplicação, sem login e por alguém de outra organização. Precisam do Flask.

Em vez de testar rota por rota (e esquecer as novas), este teste percorre o mapa de rotas inteiro:
toda rota criada no futuro entra aqui sozinha.
"""

import re
import unittest

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt") from None

from tests.test_notify import NotifyTestCase, compromise
from tests.test_webapp import PASSWORD

PUBLIC = {"static", "auth.login", "auth.register", "auth.forgot_password", "auth.reset_link", "auth.reset_password",
          "auth.verify_2fa", "auth.setup_2fa", "monitor.agent_script", "monitor.health", "team.accept",
          "monitor.ingest", "watch.report_files", "monitor.agent_signature", "devices.not_me_link",
          "devices.not_me"}
ATTACKER_IP = "203.0.113.66"


class TestNothingLeaks(NotifyTestCase):
    def setUp(self):
        super().setUp()
        self.ingest(compromise(ATTACKER_IP))
        self.post("/iscas", {"kind": "credencial", "label": "isca secreta da alice"})
        self.post(f"/apps/{self.app_id}/integridade")
        db = self.db()
        self.ids = {
            "app_id": self.app_id,
            "alert_id": db.execute("SELECT id FROM alerts WHERE ip = ?", (ATTACKER_IP,)).fetchone()[0],
            "canary_id": db.execute("SELECT id FROM canaries").fetchone()[0],
            "user_id": self.user_id("alice@exemplo.com"),
            "org_id": self.org_of("alice@exemplo.com"),
            "invite_id": 1,
        }
        self.token = db.execute("SELECT token FROM canaries").fetchone()[0]
        # O que é da alice e não pode aparecer para mais ninguém.
        self.secrets = [ATTACKER_IP, "alice@exemplo.com", "Servidor de teste", self.token, "isca secreta da alice",
                        self.key]

    def urls(self):
        for rule in self.app.url_map.iter_rules():
            url = rule.rule.replace("<path:ip>", ATTACKER_IP).replace("<token>", "token-inventado")
            url = re.sub(r"<(?:int:)?(\w+)>", lambda m: str(self.ids.get(m[1], 1)), url)
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                yield rule.endpoint, method, url

    def counts(self):
        db = self.db()
        return [db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("apps", "alerts", "log_lines", "canaries", "memberships", "orgs", "incident_steps")]

    def sweep(self, client, who):
        before = self.counts()
        problems = []
        for endpoint, method, url in self.urls():
            if endpoint in ("auth.logout",):
                continue
            data = {"csrf_token": self.csrf(client)} if method == "POST" else None
            response = client.open(url, method=method, data=data)
            body = response.get_data(as_text=True) if response.status_code == 200 else ""
            leaked = [s for s in self.secrets if s in body]
            if leaked:
                problems.append((endpoint, method, response.status_code, leaked))
            elif endpoint not in PUBLIC and who == "anônimo" and response.status_code == 200:
                problems.append((endpoint, method, 200, "sem login"))
        self.assertEqual(problems, [], f"{who} viu dados da alice")
        self.assertEqual(self.counts()[:4], before[:4], f"{who} mudou dados da alice")

    def test_anonymous_sees_nothing(self):
        self.sweep(self.app.test_client(), "anônimo")

    def test_other_organization_sees_and_changes_nothing(self):
        eve = self.new_client("eve@exemplo.com")
        self.sweep(eve, "outra organização")
        db = self.db()
        self.assertEqual(db.execute("SELECT COUNT(*) FROM memberships WHERE user_id = ?",
                                    (self.user_id("eve@exemplo.com"),)).fetchone()[0], 1)
        self.assertEqual(db.execute("SELECT status FROM alerts WHERE id = ?", (self.ids["alert_id"],)).fetchone()[0],
                         "novo")


class TestPrivacyDetails(NotifyTestCase):
    def test_exports_and_evidence_are_never_cached(self):
        self.ingest(compromise(ATTACKER_IP))
        alert_id = self.db().execute("SELECT id FROM alerts WHERE ip = ?", (ATTACKER_IP,)).fetchone()[0]
        for url in (f"/alertas/{alert_id}/evidencias", "/organizacao/exportar", f"/apps/{self.app_id}/relatorio.json"):
            self.assertEqual(self.admin.get(url).headers["Cache-Control"], "no-store", url)
        self.assertNotIn("no-store", self.admin.get("/static/app.css").headers.get("Cache-Control", ""))

    def test_reset_token_leaves_the_address(self):
        response = self.client.get("/senha/nova/token-qualquer")
        self.assertEqual(response.location, "/senha/nova")

    def test_server_logs_mask_emails(self):
        from webapp import mailer

        self.assertEqual(mailer.masked("alice@exemplo.com"), "a***@exemplo.com")
        self.app.config.update(TESTING=False, SMTP_HOST="", MAIL_CONSOLE=False)
        with self.app.app_context(), self.assertLogs(self.app.logger, "WARNING") as logs:
            mailer.send("alice@exemplo.com", "x", "y")
        self.assertNotIn("alice@exemplo.com", "\n".join(logs.output))

    def test_notifications_do_not_carry_private_details(self):
        self.post("/iscas", {"kind": "credencial", "label": "isca"})
        token = self.db().execute("SELECT token FROM canaries").fetchone()[0]
        self.ingest([f"Dec 18 10:00:00 web01 sshd[9]: Failed password for {token} from 198.51.100.4 port 1 ssh2"])
        self.client.post("/api/arquivos", json={"changes": [{"path": "/root/.ssh/authorized_keys", "change": "alterado",
                                                             "detail": {"chaves_novas": ["SHA256:abc ana@casa"]}}]},
                         headers={"Authorization": f"Bearer {self.key}"})
        self.connect_telegram()
        self.run_notifier()
        sent = self.outbox[-1].get_content() + "".join(m["text"] for m in self.telegram_box)
        for private in (token, "ana@casa", "SHA256:abc"):
            self.assertNotIn(private, sent)
        history = " ".join(r[0] for r in self.db().execute("SELECT note FROM alert_events"))
        self.assertNotIn(token, history, "o analista não descobre a isca pelo histórico")

    def test_delete_own_account(self):
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com", role="admin"), bob)
        bob_id = self.user_id("bob@exemplo.com")
        self.post("/conta/excluir", {"confirm": "EXCLUIR", "password": "errada demais aqui"}, client=bob)
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM users WHERE id = ?", (bob_id,)).fetchone()[0], 1)
        self.post("/conta/excluir", {"confirm": "EXCLUIR", "password": PASSWORD}, client=bob)
        db = self.db()
        self.assertEqual(db.execute("SELECT COUNT(*) FROM users WHERE email = 'bob@exemplo.com'").fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM orgs WHERE name LIKE '%bob%'").fetchone()[0], 0,
                         "a organização em que ele estava sozinho foi junto")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM apps WHERE id = ?", (self.app_id,)).fetchone()[0], 1,
                         "a organização com outras pessoas continua")

    def test_sole_admin_must_promote_someone_first(self):
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com"), bob)
        html = self.post("/conta/excluir", {"confirm": "EXCLUIR", "password": PASSWORD},
                         follow_redirects=True).get_data(as_text=True)
        self.assertIn("Você é o único administrador", html)
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM users WHERE email = 'alice@exemplo.com'"
                                           ).fetchone()[0], 1)

    def test_old_personal_data_is_pruned(self):
        import time

        from webapp import privacy
        db = self.db()
        db.execute("INSERT INTO auth_failures (key, at) VALUES ('login-ip:1.2.3.4', ?)", (time.time() - 3 * 86400,))
        db.execute("INSERT INTO audit_events (org_id, action, ip, at) VALUES (NULL, 'velho', '1.2.3.4', "
                   "datetime('now', '-400 days'))")
        db.commit()
        with self.app.app_context():
            privacy.prune(time.time())
        db = self.db()
        self.assertEqual(db.execute("SELECT COUNT(*) FROM auth_failures WHERE key = 'login-ip:1.2.3.4'").fetchone()[0], 0)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_events WHERE action = 'velho'").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
