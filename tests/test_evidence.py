"""Selo de integridade, pacote de evidências, linha do tempo de um IP e comandos de bloqueio. Precisam do Flask."""

import hashlib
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

from webapp import create_app, evidence, integrity, monitor

from tests.test_notify import NotifyTestCase, compromise


class IntegrityTestCase(NotifyTestCase):
    def verify(self, app_id=None):
        with self.app.app_context():
            return integrity.verify(app_id or self.app_id)

    def tamper(self, sql, *params):
        with self.db() as conn:
            conn.execute(sql, params)

    def line_ids(self):
        return [r[0] for r in self.db().execute("SELECT id FROM log_lines WHERE app_id = ? ORDER BY id",
                                                (self.app_id,))]


class TestSeal(IntegrityTestCase):
    def test_every_way_of_storing_keeps_the_chain(self):
        self.assertTrue(self.verify()["ok"])            # o upload do setUp
        self.ingest(compromise("203.0.113.1"))
        self.ingest(["linha 1", "linha 2"])
        result = self.verify()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["checked"], len(self.line_ids()))

    def test_oldest_lines_leaving_is_not_tampering(self):
        with mock.patch.object(monitor, "MAX_LINES_PER_APP", 10):
            self.ingest([f"linha {i}" for i in range(25)])
            self.ingest(["mais uma"])
        self.assertEqual(len(self.line_ids()), 10)
        self.assertTrue(self.verify()["ok"])

    def test_clearing_lines_is_not_tampering(self):
        self.post(f"/apps/{self.app_id}/limpar")
        self.assertTrue(self.verify()["ok"])
        self.ingest(["depois de limpar"])
        self.assertTrue(self.verify()["ok"])

    def test_new_app_is_signed_from_the_start(self):
        app_id, _ = self.new_app("Vazia", client=self.admin)
        self.assertEqual(self.verify(app_id), {"ok": True, "checked": 0, "line": None, "problem": ""})


class TestTampering(IntegrityTestCase):
    def assert_broken(self, at_line=None):
        result = self.verify()
        self.assertFalse(result["ok"])
        if at_line:
            self.assertEqual(result["line"], at_line)
        return result

    def test_changed_line(self):
        ids = self.line_ids()
        self.tamper("UPDATE log_lines SET line = 'nada aconteceu aqui' WHERE id = ?", ids[9])
        self.assert_broken(at_line=10)

    def test_deleted_line_in_the_middle(self):
        ids = self.line_ids()
        self.tamper("DELETE FROM log_lines WHERE id = ?", ids[4])
        self.assert_broken(at_line=5)

    def test_deleted_last_lines(self):
        ids = self.line_ids()
        self.tamper("DELETE FROM log_lines WHERE id >= ?", ids[-3])
        self.assertIn("apagadas ou inseridas", self.assert_broken()["problem"])

    def test_deleted_first_lines(self):
        self.tamper("DELETE FROM log_lines WHERE id = ?", self.line_ids()[0])
        self.assert_broken(at_line=1)

    def test_inserted_line_is_not_sealed_by_a_restart(self):
        self.tamper("INSERT INTO log_lines (app_id, line, source) VALUES (?, 'linha forjada', 'agente')", self.app_id)
        create_app({"TESTING": True, "DATABASE": self.db_path, "SECRET_KEY": "teste"})    # reinício
        self.assertIn("sem selo", self.assert_broken()["problem"])

    def test_removed_signature(self):
        self.tamper("UPDATE apps SET chain_mac = NULL WHERE id = ?", self.app_id)
        self.assertIn("direto no banco", self.assert_broken()["problem"])

    def test_old_server_key_still_verifies(self):
        create_app({"TESTING": True, "DATABASE": self.db_path, "SECRET_KEY": "nova", "SECRET_KEY_FALLBACKS": ["teste"]})
        rotated = create_app({"TESTING": True, "DATABASE": self.db_path, "SECRET_KEY": "nova",
                              "SECRET_KEY_FALLBACKS": ["teste"]})
        with rotated.app_context():
            self.assertTrue(integrity.verify(self.app_id)["ok"])

    def test_daily_check_opens_one_critical_alert(self):
        self.tamper("UPDATE log_lines SET line = 'x' WHERE id = ?", self.line_ids()[2])
        now = time.time()
        self.run_notifier(now)
        alert = self.db().execute("SELECT * FROM alerts WHERE type = 'log_tampered'").fetchone()
        self.assertEqual((alert["severity"], alert["ip"]), ("critico", "-"))
        self.run_notifier(now + notify_cooldown())
        self.assertIn("Log adulterado", self.outbox[-1]["Subject"])
        self.run_notifier(now + 2 * integrity.CHECK_EVERY)
        self.assertEqual(self.db().execute("SELECT occurrences FROM alerts WHERE id = ?",
                                           (alert["id"],)).fetchone()[0], 1, "avisa quando quebra, não todo dia")

    def test_manual_check_from_the_app_page(self):
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com"), bob)
        html = self.post(f"/apps/{self.app_id}/integridade", client=bob, follow_redirects=True).get_data(as_text=True)
        self.assertIn("Selo conferido", html)
        self.tamper("DELETE FROM log_lines WHERE id = ?", self.line_ids()[3])
        html = self.post(f"/apps/{self.app_id}/integridade", follow_redirects=True).get_data(as_text=True)
        self.assertIn("quebrou na linha 4", html)
        self.assertIn("Quebrado", html)


def notify_cooldown():
    from webapp import notify
    return notify.COOLDOWN + 1


class TestEvidencePackage(IntegrityTestCase):
    def setUp(self):
        super().setUp()
        self.ingest(compromise("203.0.113.7") + [
            "Nov 22 10:02:00 web01 sshd[5]: Failed password for root from 203.0.113.70 port 1 ssh2"])
        self.alert_id = self.db().execute("SELECT id FROM alerts WHERE ip = '203.0.113.7' AND type = 'ssh_compromise'"
                                          ).fetchone()[0]
        self.post(f"/alertas/{self.alert_id}", {"action": "assumir"})

    def download(self, client=None):
        response = (client or self.admin).get(f"/alertas/{self.alert_id}/evidencias")
        self.assertEqual(response.status_code, 200)
        return response

    def test_package_contents_and_checksums(self):
        response = self.download()
        z = zipfile.ZipFile(io.BytesIO(response.data))
        prefix = f"evidencias-alerta-{self.alert_id}/"
        names = {n[len(prefix):] for n in z.namelist()}
        self.assertEqual(names, {"alerta.json", "linhas.log", "selos.csv", "integridade.json", "LEIA-ME.txt",
                                 "SHA256SUMS"})
        for line in z.read(prefix + "SHA256SUMS").decode().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256(z.read(prefix + name)).hexdigest(), digest, name)
        lines = z.read(prefix + "linhas.log").decode().splitlines()
        self.assertEqual(len(lines), 7)
        self.assertTrue(all("203.0.113.7 " in line for line in lines), "203.0.113.70 é outro IP")
        info = json.loads(z.read(prefix + "alerta.json"))
        self.assertEqual(info["responsavel"], "alice@exemplo.com")
        self.assertEqual([h["o_que"] for h in info["historico"]], ["criado", "atribuido"])
        self.assertTrue(json.loads(z.read(prefix + "integridade.json"))["cadeia_intacta"])
        self.assertEqual(len(z.read(prefix + "selos.csv").decode().splitlines()), 8)

    def test_package_hash_goes_to_the_activity_log(self):
        response = self.download()
        digest = hashlib.sha256(response.data).hexdigest()
        self.assertEqual(response.headers["X-Evidence-SHA256"], digest)
        detail = self.db().execute("SELECT detail FROM audit_events WHERE action = 'evidencias_exportadas'"
                                   ).fetchone()[0]
        self.assertIn(digest, detail)

    def test_analyst_can_download_other_org_cannot(self):
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com"), bob)
        self.download(bob)
        eve = self.new_client("eve@exemplo.com")
        self.assertEqual(eve.get(f"/alertas/{self.alert_id}/evidencias").status_code, 404)

    def test_agent_alert_package_has_the_lines_before_it(self):
        self.ingest(headers={"X-LA-Event": "truncated"})
        alert_id = self.db().execute("SELECT id FROM alerts WHERE type = 'log_cleared'").fetchone()[0]
        z = zipfile.ZipFile(io.BytesIO(self.admin.get(f"/alertas/{alert_id}/evidencias").data))
        lines = z.read(f"evidencias-alerta-{alert_id}/linhas.log").decode().splitlines()
        self.assertEqual(len(lines), len(self.line_ids()))


class TestTimelineAndBlocking(IntegrityTestCase):
    def test_timeline_across_apps(self):
        web_id, web_key = self.new_app("Site", kind="web", client=self.admin)
        self.ingest(compromise("198.51.100.9"))
        self.ingest(['198.51.100.9 - - [22/Nov/2026:10:00:00 -0300] "GET /.env HTTP/1.1" 200 10 "-" "curl"'],
                    key=web_key)
        html = self.admin.get("/ip/198.51.100.9").get_data(as_text=True)
        self.assertIn("Login aceito depois de brute force", html)
        self.assertIn("Arquivo sensível exposto", html)
        self.assertIn("Site · L1", html)
        self.assertIn("sudo ufw insert 1 deny from 198.51.100.9", html)

    def test_timeline_is_per_organization_and_validates_ip(self):
        self.ingest(compromise("198.51.100.9"))
        eve = self.new_client("eve@exemplo.com")
        html = eve.get("/ip/198.51.100.9").get_data(as_text=True)
        self.assertIn("Nenhum alerta para este IP", html)
        self.assertNotIn("Failed password", html)
        self.assertEqual(self.admin.get("/ip/1.2.3.4;rm").status_code, 404)

    def test_block_commands_only_for_real_ips(self):
        self.assertIn("ip6tables", evidence.block_commands("2001:db8::1")[1])
        self.assertEqual(evidence.block_commands("1.2.3.4; rm -rf /"), [])
        self.assertEqual(evidence.block_commands("*"), [])
        self.assertEqual(evidence.block_commands("-"), [])

    def test_ip_pattern_is_a_whole_word(self):
        pattern = evidence.ip_pattern("1.2.3.4")
        self.assertTrue(pattern.search("from 1.2.3.4 port 22"))
        self.assertTrue(pattern.search("rhost=1.2.3.4."))
        for other in ("11.2.3.4", "1.2.3.40", "1.2.3.4.5"):
            self.assertFalse(pattern.search(f"from {other} port"), other)


if __name__ == "__main__":
    unittest.main()
