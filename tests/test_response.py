"""Bloqueio pelo painel, primeira vez de um IP numa conta e resumo semanal."""

import os
import time
import unittest
from datetime import datetime
from unittest import mock

import agent

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    flask = None


def accepted(user, ip, port=1):
    return f"Dec 23 10:00:00 web01 sshd[{port}]: Accepted password for {user} from {ip} port {port} ssh2"


class TestAgentFirewall(unittest.TestCase):
    """Só biblioteca padrão: o que o agente põe no nftables."""

    def test_script_only_takes_real_ips(self):
        script, refused = agent.nft_script(["203.0.113.5", "2001:db8::7", "127.0.0.1", "x; flush ruleset",
                                            "ff02::1", "198.51.100.9"], protect=("198.51.100.9",))
        self.assertIn("add element inet log_analyzer bloqueados4 { 203.0.113.5 }", script)
        self.assertIn("add element inet log_analyzer bloqueados6 { 2001:db8::7 }", script)
        self.assertEqual(refused, ["127.0.0.1", "x; flush ruleset", "ff02::1", "198.51.100.9"])
        self.assertNotIn("flush ruleset", script)
        self.assertNotIn("delete", script, "nunca apaga as regras de outros")

    def test_empty_list_unblocks_everyone(self):
        script, _ = agent.nft_script([])
        self.assertIn("flush set inet log_analyzer bloqueados4", script)
        self.assertNotIn("add element", script)

    def test_missing_nft(self):
        with mock.patch.dict(os.environ, {"PATH": "/nada"}), self.assertRaises(agent.FirewallError) as ctx:
            agent.apply_blocks(["203.0.113.5"])
        self.assertIn("nftables", str(ctx.exception))

    def test_blocker_reports_what_it_applied(self):
        blocker = agent.Blocker("http://127.0.0.1:1")
        self.assertEqual(blocker.headers()["X-LA-Block-Applied"], "-1")
        with mock.patch.object(agent, "apply_blocks", return_value=[]) as apply:
            blocker.handle({"recebidas": 0, "bloqueios": {"versao": 7, "ips": ["203.0.113.5"]}})
        apply.assert_called_once()
        self.assertEqual((blocker.applied, blocker.status), (7, "ok (1 IPs)"))
        with mock.patch.object(agent, "apply_blocks", side_effect=agent.FirewallError("Operation not permitted")):
            blocker.handle({"bloqueios": {"versao": 8, "ips": []}})
        self.assertEqual(blocker.applied, 7, "falhou: continua pedindo a lista")
        self.assertTrue(blocker.status.startswith("erro"))
        with mock.patch.object(agent, "apply_blocks") as apply:
            blocker.handle({"recebidas": 3})
        apply.assert_not_called()

    def test_never_blocks_the_log_analyzer_itself(self):
        self.assertIn("127.0.0.1", agent.server_addresses("http://127.0.0.1:5000"))


@unittest.skipIf(flask is None, "Flask não instalado")
class ResponseCase(unittest.TestCase):
    def setUp(self):
        from tests.test_notify import NotifyTestCase

        class Case(NotifyTestCase):
            def runTest(self):
                pass

        self.c = Case()
        self.c.setUp()
        self.addCleanup(self.c.doCleanups)

    def ingest(self, lines=(), key=None, headers=None):
        c = self.c
        response = c.client.post("/api/ingest", data="\n".join(lines),
                                 headers={"Authorization": f"Bearer {key or c.key}", **(headers or {})})
        c.admin.get("/alertas")
        return response.get_json()

    def alerts(self, kind):
        return self.c.db().execute("SELECT * FROM alerts WHERE type = ?", (kind,)).fetchall()


class TestNewLoginIp(ResponseCase):
    def test_learns_first_then_warns_about_new_places(self):
        # O sample_auth.log do setUp (upload) ensinou: maria entra de 192.0.2.10.
        self.assertEqual(self.alerts("new_login_ip"), [])
        self.ingest([accepted("maria", "192.0.2.10")])                          # de onde sempre entra
        self.ingest([accepted("maria", "192.0.2.77")])                          # mesma rede /24
        self.assertEqual(self.alerts("new_login_ip"), [])
        self.ingest([accepted("maria", "198.51.100.200")])                      # lugar novo
        alert = self.alerts("new_login_ip")[0]
        self.assertEqual((alert["ip"], alert["severity"]), ("198.51.100.200", "medio"))
        history = self.c.db().execute("SELECT note FROM alert_events WHERE alert_id = ?", (alert["id"],)).fetchone()[0]
        self.assertIn("Antes, só de: 192.0.2.10", history)
        self.ingest([accepted("maria", "198.51.100.200", 2)])                   # agora é conhecido
        self.assertEqual(self.alerts("new_login_ip")[0]["occurrences"], 1)

    def test_admin_account_is_high(self):
        self.ingest([accepted("root", "198.51.100.5")])
        self.assertEqual(self.alerts("new_login_ip_privileged"), [], "o root só tinha entrado após brute force")
        self.ingest([accepted("root", "203.0.113.200")])
        self.assertEqual(self.alerts("new_login_ip_privileged")[0]["severity"], "alto")

    def test_brute_force_login_is_not_counted_twice(self):
        from tests.test_notify import compromise

        self.ingest([accepted("maria", "192.0.2.10")])
        self.ingest([line.replace("root", "maria") for line in compromise("198.51.100.66")])
        self.assertTrue(self.alerts("ssh_compromise"))
        self.assertEqual([a["ip"] for a in self.alerts("new_login_ip")], [])

    def test_upload_only_teaches(self):
        c = self.c
        with open(os.path.join(c.tmp.name, "novo.log"), "w") as f:
            f.write(accepted("maria", "203.0.113.150") + "\n")
        with open(os.path.join(c.tmp.name, "novo.log"), "rb") as f:
            c.post(f"/apps/{c.app_id}/upload", {"logfile": (f, "x.log")}, content_type="multipart/form-data")
        self.assertEqual(self.alerts("new_login_ip"), [])

    def test_medium_is_not_sent_with_the_default_threshold(self):
        self.ingest([accepted("maria", "198.51.100.200")])
        self.c.run_notifier()
        self.assertEqual(self.c.outbox, [])


class TestBlocking(ResponseCase):
    def block(self, ip, client=None, **extra):
        return self.c.post("/bloqueios", {"ip": ip, "duracao": "24h", **extra}, client=client, follow_redirects=True)

    def test_block_and_the_agent_receives_only_the_list(self):
        html = self.block("203.0.113.5").get_data(as_text=True)
        self.assertIn("203.0.113.5 bloqueado em todos os servidores", html)
        reply = self.ingest(headers={"X-LA-Block-Applied": "-1", "X-LA-Block-Status": "iniciando"})
        self.assertEqual(reply["bloqueios"]["ips"], ["203.0.113.5"])
        version = reply["bloqueios"]["versao"]
        reply = self.ingest(headers={"X-LA-Block-Applied": str(version), "X-LA-Block-Status": "ok (1 IPs)"})
        self.assertNotIn("bloqueios", reply, "já aplicou: não manda de novo")
        self.assertIn("lista aplicada", self.c.admin.get("/bloqueios").get_data(as_text=True))
        self.assertNotIn("bloqueios", self.ingest(), "agente sem --bloquear não recebe nada")

    def test_unblock_and_expire(self):
        from webapp import blocking

        self.block("203.0.113.5")
        block_id = self.c.db().execute("SELECT id FROM blocks").fetchone()[0]
        self.c.post(f"/bloqueios/{block_id}/desbloquear")
        self.assertEqual(self.ingest(headers={"X-LA-Block-Applied": "-1"})["bloqueios"]["ips"], [])
        self.block("198.51.100.9")
        with self.c.app.app_context():
            self.assertEqual(blocking.expire(time.time() + 2 * 86400), 1)

    def test_refusals_protect_your_own_access(self):
        from webapp import blocking

        for ip in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "isso não é ip"):
            self.block(ip)
        self.assertEqual(self.c.db().execute("SELECT COUNT(*) FROM blocks").fetchone()[0], 0)
        with self.c.app.app_context():
            self.assertIn("de onde você está usando", blocking.refusal(1, "203.0.113.9", me="203.0.113.9"))
        with self.c.db() as db:
            db.execute("UPDATE user_sessions SET ip = '198.51.100.44'")
        html = self.block("198.51.100.44").get_data(as_text=True)
        self.assertIn("Alguém da equipe está usando o Log Analyzer desse IP", html)

    def test_permissions(self):
        bob = self.c.new_client("bob@exemplo.com")
        self.c.accept(self.c.invite("bob@exemplo.com"), bob)
        self.block("203.0.113.5", client=bob)                                    # analista contém o ataque
        self.assertEqual(self.c.db().execute("SELECT COUNT(*) FROM blocks").fetchone()[0], 1)
        self.assertEqual(self.c.post("/bloqueios/automatico", {"auto": "1"}, client=bob).status_code, 403)
        eve = self.c.new_client("eve@exemplo.com")
        block_id = self.c.db().execute("SELECT id FROM blocks").fetchone()[0]
        self.assertEqual(self.c.post(f"/bloqueios/{block_id}/desbloquear", client=eve).status_code, 404)
        alert_id = self.c.db().execute("SELECT id FROM alerts LIMIT 1").fetchone()[0]
        self.assertEqual(self.c.post("/bloqueios", {"ip": "203.0.113.8", "duracao": "24h", "alert_id": alert_id},
                                     client=eve).status_code, 404)

    def test_automatic_block_for_invasions(self):
        from tests.test_notify import compromise

        self.ingest(compromise("203.0.113.66"))
        self.assertEqual(self.c.db().execute("SELECT COUNT(*) FROM blocks").fetchone()[0], 0, "desligado por padrão")
        self.c.post("/bloqueios/automatico", {"auto": "1"})
        self.ingest(compromise("198.51.100.67"))
        row = self.c.db().execute("SELECT * FROM blocks").fetchone()
        self.assertEqual(row["ip"], "198.51.100.67")
        self.assertTrue(row["reason"].startswith("Automático"))
        self.assertAlmostEqual(row["expires_at"] - time.time(), 7 * 86400, delta=60)

    def test_block_button_on_the_alert(self):
        from tests.test_notify import compromise

        self.ingest(compromise("203.0.113.66"))
        alert_id = self.c.db().execute("SELECT id FROM alerts WHERE type = 'ssh_compromise' AND ip = '203.0.113.66'"
                                       ).fetchone()[0]
        html = self.c.admin.get(f"/incidentes/{alert_id}").get_data(as_text=True)
        self.assertIn("Bloquear 203.0.113.66 em todos os servidores", html)
        self.block("203.0.113.66", alert_id=alert_id, voltar=f"/incidentes/{alert_id}")
        html = self.c.admin.get(f"/alertas/{alert_id}").get_data(as_text=True)
        self.assertIn("Bloqueado", html)


class TestWeekly(ResponseCase):
    def test_monday_at_eight(self):
        from webapp import weekly

        with self.c.app.app_context():
            tz = weekly._zone()
            wednesday = datetime(2026, 12, 23, 15, 0, tzinfo=tz).timestamp()
            self.assertEqual(datetime.fromtimestamp(weekly.current_slot(wednesday), tz),
                             datetime(2026, 12, 21, 8, 0, tzinfo=tz))
            monday_early = datetime(2026, 12, 21, 7, 59, tzinfo=tz).timestamp()
            self.assertEqual(datetime.fromtimestamp(weekly.current_slot(monday_early), tz).day, 14)

    def send(self, now=None):
        from webapp import weekly

        with self.c.app.app_context():
            return weekly.send_due(now or time.time())

    def test_first_week_only_starts_then_one_per_week(self):
        self.assertEqual(self.send(), 0, "logo depois de instalar não manda")
        with self.c.db() as db:
            db.execute("UPDATE notify_settings SET weekly_sent_at = 1")          # a semana passada
        self.assertEqual(self.send(), 1)
        message = self.c.outbox[-1]
        self.assertIn("Resumo da semana", message["Subject"])
        self.assertEqual(self.send(), 0, "uma vez por semana")

    def test_contents_without_private_details(self):
        from tests.test_notify import compromise

        self.ingest(compromise("203.0.113.66"))
        with self.c.db() as db:
            db.execute("INSERT OR IGNORE INTO notify_settings (org_id) VALUES (?)", (self.c.org_of("alice@exemplo.com"),))
            db.execute("UPDATE notify_settings SET weekly_sent_at = 1")
        self.send()
        body = self.c.outbox[-1].get_content()
        self.assertIn("crítico(s) na semana", body)
        self.assertIn("Login aceito depois de brute force · Servidor de teste", body)
        self.assertIn("Prontidão:", body)
        self.assertNotIn("203.0.113.66", body)

    def test_turned_off(self):
        self.c.configure(weekly=None)
        with self.c.db() as db:
            db.execute("UPDATE notify_settings SET weekly = 0, weekly_sent_at = 1")
        self.assertEqual(self.send(), 0)

    def test_preview_and_send_to_me(self):
        html = self.c.admin.get("/avisos/resumo").get_data(as_text=True)
        self.assertIn("Resumo da semana", html)
        self.c.post("/avisos/resumo/enviar")
        self.assertEqual(self.c.outbox[-1]["To"], "alice@exemplo.com")


if __name__ == "__main__":
    unittest.main()
