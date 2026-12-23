"""Resposta a incidentes: veredito, fases do ataque, roteiro, revisão, relatório e guia. Precisam do Flask."""

import re
import unittest

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt") from None

from webapp import playbooks

from tests.test_notify import NotifyTestCase, compromise

INVADED_THEN_PERSISTED = compromise("203.0.113.66") + [
    "Nov 22 10:02:10 web01 useradd[1200]: new user: name=suporte, UID=1002, GID=1002, home=/home/suporte",
    "Nov 22 10:02:20 web01 usermod[1201]: add 'suporte' to group 'sudo'",
]


class IncidentTestCase(NotifyTestCase):
    def alert(self, ip, kind="ssh_compromise"):
        return self.db().execute("SELECT id FROM alerts WHERE ip = ? AND type = ?", (ip, kind)).fetchone()[0]

    def page(self, alert_id, client=None):
        response = (client or self.admin).get(f"/incidentes/{alert_id}")
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)


class TestVerdict(IncidentTestCase):
    def test_login_after_brute_force_is_probable(self):
        html = self.page(self.alert("203.0.113.5"))                     # do sample_auth.log no setUp
        self.assertIn("<h1>Invasão provável</h1>", html)
        self.assertIn("Ritmo de máquina", html)
        self.assertIn("Ferramenta de ataque: Hydra", html)
        self.assertIn("Testou 8 contas diferentes", html)

    def test_actions_after_entering_confirm_it(self):
        self.ingest(INVADED_THEN_PERSISTED)
        html = self.page(self.alert("203.0.113.66"))
        self.assertIn("<h1>Invasão confirmada</h1>", html)
        self.assertIn("mexeu em contas do servidor", html)
        depois = re.search(r'class="phase depois seen".*?</li>\s*</ol>', html, re.S).group(0)
        self.assertIn("new user: name=suporte", depois)

    def test_internal_ip_and_human_pace_raise_doubts(self):
        lines = [f"Nov 22 10:{m:02d}:00 web01 sshd[{900 + m}]: Failed password for maria from 10.0.0.7 port 1 ssh2"
                 for m in range(0, 30, 5)]
        lines.append("Nov 22 10:31:00 web01 sshd[999]: Accepted password for maria from 10.0.0.7 port 1 ssh2")
        self.ingest(lines)
        html = self.page(self.alert("10.0.0.7"))
        self.assertIn("O IP é da rede interna", html)
        self.assertIn("Ritmo humano", html)

    def test_alert_page_points_to_the_response(self):
        alert_id = self.alert("203.0.113.5")
        html = self.admin.get(f"/alertas/{alert_id}").get_data(as_text=True)
        self.assertIn("Responder ao incidente", html)
        brute = self.alert("203.0.113.5", "ssh_bruteforce")
        self.assertNotIn("Responder ao incidente", self.admin.get(f"/alertas/{brute}").get_data(as_text=True))

    def test_attack_phases_and_chart(self):
        html = self.page(self.alert("203.0.113.5"))
        counts = dict(re.findall(r'class="phase (\w+) \w+">.*?class="phase-count">(\d+)<', html, re.S))
        self.assertEqual(counts["acesso"], "1")
        self.assertGreaterEqual(int(counts["tentativas"]), 12)
        self.assertEqual(html.count('class="mark crit"'), 1)

    def test_other_org_cannot_see(self):
        eve = self.new_client("eve@exemplo.com")
        self.assertEqual(eve.get(f"/incidentes/{self.alert('203.0.113.5')}").status_code, 404)


class TestResponse(IncidentTestCase):
    def test_marking_steps_records_who_and_starts_the_response(self):
        alert_id = self.alert("203.0.113.5")
        bob = self.new_client("bob@exemplo.com")
        self.accept(self.invite("bob@exemplo.com"), bob)
        self.post(f"/incidentes/{alert_id}/passos", {"step": "bloquear", "done": "1"}, client=bob)
        row = self.db().execute("SELECT status, assignee_id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        self.assertEqual(row["status"], "em_analise")
        html = self.page(alert_id)
        self.assertIn("Feito por bob@exemplo.com", html)
        _, book = playbooks.for_alert("ssh_compromise")
        self.assertIn(f"1 de {len(playbooks.steps(book))} passos", html)
        self.post(f"/incidentes/{alert_id}/passos", {"step": "bloquear", "done": "0"}, client=bob)
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM incident_steps").fetchone()[0], 0)
        self.assertEqual(self.post(f"/incidentes/{alert_id}/passos", {"step": "inventado", "done": "1"}).status_code,
                         400)

    def test_invasion_only_closes_with_a_review(self):
        alert_id = self.alert("203.0.113.5")
        response = self.post(f"/alertas/{alert_id}", {"action": "atualizar", "status": "resolvido", "note": "ok"})
        self.assertIn(f"/incidentes/{alert_id}#revisao", response.location)
        self.assertEqual(self.db().execute("SELECT status FROM alerts WHERE id = ?", (alert_id,)).fetchone()[0], "novo")
        html = self.post(f"/incidentes/{alert_id}/revisao", {"root_cause": ""}, follow_redirects=True).get_data(
            as_text=True)
        self.assertIn("Preencha a causa raiz", html)
        self.post(f"/incidentes/{alert_id}/revisao", {"root_cause": "Senha fraca.", "lessons": "Só chave.",
                                                      "data_exposed": "nao"})
        self.post(f"/alertas/{alert_id}", {"action": "atualizar", "status": "resolvido", "note": "ok"})
        self.assertEqual(self.db().execute("SELECT status FROM alerts WHERE id = ?", (alert_id,)).fetchone()[0],
                         "resolvido")
        brute = self.alert("203.0.113.5", "ssh_bruteforce")             # não crítico: fecha só com a nota
        self.post(f"/alertas/{brute}", {"action": "atualizar", "status": "resolvido", "note": "bloqueado"})
        self.assertEqual(self.db().execute("SELECT status FROM alerts WHERE id = ?", (brute,)).fetchone()[0],
                         "resolvido")

    def test_analyst_cannot_without_triage_other_org_cannot(self):
        eve = self.new_client("eve@exemplo.com")
        alert_id = self.alert("203.0.113.5")
        self.assertEqual(self.post(f"/incidentes/{alert_id}/passos", {"step": "bloquear", "done": "1"},
                                   client=eve).status_code, 404)
        self.assertEqual(self.post(f"/incidentes/{alert_id}/revisao", {"root_cause": "x", "data_exposed": "nao"},
                                   client=eve).status_code, 404)

    def test_report(self):
        alert_id = self.alert("203.0.113.5")
        self.post(f"/incidentes/{alert_id}/passos", {"step": "preservar", "done": "1"})
        self.post(f"/incidentes/{alert_id}/revisao", {"root_cause": "Senha fraca no root.", "data_exposed": "nao_sei"})
        html = self.admin.get(f"/incidentes/{alert_id}/relatorio").get_data(as_text=True)
        self.assertIn("Relatório de incidente", html)
        self.assertIn("Senha fraca no root.", html)
        self.assertIn("Ainda não se sabe", html)
        self.assertIn("✓ Baixe o pacote de evidências", html)
        self.assertIn("data-print", html)


class TestOverviewAndGuide(IncidentTestCase):
    def test_open_invasions_on_top_of_the_lists(self):
        self.ingest(INVADED_THEN_PERSISTED)
        html = self.admin.get("/alertas").get_data(as_text=True)
        banner = re.search(r'class="card incident-banner".*?</section>', html, re.S).group(0)
        self.assertLess(banner.index("Invasão confirmada"), banner.index("Invasão provável"), "a pior primeiro")
        self.assertEqual(banner.count("203.0.113.66"), 1, "login e conta criada são a mesma invasão")
        self.assertIn("Invasões em andamento", self.admin.get("/").get_data(as_text=True))

    def test_readiness_checks(self):
        html = self.admin.get("/guia").get_data(as_text=True)
        self.assertIn("Prontidão de", html)
        self.assertIn("e-mail", html)
        self.assertRegex(html, r'<span class="score">\d+ de 10</span>')
        self.assertIn("sem agente (só upload)", html)
        self.ingest(headers={"X-LA-Heartbeat": "60"})
        self.assertNotIn("sem agente (só upload)", self.admin.get("/guia").get_data(as_text=True))

    def test_confirmed_invasion_in_the_notification(self):
        self.ingest(INVADED_THEN_PERSISTED)
        self.run_notifier()
        self.assertTrue(self.outbox[-1]["Subject"].startswith("[Log Analyzer] INVASÃO CONFIRMADA"))
        self.assertIn("https://logs.exemplo.com/incidentes/", self.outbox[-1].get_content())


class TestPlaybooks(unittest.TestCase):
    def test_every_critical_finding_has_a_specific_playbook_with_unique_keys(self):
        from remediation import REMEDIATION

        for kind, info in REMEDIATION.items():
            name, book = playbooks.for_alert(kind)
            keys = [s["key"] for s in playbooks.steps(book)]
            self.assertEqual(len(keys), len(set(keys)), name)
            if info["severity"] == "critico":
                self.assertNotEqual(name, "geral", kind)
                self.assertEqual(keys[0], "preservar", f"{name}: guardar as evidências vem primeiro")


if __name__ == "__main__":
    unittest.main()
