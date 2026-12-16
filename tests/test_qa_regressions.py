"""Regressões dos defeitos achados na rodada de QA (testes exploratórios). Precisam do Flask."""

import contextlib
import io
import os
import re
import tempfile
import time
import unittest

try:
    import flask  # noqa: F401
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Flask não instalado: pip install -r requirements.txt") from None

import agent
import log_analyzer
from webapp import create_app

from tests.test_security import SecurityTestCase
from tests.test_webapp import ROOT, WebAppTestCase


class TestHugeRepeat(unittest.TestCase):
    """A: "message repeated 50000000 times" numa linha de 120 bytes esgotava a memória."""

    def test_repeat_is_capped(self):
        line = ("Nov 22 01:00:00 web01 sshd[9]: message repeated 50000000 times: "
                "[ Failed password for root from 1.2.3.4 port 1 ssh2]")
        start = time.perf_counter()
        events = log_analyzer.events_from_lines([line])
        self.assertEqual(len(events), log_analyzer.MAX_REPEAT)
        self.assertLess(time.perf_counter() - start, 2)


class TestAgentHugeLine(unittest.TestCase):
    """B: uma linha maior que o lote (512 KB) deixava o agente parado nela para sempre."""

    def test_agent_moves_past_a_huge_line(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        log = os.path.join(tmp.name, "x.log")
        with open(log, "w") as f:
            f.write("A" * 1_200_000 + "\nlinha normal\n")
        state, sent = {}, []
        for _ in range(5):
            lines, state = agent.read_new_lines(log, state)
            sent += lines
        self.assertEqual(len(sent), 2)
        self.assertTrue(sent[0].endswith("[linha cortada pelo agente]"))
        self.assertLessEqual(len(sent[0]), agent.MAX_LINE_BYTES + 40)
        self.assertEqual(sent[1], "linha normal")

    def test_zero_interval_is_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            agent.main(["--servidor", "http://127.0.0.1:1", "--arquivo", "x", "--chave", "k", "--intervalo", "0"])


class TestResetLinkPoisoning(WebAppTestCase):
    """C: o link de nova senha era montado com o cabeçalho Host do pedido, que o atacante controla."""

    def test_email_links_use_the_configured_public_url(self):
        self.app.config["PUBLIC_URL"] = "https://logs.exemplo.com"
        self.signup("maria@exemplo.com")
        self.logout()
        evil = self.app.test_client()
        page = evil.get("/senha/esqueci", headers={"Host": "atacante.example"}).get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
        evil.post("/senha/esqueci", data={"email": "maria@exemplo.com", "csrf_token": token},
                  headers={"Host": "atacante.example"})
        body = self.app.extensions["outbox"][-1].get_content()
        self.assertNotIn("atacante.example", body)
        self.assertIn("https://logs.exemplo.com/senha/nova/", body)

    def test_real_smtp_without_public_url_disables_links(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = create_app({"DATABASE": os.path.join(tmp.name, "x.db"), "SECRET_KEY": "x", "SMTP_HOST": "smtp.x",
                          "PUBLIC_URL": "", "MAIL_CONSOLE": False, "ANALYSIS_IN_BACKGROUND": False})
        self.assertEqual(app.test_client().get("/senha/esqueci").status_code, 404)


class TestInviteValidation(SecurityTestCase):
    """D: e-mail de convite com quebra de linha derrubava a página (erro 500)."""

    def test_invite_with_line_break_is_rejected(self):
        response = self.post("/equipe/convites", {"email": "joao@exemplo.com\r\nBcc: x@evil.example", "role": "analyst"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("Digite um e-mail válido", response.get_data(as_text=True))
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM invitations").fetchone()[0], 0)


class TestWrongLogType(SecurityTestCase):
    """E: um log web enviado para uma aplicação SSH virava "nenhum ataque", sem aviso."""

    def test_upload_of_wrong_type_warns(self):
        with open(os.path.join(ROOT, "sample_access.log"), "rb") as f:
            response = self.post(f"/apps/{self.app_id}/upload", {"logfile": (f, "access.log")},
                                 content_type="multipart/form-data", follow_redirects=True)
        html = response.get_data(as_text=True)
        self.assertIn("parece ser um log web", html)

    def test_cli_warns_when_forced_type_does_not_match(self):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            log_analyzer.main([os.path.join(ROOT, "sample_access.log"), "--tipo", "ssh"])
        self.assertIn("parece ser um log WEB", err.getvalue())


class TestQueuePagination(SecurityTestCase):
    """F: a fila mostrava só 500 alertas, sem aviso nem paginação."""

    def test_queue_is_paginated(self):
        _, key = self.new_app("Web", kind="web")
        # Arquivo sensível exposto é crítico: nunca é agrupado, um alerta por IP.
        lines = [f'10.{i // 250}.{i % 250}.1 - - [27/Nov/2026:10:00:00 -0300] "GET /.env HTTP/1.1" '
                 f'200 100 "-" "x"' for i in range(620)]
        self.client.post("/api/ingest", data="\n".join(lines), headers={"Authorization": f"Bearer {key}"})
        first = self.admin.get("/alertas").get_data(as_text=True)
        total = self.db().execute("SELECT COUNT(*) FROM alerts WHERE status = 'novo'").fetchone()[0]
        self.assertIn(f"Mostrando 1–100 de {total}", first)
        self.assertIn("Próximos", first)
        last_page = -(-total // 100)
        last = self.admin.get(f"/alertas?pagina={last_page}").get_data(as_text=True)
        self.assertEqual(last.count('href="/alertas/'), total - (last_page - 1) * 100)


class TestErrorPages(WebAppTestCase):
    """H: 405 caía na página padrão do Werkzeug, em inglês e sem o layout."""

    def test_405_has_its_own_page(self):
        response = self.client.get("/sair")
        self.assertEqual(response.status_code, 405)
        self.assertIn("Ação não disponível", response.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
