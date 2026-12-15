"""Testes do agente contra um servidor HTTP de mentira (só biblioteca padrão)."""

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

import agent

VALID_KEY = "la_chave-de-teste"


class FakeServer(BaseHTTPRequestHandler):
    received = []
    requests = []       # cabeçalhos de cada envio (sinal de vida, eventos do arquivo)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        if self.path != "/api/ingest" or self.headers["Authorization"] != f"Bearer {VALID_KEY}":
            self.send_response(401)
            self.end_headers()
            return
        lines = body.splitlines()
        FakeServer.received.extend(lines)
        # O urllib muda a caixa dos nomes (X-La-Event vira X-la-event); HTTP não diferencia.
        FakeServer.requests.append({**{k.lower(): v for k, v in self.headers.items()}, "lines": len(lines)})
        payload = json.dumps({"recebidas": len(lines)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class TestAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeServer)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeServer.received = []
        FakeServer.requests = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.dict(os.environ, {"XDG_STATE_HOME": self.tmp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.log = os.path.join(self.tmp.name, "auth.log")

    def write(self, text, mode="a"):
        with open(self.log, mode, encoding="utf-8") as f:
            f.write(text)

    def run_agent(self, *extra, key=VALID_KEY):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return agent.main(["--servidor", self.url, "--arquivo", self.log, "--chave", key, "--uma-vez", *extra])

    def test_sends_only_new_lines(self):
        self.write("linha 1\nlinha 2\n")
        self.assertEqual(self.run_agent(), 0)
        self.write("linha 3\n")
        self.assertEqual(self.run_agent(), 0)
        self.assertEqual(FakeServer.received, ["linha 1", "linha 2", "linha 3"])

    def test_waits_for_incomplete_line(self):
        self.write("completa\nmetade")
        self.run_agent()
        self.write(" final\n")
        self.run_agent()
        self.assertEqual(FakeServer.received, ["completa", "metade final"])

    def test_detects_rotation(self):
        self.write("antes da rotação, uma linha comprida\n")
        self.run_agent()
        os.rename(self.log, self.log + ".1")      # logrotate
        self.write("novo\n", mode="w")
        self.run_agent()
        self.assertEqual(FakeServer.received, ["antes da rotação, uma linha comprida", "novo"])

    def run_forever(self, loops):
        """Roda o agente contínuo (sem --uma-vez) por `loops` voltas: a última espera interrompe."""
        sleeps = mock.Mock(side_effect=[None] * (loops - 1) + [KeyboardInterrupt])
        with mock.patch.object(agent.time, "sleep", sleeps), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(KeyboardInterrupt):
            agent.run(self.url, VALID_KEY, self.log, interval=5, once=False, from_end=False)

    def test_heartbeat_without_new_lines(self):
        self.write("", mode="w")
        self.run_forever(1)
        self.assertEqual(len(FakeServer.requests), 1)
        self.assertEqual(FakeServer.requests[0]["x-la-heartbeat"], str(agent.HEARTBEAT_SECONDS))
        self.assertEqual(FakeServer.requests[0]["lines"], 0)

    def test_wiped_log_is_reported(self):
        self.write("linha 1\nlinha 2\n")
        self.run_agent()
        self.write("", mode="w")                  # > /var/log/auth.log: mesmo arquivo, zerado
        self.write("depois\n")
        self.run_agent()
        self.assertEqual(FakeServer.received, ["linha 1", "linha 2", "depois"])
        last = FakeServer.requests[-1]
        self.assertEqual(last["x-la-event"], "truncated")
        self.assertIn("tinha 16 bytes lidos e agora tem 7", last["x-la-event-detail"])

    def test_rotation_is_not_reported_as_wipe(self):
        self.write("antes\n")
        self.run_agent()
        os.rename(self.log, self.log + ".1")
        self.write("novo\n", mode="w")
        self.run_agent()
        self.assertNotIn("x-la-event", FakeServer.requests[-1])

    def test_deleted_log_is_reported(self):
        with mock.patch.object(agent, "MISSING_ALERT_SECONDS", 0):
            self.run_forever(3)                   # o arquivo nunca existiu
        events = [r.get("x-la-event") for r in FakeServer.requests]
        self.assertEqual(events.count("missing"), 1)

    def test_from_end_skips_existing_content(self):
        self.write("velha\n")
        self.run_agent("--do-fim")
        self.write("nova\n")
        self.run_agent()
        self.assertEqual(FakeServer.received, ["nova"])

    def test_invalid_key(self):
        self.write("x\n")
        self.assertEqual(self.run_agent(key="la_errada"), 2)
        self.assertEqual(FakeServer.received, [])

    def test_does_not_follow_redirects(self):
        # O urllib repassaria "Authorization: Bearer <chave>" para o endereço do redirecionamento.
        stolen = []

        class Thief(BaseHTTPRequestHandler):
            def do_GET(self):
                stolen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
            do_POST = do_GET

            def log_message(self, *args):
                pass

        thief = ThreadingHTTPServer(("127.0.0.1", 0), Thief)
        threading.Thread(target=thief.serve_forever, daemon=True).start()
        self.addCleanup(thief.server_close)
        self.addCleanup(thief.shutdown)

        class Redirect(BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{thief.server_address[1]}/roubar")
                self.end_headers()

            def log_message(self, *args):
                pass

        redirect = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=redirect.serve_forever, daemon=True).start()
        self.addCleanup(redirect.server_close)
        self.addCleanup(redirect.shutdown)

        self.write("linha\n")
        with contextlib.redirect_stderr(io.StringIO()):
            code = agent.main(["--servidor", f"http://127.0.0.1:{redirect.server_address[1]}", "--arquivo", self.log,
                               "--chave", VALID_KEY, "--uma-vez"])
        self.assertEqual(code, 2)
        self.assertEqual(stolen, [])

    def test_big_file_in_batches(self):
        self.write("".join(f"linha {i}\n" for i in range(12_000)))
        self.run_agent()
        self.assertEqual(len(FakeServer.received), 12_000)
        self.assertEqual(FakeServer.received[-1], "linha 11999")


if __name__ == "__main__":
    unittest.main()
