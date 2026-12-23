"""Testes de interface: um navegador de verdade (Chromium, pelo Playwright) clicando nas telas.

Pegam o que os testes de servidor não veem: JavaScript quebrado, script bloqueado pela CSP,
botão que não faz nada, página que vaza para os lados no celular.

    pip install playwright && python -m playwright install chromium
    python -m unittest tests.test_ui -v

Sem o Playwright (ou sem o Chromium dele) estes testes são pulados.
"""

import os
import re
import tempfile
import threading
import unittest

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover
    raise unittest.SkipTest("Playwright não instalado: pip install playwright") from None

from werkzeug.serving import make_server

from webapp import create_app, totp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSWORD = "uma frase longa de teste"


class UITestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.app = create_app({"DATABASE": os.path.join(cls.tmp.name, "ui.db"), "SECRET_KEY": "ui" * 20,
                              "MAIL_CONSOLE": False, "ANALYSIS_IN_BACKGROUND": False,
                              "NOTIFY_IN_BACKGROUND": False})
        cls.app.logger.disabled = True
        cls.server = make_server("127.0.0.1", 0, cls.app, threaded=True)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.pw = sync_playwright().start()
        try:
            cls.browser = cls.pw.chromium.launch()
        except PlaywrightError as err:  # pragma: no cover
            cls.pw.stop()
            cls.server.shutdown()
            raise unittest.SkipTest(f"Chromium do Playwright indisponível: {err}") from None

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        cls.server.shutdown()
        cls.tmp.cleanup()

    def setUp(self):
        self.context = self.browser.new_context(base_url=self.base, locale="pt-BR")
        self.page = self.context.new_page()
        self.errors = []
        # Erro de JavaScript ou script bloqueado pela CSP aparece aqui.
        self.page.on("console", lambda m: m.type == "error" and self.errors.append(m.text))
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.addCleanup(self.context.close)

    def tearDown(self):
        self.assertEqual(self.errors, [], "erros no console do navegador")

    # --- ajudantes ------------------------------------------------------------------------

    def signup(self, email):
        page = self.page
        page.goto("/cadastro")
        page.fill("#email", email)
        page.fill("#password", PASSWORD)
        page.fill("#confirm", PASSWORD)
        page.click("button[type=submit]")
        expect(page).to_have_url(re.compile("/2fa/configurar"))
        secret = page.locator("p.secret").first.text_content().replace(" ", "").strip()
        self.secret = secret
        # Digitar o sexto número envia sozinho (app.js).
        page.fill("#code", totp.code_at(secret, totp.current_step()))
        expect(page.get_by_text("Já guardei, continuar")).to_be_visible()
        page.click("text=Já guardei, continuar")
        expect(page.locator("h1")).to_have_text("Aplicações")

    def new_app_with_sample(self, name="web01"):
        page = self.page
        page.goto("/apps/nova")
        page.fill("#name", name)
        page.click("main button[type=submit]")
        expect(page.locator("#api-key")).to_contain_text("la_")
        page.set_input_files("#logfile", os.path.join(ROOT, "sample_auth.log"))
        page.click("text=Enviar e analisar")
        expect(page.locator("text=Um atacante conseguiu entrar")).to_be_visible()
        return int(re.search(r"/apps/(\d+)/painel", page.url).group(1))


class TestUI(UITestCase):
    def test_signup_upload_and_attack_panel(self):
        self.signup("ana@exemplo.com")
        self.new_app_with_sample()
        page = self.page
        # O painel desenha com JavaScript (sob CSP com nonce): tabela de atacantes e o log.
        expect(page.locator("#attackers tbody tr").first).to_be_visible()
        page.click("text=Ver o login no log")
        expect(page.locator(".log-row.flash")).to_have_count(1)            # a linha do login é destacada

    def test_triage_requires_a_note_to_close(self):
        self.signup("bia@exemplo.com")
        self.new_app_with_sample()
        page = self.page
        page.goto("/alertas")
        page.click("table.queue >> text=Login aceito depois de brute force")
        page.click("text=Assumir e começar análise")
        expect(page.locator(".status.em_analise").first).to_be_visible()
        page.check("input[value=resolvido]")
        page.click("main form >> text=Salvar")
        expect(page).to_have_url(re.compile(r"/alertas/\d+$"))          # o navegador barrou: falta a nota
        page.fill("#note", "Senha trocada e IP bloqueado.")
        page.click("main form >> text=Salvar")
        # Invasão só se resolve com a revisão: o sistema leva à resposta ao incidente.
        expect(page).to_have_url(re.compile(r"/incidentes/\d+#revisao$"))
        expect(page.locator("text=Antes de resolver uma invasão")).to_be_visible()

    def test_incident_response(self):
        self.signup("fabi@exemplo.com")
        self.new_app_with_sample()
        page = self.page
        page.goto("/alertas")
        expect(page.locator(".incident-banner")).to_contain_text("Invasão provável")
        page.click(".incident-banner >> text=Login aceito depois de brute force")
        expect(page.locator("h1")).to_have_text("Invasão provável")
        expect(page.locator(".signs")).to_contain_text("Ritmo de máquina")
        expect(page.locator(".phase.acesso .phase-count")).to_have_text("1")
        expect(page.locator(".activity svg .mark.crit")).to_have_count(1)
        page.click("#passo-bloquear .check-btn")
        expect(page.locator("#passo-bloquear")).to_have_class(re.compile("done"))
        expect(page.locator(".progress-box")).to_contain_text("1 de")
        page.fill("#root_cause", "Senha fraca no root e SSH aceitando senha.")
        page.check("input[name=data_exposed][value=nao]")
        page.click("text=Salvar revisão")
        expect(page.locator("text=Revisão salva")).to_be_visible()
        page.click("text=Relatório")
        expect(page.locator(".report h1")).to_contain_text("Invasão provável")
        expect(page.locator(".report")).to_contain_text("Senha fraca no root")
        page.click("nav >> text=Guia")
        expect(page.locator(".score")).to_be_visible()

    def test_evidence_download_and_ip_timeline(self):
        self.signup("caio@exemplo.com")
        self.new_app_with_sample()
        page = self.page
        page.goto("/alertas")
        page.click("table.queue >> text=Login aceito depois de brute force")
        with page.expect_download() as download:
            page.click("text=Baixar evidências")
        self.assertTrue(download.value.suggested_filename.startswith("evidencias-alerta-"))
        page.click("text=Tudo deste IP")
        expect(page.locator("h1")).to_have_text("203.0.113.5")
        expect(page.locator("#block-cmd")).to_contain_text("ufw insert 1 deny from 203.0.113.5")

    def test_notification_settings(self):
        self.signup("duda@exemplo.com")
        page = self.page
        page.click("nav >> text=Avisos")
        page.check("input[value=alto]")
        page.select_option("#silence", "60")
        page.click("main >> text=Salvar")
        expect(page.locator("text=Avisos atualizados")).to_have_count(0)    # sem o código, nem envia
        expect(page.locator("#c2fa-avisos")).to_have_attribute("required", "")
        page.fill("#c2fa-avisos", totp.code_at(self.secret, totp.current_step()))
        page.click("main >> text=Salvar")
        expect(page.locator("text=Avisos atualizados")).to_be_visible()
        expect(page.locator("input[value=alto]")).to_be_checked()

    def test_pages_fit_a_phone(self):
        self.signup("eva@exemplo.com")
        app_id = self.new_app_with_sample()
        self.page.goto("/alertas")
        incident = self.page.locator(".incident-banner a").first.get_attribute("href")
        self.page.set_viewport_size({"width": 375, "height": 812})
        for path in ("/", "/alertas", "/avisos", "/equipe", "/conta", f"/apps/{app_id}", "/guia", "/iscas", "/bloqueios", "/avisos/resumo", incident):
            self.page.goto(path)
            width = self.page.evaluate("document.documentElement.scrollWidth")
            self.assertLessEqual(width, 375, f"{path} rola para o lado no celular")


if __name__ == "__main__":
    unittest.main()
