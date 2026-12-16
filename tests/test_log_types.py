"""Mais tipos de log: banco de dados (MySQL/MariaDB/PostgreSQL), WordPress e journald (só biblioteca padrão)."""

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import agent
import dashboard
import db_log_analyzer as db
import log_analyzer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def findings(lines, kind):
    data = dashboard.analyze_lines(lines, kind=kind)
    return {f["type"]: f for f in data["findings"]}, data


class TestDatabaseLogs(unittest.TestCase):
    def sample(self, name):
        with open(os.path.join(ROOT, name)) as f:
            return f.read().splitlines()

    def test_mysql_sample(self):
        found, data = findings(self.sample("sample_mysql.log"), "db")
        self.assertEqual(data["target"]["tag"], "MySQL")
        self.assertEqual(found["db_compromise"]["ips"], ["203.0.113.5"])
        self.assertEqual(found["db_compromise"]["severity"], "critico")
        self.assertIn("db_spraying", found)
        self.assertEqual(sorted(found["db_exposed"]["ips"]), ["198.51.100.7", "203.0.113.5"],
                         "10.0.0.12 é da rede interna")
        self.assertEqual(data["verdict"]["title"], "Um atacante conseguiu entrar")
        self.assertIn('db: "Analisador de logs de banco de dados"', dashboard.render_html(data))

    def test_postgres_sample(self):
        found, data = findings(self.sample("sample_postgres.log"), "db")
        self.assertEqual(data["target"]["tag"], "PostgreSQL")
        self.assertEqual(found["db_compromise"]["per_ip"]["203.0.113.88"]["count"], 1)
        self.assertEqual(found["db_bruteforce"]["per_ip"]["203.0.113.88"]["count"], 6)
        accounts = {a["name"]: a for a in data["accounts"]}
        self.assertEqual(accounts["admin"]["flags"], [{"text": "não existe"}])

    def test_postgres_ip_from_the_prefix_and_pg_hba(self):
        lines = [f'2026-11-22 02:50:0{i}.1 -03 [90{i}] 203.0.113.9(5183{i}) postgres@postgres FATAL:  '
                 f'password authentication failed for user "postgres"' for i in range(5)]
        lines += ['2026-11-22 02:51:00.1 -03 [999] FATAL:  no pg_hba.conf entry for host "198.51.100.2", '
                  'user "sa", database "master", SSL off']
        events = db.events_from_lines(lines)
        self.assertEqual([e["ip"] for e in events], ["203.0.113.9"] * 5 + ["198.51.100.2"])
        self.assertEqual(events[0]["time"], "2026-11-22T02:50:00-03:00")

    def test_postgres_without_log_connections_does_not_invent_an_ip(self):
        line = '2026-11-22 02:50:01.209 UTC [1201] FATAL:  password authentication failed for user "postgres"'
        self.assertEqual(db.parse_line(line, {}), ("failed", None))

    def test_times(self):
        self.assertEqual(db.iso_time("2026-11-22  2:47:03 8 [Warning] Access denied"), "2026-11-22T02:47:03")
        self.assertEqual(db.iso_time("161122  2:47:03 [Warning] Access denied"), "2016-11-22T02:47:03")
        self.assertEqual(db.iso_time("2026-11-22T02:47:03.123456Z 8 [Note]"), "2026-11-22T02:47:03+00:00")
        self.assertEqual(db.iso_time("2026-11-22 02:47:03.123 +0530 [1]"), "2026-11-22T02:47:03+05:30")

    def test_mariadb_brute_force(self):
        lines = [f"2026-11-22  2:47:0{i} 8{i} [Warning] Access denied for user 'root'@'203.0.113.7' "
                 "(using password: YES)" for i in range(6)]
        self.assertEqual(log_analyzer.detect_kind(lines), "db")
        found, _ = findings(lines, "auto")
        self.assertIn("db_bruteforce", found)

    def test_internal_networks(self):
        for ip in ("10.1.2.3", "192.168.0.10", "172.20.0.5", "127.0.0.1", "::1", "fd00::1", "::ffff:10.0.0.1"):
            self.assertFalse(db.from_internet(ip), ip)
        for ip in ("203.0.113.5", "8.8.8.8", "2001:db8::1"):
            self.assertTrue(db.from_internet(ip), ip)

    def test_kind_detection_and_cli(self):
        for name, kind in (("sample_mysql.log", "db"), ("sample_postgres.log", "db"),
                           ("sample_auth.log", "ssh"), ("sample_access.log", "web")):
            self.assertEqual(log_analyzer.detect_kind(self.sample(name)), kind, name)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            log_analyzer.main([os.path.join(ROOT, "sample_postgres.log"), "--tipo", "db"])
        self.assertIn('203.0.113.88  (6 falhas, depois sucesso como "postgres"', out.getvalue())

    def test_hostile_line_is_cheap(self):
        import time
        line = "2026-11-22 02:50:01 UTC [1] " + "Access denied for user '" + "a" * 60000
        start = time.perf_counter()
        dashboard.analyze_lines([line] * 50, kind="db")
        self.assertLess(time.perf_counter() - start, 1)


def access(ip, path, status=200, method="GET", size=100):
    return f'{ip} - - [22/Nov/2026:10:00:00 -0300] "{method} {path} HTTP/1.1" {status} {size} "-" "Mozilla/5.0"'


class TestWordPress(unittest.TestCase):
    def test_webshell_in_uploads(self):
        found, data = findings([access("203.0.113.40", "/wp-content/uploads/2026/11/x.php?cmd=id")], "web")
        self.assertEqual(found["web_webshell"]["severity"], "critico")
        self.assertEqual(data["verdict"]["title"], "Webshell rodando no site")
        found, _ = findings([access("203.0.113.40", "/wp-content/uploads/x.php", status=404)], "web")
        self.assertNotIn("web_webshell", found, "404: o arquivo não existe")

    def test_xmlrpc_brute_force_is_its_own_finding(self):
        lines = [access("198.51.100.30", "/xmlrpc.php", method="POST") for _ in range(8)]
        lines += [access("198.51.100.31", "/wp-login.php", method="POST") for _ in range(6)]
        found, _ = findings(lines, "web")
        self.assertEqual(found["web_wp_xmlrpc"]["ips"], ["198.51.100.30"])
        self.assertEqual(found["web_login_bruteforce"]["ips"], ["198.51.100.31"])

    def test_user_enumeration(self):
        lines = [access("203.0.113.41", f"/?author={i}", status=301) for i in range(1, 4)]
        lines.append(access("203.0.113.41", "/wp-json/wp/v2/users"))
        found, _ = findings(lines, "web")
        self.assertEqual(found["web_wp_user_enum"]["count"], 4)
        found, _ = findings([access("203.0.113.42", "/blog/?authorization=x")], "web")
        self.assertNotIn("web_wp_user_enum", found)

    def test_plugin_scan_needs_several_plugins(self):
        plugins = ["contact-form-7", "elementor", "woocommerce", "yoast", "wpforms"]
        lines = [access("203.0.113.43", f"/wp-content/plugins/{p}/readme.txt", status=404) for p in plugins]
        found, _ = findings(lines, "web")
        self.assertEqual(found["web_wp_plugin_scan"]["count"], 5)
        found, _ = findings(lines[:2] * 3, "web")
        self.assertNotIn("web_wp_plugin_scan", found)


FAKE_JOURNALCTL = textwrap.dedent("""\
    #!{python}
    import json, os, sys
    entries = json.load(open(os.environ["FAKE_JOURNAL"]))
    args = sys.argv[1:]
    with open(os.environ["FAKE_JOURNAL"] + ".args", "a") as log:
        log.write(" ".join(args) + "\\n")
    idents = [a.split("=", 1)[1] for a in args if a.startswith("--identifier=")]
    after = next((a.split("=", 1)[1] for a in args if a.startswith("--after-cursor=")), None)
    if after and not any(e["__CURSOR"] == after for e in entries):
        print("Failed to seek to cursor: Invalid argument", file=sys.stderr); sys.exit(1)
    if after:
        entries = entries[[e["__CURSOR"] for e in entries].index(after) + 1:]
    entries = [e for e in entries if not idents or e.get("SYSLOG_IDENTIFIER") in idents]
    if "-n" in args:
        entries = entries[-int(args[args.index("-n") + 1]):]
    for e in entries:
        print(json.dumps(e))
""")


def journal_entry(i, message, ident="sshd", pid=900):
    return {"__CURSOR": f"c{i}", "__REALTIME_TIMESTAMP": str(1_795_000_000_000_000 + i * 1_000_000),
            "_HOSTNAME": "web01", "SYSLOG_IDENTIFIER": ident, "SYSLOG_PID": str(pid + i), "MESSAGE": message}


class TestJournald(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        script = os.path.join(self.tmp.name, "journalctl")
        with open(script, "w") as f:
            f.write(FAKE_JOURNALCTL.format(python=sys.executable))
        os.chmod(script, os.stat(script).st_mode | stat.S_IEXEC)
        self.journal = os.path.join(self.tmp.name, "journal.json")
        patcher = mock.patch.dict(os.environ, {"PATH": self.tmp.name + os.pathsep + os.environ["PATH"],
                                               "FAKE_JOURNAL": self.journal})
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, entries):
        with open(self.journal, "w") as f:
            json.dump(entries, f)

    def invasion(self):
        entries = [journal_entry(i, f"Failed password for root from 203.0.113.66 port {40000 + i} ssh2")
                   for i in range(6)]
        entries.append(journal_entry(6, "Accepted password for root from 203.0.113.66 port 41000 ssh2"))
        entries.append(journal_entry(7, "new user: name=suporte, UID=1002, GID=1002", ident="useradd"))
        entries.append(journal_entry(8, "Started Session 1 of User root.", ident="systemd"))
        return entries

    def test_lines_are_understood_by_the_ssh_analyzer(self):
        self.write(self.invasion())
        lines, state = agent.read_journal({}, agent.JOURNAL_IDENTIFIERS)
        self.assertEqual(len(lines), 8, "systemd não está entre os identificadores")
        self.assertEqual(state, {"cursor": "c7"})
        self.assertRegex(lines[0], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}[+-]\d{2}:\d{2} web01 sshd\[900\]: ")
        found, data = findings(lines, "auto")
        self.assertEqual(data["kind"], "ssh")
        self.assertIn("ssh_compromise", found)
        self.assertIn("ssh_persistence", found)

    def test_cursor_and_batches(self):
        self.write(self.invasion())
        with mock.patch.object(agent, "MAX_LINES_PER_BATCH", 3):
            first, state = agent.read_journal({}, agent.JOURNAL_IDENTIFIERS)
            second, state = agent.read_journal(state, agent.JOURNAL_IDENTIFIERS)
        self.assertEqual(len(first) + len(second), 6)
        self.assertNotEqual(first[0], second[0])
        with open(self.journal + ".args") as f:
            args = f.read().splitlines()
        self.assertIn(f"--since={agent.JOURNAL_SINCE}", args[0])
        self.assertIn("--after-cursor=c2", args[1])

    def test_from_the_end_and_odd_messages(self):
        self.write(self.invasion())
        self.assertEqual(agent.journal_tail(("sshd",)), {"cursor": "c6"})
        entry = journal_entry(0, list("senha\nerrada ç".encode()))
        self.assertTrue(agent.journal_line(entry).endswith("sshd[900]: senha errada ç"))
        self.assertIsNone(agent.journal_line(journal_entry(0, "")))

    def test_lost_cursor_and_missing_journalctl(self):
        self.write(self.invasion())
        with self.assertRaises(agent.JournalError):
            agent.read_journal({"cursor": "nao-existe"}, ("sshd",))
        with mock.patch.dict(os.environ, {"PATH": "/nada"}), self.assertRaises(agent.JournalError):
            agent.read_journal({}, ("sshd",))

    def test_command_line(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            agent.main(["--servidor", "http://127.0.0.1:1", "--chave", "k"])            # nem arquivo nem journald
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            agent.main(["--servidor", "http://127.0.0.1:1", "--chave", "k", "--arquivo", "x", "--journald"])


if __name__ == "__main__":
    unittest.main()
