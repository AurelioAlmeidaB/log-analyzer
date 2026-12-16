"""Detecção: brute force pela janela de tempo e o que o atacante faz depois de entrar (só biblioteca padrão)."""

import unittest

import dashboard
from log_analyzer import count_failures_by_ip, detect_bruteforce, events_from_lines


def failures(ip, times, user="root"):
    return [f"{t} web01 sshd[{900 + i}]: Failed password for {user} from {ip} port {40000 + i} ssh2"
            for i, t in enumerate(times)]


def bruteforce_ips(lines):
    events = events_from_lines(lines)
    return [ip for ip, _ in detect_bruteforce(count_failures_by_ip(events), 5, events)]


class TestBruteforceWindow(unittest.TestCase):
    def test_fast_attempts_are_bruteforce(self):
        self.assertEqual(bruteforce_ips(failures("203.0.113.1", [f"Nov 22 10:00:{s:02d}" for s in range(6)])),
                         ["203.0.113.1"])

    def test_typos_over_a_week_are_not(self):
        days = [f"Nov {d} 09:00:00" for d in range(20, 27)]          # 7 falhas, uma por dia
        self.assertEqual(bruteforce_ips(failures("192.0.2.10", days, user="maria")), [])

    def test_slow_attacker_is_caught_by_the_total(self):
        hours = [f"Nov {20 + h // 24} {h % 24:02d}:00:00" for h in range(20)]   # 20 falhas, uma por hora
        self.assertEqual(bruteforce_ips(failures("198.51.100.3", hours)), ["198.51.100.3"])

    def test_rfc3339_and_year_rollover(self):
        times = [f"2026-11-22T10:00:{s:02d}.000000-03:00" for s in range(5)]
        self.assertEqual(bruteforce_ips(failures("203.0.113.2", times)), ["203.0.113.2"])
        rollover = ["Dec 31 23:59:50", "Dec 31 23:59:55", "Jan  1 00:00:01", "Jan  1 00:00:05", "Jan  1 00:00:09"]
        self.assertEqual(bruteforce_ips(failures("203.0.113.3", rollover)), ["203.0.113.3"])

    def test_without_events_keeps_the_old_rule(self):
        events = events_from_lines(failures("192.0.2.10", [f"Nov {d} 09:00:00" for d in range(20, 27)]))
        self.assertEqual(detect_bruteforce(count_failures_by_ip(events), 5), [("192.0.2.10", 7)])


INVASION = failures("203.0.113.66", [f"Nov 22 10:00:{s:02d}" for s in range(6)]) + [
    "Nov 22 10:01:00 web01 sshd[999]: Accepted password for deploy from 203.0.113.66 port 41000 ssh2",
]


class TestAfterCompromise(unittest.TestCase):
    def findings(self, lines):
        data = dashboard.analyze_ssh_lines(lines)
        return {f["type"]: f for f in data["findings"]}, data

    def test_persistence_after_invasion(self):
        lines = INVASION + [
            "Nov 22 10:02:00 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash",
            "Nov 22 10:02:10 web01 useradd[1200]: new user: name=suporte, UID=1002, GID=1002, home=/home/suporte",
            "Nov 22 10:02:20 web01 usermod[1201]: add 'suporte' to group 'sudo'",
            "Nov 22 10:02:30 web01 passwd[1202]: pam_unix(passwd:chauthtok): password changed for root",
        ]
        found, data = self.findings(lines)
        persistence = found["ssh_persistence"]
        self.assertEqual(persistence["severity"], "critico")
        self.assertEqual(persistence["per_ip"]["203.0.113.66"]["count"], 4)
        self.assertIn("Depois de entrar: virou root (sudo) (deploy), conta criada (suporte)", data["verdict"]["text"])
        self.assertNotIn("ssh_account_change", found)

    def test_admin_sudo_after_invasion_is_routine(self):
        lines = INVASION + [
            "Nov 22 10:05:00 web01 sudo:    maria : TTY=pts/1 ; PWD=/home/maria ; USER=root ; COMMAND=/usr/bin/apt update",
            "Nov 22 10:06:00 web01 su[1300]: pam_unix(su:session): session opened for user root(uid=0) by maria(uid=1000)",
        ]
        found, _ = self.findings(lines)
        self.assertNotIn("ssh_persistence", found)

    def test_account_change_without_invasion(self):
        lines = [
            "Nov 22 09:00:00 web01 useradd[1100]: new user: name=estagiario, UID=1003, GID=1003, home=/home/estagiario",
            "Nov 22 09:00:05 web01 gpasswd[1101]: user estagiario added by root to group sudo",
            "Nov 22 09:01:00 web01 passwd[1102]: pam_unix(passwd:chauthtok): password changed for estagiario",
        ]
        found, _ = self.findings(lines)
        change = found["ssh_account_change"]
        self.assertEqual(change["severity"], "medio")
        self.assertEqual(change["per_ip"]["servidor"]["count"], 2, "troca de senha sozinha é rotina")

    def test_events_before_the_invasion_are_not_blamed_on_it(self):
        lines = ["Nov 22 09:00:00 web01 useradd[1100]: new user: name=antiga, UID=1003, GID=1003, home=/home/a"] + INVASION
        found, _ = self.findings(lines)
        self.assertNotIn("ssh_persistence", found)
        self.assertIn("ssh_account_change", found)


def botnet(n_ips):
    """Cada IP testa 3 contas uma vez: password spraying distribuído."""
    return [f"Nov 22 10:{i // 60 % 60:02d}:{i % 60:02d} web01 sshd[{2000 + i}]: Failed password for invalid user "
            f"u{i % 3} from 10.{i // 3 // 250}.{i // 3 % 250}.1 port {30000 + i} ssh2" for i in range(n_ips * 3)]


class TestBigAttacks(unittest.TestCase):
    def test_panel_keeps_the_worst_ips_and_drops_triage_detail(self):
        import json

        data = dashboard.analyze_lines(botnet(1000), kind="ssh")
        spray = next(f for f in data["findings"] if f["type"] == "ssh_spraying")
        self.assertEqual(len(spray["per_ip"]), 1000, "a triagem continua recebendo tudo")
        page = dashboard.slim(data)
        self.assertEqual(len(page["attackers"]), dashboard.MAX_EMBEDDED_ATTACKERS)
        self.assertIn("300 IPs mais graves de 1.000", page["attackers_note"])
        self.assertNotIn("per_ip", json.dumps(page["findings"]))
        html = dashboard.render_html(data)
        self.assertLess(len(html), 2_000_000)


if __name__ == "__main__":
    unittest.main()
