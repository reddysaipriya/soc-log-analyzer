import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import soc_log_analyzer as sla  # noqa: E402

T0 = datetime(2026, 3, 14, 2, 0, 0)


def fail(ip, user, secs, source="linux"):
    return sla.Event(T0 + timedelta(seconds=secs), source, "failure", user, ip)


def ok(ip, user, secs, source="linux"):
    return sla.Event(T0 + timedelta(seconds=secs), source, "success", user, ip, detail="password")


class ParserTests(unittest.TestCase):
    def test_linux_failed_and_accepted(self):
        lines = [
            "Mar 14 02:14:07 srv01 sshd[2211]: Failed password for root from 203.0.113.45 port 52344 ssh2",
            "Mar 14 02:14:09 srv01 sshd[2211]: Failed password for invalid user bob from 203.0.113.45 port 52345 ssh2",
            "Mar 14 02:19:02 srv01 sshd[2300]: Accepted password for admin from 203.0.113.45 port 52399 ssh2",
            "Mar  4 09:00:00 srv01 sshd[1]: Invalid user bob from 203.0.113.45 port 1",   # ignored (no double count)
            "Mar 14 02:20:00 srv01 sudo[5]: admin : COMMAND=/bin/ls",                    # not sshd
            "garbage line",
        ]
        ev = sla.parse_linux(lines, 2026)
        self.assertEqual([(e.kind, e.user) for e in ev],
                         [("failure", "root"), ("failure", "bob"), ("success", "admin")])
        self.assertEqual(ev[0].time, datetime(2026, 3, 14, 2, 14, 7))

    def test_windows_rows(self):
        rows = [
            {"time": "2026-03-14T03:01:00", "event_id": "4625", "user": "administrator", "src_ip": "192.0.2.88", "logon_type": "10", "host": "S"},
            {"time": "2026-03-14T03:02:00", "event_id": "4624", "user": "administrator", "src_ip": "192.0.2.88", "logon_type": "10", "host": "S"},
            {"time": "2026-03-14T03:02:00", "event_id": "4624", "user": "local", "src_ip": "-", "logon_type": "2", "host": "S"},   # skipped
            {"time": "bad", "event_id": "4625", "user": "x", "src_ip": "1.2.3.4", "logon_type": "3", "host": "S"},                 # skipped
            {"time": "2026-03-14T03:02:00", "event_id": "4688", "user": "x", "src_ip": "1.2.3.4", "logon_type": "3", "host": "S"},  # other event
        ]
        ev = sla.parse_windows(rows)
        self.assertEqual([e.kind for e in ev], ["failure", "success"])


class HelperTests(unittest.TestCase):
    def test_is_internal(self):
        self.assertTrue(sla.is_internal("10.1.2.3"))
        self.assertTrue(sla.is_internal("192.168.0.9"))
        self.assertTrue(sla.is_internal("127.0.0.1"))
        self.assertFalse(sla.is_internal("8.8.8.8"))
        self.assertFalse(sla.is_internal("203.0.113.45"))   # documentation range treated as external
        self.assertFalse(sla.is_internal("not-an-ip"))

    def test_best_window(self):
        times = [T0 + timedelta(seconds=s) for s in (0, 1, 2, 3, 600, 601)]
        count, i, j = sla.best_window(times, timedelta(minutes=1))
        self.assertEqual((count, i, j), (4, 0, 3))


class DetectionTests(unittest.TestCase):
    def test_brute_force_detected(self):
        ev = [fail("203.0.113.45", "admin", s) for s in range(0, 60, 3)]   # 20 failures in 1 min
        f = sla.analyze(ev, threshold=10)
        rules = [x.rule for x in f]
        self.assertIn("brute_force", rules)
        self.assertEqual(f[0].users, ["admin"])

    def test_few_failures_no_alert(self):
        ev = [fail("10.0.0.5", "amit", 0), fail("10.0.0.5", "amit", 20)]
        self.assertEqual(sla.analyze(ev, threshold=10), [])

    def test_slow_failures_outside_window_no_alert(self):
        ev = [fail("203.0.113.45", "admin", s * 120) for s in range(12)]   # 1 failure / 2 min
        self.assertFalse([x for x in sla.analyze(ev, threshold=10, window_min=10) if x.rule == "brute_force"])

    def test_spraying_detected_not_brute_force(self):
        users = ["a", "b", "c", "d", "e", "f"]
        ev = [fail("198.51.100.7", u, i * 30) for i, u in enumerate(users)]
        f = sla.analyze(ev, threshold=10, spray_users=5)
        self.assertEqual([x.rule for x in f], ["password_spraying"])
        self.assertEqual(len(f[0].users), 6)

    def test_many_users_many_tries_is_not_spraying(self):
        ev = [fail("198.51.100.7", "root", i) for i in range(8)] + [fail("198.51.100.7", u, 10 + i) for i, u in enumerate("abcd")]
        self.assertFalse([x for x in sla.analyze(ev, 100, 10, 5) if x.rule == "password_spraying"])

    def test_success_after_failures_is_critical_for_same_account(self):
        ev = [fail("203.0.113.45", "admin", s) for s in range(0, 40, 2)] + [ok("203.0.113.45", "admin", 60)]
        f = [x for x in sla.analyze(ev, threshold=10) if x.rule == "success_after_failures"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "critical")

    def test_success_without_failures_no_alert(self):
        self.assertEqual(sla.analyze([ok("10.0.0.21", "amit", 5)], threshold=10), [])

    def test_privileged_external_login(self):
        f = sla.analyze([ok("8.8.8.8", "root", 0)], threshold=10)
        self.assertEqual([x.rule for x in f], ["privileged_external"])
        self.assertEqual(sla.analyze([ok("10.0.0.9", "root", 0)], threshold=10), [])

    def test_sample_data_end_to_end(self):
        base = os.path.join(os.path.dirname(__file__), "..", "sample_logs")
        with open(os.path.join(base, "auth.log")) as fh:
            ev = sla.parse_linux(fh, 2026)
        import csv
        with open(os.path.join(base, "windows_logons.csv")) as fh:
            ev += sla.parse_windows(csv.DictReader(fh))
        rules = sorted({(x.rule, x.ip) for x in sla.analyze(ev)})
        self.assertIn(("brute_force", "203.0.113.45"), rules)
        self.assertIn(("password_spraying", "198.51.100.7"), rules)
        self.assertIn(("success_after_failures", "203.0.113.45"), rules)
        self.assertIn(("brute_force", "192.0.2.88"), rules)
        self.assertIn(("success_after_failures", "192.0.2.88"), rules)
        # normal internal users must not be flagged
        self.assertFalse([r for r in rules if r[1].startswith("10.0.0.")])


if __name__ == "__main__":
    unittest.main()
