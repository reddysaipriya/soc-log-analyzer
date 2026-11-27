#!/usr/bin/env python3
"""Generate SYNTHETIC sample logs for the analyzer. No real data is used.

All IPs come from the documentation ranges (RFC 5737) or private ranges, and
all names are made up. Output is deterministic (fixed random seed).
"""
import csv
import os
import random
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "sample_logs")
rng = random.Random(42)


def syslog(ts, host, msg, proc="sshd", pid=None):
    pid = pid or rng.randint(1000, 30000)
    return "%s %s %s[%d]: %s" % (ts.strftime("%b %e").replace("  ", " ") + ts.strftime(" %H:%M:%S"), host, proc, pid, msg)


def build_auth_log():
    host = "srv01"
    lines = []
    base = datetime(2026, 3, 14, 0, 0, 0)

    # 1) Normal daytime activity from the internal network
    for h, user, ip in [(9, "amit", "10.0.0.21"), (9, "priya", "10.0.0.34"), (13, "devops", "10.0.0.50"), (16, "amit", "10.0.0.21")]:
        t = base + timedelta(hours=h, minutes=rng.randint(0, 40), seconds=rng.randint(0, 59))
        lines.append((t, syslog(t, host, "Accepted publickey for %s from %s port %d ssh2" % (user, ip, rng.randint(40000, 60000)))))
    # one harmless typo
    t = base + timedelta(hours=9, minutes=52)
    lines.append((t, syslog(t, host, "Failed password for priya from 10.0.0.34 port 51211 ssh2")))

    # 2) Brute force: 87 failures against 'admin' from one external IP, then a success
    attacker = "203.0.113.45"
    t = base + timedelta(hours=2, minutes=14, seconds=7)
    for _ in range(87):
        lines.append((t, syslog(t, host, "Failed password for admin from %s port %d ssh2" % (attacker, rng.randint(30000, 65000)))))
        t += timedelta(seconds=rng.choice([2, 3, 3, 4]))
    t += timedelta(seconds=8)
    lines.append((t, syslog(t, host, "Accepted password for admin from %s port %d ssh2" % (attacker, rng.randint(30000, 65000)))))
    lines.append((t + timedelta(seconds=40), syslog(t + timedelta(seconds=40), host,
                  "admin : TTY=pts/0 ; PWD=/home/admin ; USER=root ; COMMAND=/usr/sbin/useradd svc_backup", proc="sudo")))

    # 3) Password spraying: 1 failure each against 12 accounts from another external IP
    sprayer = "198.51.100.7"
    t = base + timedelta(hours=4, minutes=30)
    for user in ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "mallory", "oscar"]:
        lines.append((t, syslog(t, host, "Failed password for invalid user %s from %s port %d ssh2" % (user, sprayer, rng.randint(30000, 65000)))))
        t += timedelta(seconds=rng.randint(20, 40))

    lines.sort(key=lambda x: x[0])
    with open(os.path.join(OUT, "auth.log"), "w") as fh:
        fh.write("\n".join(l for _, l in lines) + "\n")


def build_windows_csv():
    rows = []
    base = datetime(2026, 3, 14, 0, 0, 0)
    # normal logons
    for h, user, ip, lt in [(9, "priya", "10.0.0.34", 2), (10, "amit", "10.0.0.21", 3), (14, "svc_backup", "10.0.0.60", 3)]:
        t = base + timedelta(hours=h, minutes=rng.randint(0, 50))
        rows.append((t, "4624", user, ip, lt, "WS-ACCT-01"))
    # RDP brute force against 'administrator' then success
    attacker = "192.0.2.88"
    t = base + timedelta(hours=3, minutes=1, seconds=0)
    for _ in range(30):
        rows.append((t, "4625", "administrator", attacker, 10, "SRV-FILE-01"))
        t += timedelta(seconds=rng.choice([4, 5, 6]))
    t += timedelta(seconds=10)
    rows.append((t, "4624", "administrator", attacker, 10, "SRV-FILE-01"))
    rows.sort(key=lambda r: r[0])
    with open(os.path.join(OUT, "windows_logons.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["time", "event_id", "user", "src_ip", "logon_type", "host"])
        for t, eid, user, ip, lt, host in rows:
            w.writerow([t.isoformat(), eid, user, ip, lt, host])


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    build_auth_log()
    build_windows_csv()
    print("Sample logs written to", os.path.abspath(OUT))
