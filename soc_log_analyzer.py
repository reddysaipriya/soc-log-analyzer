#!/usr/bin/env python3
"""SOC Log Analyzer

A small, dependency-free tool that reads Linux SSH auth logs and Windows logon
events (exported as CSV) and flags common authentication attacks:

  * brute force            - many failures from one IP against one account
  * password spraying      - one IP, a few tries each, against many accounts
  * success after failures - a successful login right after a burst of failures
  * privileged external    - root/admin logins from a non-internal IP

It is a learning project. It is rule-based (no machine learning) and is meant
to show the *logic* a SOC analyst applies when triaging authentication alerts.
"""
import argparse
import csv
import ipaddress
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional, Tuple

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------


@dataclass
class Event:
    time: datetime
    source: str            # "linux" or "windows"
    kind: str              # "failure" or "success"
    user: str
    ip: str
    host: str = ""
    detail: str = ""       # e.g. SSH method or Windows logon type


@dataclass
class Finding:
    rule: str
    severity: str          # low | medium | high | critical
    title: str
    ip: str
    users: List[str]
    count: int
    first_seen: str
    last_seen: str
    mitre: str
    why: str
    next_steps: List[str] = field(default_factory=list)


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def is_internal(ip: str) -> bool:
    """True for RFC1918, loopback and link-local addresses.

    Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are
    deliberately treated as *external* so the sample data behaves like internet
    traffic.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def best_window(times: List[datetime], window: timedelta) -> Tuple[int, int, int]:
    """Largest number of events inside any span <= window.

    Returns (count, start_index, end_index) over a sorted list of times.
    """
    best = (0, 0, 0)
    i = 0
    for j in range(len(times)):
        while times[j] - times[i] > window:
            i += 1
        if j - i + 1 > best[0]:
            best = (j - i + 1, i, j)
    return best


def fmt(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S")


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------

_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[\d+\])?:\s+(?P<msg>.*)$")
_FAILED = re.compile(
    r"Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9A-Fa-f:.]+) port \d+")


def parse_linux(lines: Iterable[str], year: int) -> List[Event]:
    """Parse OpenSSH lines from /var/log/auth.log or /var/log/secure.

    Only "Failed ..." lines count as failures. "Invalid user ..." lines are
    ignored on purpose, because sshd logs a matching "Failed password for
    invalid user ..." line right after them (counting both would double count).
    """
    events = []
    for line in lines:
        m = _SYSLOG.match(line.rstrip("\n"))
        if not m or m.group("proc") != "sshd":
            continue
        msg = m.group("msg")
        try:
            ts = datetime.strptime(
                "%d %s %s %s" % (year, m.group("mon"), m.group("day"), m.group("time")),
                "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        f = _FAILED.search(msg)
        if f:
            events.append(Event(ts, "linux", "failure", f.group("user"), f.group("ip"),
                                m.group("host"), f.group("method")))
            continue
        a = _ACCEPTED.search(msg)
        if a:
            events.append(Event(ts, "linux", "success", a.group("user"), a.group("ip"),
                                m.group("host"), a.group("method")))
    return events


def parse_windows(rows: Iterable[Dict[str, str]]) -> List[Event]:
    """Parse Windows logon events (4625 failure, 4624 success).

    Expected CSV columns: time, event_id, user, src_ip, logon_type, host
    Rows with no usable source IP (local logons) are skipped, because the
    detections here are about *network* sources.
    """
    events = []
    for r in rows:
        eid = (r.get("event_id") or "").strip()
        if eid not in ("4624", "4625"):
            continue
        ip = (r.get("src_ip") or "").strip()
        if ip in ("", "-", "::1", "127.0.0.1"):
            continue
        try:
            ts = datetime.fromisoformat((r.get("time") or "").strip())
        except ValueError:
            continue
        events.append(Event(ts, "windows", "failure" if eid == "4625" else "success",
                            (r.get("user") or "").strip(), ip, (r.get("host") or "").strip(),
                            "logon_type=" + (r.get("logon_type") or "?").strip()))
    return events


# --------------------------------------------------------------------------
# Detections
# --------------------------------------------------------------------------

PRIVILEGED = {"root", "administrator", "admin"}


def detect_brute_force(events: List[Event], threshold: int, window: timedelta) -> List[Finding]:
    groups = defaultdict(list)
    for e in events:
        if e.kind == "failure":
            groups[(e.source, e.ip, e.user)].append(e)
    findings = []
    for (source, ip, user), evs in groups.items():
        evs.sort(key=lambda e: e.time)
        count, i, j = best_window([e.time for e in evs], window)
        if count >= threshold:
            sev = "high" if count >= threshold * 3 else "medium"
            findings.append(Finding(
                "brute_force", sev, "Brute force against one account", ip, [user], count,
                fmt(evs[i].time), fmt(evs[j].time), "T1110.001 Password Guessing",
                "%d failed logins for '%s' from %s within %d minutes (%s)." % (
                    count, user, ip, int(window.total_seconds() // 60), source),
                ["Check whether any login for this account succeeded from the same IP.",
                 "Look up the IP (reputation, owner, country).",
                 "Block the IP and enforce MFA / lockout if the service is internet-facing."]))
    return findings


def detect_spraying(events: List[Event], min_users: int, window: timedelta,
                    max_per_user: int = 3) -> List[Finding]:
    by_ip = defaultdict(list)
    for e in events:
        if e.kind == "failure":
            by_ip[(e.source, e.ip)].append(e)
    findings = []
    for (source, ip), evs in by_ip.items():
        evs.sort(key=lambda e: e.time)
        counts: Dict[str, int] = defaultdict(int)
        i = 0
        best = None
        for j, ev in enumerate(evs):
            counts[ev.user] += 1
            while ev.time - evs[i].time > window:
                counts[evs[i].user] -= 1
                if counts[evs[i].user] == 0:
                    del counts[evs[i].user]
                i += 1
            if len(counts) >= min_users and max(counts.values()) <= max_per_user:
                if best is None or len(counts) > best[0]:
                    best = (len(counts), i, j, sorted(counts))
        if best:
            n_users, i, j, users = best
            findings.append(Finding(
                "password_spraying", "high" if n_users >= min_users * 2 else "medium",
                "Password spraying (few tries across many accounts)", ip, users, j - i + 1,
                fmt(evs[i].time), fmt(evs[j].time), "T1110.003 Password Spraying",
                "%s failed against %d different accounts, at most %d tries each, within %d minutes (%s)." % (
                    ip, n_users, max_per_user, int(window.total_seconds() // 60), source),
                ["List which of these accounts later had a successful login.",
                 "Reset any account that succeeded and check what it did next.",
                 "Enforce MFA and a banned-password list."]))
    return findings


def detect_success_after_failures(events: List[Event], threshold: int, window: timedelta) -> List[Finding]:
    fails = defaultdict(list)
    for e in events:
        if e.kind == "failure":
            fails[(e.source, e.ip)].append(e)
    findings = []
    for e in sorted((x for x in events if x.kind == "success"), key=lambda x: x.time):
        before = [f for f in fails.get((e.source, e.ip), [])
                  if timedelta(0) <= e.time - f.time <= window]
        if len(before) >= threshold:
            same_user = [f for f in before if f.user == e.user]
            sev = "critical" if same_user else "high"
            findings.append(Finding(
                "success_after_failures", sev, "Successful login after a burst of failures",
                e.ip, [e.user], len(before), fmt(before[0].time), fmt(e.time),
                "T1110 Brute Force -> T1078 Valid Accounts",
                "'%s' logged in from %s (%s) after %d failures in the previous %d minutes%s." % (
                    e.user, e.ip, e.detail, len(before), int(window.total_seconds() // 60),
                    "; the failures targeted the same account" if same_user else ""),
                ["Treat as a likely compromise until proven otherwise.",
                 "Review everything this session did: new users, new processes, services, downloads.",
                 "Disable or reset the account, block the IP, escalate to Tier 2."]))
    return findings


def detect_privileged_external(events: List[Event]) -> List[Finding]:
    findings = []
    seen = set()
    for e in events:
        if (e.kind == "success" and e.user.lower() in PRIVILEGED and not is_internal(e.ip)
                and (e.ip, e.user) not in seen):
            seen.add((e.ip, e.user))
            findings.append(Finding(
                "privileged_external", "medium", "Privileged account login from an external IP",
                e.ip, [e.user], 1, fmt(e.time), fmt(e.time), "T1078 Valid Accounts",
                "'%s' logged in from external address %s (%s)." % (e.user, e.ip, e.detail),
                ["Confirm with the account owner whether this was expected.",
                 "Prefer named admin accounts, key-based login and a VPN."]))
    return findings


def analyze(events: List[Event], threshold: int = 10, window_min: int = 10,
            spray_users: int = 5) -> List[Finding]:
    window = timedelta(minutes=window_min)
    out = []
    out += detect_brute_force(events, threshold, window)
    out += detect_spraying(events, spray_users, window)
    out += detect_success_after_failures(events, threshold, window)
    out += detect_privileged_external(events)
    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.first_seen))
    return out


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------

def summary(events: List[Event]) -> Dict:
    fails = defaultdict(int)
    for e in events:
        if e.kind == "failure":
            fails[e.ip] += 1
    return {
        "events": len(events),
        "failures": sum(1 for e in events if e.kind == "failure"),
        "successes": sum(1 for e in events if e.kind == "success"),
        "unique_ips": len({e.ip for e in events}),
        "top_failing_ips": sorted(fails.items(), key=lambda kv: -kv[1])[:5],
    }


def render_text(events: List[Event], findings: List[Finding], top: int = 5) -> str:
    s = summary(events)
    lines = ["SOC LOG ANALYZER REPORT", "=" * 60,
             "Events analysed : %d  (failures %d, successes %d)" % (s["events"], s["failures"], s["successes"]),
             "Unique source IPs: %d" % s["unique_ips"], "", "Top source IPs by failed logins:"]
    for ip, n in s["top_failing_ips"][:top]:
        lines.append("  %-18s %5d  %s" % (ip, n, "internal" if is_internal(ip) else "EXTERNAL"))
    lines += ["", "FINDINGS: %d" % len(findings), "-" * 60]
    if not findings:
        lines.append("No findings above the configured thresholds.")
    for n, f in enumerate(findings, 1):
        users = ", ".join(f.users[:6]) + (" ..." if len(f.users) > 6 else "")
        lines += ["[%d] %s - %s" % (n, f.severity.upper(), f.title),
                  "    IP: %s    Accounts: %s    Count: %d" % (f.ip, users, f.count),
                  "    Window: %s -> %s" % (f.first_seen, f.last_seen),
                  "    ATT&CK: %s" % f.mitre,
                  "    Why: %s" % f.why, "    Next steps:"]
        lines += ["      - " + step for step in f.next_steps]
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Detect brute force, spraying and suspicious logins in auth logs.")
    p.add_argument("--linux", action="append", default=[], metavar="FILE", help="OpenSSH auth log (repeatable)")
    p.add_argument("--windows", action="append", default=[], metavar="CSV",
                   help="Windows logon CSV with columns time,event_id,user,src_ip,logon_type,host (repeatable)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year for syslog timestamps (default: this year)")
    p.add_argument("--threshold", type=int, default=10, help="failures that count as a burst (default 10)")
    p.add_argument("--window", type=int, default=10, help="window in minutes (default 10)")
    p.add_argument("--spray-users", type=int, default=5, help="distinct accounts that count as spraying (default 5)")
    p.add_argument("--top", type=int, default=5, help="rows in the top-IP table")
    p.add_argument("--json", metavar="FILE", help="also write findings as JSON")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)

    if not a.linux and not a.windows:
        p.error("give at least one --linux or --windows file")

    events: List[Event] = []
    for path in a.linux:
        with open(path, encoding="utf-8", errors="replace") as fh:
            events += parse_linux(fh, a.year)
    for path in a.windows:
        with open(path, newline="", encoding="utf-8-sig") as fh:
            events += parse_windows(csv.DictReader(fh))
    events.sort(key=lambda e: e.time)

    findings = analyze(events, a.threshold, a.window, a.spray_users)
    print(render_text(events, findings, a.top))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"summary": summary(events), "findings": [asdict(f) for f in findings]}, fh, indent=2)
        print("JSON written to %s" % a.json)
    return 1 if any(f.severity in ("high", "critical") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
