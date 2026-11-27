# SOC Log Analyzer

A small Python tool that reads **Linux SSH auth logs** and **Windows logon events** and flags the authentication attacks a SOC analyst sees every day: brute force, password spraying and a successful login right after a burst of failures.

> **Learning project.** It is rule-based, has no dependencies, and runs on **synthetic sample data** included in this repo. It is not a replacement for a SIEM. I built it to practise the triage logic behind authentication alerts (who, from where, how many, and did it succeed?).

## What it detects

| Rule | Logic (defaults) | Severity | MITRE ATT&CK |
|---|---|---|---|
| **Brute force** | 10 or more failures from one IP against **one account** within 10 minutes | medium, high at 30+ | T1110.001 Password Guessing |
| **Password spraying** | One IP failing against **5 or more different accounts**, at most 3 tries each, within 10 minutes | medium, high at 10+ accounts | T1110.003 Password Spraying |
| **Success after failures** | A successful login from an IP that had 10 or more failures in the previous 10 minutes | high, **critical** if it was the same account | T1110 then T1078 Valid Accounts |
| **Privileged login from external IP** | `root`, `admin` or `administrator` logs in from a non-internal IP | medium | T1078 Valid Accounts |

All thresholds can be changed with command-line options.

## Quick start

Requires Python 3.9 or newer. There is nothing to install.

```bash
git clone https://github.com/reddysaipriya/soc-log-analyzer.git
cd soc-log-analyzer

python3 soc_log_analyzer.py \
  --linux sample_logs/auth.log \
  --windows sample_logs/windows_logons.csv \
  --year 2026
```

Useful options:

| Option | Meaning |
|---|---|
| `--linux FILE` | OpenSSH log (`/var/log/auth.log` or `/var/log/secure`). Can be repeated. |
| `--windows CSV` | Windows logons with columns `time,event_id,user,src_ip,logon_type,host`. Event IDs `4624` (success) and `4625` (failure) are used. Can be repeated. |
| `--year` | Syslog lines have no year, so give one (default: current year). |
| `--threshold N` | Failures that count as a burst (default 10). |
| `--window MIN` | Time window in minutes (default 10). |
| `--spray-users N` | Distinct accounts that count as spraying (default 5). |
| `--json FILE` | Also write the findings as JSON. |

The exit code is `1` if any **high** or **critical** finding exists, otherwise `0`, so it can be used in a script or CI job.

## Example output (from the included sample data)

```text
SOC LOG ANALYZER REPORT
============================================================
Events analysed : 139  (failures 130, successes 9)
Unique source IPs: 7

Top source IPs by failed logins:
  203.0.113.45          87  EXTERNAL
  192.0.2.88            30  EXTERNAL
  198.51.100.7          12  EXTERNAL
  10.0.0.34              1  internal

FINDINGS: 7
------------------------------------------------------------
[1] CRITICAL - Successful login after a burst of failures
    IP: 203.0.113.45    Accounts: admin    Count: 87
    Window: 2026-03-14 02:14:07 -> 2026-03-14 02:18:40
    ATT&CK: T1110 Brute Force -> T1078 Valid Accounts
    Why: 'admin' logged in from 203.0.113.45 (password) after 87 failures in the previous 10 minutes; the failures targeted the same account.
    Next steps:
      - Treat as a likely compromise until proven otherwise.
      - Review everything this session did: new users, new processes, services, downloads.
      - Disable or reset the account, block the IP, escalate to Tier 2.
...
[5] HIGH - Password spraying (few tries across many accounts)
    IP: 198.51.100.7    Accounts: alice, bob, carol, dave, erin, frank ...    Count: 12
    ATT&CK: T1110.003 Password Spraying
```

## About the sample data

`sample_logs/` contains **synthetic** data made by [`tools/generate_samples.py`](tools/generate_samples.py). No real systems, people or incidents are involved. IP addresses come from the documentation ranges (RFC 5737) and the private ranges. The scenario:

1. Normal internal logins and one harmless typo (**must not** be flagged).
2. `203.0.113.45` makes 87 failed SSH logins against `admin`, then logs in successfully.
3. `198.51.100.7` tries 12 different accounts once each (password spraying).
4. `192.0.2.88` makes 30 failed RDP logins against `administrator`, then logs in successfully.

Regenerate the files with `python3 tools/generate_samples.py`.

## How a SOC analyst would use the result

1. Start with the **critical** finding: did the attacker get in?
2. Look at what that account did **after** the successful login (new users, services, outbound connections).
3. Check the IP's reputation and whether the service should be exposed to the internet at all.
4. Contain (disable or reset the account, block the IP), escalate, and document the timeline.

## Tests

```bash
python3 -m unittest discover -s tests
```

The tests cover the parsers, the helper functions, each detection, cases that must **not** alert (a few failures, slow failures, a normal internal user) and an end-to-end run on the sample data.

## Project layout

```text
soc_log_analyzer.py     parsers, detections, report, command-line interface
sample_logs/            synthetic auth.log and Windows logon CSV
tools/generate_samples.py   builds the sample data (fixed random seed)
tests/test_analyzer.py  unit tests
```

## Limitations (honest list)

- It only understands **OpenSSH** log lines and a simple **Windows CSV** format, not every log format.
- Detection is **threshold-based**. A patient attacker who stays under the thresholds will not be caught, and a vulnerability scanner or a misconfigured service can look like a brute force. Always verify before acting.
- "Internal" means private, loopback or link-local addresses. It does not know your real network ranges.
- IP reputation, geolocation and account context are **not** looked up (no network calls on purpose).
- Behind NAT or a proxy, many users can share one IP, which can cause false positives.

## Ideas for next steps

- Parse more sources (Windows XML event logs, web server logs, VPN logs).
- Add GeoIP and threat-intelligence enrichment.
- Add rules for impossible travel and off-hours logins.
- Output Sigma-style rules or SIEM queries from the same logic.

## License

MIT, see [LICENSE](LICENSE).
