
import re
from collections import Counter, defaultdict
from datetime import datetime

FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d).*?"
    r"sshd(?:\[\d+\])?: Failed password for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

SUCCESS_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d).*?"
    r"sshd(?:\[\d+\])?: Accepted (?:password|publickey) for "
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

INVALID_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d).*?"
    r"sshd(?:\[\d+\])?: Failed password for invalid user "
    r"(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

MONTHS = {m: i for i, m in enumerate(
    ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], 1
)}

def parse_ts(value: str):
    try:
        parts = value.split()
        month = MONTHS[parts[0]]
        day = int(parts[1])
        hour, minute, second = map(int, parts[2].split(":"))
        return datetime(2026, month, day, hour, minute, second)
    except Exception:
        return None

def analyze_log(text: str, threshold: int = 5, window_minutes: int = 10):
    failures_by_ip = Counter()
    failures_by_user = Counter()
    invalid_by_ip = Counter()
    successes = []
    failures = []
    events = []

    for line_no, line in enumerate(text.splitlines(), 1):
        match = FAILED_RE.search(line)
        if match:
            ts = parse_ts(match.group("ts"))
            event = {
                "line": line_no,
                "timestamp": match.group("ts"),
                "datetime": ts.isoformat() if ts else None,
                "type": "failed_login",
                "user": match.group("user"),
                "ip": match.group("ip"),
                "port": int(match.group("port")),
            }
            failures.append(event)
            failures_by_ip[event["ip"]] += 1
            failures_by_user[event["user"]] += 1
            if INVALID_RE.search(line):
                invalid_by_ip[event["ip"]] += 1
            events.append(event)
            continue

        match = SUCCESS_RE.search(line)
        if match:
            ts = parse_ts(match.group("ts"))
            event = {
                "line": line_no,
                "timestamp": match.group("ts"),
                "datetime": ts.isoformat() if ts else None,
                "type": "successful_login",
                "user": match.group("user"),
                "ip": match.group("ip"),
                "port": int(match.group("port")),
            }
            successes.append(event)
            events.append(event)

    alerts = []

    for ip, count in failures_by_ip.items():
        if count >= threshold:
            alerts.append({
                "severity": "HIGH",
                "type": "Brute-force candidate",
                "source": ip,
                "message": f"{count} failed SSH authentication attempts were observed from {ip}.",
                "evidence": {"failed_attempts": count, "threshold": threshold}
            })

    for user, count in failures_by_user.items():
        if count >= threshold:
            alerts.append({
                "severity": "MEDIUM",
                "type": "Targeted account activity",
                "source": user,
                "message": f"{count} failed authentication attempts targeted account '{user}'.",
                "evidence": {"failed_attempts": count, "threshold": threshold}
            })

    for ip, count in invalid_by_ip.items():
        if count >= 3:
            alerts.append({
                "severity": "MEDIUM",
                "type": "Invalid-user probing",
                "source": ip,
                "message": f"{count} attempts referenced invalid usernames from {ip}.",
                "evidence": {"invalid_user_attempts": count}
            })

    # Detect successful login after recent failures from the same source.
    for success in successes:
        if not success["datetime"]:
            continue
        success_dt = datetime.fromisoformat(success["datetime"])
        recent = [
            f for f in failures
            if f["ip"] == success["ip"]
            and f["datetime"]
            and 0 <= (success_dt - datetime.fromisoformat(f["datetime"])).total_seconds() <= window_minutes * 60
        ]
        if len(recent) >= 3:
            alerts.append({
                "severity": "HIGH",
                "type": "Success after repeated failures",
                "source": success["ip"],
                "message": (
                    f"A successful SSH login for '{success['user']}' followed "
                    f"{len(recent)} failed attempts from the same IP within "
                    f"{window_minutes} minutes."
                ),
                "evidence": {
                    "failed_attempts_before_success": len(recent),
                    "account": success["user"],
                    "window_minutes": window_minutes
                }
            })

    # Heuristic for password spraying: one IP targets multiple usernames.
    users_by_ip = defaultdict(set)
    for event in failures:
        users_by_ip[event["ip"]].add(event["user"])
    for ip, users in users_by_ip.items():
        if len(users) >= 4 and failures_by_ip[ip] >= threshold:
            alerts.append({
                "severity": "HIGH",
                "type": "Possible password spraying",
                "source": ip,
                "message": f"{ip} attempted authentication against {len(users)} distinct usernames.",
                "evidence": {
                    "distinct_usernames": len(users),
                    "failed_attempts": failures_by_ip[ip]
                }
            })

    alerts.sort(key=lambda x: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[x["severity"]])

    timeline = sorted(events, key=lambda x: x["line"])
    return {
        "summary": {
            "total_lines": len(text.splitlines()),
            "failed_logins": len(failures),
            "successful_logins": len(successes),
            "unique_source_ips": len({x["ip"] for x in events}),
            "unique_target_users": len({x["user"] for x in events}),
            "alerts": len(alerts),
        },
        "top_source_ips": [
            {"ip": ip, "failed_attempts": count}
            for ip, count in failures_by_ip.most_common(10)
        ],
        "top_target_users": [
            {"user": user, "failed_attempts": count}
            for user, count in failures_by_user.most_common(10)
        ],
        "alerts": alerts,
        "timeline": timeline[-100:],
        "methodology": {
            "failed_attempt_threshold": threshold,
            "success_after_failure_window_minutes": window_minutes,
            "notes": [
                "This is a heuristic analyzer, not proof of malicious activity.",
                "Use only logs you are authorized to analyze.",
                "Timestamps are interpreted using the demo year 2026 when parsing syslog-style timestamps."
            ]
        }
    }

def generate_demo_log():
    lines = []
    for minute in range(1, 7):
        lines.append(
            f"Aug 14 10:{minute:02d}:0{minute} labhost sshd[120{minute}]: "
            f"Failed password for admin from 203.0.113.50 port 51{minute} ssh2"
        )
    lines += [
        "Aug 14 10:07:12 labhost sshd[1301]: Failed password for invalid user test from 203.0.113.50 port 5201 ssh2",
        "Aug 14 10:07:25 labhost sshd[1302]: Failed password for invalid user guest from 203.0.113.50 port 5202 ssh2",
        "Aug 14 10:07:39 labhost sshd[1303]: Failed password for invalid user backup from 203.0.113.50 port 5203 ssh2",
        "Aug 14 10:08:01 labhost sshd[1304]: Accepted password for admin from 203.0.113.50 port 5204 ssh2",
        "Aug 14 10:09:01 labhost sshd[1401]: Failed password for alice from 198.51.100.20 port 5301 ssh2",
        "Aug 14 10:09:14 labhost sshd[1402]: Failed password for bob from 198.51.100.20 port 5302 ssh2",
        "Aug 14 10:09:29 labhost sshd[1403]: Failed password for charlie from 198.51.100.20 port 5303 ssh2",
        "Aug 14 10:09:45 labhost sshd[1404]: Failed password for dave from 198.51.100.20 port 5304 ssh2",
        "Aug 14 10:10:02 labhost sshd[1405]: Failed password for erin from 198.51.100.20 port 5305 ssh2",
    ]
    return "\n".join(lines)
