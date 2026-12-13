"""Regex-based parser for OpenSSH authentication logs (syslog / auth.log style).

Supported event lines (sshd):
    Failed password for [invalid user] <user> from <ip> port <port> ssh2
    Accepted password|publickey for <user> from <ip> port <port> ssh2
    Invalid user <user> from <ip> [port <port>]

Variants seen on real servers and also supported:
    * process name "sshd-session" (OpenSSH 9.8 and later) as well as "sshd"
    * ISO 8601 timestamps (2026-11-01T03:12:45.123456+02:00) as well as the
      traditional "Nov  1 03:12:45"
    * "message repeated N times: [ <message> ]" (rsyslog), expanded to N events
    * user names that are empty or contain spaces

Other well-formed lines (e.g. "Server listening ...", or lines from CRON/sudo
that share auth.log) are counted as *ignored*. Lines that do not look like
syslog at all, or that have an impossible timestamp / invalid IP, are recorded
as *malformed* with a reason.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from pathlib import Path

import pandas as pd

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

# Timestamp: traditional syslog "Nov  1 03:12:45" or ISO 8601 (no year / with year)
_TS = (r"^(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
       r"|(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)(?:Z|[+-]\d{2}:?\d{2})?)\s+")
# Full prefix: "<timestamp> srv01 sshd[1234]: <message>"
LINE_RE = re.compile(_TS + r"(?P<host>\S+)\s+sshd(?:-session)?\[(?P<pid>\d+)\]:\s(?P<msg>.*)$")
# A valid syslog line written by some other program (CRON, sudo, systemd-logind ...)
OTHER_RE = re.compile(_TS + r"\S+\s+(?!sshd\b)[\w./()-]+(?:\[\d+\])?:\s")
REPEAT_RE = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*?)\]?$")
MAX_REPEAT = 10_000  # sanity limit for one "message repeated" line
# Message patterns. The user name is chosen by the attacker and may be empty or
# contain spaces, even text such as "x from 192.0.2.1". The greedy ".*" makes the
# LAST " from <ip>" win, so a crafted name cannot put the blame on another address.
FAILED_RE = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port (?P<port>\d+)(?= |$)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)(?= |$)"
)
INVALID_RE = re.compile(
    r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port (?P<port>\d+))?$"
)

COLUMNS = ["line_no", "timestamp", "host", "pid", "event", "result", "method",
           "user", "invalid_user", "src_ip", "port", "raw"]


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_lines(lines, year: int = 2026):
    """Parse an iterable of log lines.

    Returns (events_df, stats, malformed) where ``malformed`` is a list of
    (line_no, reason, raw_line). ``year`` is needed because syslog timestamps
    carry no year; if the month wraps around (Dec -> Jan) the year is
    incremented automatically.
    """
    rows, malformed = [], []
    stats = {"total_lines": 0, "blank": 0, "auth_events": 0, "ignored": 0, "malformed": 0}
    prev_month = None
    cur_year = year

    for line_no, raw in enumerate(lines, start=1):
        raw = raw.rstrip("\r\n")
        stats["total_lines"] += 1
        if not raw.strip():
            stats["blank"] += 1
            continue

        m = LINE_RE.match(raw)
        if not m:
            if OTHER_RE.match(raw):
                stats["ignored"] += 1
            else:
                malformed.append((line_no, "not a syslog sshd line", raw))
            continue

        # ---- timestamp validation ------------------------------------------------
        try:
            if m["iso"]:
                # already has a year; the server's local clock time is kept
                ts = datetime.fromisoformat(m["iso"].split(".")[0])
            else:
                mon = MONTHS.get(m["mon"])
                if mon is None:
                    malformed.append((line_no, f"unknown month '{m['mon']}'", raw))
                    continue
                hh, mm, ss = (int(x) for x in m["time"].split(":"))
                rollover = prev_month is not None and prev_month - mon > 6  # Dec -> Jan
                ts = datetime(cur_year + rollover, mon, int(m["day"]), hh, mm, ss)
                cur_year += rollover
                prev_month = mon
        except ValueError as exc:
            malformed.append((line_no, f"invalid timestamp ({exc})", raw))
            continue

        # ---- message classification ---------------------------------------------
        msg, repeat = m["msg"], 1
        rm = REPEAT_RE.match(msg)
        if rm:
            msg, repeat = rm["msg"].rstrip(), int(rm["n"])
            if not 1 <= repeat <= MAX_REPEAT:
                malformed.append((line_no, f"implausible repeat count {repeat}", raw))
                continue
        fm, am, im = FAILED_RE.match(msg), ACCEPTED_RE.match(msg), INVALID_RE.match(msg)
        if fm:
            event, result, g = "failed_login", "FAILURE", fm
        elif am:
            event, result, g = "accepted_login", "SUCCESS", am
        elif im:
            event, result, g = "invalid_user", "INFO", im
        elif msg.startswith(("Failed ", "Accepted ", "Invalid user")):
            malformed.append((line_no, "truncated/unrecognised auth message", raw))
            continue
        else:
            stats["ignored"] += 1
            continue

        ip = g["ip"]
        if not _valid_ip(ip):
            malformed.append((line_no, f"invalid source IP '{ip}'", raw))
            continue
        port = g.groupdict().get("port")
        rows.extend([{
            "line_no": line_no, "timestamp": ts, "host": m["host"], "pid": int(m["pid"]),
            "event": event, "result": result,
            "method": g.groupdict().get("method"),
            "user": g["user"].strip() or "<empty>",
            "invalid_user": bool(g.groupdict().get("invalid")) or event == "invalid_user",
            "src_ip": ip, "port": int(port) if port else pd.NA, "raw": raw,
        }] * repeat)

    stats["auth_events"] = len(rows)
    stats["malformed"] = len(malformed)
    df = pd.DataFrame(rows, columns=COLUMNS)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = df.sort_values(["timestamp", "line_no"], kind="stable").reset_index(drop=True)
    return df, stats, malformed


def parse_file(path, year: int = 2026):
    """Parse a log file from disk (undecodable bytes are replaced, not fatal)."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"log file not found: {p}")
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh, year=year)
