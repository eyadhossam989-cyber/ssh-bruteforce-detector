"""Regex-based parser for OpenSSH authentication logs (syslog / auth.log style).

Supported event lines (sshd):
    Failed password for [invalid user] <user> from <ip> port <port> ssh2
    Accepted password|publickey for <user> from <ip> port <port> ssh2
    Invalid user <user> from <ip> [port <port>]

Other well-formed sshd lines (e.g. "Server listening ...") are counted as
*ignored*. Lines that do not look like syslog/sshd at all, or that have an
impossible timestamp / invalid IP, are recorded as *malformed* with a reason.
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

# Syslog prefix: "Nov  1 03:12:45 srv01 sshd[1234]: <message>"
LINE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)
# Message patterns
FAILED_RE = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
INVALID_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?"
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
            malformed.append((line_no, "not a syslog sshd line", raw))
            continue

        # ---- timestamp validation ------------------------------------------------
        mon = MONTHS.get(m["mon"])
        if mon is None:
            malformed.append((line_no, f"unknown month '{m['mon']}'", raw))
            continue
        if prev_month is not None and mon < prev_month and prev_month - mon > 6:
            cur_year += 1  # Dec -> Jan rollover
        try:
            hh, mm, ss = (int(x) for x in m["time"].split(":"))
            ts = datetime(cur_year, mon, int(m["day"]), hh, mm, ss)
        except ValueError as exc:
            malformed.append((line_no, f"invalid timestamp ({exc})", raw))
            continue
        prev_month = mon

        # ---- message classification ---------------------------------------------
        msg = m["msg"]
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
        rows.append({
            "line_no": line_no, "timestamp": ts, "host": m["host"], "pid": int(m["pid"]),
            "event": event, "result": result,
            "method": g.groupdict().get("method"),
            "user": g["user"],
            "invalid_user": bool(g.groupdict().get("invalid")) or event == "invalid_user",
            "src_ip": ip, "port": int(port) if port else pd.NA, "raw": raw,
        })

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
