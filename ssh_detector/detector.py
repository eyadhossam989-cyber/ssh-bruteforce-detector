"""Detection engine: sliding-window failure counting + success-after-failures.

Rule 1  BRUTE_FORCE            >= fail_threshold failed logins from the same
                               source IP (or against the same user) within any
                               window of `window_seconds` (inclusive).
Rule 2  SUCCESS_AFTER_FAILURES an accepted login preceded, inside the window,
                               by >= success_fail_threshold failures from the
                               same IP or against the same user.

Every alert carries a human-readable `reason` and the log line numbers that
support it, so an analyst can trace the alert back to raw evidence.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
import numpy as np
import pandas as pd

KEYS = ("src_ip", "user")


@dataclass(frozen=True)
class DetectorConfig:
    window_seconds: int = 300
    fail_threshold: int = 5
    success_fail_threshold: int | None = None  # None -> same as fail_threshold
    keys: tuple = KEYS

    def __post_init__(self):
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        if self.fail_threshold < 1:
            raise ValueError("fail_threshold must be >= 1")
        if self.success_fail_threshold is not None and self.success_fail_threshold < 1:
            raise ValueError("success_fail_threshold must be >= 1")
        bad = set(self.keys) - set(KEYS)
        if bad or not self.keys:
            raise ValueError(f"keys must be a non-empty subset of {KEYS}")

    @property
    def sf_threshold(self) -> int:
        return self.success_fail_threshold or self.fail_threshold

    def as_dict(self):
        d = asdict(self)
        d["success_fail_threshold"] = self.sf_threshold
        return d


ALERT_COLUMNS = ["alert_id", "type", "severity", "key_type", "key", "start", "end",
                 "peak_failures_in_window", "failure_count", "distinct_users",
                 "distinct_ips", "src_ips", "reason", "evidence_lines"]


def _severity_for_breach(peak: int, cfg: DetectorConfig) -> str:
    return "HIGH" if peak >= 3 * cfg.fail_threshold else "MEDIUM"


def detect_bruteforce(events: pd.DataFrame, cfg: DetectorConfig) -> list[dict]:
    """Rule 1: threshold breaches using a pandas time-based rolling count."""
    alerts = []
    fails = events[events["result"] == "FAILURE"]
    if fails.empty:
        return alerts
    win = pd.Timedelta(seconds=cfg.window_seconds)
    for key_type in cfg.keys:
        for key, g in fails.groupby(key_type, sort=False):
            g = g.sort_values(["timestamp", "line_no"], kind="stable")
            counts = (g.set_index("timestamp")["line_no"]
                        .rolling(f"{cfg.window_seconds}s", closed="both").count()
                        .to_numpy())
            breach = g[counts >= cfg.fail_threshold].assign(_count=counts[counts >= cfg.fail_threshold])
            if breach.empty:
                continue
            # merge consecutive breach points into one incident per burst
            groups, cur = [], [breach.iloc[0]]
            for _, row in breach.iloc[1:].iterrows():
                if row["timestamp"] - cur[-1]["timestamp"] <= win:
                    cur.append(row)
                else:
                    groups.append(cur)
                    cur = [row]
            groups.append(cur)
            for inc in groups:
                first_ts, last_ts = inc[0]["timestamp"], inc[-1]["timestamp"]
                peak = int(max(r["_count"] for r in inc))
                ev = g[(g["timestamp"] >= first_ts - win) & (g["timestamp"] <= last_ts)]
                alerts.append({
                    "type": "BRUTE_FORCE",
                    "severity": _severity_for_breach(peak, cfg),
                    "key_type": key_type, "key": key,
                    "start": ev["timestamp"].min(), "end": ev["timestamp"].max(),
                    "peak_failures_in_window": peak, "failure_count": len(ev),
                    "distinct_users": ev["user"].nunique(),
                    "distinct_ips": ev["src_ip"].nunique(),
                    "src_ips": sorted(ev["src_ip"].unique()),
                    "reason": (f"{peak} failed logins within {cfg.window_seconds}s "
                               f"(threshold {cfg.fail_threshold}) for {key_type}={key}; "
                               f"{len(ev)} failures in burst across {ev['user'].nunique()} "
                               f"user(s) and {ev['src_ip'].nunique()} IP(s)"),
                    "evidence_lines": ev["line_no"].tolist(),
                })
    return alerts


def detect_success_after_failures(events: pd.DataFrame, cfg: DetectorConfig) -> list[dict]:
    """Rule 2: accepted login preceded by many failures in the window (possible compromise).

    Failures are pre-grouped per key and kept time-sorted, so each success needs
    only two binary searches instead of a scan of every failure (O(log n)).
    """
    alerts = []
    succ = events[events["result"] == "SUCCESS"]
    fails = events[events["result"] == "FAILURE"]
    if succ.empty or fails.empty:
        return alerts
    win = pd.Timedelta(seconds=cfg.window_seconds)
    index = {}  # (key_type, value) -> (timestamps ndarray, failure sub-frame)
    for key_type in cfg.keys:
        for val, g in fails.groupby(key_type, sort=False):
            g = g.sort_values("timestamp", kind="stable")
            index[(key_type, val)] = (g["timestamp"].to_numpy(), g)
    for s in succ.itertuples(index=False):
        matched, parts = [], []
        lo_t, hi_t = (s.timestamp - win).to_datetime64(), s.timestamp.to_datetime64()
        for key_type in cfg.keys:
            hit = index.get((key_type, getattr(s, key_type)))
            if hit is None:
                continue
            ts, g = hit
            lo, hi = np.searchsorted(ts, lo_t, "left"), np.searchsorted(ts, hi_t, "right")
            prior = g.iloc[lo:hi]
            prior = prior[prior["line_no"] < s.line_no]  # failure must precede the success in the log
            if len(prior) >= cfg.sf_threshold:
                matched.append(f"{key_type}={getattr(s, key_type)} ({len(prior)} failures)")
                parts.append(prior)
        if matched:
            evidence = pd.concat(parts).drop_duplicates("line_no")
            lines = sorted(evidence["line_no"].tolist()) + [int(s.line_no)]
            alerts.append({
                "type": "SUCCESS_AFTER_FAILURES", "severity": "CRITICAL",
                "key_type": "src_ip", "key": s.src_ip,
                "start": evidence["timestamp"].min(), "end": s.timestamp,
                "peak_failures_in_window": int(len(evidence)), "failure_count": int(len(evidence)),
                "distinct_users": evidence["user"].nunique(),
                "distinct_ips": evidence["src_ip"].nunique(),
                "src_ips": sorted(set(evidence["src_ip"]) | {s.src_ip}),
                "reason": (f"Accepted {s.method} login for user '{s.user}' from {s.src_ip} "
                           f"after failures: " + "; ".join(matched) +
                           f" within {cfg.window_seconds}s - possible account compromise"),
                "evidence_lines": lines,
            })
    return alerts


def run_detection(events: pd.DataFrame, cfg: DetectorConfig | None = None) -> pd.DataFrame:
    """Run all rules and return alerts as a DataFrame (empty frame if no events)."""
    cfg = cfg or DetectorConfig()
    if events.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)
    alerts = detect_bruteforce(events, cfg) + detect_success_after_failures(events, cfg)
    if not alerts:
        return pd.DataFrame(columns=ALERT_COLUMNS)
    df = pd.DataFrame(alerts).sort_values(["start", "type"], kind="stable").reset_index(drop=True)
    df.insert(0, "alert_id", [f"A{i:04d}" for i in range(1, len(df) + 1)])
    return df[ALERT_COLUMNS]


def flagged_ips(alerts: pd.DataFrame) -> set:
    """Set of source IPs implicated by any alert (used for evaluation)."""
    out = set()
    for ips in alerts["src_ips"]:
        out.update(ips)
    return out


def search_events(events: pd.DataFrame, ip=None, user=None, result=None, start=None, end=None):
    """Searchable evidence: filter parsed events by IP, user, result and time range."""
    m = pd.Series(True, index=events.index)
    if ip:
        m &= events["src_ip"] == ip
    if user:
        m &= events["user"] == user
    if result:
        m &= events["result"] == result.upper()
    if start:
        m &= events["timestamp"] >= pd.Timestamp(start)
    if end:
        m &= events["timestamp"] <= pd.Timestamp(end)
    return events[m]
