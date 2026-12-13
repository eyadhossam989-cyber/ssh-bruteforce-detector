"""Detection engine: sliding-window failure counting + success-after-failures.

Rule 1  BRUTE_FORCE            >= fail_threshold failed logins from the same
                               source IP (or against the same user) within any
                               window of `window_seconds` (inclusive).
Rule 2  SUCCESS_AFTER_FAILURES an accepted login preceded, inside the window,
                               by >= success_fail_threshold failures from the
                               same IP or against the same user.
Rule 3  SLOW_BRUTE_FORCE       (optional, off by default) >= slow_threshold
                               failures from one source IP within the much longer
                               `slow_window_seconds`, for attackers who pace their
                               attempts to stay under Rule 1.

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
    slow_threshold: int | None = None          # None -> Rule 3 is off
    slow_window_seconds: int = 6 * 3600

    def __post_init__(self):
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        if self.fail_threshold < 1:
            raise ValueError("fail_threshold must be >= 1")
        if self.success_fail_threshold is not None and self.success_fail_threshold < 1:
            raise ValueError("success_fail_threshold must be >= 1")
        if self.slow_threshold is not None:
            if self.slow_threshold < 1:
                raise ValueError("slow_threshold must be >= 1")
            if self.slow_window_seconds <= self.window_seconds:
                raise ValueError("slow_window_seconds must be longer than window_seconds")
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


def _severity_for_breach(peak: int, threshold: int) -> str:
    return "HIGH" if peak >= 3 * threshold else "MEDIUM"


def _find_bursts(fails: pd.DataFrame, rule: str, key_type: str, window_s: int, threshold: int) -> list[dict]:
    """Return one alert per burst in which `key_type` reaches `threshold` failures in `window_s`."""
    alerts = []
    win = pd.Timedelta(seconds=window_s)
    for key, g in fails.groupby(key_type, sort=False):
        if len(g) < threshold:
            continue
        g = g.sort_values(["timestamp", "line_no"], kind="stable")
        counts = (g.set_index("timestamp")["line_no"]
                    .rolling(f"{window_s}s", closed="both").count()
                    .to_numpy())
        hit = counts >= threshold
        if not hit.any():
            continue
        times, peaks = g["timestamp"][hit].reset_index(drop=True), counts[hit]
        # breach points no more than one window apart belong to the same incident
        incident = (times.diff() > win).cumsum().to_numpy()
        for i in np.unique(incident):
            t = times[incident == i]
            peak = int(peaks[incident == i].max())
            ev = g[(g["timestamp"] >= t.iloc[0] - win) & (g["timestamp"] <= t.iloc[-1])]
            alerts.append({
                "type": rule,
                "severity": _severity_for_breach(peak, threshold),
                "key_type": key_type, "key": key,
                "start": ev["timestamp"].min(), "end": ev["timestamp"].max(),
                "peak_failures_in_window": peak, "failure_count": len(ev),
                "distinct_users": ev["user"].nunique(),
                "distinct_ips": ev["src_ip"].nunique(),
                "src_ips": sorted(ev["src_ip"].unique()),
                "reason": (f"{peak} failed logins within {window_s}s "
                           f"(threshold {threshold}) for {key_type}={key}; "
                           f"{len(ev)} failures in burst across {ev['user'].nunique()} "
                           f"user(s) and {ev['src_ip'].nunique()} IP(s)"),
                "evidence_lines": ev["line_no"].drop_duplicates().tolist(),
            })
    return alerts


def detect_bruteforce(events: pd.DataFrame, cfg: DetectorConfig) -> list[dict]:
    """Rule 1: threshold breaches using a pandas time-based rolling count."""
    fails = events[events["result"] == "FAILURE"]
    alerts = []
    for key_type in cfg.keys:
        alerts += _find_bursts(fails, "BRUTE_FORCE", key_type, cfg.window_seconds, cfg.fail_threshold)
    return alerts


def detect_slow_bruteforce(events: pd.DataFrame, cfg: DetectorConfig, already_flagged=()) -> list[dict]:
    """Rule 3: the same count over a long window, per source IP only.

    IPs that Rule 1 already reported are skipped so one attack is not listed twice.
    """
    if cfg.slow_threshold is None:
        return []
    fails = events[(events["result"] == "FAILURE") & ~events["src_ip"].isin(list(already_flagged))]
    return _find_bursts(fails, "SLOW_BRUTE_FORCE", "src_ip", cfg.slow_window_seconds, cfg.slow_threshold)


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
            if hi - lo < cfg.sf_threshold:
                continue
            prior = g.iloc[lo:hi]
            prior = prior[prior["line_no"] < s.line_no]  # failure must precede the success in the log
            if len(prior) >= cfg.sf_threshold:
                matched.append(f"{key_type}={getattr(s, key_type)} ({len(prior)} failures)")
                parts.append(prior)
        if matched:
            evidence = pd.concat(parts)
            evidence = evidence[~evidence.index.duplicated()]  # same event matched by IP and user
            lines = sorted(set(evidence["line_no"].tolist())) + [int(s.line_no)]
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
    alerts = detect_bruteforce(events, cfg)
    seen = {a["key"] for a in alerts if a["key_type"] == "src_ip"}
    alerts += detect_slow_bruteforce(events, cfg, seen)
    alerts += detect_success_after_failures(events, cfg)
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
