import pandas as pd
import pytest
from ssh_detector.parser import parse_lines
from ssh_detector.detector import DetectorConfig, run_detection, search_events, flagged_ips


def fail(sec, ip="203.0.113.5", user="root"):
    m, s = divmod(sec, 60)
    return f"Nov  1 03:{m:02d}:{s:02d} h sshd[1]: Failed password for {user} from {ip} port 22 ssh2"

def ok(sec, ip="203.0.113.5", user="root"):
    m, s = divmod(sec, 60)
    return f"Nov  1 03:{m:02d}:{s:02d} h sshd[1]: Accepted password for {user} from {ip} port 22 ssh2"

def run(lines, **kw):
    ev, *_ = parse_lines(lines)
    return run_detection(ev, DetectorConfig(**kw))

def bf(alerts, key_type="src_ip"):
    return alerts[(alerts.type == "BRUTE_FORCE") & (alerts.key_type == key_type)]

# ---------------- suspicious: should alert ----------------
def test_threshold_exactly_met_alerts():
    a = run([fail(i * 10) for i in range(5)], fail_threshold=5)
    assert len(bf(a)) == 1 and a.iloc[0].peak_failures_in_window == 5

def test_one_below_threshold_no_alert():
    assert run([fail(i * 10) for i in range(4)], fail_threshold=5).empty

def test_window_boundary_inclusive():
    # 5 failures spanning exactly 300 s (0,75,150,225,300) -> counted
    assert len(bf(run([fail(s) for s in (0, 75, 150, 225, 300)], window_seconds=300, fail_threshold=5))) == 1

def test_just_outside_window_no_alert():
    # spanning 301 s -> never 5 inside one 300 s window
    assert bf(run([fail(s) for s in (0, 75, 150, 225, 301)], window_seconds=300, fail_threshold=5)).empty

def test_slow_attacker_evades_short_window_known_limitation():
    a = run([fail(i * 200) for i in range(10)], window_seconds=300, fail_threshold=5)
    assert a.empty  # documented limitation: 1 attempt / 200 s never reaches 5 in 300 s

def test_slow_attacker_caught_with_lower_threshold():
    assert not run([fail(i * 200) for i in range(10)], window_seconds=600, fail_threshold=3).empty

def test_burst_merged_into_single_alert():
    a = run([fail(i * 2) for i in range(60)], fail_threshold=5)
    assert len(bf(a)) == 1 and a.iloc[0].failure_count == 60 and a.iloc[0].severity == "HIGH"

def test_two_separate_bursts_two_alerts():
    lines = [fail(i) for i in range(6)] + [f"Nov  1 09:00:{i:02d} h sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2" for i in range(6)]
    assert len(bf(run(lines, fail_threshold=5))) == 2

def test_password_spraying_many_users_one_ip():
    a = run([fail(i * 3, user=f"user{i}") for i in range(12)], fail_threshold=5)
    assert len(bf(a)) == 1 and a.iloc[0].distinct_users == 12

def test_distributed_attack_caught_by_user_key_only():
    lines = [fail(i * 10, ip=f"203.0.113.{i}") for i in range(8)]
    a = run(lines, fail_threshold=5)
    assert bf(a).empty and len(bf(a, "user")) == 1 and a.iloc[0].distinct_ips == 8
    assert run(lines, fail_threshold=5, keys=("src_ip",)).empty

def test_success_after_failures_flagged_critical():
    a = run([fail(i * 5) for i in range(6)] + [ok(40)], fail_threshold=5)
    s = a[a.type == "SUCCESS_AFTER_FAILURES"]
    assert len(s) == 1 and s.iloc[0].severity == "CRITICAL" and "compromise" in s.iloc[0].reason

def test_alert_evidence_lines_trace_to_raw_log():
    lines = [fail(i * 5) for i in range(6)] + [ok(40)]
    ev, *_ = parse_lines(lines)
    a = run_detection(ev, DetectorConfig(fail_threshold=5))
    s = a[a.type == "SUCCESS_AFTER_FAILURES"].iloc[0]
    assert s.evidence_lines[-1] == 7 and set(s.evidence_lines[:-1]) == {1, 2, 3, 4, 5, 6}

# ---------------- normal: should NOT alert ----------------
def test_benign_typos_then_success_not_flagged_at_default():
    a = run([fail(0, "198.51.100.7", "alice"), fail(5, "198.51.100.7", "alice"), ok(12, "198.51.100.7", "alice")])
    assert a.empty

def test_success_before_failures_not_flagged():
    a = run([ok(0)] + [fail(10 + i * 5) for i in range(5)], fail_threshold=5)
    assert a[a.type == "SUCCESS_AFTER_FAILURES"].empty

def test_success_after_window_expired_not_flagged():
    a = run([fail(i) for i in range(5)] + [ok(1000)], window_seconds=300, fail_threshold=5)
    assert a[a.type == "SUCCESS_AFTER_FAILURES"].empty

def test_failures_from_different_ips_not_combined_per_ip():
    lines = [fail(i, ip="203.0.113.1", user=f"u{i}") for i in range(3)] + \
            [fail(i, ip="203.0.113.2", user=f"v{i}") for i in range(3)]
    assert run(lines, fail_threshold=5).empty

def test_invalid_user_info_lines_do_not_double_count():
    lines = []
    for i in range(3):
        lines.append(fail(i * 5))
        lines.append(f"Nov  1 03:00:{i*5:02d} h sshd[1]: Invalid user root from 203.0.113.5 port 22")
    assert run(lines, fail_threshold=5).empty  # only 3 real failures

def test_no_failures_no_alerts():
    assert run([ok(0), ok(5)]).empty

def test_empty_log_returns_empty_alert_frame():
    a = run_detection(pd.DataFrame(columns=["result"]), DetectorConfig())
    assert a.empty and "alert_id" in a.columns

# ---------------- configuration validation ----------------
@pytest.mark.parametrize("kw", [dict(window_seconds=0), dict(fail_threshold=0),
                                dict(success_fail_threshold=0), dict(keys=("bogus",)), dict(keys=())])
def test_invalid_config_rejected(kw):
    with pytest.raises(ValueError):
        DetectorConfig(**kw)

# ---------------- search / helpers ----------------
def test_search_by_ip_user_result():
    ev, *_ = parse_lines([fail(0, "203.0.113.1", "root"), fail(1, "203.0.113.2", "admin"), ok(2, "203.0.113.1", "root")])
    assert len(search_events(ev, ip="203.0.113.1")) == 2
    assert len(search_events(ev, user="admin")) == 1
    assert len(search_events(ev, result="success")) == 1
    assert len(search_events(ev, start="2026-11-01 03:00:02")) == 1

def test_flagged_ips_collects_all_ips():
    a = run([fail(i * 10, ip=f"203.0.113.{i}") for i in range(8)], fail_threshold=5)
    assert len(flagged_ips(a)) == 8
