"""Log variants that real servers (and hostile clients) produce, and the slow-attack rule."""
from pathlib import Path
import pytest
from ssh_detector.cli import main
from ssh_detector.detector import DetectorConfig, run_detection
from ssh_detector.parser import parse_file, parse_lines

T = "Nov  1 03:12:45 srv01 "
FAIL = "Failed password for root from 203.0.113.5 port 22 ssh2"


def slow_attack(n, gap_s=200, ip="203.0.113.5"):
    out = []
    for i in range(n):
        h, rest = divmod(i * gap_s, 3600)
        out.append(f"Nov  1 {h:02d}:{rest // 60:02d}:{rest % 60:02d} h sshd[1]: Failed password for root from {ip} port 22 ssh2")
    return out


# ---------------- parser variants ----------------
def test_openssh_9_8_process_name():
    df, *_ = parse_lines([T + "sshd-session[7]: " + FAIL])
    assert df.iloc[0].result == "FAILURE" and df.iloc[0].pid == 7

@pytest.mark.parametrize("ts", ["2026-11-01T03:12:45.123456+02:00", "2026-11-01T03:12:45Z", "2026-11-01T03:12:45"])
def test_iso_timestamp_uses_its_own_year(ts):
    df, *_ = parse_lines([f"{ts} srv01 sshd[1]: {FAIL}"], year=1999)
    assert str(df.iloc[0].timestamp) == "2026-11-01 03:12:45"

def test_bad_iso_timestamp_is_malformed():
    _, st, bad = parse_lines([f"2026-13-01T03:12:45 srv01 sshd[1]: {FAIL}"])
    assert st["malformed"] == 1 and "invalid timestamp" in bad[0][1]

def test_message_repeated_is_expanded():
    df, st, _ = parse_lines([T + f"sshd[1]: message repeated 5 times: [ {FAIL}]"])
    assert len(df) == 5 and st["total_lines"] == 1 and set(df.line_no) == {1}

def test_implausible_repeat_count_rejected():
    df, st, bad = parse_lines([T + f"sshd[1]: message repeated 999999999 times: [ {FAIL}]"])
    assert df.empty and "repeat count" in bad[0][1]

@pytest.mark.parametrize("name,expected", [("", "<empty>"), ("two words", "two words")])
def test_empty_and_spaced_user_names(name, expected):
    df, _, bad = parse_lines([T + f"sshd[1]: Failed password for invalid user {name} from 203.0.113.5 port 22 ssh2"])
    assert df.iloc[0].user == expected and not bad

def test_crafted_user_name_cannot_frame_another_ip():
    df, *_ = parse_lines([T + "sshd[1]: Failed password for invalid user x from 198.51.100.7 port 1 from 203.0.113.5 port 22 ssh2"])
    assert df.iloc[0].src_ip == "203.0.113.5"

def test_other_programs_in_auth_log_are_ignored_not_malformed():
    _, st, bad = parse_lines([T + "CRON[1]: pam_unix(cron:session): session opened for user root",
                              T + "sudo:   ops : TTY=pts/0 ; COMMAND=/bin/ls"])
    assert st["ignored"] == 2 and not bad

# ---------------- detector ----------------
def test_repeated_line_counts_towards_threshold_and_success_rule():
    ev, *_ = parse_lines([T + "sshd[1]: " + FAIL, T + f"sshd[1]: message repeated 5 times: [ {FAIL}]",
                          T + "sshd[1]: Accepted password for root from 203.0.113.5 port 22 ssh2"])
    a = run_detection(ev, DetectorConfig())
    crit = a[a.type == "SUCCESS_AFTER_FAILURES"].iloc[0]
    assert crit.failure_count == 6 and crit.evidence_lines == [1, 2, 3]

def test_slow_rule_is_off_by_default():
    ev, *_ = parse_lines(slow_attack(40))
    assert run_detection(ev, DetectorConfig()).empty

def test_slow_rule_catches_paced_attack():
    ev, *_ = parse_lines(slow_attack(40))
    a = run_detection(ev, DetectorConfig(slow_threshold=30))
    assert a.type.tolist() == ["SLOW_BRUTE_FORCE"] and a.iloc[0].failure_count == 40

def test_slow_rule_one_below_threshold_no_alert():
    ev, *_ = parse_lines(slow_attack(29))
    assert run_detection(ev, DetectorConfig(slow_threshold=30)).empty

def test_slow_rule_does_not_repeat_a_fast_alert():
    ev, *_ = parse_lines(slow_attack(40, gap_s=2))
    a = run_detection(ev, DetectorConfig(slow_threshold=30))
    assert "SLOW_BRUTE_FORCE" not in a.type.tolist() and len(a) == 2  # IP view and user view

@pytest.mark.parametrize("kw", [dict(slow_threshold=0), dict(slow_threshold=5, slow_window_seconds=300)])
def test_invalid_slow_config_rejected(kw):
    with pytest.raises(ValueError):
        DetectorConfig(**kw)

# ---------------- outputs ----------------
def test_non_latin_user_name_does_not_crash_the_report(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("\n".join([T + "sshd[1]: Failed password for invalid user админ from 203.0.113.5 port 22 ssh2"] * 6), encoding="utf-8")
    assert main(["detect", str(log), "--out", str(tmp_path / "o")]) == 0
    assert "админ" in (tmp_path / "o" / "case_report.md").read_text(encoding="utf-8")

def test_formula_like_user_name_is_neutralised_in_csv(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("\n".join([T + "sshd[1]: Failed password for invalid user =1+1 from 203.0.113.5 port 22 ssh2"] * 6))
    main(["detect", str(log), "--out", str(tmp_path / "o")])
    assert ",'=1+1," in (tmp_path / "o" / "alerts.csv").read_text()

def test_sample_variants_file_end_to_end():
    ev, st, bad = parse_file(Path(__file__).resolve().parents[1] / "data" / "format_variants.log")
    a = run_detection(ev, DetectorConfig())
    assert st["total_lines"] == 10 and st["auth_events"] == 13 and st["ignored"] == 1 and not bad
    assert set(a[a.key_type == "src_ip"].key) == {"203.0.113.5", "203.0.113.6"}
    assert (a.severity == "CRITICAL").sum() == 1
