import pytest
from ssh_detector.parser import parse_lines, parse_file

P = "srv01 sshd[1234]:"

def line(msg, ts="Nov  1 03:12:45"):
    return f"{ts} {P} {msg}"

# ---------------- normal cases ----------------
def test_failed_password_valid_user():
    df, st, bad = parse_lines([line("Failed password for alice from 198.51.100.7 port 4000 ssh2")])
    r = df.iloc[0]
    assert (r.result, r.user, r.src_ip, r.port, r.invalid_user) == ("FAILURE", "alice", "198.51.100.7", 4000, False)
    assert str(r.timestamp) == "2026-11-01 03:12:45" and not bad

def test_failed_password_invalid_user_flag():
    df, *_ = parse_lines([line("Failed password for invalid user admin from 203.0.113.5 port 44321 ssh2")])
    assert df.iloc[0].user == "admin" and df.iloc[0].invalid_user

@pytest.mark.parametrize("method", ["password", "publickey"])
def test_accepted_login(method):
    df, *_ = parse_lines([line(f"Accepted {method} for bob from 192.0.2.9 port 22 ssh2")])
    assert df.iloc[0].result == "SUCCESS" and df.iloc[0].method == method

def test_invalid_user_line_is_info_not_failure():
    df, *_ = parse_lines([line("Invalid user test from 203.0.113.5 port 999")])
    assert df.iloc[0].result == "INFO"

def test_single_digit_day_padding_and_two_digit_day():
    df, *_ = parse_lines([line("Accepted password for a from 192.0.2.1 port 1 ssh2", "Nov  3 01:00:00"),
                          line("Accepted password for a from 192.0.2.1 port 1 ssh2", "Nov 13 01:00:00")])
    assert [t.day for t in df.timestamp] == [3, 13]

def test_ipv6_address_accepted():
    df, *_ = parse_lines([line("Failed password for root from 2001:db8::1 port 22 ssh2")])
    assert df.iloc[0].src_ip == "2001:db8::1"

def test_ignored_sshd_lines_counted_not_malformed():
    df, st, bad = parse_lines([line("Server listening on 0.0.0.0 port 22.")])
    assert df.empty and st["ignored"] == 1 and st["malformed"] == 0

# ---------------- malformed / edge cases ----------------
@pytest.mark.parametrize("bad_line,reason", [
    ("##### garbage #####", "not a syslog"),
    ("Nov 31 12:00:00 srv01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2", "invalid timestamp"),
    ("Nov  3 25:00:00 srv01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2", "invalid timestamp"),
    ("Nov  3 10:00:00 srv01 sshd[1]: Failed password for root from 999.1.1.1 port 22 ssh2", "invalid source IP"),
    ("Nov  3 10:00:00 srv01 sshd[1]: Failed password for", "truncated"),
    ("Xyz  3 10:00:00 srv01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2", "month"),
])
def test_malformed_lines_rejected_with_reason(bad_line, reason):
    df, st, bad = parse_lines([bad_line])
    assert df.empty and st["malformed"] == 1 and reason in bad[0][1]

def test_blank_lines_skipped_and_counted():
    df, st, bad = parse_lines(["", "   ", line("Accepted password for a from 192.0.2.1 port 1 ssh2")])
    assert len(df) == 1 and st["blank"] == 2 and not bad

def test_empty_input():
    df, st, bad = parse_lines([])
    assert df.empty and st["total_lines"] == 0

def test_year_rollover_dec_to_jan():
    df, *_ = parse_lines([line("Accepted password for a from 192.0.2.1 port 1 ssh2", "Dec 31 23:59:59"),
                          line("Accepted password for a from 192.0.2.1 port 1 ssh2", "Jan  1 00:00:01")], year=2026)
    assert [t.year for t in df.timestamp] == [2026, 2027]

def test_out_of_order_lines_sorted_by_time():
    df, *_ = parse_lines([line("Accepted password for a from 192.0.2.1 port 1 ssh2", "Nov  1 10:00:00"),
                          line("Accepted password for b from 192.0.2.1 port 1 ssh2", "Nov  1 09:00:00")])
    assert df.user.tolist() == ["b", "a"]

def test_parse_file_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        parse_file(tmp_path / "nope.log")

def test_parse_file_with_invalid_utf8_bytes(tmp_path):
    p = tmp_path / "a.log"
    p.write_bytes(b"\xff\xfe junk\n" + line("Accepted password for a from 192.0.2.1 port 1 ssh2").encode() + b"\n")
    df, st, bad = parse_file(p)
    assert len(df) == 1 and st["malformed"] == 1
