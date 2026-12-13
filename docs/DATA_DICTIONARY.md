# Data dictionary

## Parsed event table (`parser.parse_file` -> DataFrame)
| Column | Type | Meaning |
|---|---|---|
| line_no | int | 1-based line number in the source log (used as evidence reference). Repeated when one line reports several failures (`message repeated N times`) |
| timestamp | datetime | Syslog time + `--year` (syslog has no year; Dec->Jan rollover handled). ISO 8601 lines use their own year; the server's local clock time is kept to the second |
| host | str | Hostname field of the syslog line |
| pid | int | sshd process id |
| event | str | `failed_login`, `accepted_login` or `invalid_user` |
| result | str | `FAILURE`, `SUCCESS` or `INFO` (INFO = "Invalid user" notice; never counted as a failure, to avoid double counting) |
| method | str | `password`, `publickey`, ... (absent for invalid_user lines) |
| user | str | Account name attempted; `<empty>` when the client sent no name |
| invalid_user | bool | True when sshd reported the account does not exist |
| src_ip | str | Source IP (IPv4/IPv6, validated with `ipaddress`) |
| port | int | Source port (may be missing) |
| raw | str | Original log line |

## Alert table (`detector.run_detection`)
| Column | Meaning |
|---|---|
| alert_id | A0001... in chronological order |
| type | `BRUTE_FORCE`, `SUCCESS_AFTER_FAILURES` or `SLOW_BRUTE_FORCE` |
| severity | MEDIUM (threshold breached), HIGH (peak >= 3x threshold), CRITICAL (success after failures) |
| key_type / key | Entity counted: `src_ip` or `user` |
| start / end | First and last failure (or the success time) of the incident |
| peak_failures_in_window | Highest failure count seen in any single window |
| failure_count | Total failures in the merged burst |
| distinct_users / distinct_ips | Spread of the burst (high users = spraying; high IPs = distributed) |
| src_ips | All IPs implicated |
| reason | Plain-English explanation |
| evidence_lines | Log line numbers supporting the alert (last one is the success line for SUCCESS_AFTER_FAILURES) |

## Ground-truth labels (`data/*_labels.csv`)
`ip`, `label` (benign/malicious), `scenario` (see `synth.py`).
