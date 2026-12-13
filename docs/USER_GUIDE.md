# User guide

For an analyst who has an offline copy of an SSH log and wants to know who was
guessing passwords and whether anyone got in. `README.md` covers installation.

## 1. Run a detection
```
python -m ssh_detector detect data/test_auth.log --year 2026 --out output
```
The console shows how many events were parsed and the first 15 alerts. Three files
appear in `output/`: `case_report.md` (read this first), `alerts.csv`, `alerts.json`.

Check the malformed count. A handful is normal. If most lines are malformed, the log
is in a format the parser does not know and the alerts cannot be trusted.

## 2. Work through the alerts in this order
1. **CRITICAL, SUCCESS_AFTER_FAILURES.** Someone logged in after many failures. Ask the
   account owner whether it was them. If not, treat the account as compromised.
2. **HIGH, BRUTE_FORCE.** Heavy guessing. Check `distinct_users`: a high number from one
   IP suggests password spraying.
3. **BRUTE_FORCE with key_type = user.** Check `distinct_ips`: several IPs failing on one
   account suggests a distributed attack that the per-IP view cannot show.

One attack can give two alerts, one for the IP and one for the targeted user.

## 3. Look up the evidence
```
python -m ssh_detector search data/test_auth.log --ip 203.0.113.4
python -m ssh_detector search data/test_auth.log --user ops --result success
python -m ssh_detector search data/test_auth.log --from "2026-11-03 00:00" --to "2026-11-04 00:00"
```
The `line_no` column matches the line numbers listed in the case report.

## 4. Adjust the sensitivity
| You want to | Use |
|---|---|
| Catch smaller bursts (more false alarms) | `--threshold 3` |
| Use the tuned setting from the report | `--window 600 --threshold 10` |
| Catch attacks spread over hours | `--slow-threshold 30` |
| Count per IP only | `--keys src_ip` |

## 5. If something goes wrong
| Message | Meaning |
|---|---|
| `error: log file not found` | Check the path; quote it if it contains spaces |
| `error: fail_threshold must be >= 1` | The threshold was zero or negative |
| `No module named pandas` | Activate the virtual environment and run `pip install -r requirements.txt` |

Only use logs you are allowed to analyse. The tool reads the file and writes to the
output folder; it never connects to or blocks any host.
