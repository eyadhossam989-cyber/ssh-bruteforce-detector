# SSH Authentication Log Brute-Force Detector (CN5010 - P6)

Defensive, offline tool that parses OpenSSH authentication logs, counts failed
logins per source IP and per user inside a sliding time window, and raises
alerts for (1) threshold breaches, (2) a successful login after many failures and,
optionally, (3) slow attacks spread over hours. See `docs/USER_GUIDE.md` for a walkthrough.

**Safety scope:** only synthetic logs (reserved RFC 5737 IP ranges) or
instructor-approved offline logs. The tool never connects to any host, never
blocks traffic and needs no credentials.

## Install (clean environment)
```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                # expect: 74 passed
```

## Use
```bash
# 1. detect (defaults: 300 s window, 5 failures)
python -m ssh_detector detect data/test_auth.log --year 2026 --out output

# 2. tune
python -m ssh_detector detect data/test_auth.log --window 600 --threshold 3 --out output

# 2b. also look for slow attacks (30 failures from one IP in 6 hours)
python -m ssh_detector detect data/test_auth.log --slow-threshold 30 --out output

# 3. search the evidence
python -m ssh_detector search data/test_auth.log --ip 203.0.113.4
python -m ssh_detector search data/test_auth.log --user ops --result success

# 4. regenerate synthetic data / re-run the full evaluation
python -m ssh_detector generate --prefix data/demo --seed 1
python -m ssh_detector evaluate        # writes results/*.csv and results/threshold_sensitivity.png
python experiments/paper_experiments.py   # tables and figure used only in the research paper
```
Outputs in `output/`: `alerts.csv`, `alerts.json`, `case_report.md`.

## Supported log format (ASSUMPTION - confirm if your tutor supplies a log)
OpenSSH lines in auth.log, e.g.
`Nov  1 03:12:45 srv01 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 44321 ssh2`.
Also handled: `sshd-session[...]` (OpenSSH 9.8+), ISO 8601 timestamps,
`message repeated N times: [ ... ]`, and user names that are empty or contain spaces.
`data/format_variants.log` shows each one. If a supplied log differs, only the regexes
at the top of `ssh_detector/parser.py` should need to change.

## Detection rules
| Rule | Fires when | Severity |
|---|---|---|
| BRUTE_FORCE | >= T failures from one IP (or against one user) inside any W-second window (inclusive) | MEDIUM; HIGH if peak >= 3T |
| SUCCESS_AFTER_FAILURES | accepted login preceded in the window by >= T failures (same IP or same user) | CRITICAL |
| SLOW_BRUTE_FORCE (off unless `--slow-threshold N`) | >= N failures from one IP inside a long window (6 h), if BRUTE_FORCE has not already reported that IP | MEDIUM; HIGH if peak >= 3N |

## Project layout
```
ssh_detector/  parser.py detector.py report.py synth.py evaluate.py cli.py
tests/         74 pytest tests (normal, suspicious, malformed, edge, log variants, CLI)
data/          synthetic tune/test logs + ground-truth labels (seeds 11 and 22), format_variants.log
results/       evaluation tables, figure, experiment_log.md (versions, parameters, hashes)
experiments/   extra experiments for the research paper
docs/          user guide, data dictionary, architecture diagram
```

## Known limitations
* Slow brute force evades the short window. `--slow-threshold` catches it only if the attacker makes enough attempts in 6 h, and only per IP.
* Shared NAT IPs and legitimate users who log in during an attack on their account can be flagged.
* No year in syslog timestamps; `--year` must be supplied (rollover is handled).
* Evaluation is on synthetic data; real-world performance is not claimed.

## Team
Members, roles and the AI-use statement are in the technical report, section 11.
