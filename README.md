# SSH Authentication Log Brute-Force Detector (CN5010 - P6)

Defensive, offline tool that parses OpenSSH authentication logs, counts failed
logins per source IP and per user inside a sliding time window, and raises
alerts for (1) threshold breaches and (2) a successful login after many failures.

**Safety scope:** only synthetic logs (reserved RFC 5737 IP ranges) or
instructor-approved offline logs. The tool never connects to any host, never
blocks traffic and needs no credentials.

## Install (clean environment)
```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                # expect: 53 passed
```

## Use
```bash
# 1. detect (defaults: 300 s window, 5 failures)
python -m ssh_detector detect data/test_auth.log --year 2026 --out output

# 2. tune
python -m ssh_detector detect data/test_auth.log --window 600 --threshold 3 --out output

# 3. search the evidence
python -m ssh_detector search data/test_auth.log --ip 203.0.113.4
python -m ssh_detector search data/test_auth.log --user ops --result success

# 4. regenerate synthetic data / re-run the full evaluation
python -m ssh_detector generate --prefix data/demo --seed 1
python -m ssh_detector evaluate        # writes results/*.csv and results/threshold_sensitivity.png
```
Outputs in `output/`: `alerts.csv`, `alerts.json`, `case_report.md`.

## Supported log format (ASSUMPTION - confirm against your supplied log)
Standard OpenSSH syslog lines, e.g.
`Nov  1 03:12:45 srv01 sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 44321 ssh2`.
If the supplied P6 log differs, only the three regexes at the top of
`ssh_detector/parser.py` need to change.

## Detection rules
| Rule | Fires when | Severity |
|---|---|---|
| BRUTE_FORCE | >= T failures from one IP (or against one user) inside any W-second window (inclusive) | MEDIUM; HIGH if peak >= 3T |
| SUCCESS_AFTER_FAILURES | accepted login preceded in the window by >= T failures (same IP or same user) | CRITICAL |

## Project layout
```
ssh_detector/  parser.py detector.py report.py synth.py evaluate.py cli.py
tests/         53 pytest tests (normal, suspicious, malformed, edge, CLI)
data/          synthetic tune/test logs + ground-truth labels (seeds 11 and 22)
results/       evaluation tables and figure
docs/          data dictionary
```

## Known limitations
* Slow brute force (one attempt every few minutes) evades a 300 s window unless the threshold is lowered, which raises false positives.
* Shared NAT IPs and legitimate users who log in during an attack on their account can be flagged.
* No year in syslog timestamps; `--year` must be supplied (rollover is handled).
* Evaluation is on synthetic data; real-world performance is not claimed.

## Team / integrity (fill in)
* Team members and roles: ...
* Git: commit under your own names so individual contributions are visible.
* Generative-AI use: this code base was drafted with AI assistance (Claude, Anthropic). Declare this per UEL policy and make sure every member can explain and defend every module at the viva.
