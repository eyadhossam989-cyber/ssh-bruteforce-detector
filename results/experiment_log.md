# Experiment log (written by `python -m ssh_detector evaluate`)

- Run finished: 2026-12-13 20:11 local time
- Detector version: 1.1.0
- Python 3.11.4, pandas 3.1.2, numpy 2.4.6, matplotlib 3.11.2, Windows 10

## Data provenance

All logs are synthetic, produced by `ssh_detector/synth.py`. Nothing was excluded.

| File | Seed | SHA-256 (LF line endings) |
|---|---|---|
| data/tune_auth.log | 11 | `bfe88ee44795b37e890f055ea63f50eb37cf2f93ac9a1d7b059e722a0486ead6` |
| data/tune_labels.csv | 11 | `93fbb9cb085f41300f27a47eec5128ea2cf874657bcaa5fd9dd89ca299d1ba48` |
| data/test_auth.log | 22 | `0cbeb73bf2724e703c1b0577cab2849301fb33566ad4f33e02c6cf61e994e48a` |
| data/test_labels.csv | 22 | `e1649a908b38c0675bdb48690098d6ec2382199d7a05d9feb268b09c88722594` |
| generated in memory | 201-210 | fresh evaluation logs |
| generated in memory | 100-119 | performance test only |

## Parameters

- Sweep: windows [60, 300, 600] s, thresholds 2-12
- Selection: best F1 on the tune set, then fewer false positives, then the higher threshold
- Selected: window 600 s, threshold 10
- Baseline selected: total failures per IP >= 3
- Slow rule: tried [5, 10, 15, 20, 25, 30, 35, 40] failures in 6 h, selected 30

## Performance on this machine

- 76380 lines: parse 2.62 s, detect 8.99 s, 6576 lines/s
