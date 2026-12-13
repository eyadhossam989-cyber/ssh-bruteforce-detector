"""Evaluation protocol (fixed before looking at test results).

1. Tune set (seed 11): sweep window x threshold, pick best F1 (ties -> fewer FPs).
2. Held-out test set (seed 22): report the chosen configuration ONCE.
3. Baseline: naive rule "total failures per IP over the whole log >= N" (no time
   window), with N tuned on the tune set in the same way.
4. Ablation: src_ip key only vs src_ip + user keys.
5. Benign-login errors: benign IPs flagged, and benign accepted logins flagged
   as SUCCESS_AFTER_FAILURES.
Unit of evaluation: source IP (labels.csv gives ground truth per IP).
"""
from __future__ import annotations
import time
from pathlib import Path
import pandas as pd
from .parser import parse_file, parse_lines
from .detector import DetectorConfig, run_detection, flagged_ips

WINDOWS = [60, 300, 600]
THRESHOLDS = list(range(2, 13))
RES = Path("results")


def load(prefix):
    events, stats, _ = parse_file(f"{prefix}_auth.log")
    labels = pd.read_csv(f"{prefix}_labels.csv")
    return events, labels


def metrics(pred: set, labels: pd.DataFrame) -> dict:
    mal = set(labels.loc[labels.label == "malicious", "ip"])
    ben = set(labels.loc[labels.label == "benign", "ip"])
    tp, fp = len(pred & mal), len(pred & ben)
    fn, tn = len(mal - pred), len(ben - pred)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=round(p, 3), recall=round(r, 3), f1=round(f1, 3))


def benign_login_errors(alerts, events, labels) -> dict:
    ben = set(labels.loc[labels.label == "benign", "ip"])
    sa = alerts[alerts.type == "SUCCESS_AFTER_FAILURES"]
    return {"benign_ips_flagged": len(flagged_ips(alerts) & ben),
            "benign_logins_flagged": int(sum(k in ben for k in sa["key"]))}


def naive_baseline(events, n):
    f = events[events.result == "FAILURE"].groupby("src_ip").size()
    return set(f[f >= n].index)


def sweep(events, labels, keys=("src_ip", "user")):
    rows = []
    for w in WINDOWS:
        for t in THRESHOLDS:
            a = run_detection(events, DetectorConfig(w, t, keys=keys))
            m = metrics(flagged_ips(a), labels)
            m.update(window=w, threshold=t, alerts=len(a), **benign_login_errors(a, events, labels))
            rows.append(m)
    return pd.DataFrame(rows)


def best(df):
    return df.sort_values(["f1", "FP", "threshold"], ascending=[False, True, False]).iloc[0]


def main():
    RES.mkdir(exist_ok=True)
    tune_ev, tune_lab = load("data/tune")
    test_ev, test_lab = load("data/test")

    sw = sweep(tune_ev, tune_lab)
    sw.to_csv(RES / "tune_sweep.csv", index=False)
    b = best(sw)
    cfg = DetectorConfig(int(b.window), int(b.threshold))
    print(f"[tune] best config: window={cfg.window_seconds}s threshold={cfg.fail_threshold} "
          f"(F1={b.f1}, P={b.precision}, R={b.recall}, FP={b.FP})")

    # baseline tuning
    bl = [dict(N=n, **metrics(naive_baseline(tune_ev, n), tune_lab)) for n in range(2, 60)]
    bl_df = pd.DataFrame(bl); bl_best = bl_df.sort_values(["f1", "FP", "N"], ascending=[False, True, False]).iloc[0]
    print(f"[tune] baseline best N={int(bl_best.N)} (F1={bl_best.f1})")

    rows = []
    for name, keys in [("Windowed detector (IP + user keys)", ("src_ip", "user")),
                       ("Windowed detector (IP key only)", ("src_ip",))]:
        c = DetectorConfig(cfg.window_seconds, cfg.fail_threshold, keys=keys)
        a = run_detection(test_ev, c)
        rows.append(dict(method=name, **metrics(flagged_ips(a), test_lab), alerts=len(a),
                         **benign_login_errors(a, test_ev, test_lab)))
    pred = naive_baseline(test_ev, int(bl_best.N))
    rows.append(dict(method=f"Baseline: total failures/IP >= {int(bl_best.N)}", **metrics(pred, test_lab),
                     alerts=len(pred), benign_ips_flagged=len(pred & set(test_lab[test_lab.label == 'benign'].ip)),
                     benign_logins_flagged=0))
    # Fixed 'default' config for transparency
    a = run_detection(test_ev, DetectorConfig(300, 5))
    rows.append(dict(method="Windowed detector, default (300s, 5)", **metrics(flagged_ips(a), test_lab),
                     alerts=len(a), **benign_login_errors(a, test_ev, test_lab)))
    res = pd.DataFrame(rows); res.to_csv(RES / "test_results.csv", index=False)
    print(res.to_string(index=False))

    # per-scenario detection on test set (which attack types are missed?)
    a = run_detection(test_ev, cfg); pred = flagged_ips(a)
    scen = test_lab.assign(flagged=test_lab.ip.isin(pred)).groupby("scenario").agg(
        ips=("ip", "count"), flagged=("flagged", "sum")).reset_index()
    scen.to_csv(RES / "test_by_scenario.csv", index=False)
    print(scen.to_string(index=False))

    # threshold sensitivity on TEST (for the figure/discussion only)
    sens = sweep(test_ev, test_lab); sens.to_csv(RES / "test_sensitivity.csv", index=False)

    # performance
    from .synth import generate
    lines = []
    for s in range(100, 120):
        lines += generate(s)[0]
    t0 = time.perf_counter(); ev, st, _ = parse_lines(lines); t1 = time.perf_counter()
    run_detection(ev, cfg); t2 = time.perf_counter()
    perf = dict(lines=len(lines), parse_s=round(t1 - t0, 2), detect_s=round(t2 - t1, 2),
                lines_per_s=int(len(lines) / (t2 - t0)))
    pd.DataFrame([perf]).to_csv(RES / "performance.csv", index=False)
    print("[perf]", perf)
    _charts(sw, sens, int(b.window))


def _charts(sw, sens, window):
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(1, 2, figsize=(10, 3.8))
    for w in WINDOWS:
        d = sens[sens.window == w]
        ax[0].plot(d.threshold, d.f1, marker="o", label=f"{w}s window")
        ax[1].plot(d.threshold, d.benign_ips_flagged, marker="o", label=f"{w}s window")
    ax[0].set(title="F1 vs threshold (test set)", xlabel="failure threshold", ylabel="F1"); ax[0].legend()
    ax[1].set(title="Benign IPs flagged vs threshold", xlabel="failure threshold", ylabel="benign IPs flagged")
    for a_ in ax: a_.grid(alpha=.3)
    fig.tight_layout(); fig.savefig(RES / "threshold_sensitivity.png", dpi=150)


if __name__ == "__main__":
    main()
