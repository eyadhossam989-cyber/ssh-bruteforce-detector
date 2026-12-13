"""Evaluation protocol (fixed before looking at test results).

1. Tune set (seed 11): sweep window x threshold, pick best F1 (ties -> fewer FPs).
2. Held-out test set (seed 22): report the chosen configuration ONCE.
3. Baseline: naive rule "total failures per IP over the whole log >= N" (no time
   window), with N tuned on the tune set in the same way.
4. Ablation: src_ip key only vs src_ip + user keys.
5. Benign-login errors: benign IPs flagged, and benign accepted logins flagged
   as SUCCESS_AFTER_FAILURES.
6. Extension: Rule 3 (slow attacks). Its threshold is tuned on the tune set. Because
   the seed-22 results were already known when the rule was designed, it is NOT
   scored there but on ten fresh logs (seeds 201-210) that nothing was tuned on.
   The other methods are scored on the same ten logs to show run-to-run variation.
Unit of evaluation: source IP (labels.csv gives ground truth per IP).
"""
from __future__ import annotations
import hashlib, platform, time
from datetime import datetime
from pathlib import Path
import pandas as pd
from . import __version__
from .parser import parse_file, parse_lines
from .detector import DetectorConfig, run_detection, flagged_ips

WINDOWS = [60, 300, 600]
THRESHOLDS = list(range(2, 13))
SLOW_THRESHOLDS = list(range(5, 41, 5))
FRESH_SEEDS = list(range(201, 211))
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


def tune_slow(events, labels, cfg):
    """Pick Rule 3's threshold on the tune set with the same selection rule as Rule 1."""
    rows = []
    for n in SLOW_THRESHOLDS:
        c = DetectorConfig(cfg.window_seconds, cfg.fail_threshold, slow_threshold=n)
        rows.append(dict(threshold=n, **metrics(flagged_ips(run_detection(events, c)), labels)))
    df = pd.DataFrame(rows); df.to_csv(RES / "tune_slow_rule.csv", index=False)
    return int(best(df).threshold)


def fresh_seed_study(cfg, slow_n, baseline_n):
    """Score every fixed configuration on ten logs that were never used for tuning."""
    w, t = cfg.window_seconds, cfg.fail_threshold
    configs = {f"Tuned ({w}s, {t})": cfg, "Default (300s, 5)": DetectorConfig(300, 5),
               f"Tuned, IP key only": DetectorConfig(w, t, keys=("src_ip",)),
               f"Tuned + slow rule ({slow_n} in 6 h)": DetectorConfig(w, t, slow_threshold=slow_n)}
    from .synth import generate
    rows = []
    for seed in FRESH_SEEDS:
        lines, lab = generate(seed)
        ev, _, _ = parse_lines(lines)
        lab = pd.DataFrame(lab, columns=["ip", "label", "scenario"])
        slow = set(lab.loc[lab.scenario == "slow_bruteforce", "ip"])
        preds = {name: flagged_ips(run_detection(ev, c)) for name, c in configs.items()}
        preds[f"Baseline: total failures/IP >= {baseline_n}"] = naive_baseline(ev, baseline_n)
        for name, pred in preds.items():
            rows.append(dict(seed=seed, method=name, **metrics(pred, lab),
                             slow_found=len(pred & slow), slow_total=len(slow)))
    df = pd.DataFrame(rows); df.to_csv(RES / "fresh_seeds.csv", index=False)
    summary = df.groupby("method", sort=False).agg(
        TP=("TP", "sum"), FP=("FP", "sum"), FN=("FN", "sum"), TN=("TN", "sum"),
        precision_mean=("precision", "mean"), recall_mean=("recall", "mean"),
        f1_mean=("f1", "mean"), f1_sd=("f1", "std"), f1_min=("f1", "min"), f1_max=("f1", "max"),
        slow_found=("slow_found", "sum"), slow_total=("slow_total", "sum")).round(3).reset_index()
    summary.to_csv(RES / "fresh_seeds_summary.csv", index=False)
    return summary


def write_experiment_log(cfg, slow_n, baseline_n, perf):
    """Record provenance, versions and parameters so that a run can be repeated."""
    import numpy, matplotlib
    sha = {f: hashlib.sha256(Path(f).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
           for f in ("data/tune_auth.log", "data/tune_labels.csv", "data/test_auth.log", "data/test_labels.csv")}
    out = ["# Experiment log (written by `python -m ssh_detector evaluate`)", "",
           f"- Run finished: {datetime.now():%Y-%m-%d %H:%M} local time",
           f"- Detector version: {__version__}",
           f"- Python {platform.python_version()}, pandas {pd.__version__}, numpy {numpy.__version__}, "
           f"matplotlib {matplotlib.__version__}, {platform.system()} {platform.release()}", "",
           "## Data provenance", "",
           "All logs are synthetic, produced by `ssh_detector/synth.py`. Nothing was excluded.", "",
           "| File | Seed | SHA-256 (LF line endings) |", "|---|---|---|"]
    out += [f"| {f} | {11 if 'tune' in f else 22} | `{h}` |" for f, h in sha.items()]
    out += [f"| generated in memory | {FRESH_SEEDS[0]}-{FRESH_SEEDS[-1]} | fresh evaluation logs |",
            "| generated in memory | 100-119 | performance test only |", "",
            "## Parameters", "",
            f"- Sweep: windows {WINDOWS} s, thresholds {THRESHOLDS[0]}-{THRESHOLDS[-1]}",
            "- Selection: best F1 on the tune set, then fewer false positives, then the higher threshold",
            f"- Selected: window {cfg.window_seconds} s, threshold {cfg.fail_threshold}",
            f"- Baseline selected: total failures per IP >= {baseline_n}",
            f"- Slow rule: tried {SLOW_THRESHOLDS} failures in 6 h, selected {slow_n}", "",
            "## Performance on this machine", "",
            f"- {perf['lines']} lines: parse {perf['parse_s']} s, detect {perf['detect_s']} s, "
            f"{perf['lines_per_s']} lines/s"]
    (RES / "experiment_log.md").write_text("\n".join(out) + "\n", encoding="utf-8")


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

    # extension and robustness: ten fresh logs
    slow_n = tune_slow(tune_ev, tune_lab, cfg)
    print(f"[tune] slow rule: {slow_n} failures in 6 h")
    print(fresh_seed_study(cfg, slow_n, int(bl_best.N)).to_string(index=False))
    write_experiment_log(cfg, slow_n, int(bl_best.N), perf)
    _charts(sw, sens, int(b.window))


def _charts(sw, sens, window):
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(1, 2, figsize=(10, 3.8))
    # different line styles and sizes keep overlapping series visible, also in greyscale
    for w, style in zip(WINDOWS, [dict(ls=":", marker="^", lw=2), dict(ls="-", marker="o", lw=4, ms=9, alpha=.55),
                                  dict(ls="--", marker="s", ms=4, color="black")]):
        d = sens[sens.window == w]
        ax[0].plot(d.threshold, d.f1, label=f"{w} s window", **style)
        ax[1].plot(d.threshold, d.benign_ips_flagged, label=f"{w} s window", **style)
    ax[0].set(title="F1 vs threshold (test set)", xlabel="failure threshold", ylabel="F1"); ax[0].legend()
    ax[1].set(title="Benign IPs flagged vs threshold", xlabel="failure threshold", ylabel="benign IPs flagged")
    for a_ in ax: a_.grid(alpha=.3)
    fig.tight_layout(); fig.savefig(RES / "threshold_sensitivity.png", dpi=150)


if __name__ == "__main__":
    main()
