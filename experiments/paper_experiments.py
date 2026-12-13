"""Two extra experiments for the research paper. Run from the project folder:

    python experiments/paper_experiments.py

A. Rule comparison by attack type on the ten fresh logs (seeds 201-210), including
   a rule with Fail2ban's default settings (5 failures from one IP in 10 minutes).
B. Username spread: how much of a distributed attack is found when the attackers
   share one target account, two accounts, and so on. Each attack has the same
   shape as in synth.py (8 IPs, 3 attempts each); only the number of names varies.
"""
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pandas as pd
from ssh_detector.detector import DetectorConfig, flagged_ips, run_detection
from ssh_detector.evaluate import FRESH_SEEDS, metrics, naive_baseline
from ssh_detector.parser import parse_lines
from ssh_detector.synth import generate

RES = Path("results")
IP = ("src_ip",)
CONFIGS = {
    "Per IP, 5 in 600 s (Fail2ban defaults)": DetectorConfig(600, 5, keys=IP),
    "Per IP, 10 in 600 s": DetectorConfig(600, 10, keys=IP),
    "IP + user, 10 in 600 s (tuned)": DetectorConfig(600, 10),
    "IP + user + slow rule": DetectorConfig(600, 10, slow_threshold=30),
}
POOLS = [1, 2, 3, 4, 6, 8, 12, 24]
ATTACKS = 200


def compare_rules():
    rows = []
    for seed in FRESH_SEEDS:
        lines, lab = generate(seed)
        ev, _, _ = parse_lines(lines)
        lab = pd.DataFrame(lab, columns=["ip", "label", "scenario"])
        preds = {"Total failures >= 3 (baseline)": naive_baseline(ev, 3)}
        preds.update({n: flagged_ips(run_detection(ev, c)) for n, c in CONFIGS.items()})
        for name, pred in preds.items():
            found = {s: len(pred & set(g.ip)) for s, g in lab.groupby("scenario")}
            rows.append(dict(seed=seed, method=name, **metrics(pred, lab), **found))
    df = pd.DataFrame(rows)
    df.to_csv(RES / "paper_rule_comparison.csv", index=False)
    counts = [c for c in df.columns if c not in ("seed", "method", "precision", "recall", "f1")]
    out = df.groupby("method", sort=False)[counts].sum()
    out["f1_mean"] = df.groupby("method")["f1"].mean().round(3)
    out["f1_sd"] = df.groupby("method")["f1"].std().round(3)
    out.to_csv(RES / "paper_rule_comparison_summary.csv")
    return out


def distributed_attack(rng, pool):
    """One coordinated attack: 8 IPs x 3 attempts, each name drawn at random from `pool` accounts."""
    start, ev = datetime(2026, 11, 1, 3), []
    for i in range(8):
        t = start + timedelta(seconds=rng.randint(0, 600))
        for _ in range(3):
            ev.append((t, f"acct{rng.randrange(pool)}", f"203.0.113.{i + 2}"))
            t += timedelta(seconds=rng.randint(20, 90))
    ev.sort()
    return [f"{t:%b} {t.day:>2} {t:%H:%M:%S} srv01 sshd[1]: Failed password for {u} from {ip} port 4000 ssh2"
            for t, u, ip in ev]


def username_spread():
    rows = []
    for pool in POOLS:
        rng = random.Random(1000 + pool)
        hits = {5: 0, 10: 0}
        for _ in range(ATTACKS):
            ev, _, _ = parse_lines(distributed_attack(rng, pool))
            for t in hits:
                hits[t] += len(flagged_ips(run_detection(ev, DetectorConfig(600, t))))
        rows.append(dict(accounts=pool, attacks=ATTACKS, ips=8 * ATTACKS,
                         **{f"recall_T{t}": round(h / (8 * ATTACKS), 3) for t, h in hits.items()}))
    df = pd.DataFrame(rows)
    df.to_csv(RES / "paper_username_spread.csv", index=False)
    import matplotlib; matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(4.6, 3))
    ax.plot(df.accounts, df.recall_T5, "o-", color="#1f5f99", label="threshold 5")
    ax.plot(df.accounts, df.recall_T10, "s--", color="#c4571a", label="threshold 10")
    ax.set(xlabel="accounts shared by the attackers", ylabel="share of attacking IPs flagged", ylim=(-.03, 1.05), xticks=POOLS)
    ax.grid(alpha=.3); ax.legend(); fig.tight_layout()
    fig.savefig(RES / "paper_username_spread.png", dpi=200)
    return df


if __name__ == "__main__":
    print(compare_rules().to_string())
    print(username_spread().to_string(index=False))
