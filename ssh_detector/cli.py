"""Command-line interface:  python -m ssh_detector <command> ..."""
from __future__ import annotations
import argparse, sys
from pathlib import Path
import pandas as pd
from .parser import parse_file
from .detector import DetectorConfig, run_detection, search_events
from .report import export_alerts, build_case_report


def _add_common(p):
    p.add_argument("log", help="path to SSH auth log")
    p.add_argument("--year", type=int, default=2026, help="year of the log (syslog has none)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ssh_detector", description="SSH brute-force detector (defensive, offline)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("detect", help="parse a log and raise alerts")
    _add_common(d)
    d.add_argument("--window", type=int, default=300, help="window in seconds (default 300)")
    d.add_argument("--threshold", type=int, default=5, help="failures in window to alert (default 5)")
    d.add_argument("--success-threshold", type=int, default=None, help="failures before a success (default = --threshold)")
    d.add_argument("--slow-threshold", type=int, default=None,
                   help="also flag slow attacks: failures from one IP in the long window (off by default)")
    d.add_argument("--slow-window", type=int, default=21600, help="long window in seconds (default 21600 = 6 h)")
    d.add_argument("--keys", nargs="+", default=["src_ip", "user"], choices=["src_ip", "user"])
    d.add_argument("--out", default="output", help="output directory")

    s = sub.add_parser("search", help="search parsed events (evidence lookup)")
    _add_common(s)
    s.add_argument("--ip"); s.add_argument("--user")
    s.add_argument("--result", choices=["failure", "success", "info"])
    s.add_argument("--from", dest="start"); s.add_argument("--to", dest="end")

    g = sub.add_parser("generate", help="create a synthetic labelled dataset")
    g.add_argument("--prefix", default="data/demo"); g.add_argument("--seed", type=int, default=1)

    sub.add_parser("evaluate", help="run the full evaluation (see evaluate.py)")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a Windows console cannot show every character

    try:
        if a.cmd == "generate":
            from .synth import write_dataset
            n, k = write_dataset(a.prefix, a.seed)
            print(f"wrote {a.prefix}_auth.log ({n} lines) and {a.prefix}_labels.csv ({k} IPs)")
            return 0
        if a.cmd == "evaluate":
            from .evaluate import main as ev_main
            ev_main(); return 0

        events, stats, malformed = parse_file(a.log, year=a.year)
        if a.cmd == "detect":
            cfg = DetectorConfig(a.window, a.threshold, a.success_threshold, tuple(a.keys),
                                 a.slow_threshold, a.slow_window)
            alerts = run_detection(events, cfg)
            paths = export_alerts(alerts, a.out)
            report = build_case_report(alerts, events, stats, malformed, cfg, a.log)
            (Path(a.out) / "case_report.md").write_text(report, encoding="utf-8")
            print(f"parsed {stats['auth_events']} auth events ({stats['malformed']} malformed lines skipped)")
            print(f"{len(alerts)} alerts -> {paths['csv']}, {paths['json']}, {a.out}/case_report.md")
            if not alerts.empty:
                print(alerts[["alert_id", "severity", "type", "key_type", "key", "peak_failures_in_window"]]
                      .head(15).to_string(index=False))
            return 0
        if a.cmd == "search":
            res = search_events(events, a.ip, a.user, a.result, a.start, a.end)
            if not res.empty:
                with pd.option_context("display.width", 200, "display.max_colwidth", 80):
                    print(res[["line_no", "timestamp", "result", "user", "src_ip", "method"]].to_string(index=False))
            print(f"{len(res)} matching events")
            return 0
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
