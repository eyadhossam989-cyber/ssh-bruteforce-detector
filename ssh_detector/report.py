"""Exports and analyst-facing case report."""
from __future__ import annotations
import json
from pathlib import Path
import pandas as pd


def export_alerts(alerts: pd.DataFrame, out_dir) -> dict:
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True)
    flat = alerts.copy()
    # a user name is attacker-controlled: stop a spreadsheet running it as a formula
    flat["key"] = flat["key"].apply(lambda x: "'" + x if x.startswith(("=", "+", "-", "@")) else x)
    flat["src_ips"] = flat["src_ips"].apply(lambda x: ";".join(x))
    flat["evidence_lines"] = flat["evidence_lines"].apply(lambda x: ";".join(map(str, x)))
    csv_p, json_p = out / "alerts.csv", out / "alerts.json"
    flat.to_csv(csv_p, index=False)
    json_p.write_text(json.dumps(json.loads(alerts.to_json(orient="records", date_format="iso")), indent=2),
                      encoding="utf-8")
    return {"csv": csv_p, "json": json_p}


def build_case_report(alerts, events, stats, malformed, cfg, source: str, max_evidence=8) -> str:
    lines = ["# SSH Brute-Force Detection - Case Report", "",
             f"- Source log: `{source}`",
             f"- Configuration: window={cfg.window_seconds}s, failure threshold={cfg.fail_threshold}, "
             f"success-after-failure threshold={cfg.sf_threshold}, keys={', '.join(cfg.keys)}, "
             + (f"slow rule={cfg.slow_threshold} failures in {cfg.slow_window_seconds}s"
                if cfg.slow_threshold else "slow rule=off"),
             f"- Lines read: {stats['total_lines']} | auth events: {stats['auth_events']} | "
             f"ignored lines: {stats['ignored']} | malformed: {stats['malformed']}",
             f"- Alerts raised: {len(alerts)}", ""]
    if not alerts.empty:
        sev = alerts["severity"].value_counts().to_dict()
        lines += ["## Summary by severity", ""] + [f"- {k}: {v}" for k, v in sev.items()] + [""]
        lines += ["## Alerts", ""]
        raw = events.drop_duplicates("line_no").set_index("line_no")["raw"]
        for _, a in alerts.iterrows():
            lines += [f"### {a.alert_id} [{a.severity}] {a.type}",
                      f"- Time: {a.start} -> {a.end}", f"- Entity: {a.key_type}={a.key}",
                      f"- Why: {a.reason}", "- Evidence (log line number: raw line):"]
            ev = a.evidence_lines
            show = ev if len(ev) <= max_evidence else ev[:max_evidence - 1] + ev[-1:]
            lines += [f"  - L{n}: `{raw.get(n, '?')}`" for n in show]
            if len(ev) > max_evidence:
                lines.append(f"  - ... {len(ev) - max_evidence} more lines (full list in alerts.csv)")
            lines.append("")
    if malformed:
        lines += ["## Malformed lines (skipped, reported for data quality)", ""]
        lines += [f"- L{n}: {why}" for n, why, _ in malformed[:20]]
    return "\n".join(lines) + "\n"
