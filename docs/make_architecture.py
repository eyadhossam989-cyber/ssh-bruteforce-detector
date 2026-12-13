"""Draws docs/architecture.png (run: python docs/make_architecture.py)."""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

fig, ax = plt.subplots(figsize=(10, 5.2))
ax.set(xlim=(0, 100), ylim=(0, 56)); ax.axis("off")


def box(x, y, w, h, title, body, fill="#eef3fa"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3,rounding_size=1", fc=fill, ec="#33475b", lw=1.2))
    ax.text(x + w / 2, y + h - 2.6, title, ha="center", va="center", fontsize=10, weight="bold")
    ax.text(x + w / 2, y + (h - 4) / 2, body, ha="center", va="center", fontsize=8.3)


def arrow(a, b, label="", dy=1.6):
    ax.annotate("", b, a, arrowprops=dict(arrowstyle="-|>", color="#33475b", lw=1.4))
    if label:
        ax.text((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + dy, label, ha="center", fontsize=8)


box(1, 27, 15, 15, "SSH log file", "auth.log\n(offline copy)", "#f6f6f6")
box(23, 27, 17, 15, "parser.py", "regex, validation\nignored / malformed\ncounts")
box(47, 24, 24, 21, "detector.py", "Rule 1  threshold in window\nRule 2  success after failures\nRule 3  slow attack (optional)\nkeys: source IP, user")
box(79, 27, 20, 15, "report.py", "alerts.csv, alerts.json\ncase_report.md")
box(23, 4, 17, 13, "synth.py", "labelled synthetic\nlogs (fixed seeds)", "#fdf3e3")
box(47, 4, 24, 13, "evaluate.py", "tune, test, baseline,\nablation, fresh seeds", "#fdf3e3")
box(79, 4, 20, 13, "results/", "tables, figure,\nexperiment log", "#f6f6f6")
arrow((16.6, 34.5), (22.4, 34.5)); arrow((40.6, 34.5), (46.4, 34.5), "events")
arrow((71.6, 34.5), (78.4, 34.5), "alerts"); arrow((31.5, 17.6), (31.5, 26.4))
arrow((59, 23.4), (59, 17.6)); arrow((40.6, 10.5), (46.4, 10.5), "labels"); arrow((71.6, 10.5), (78.4, 10.5))
ax.text(50, 51, "cli.py:  detect  |  search  |  generate  |  evaluate", ha="center", fontsize=10,
        bbox=dict(boxstyle="round,pad=0.5", fc="white", ec="#33475b"))
fig.savefig(Path(__file__).with_name("architecture.png"), dpi=170, bbox_inches="tight")
