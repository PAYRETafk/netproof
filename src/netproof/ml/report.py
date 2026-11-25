"""Figures, tables and the dashboard summary, from experiments/results only.

    python -m netproof.ml.report
"""

from __future__ import annotations

import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.colors import LinearSegmentedColormap

from netproof.settings import ROOT

RES = ROOT / "experiments" / "results"
FIG = ROOT / "docs" / "figures"
PALETTE = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"]
BLUES = LinearSegmentedColormap.from_list("b", ["#f4f8fe", "#86b6ef", "#2a78d6", "#0d366b"])
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e1e0d9", "#fcfcfb"

plt.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 10, "text.color": INK, "axes.labelcolor": INK2,
    "xtick.color": INK2, "ytick.color": INK2, "axes.edgecolor": "#c3c2b7", "axes.spines.top": False,
    "axes.spines.right": False, "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "axes.titlelocation": "left",
    "axes.titlesize": 11, "axes.titleweight": "semibold", "legend.frameon": False, "lines.linewidth": 2,
    "grid.color": GRID, "axes.axisbelow": True,
})  # fmt: skip


def load(name):
    p = RES / f"{name}.json"
    return json.loads(p.read_text("utf-8")) if p.exists() else None


def mean(runs, f):
    return float(np.mean([f(r) for r in runs]))


def std(runs, f):
    return float(np.std([f(r) for r in runs]))


def pr(r):
    return r["ranking"]["pr_auc"]


def at(key, m):
    return lambda r: r["at"][key][m]


def save(fig, name):
    FIG.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG / f"{name}.png", dpi=160, bbox_inches="tight")
    plt.close(fig)


def hbars(ax, names, values, err=None, fmt="{:.3f}", log=False):
    y = np.arange(len(names))
    ax.barh(y, values, height=0.55, color=PALETTE[0], xerr=err, error_kw={"ecolor": INK2, "lw": 1})
    ax.set_yticks(y, names)
    ax.invert_yaxis()
    ax.grid(axis="x")
    if log:
        ax.set_xscale("log")
    for i, v in enumerate(values):
        right = v if err is None else v + err[1][i]
        ax.text(right * (1.1 if log else 1) + (0 if log else 0.012), i, fmt.format(v), va="center", color=INK2, fontsize=9)


def heat(names_y, names_x, m, title, name, note=""):
    fig, ax = plt.subplots(figsize=(1.6 + 1.25 * len(names_x), 0.9 + 0.36 * len(names_y)))
    ax.imshow(m, cmap=BLUES, vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(names_x)), names_x, rotation=20, ha="right")
    ax.set_yticks(range(len(names_y)), names_y)
    ax.set_xticks(np.arange(-0.5, len(names_x)), minor=True)
    ax.set_yticks(np.arange(-0.5, len(names_y)), minor=True)
    ax.grid(which="minor", color=SURFACE, lw=2)
    ax.tick_params(which="both", length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    for i in range(m.shape[0]):
        for j in range(m.shape[1]):
            txt = "–" if np.isnan(m[i, j]) else f"{100 * m[i, j]:.0f}"
            ax.text(j, i, txt, ha="center", va="center", color="white" if m[i, j] > 0.5 else INK, fontsize=9)
    ax.set_title(title + (f"\n{note}" if note else ""))
    save(fig, name)


def row(name, runs, key="fpr_1%", hourly=True):
    return {
        "model": name,
        "pr_auc": mean(runs, pr),
        "pr_auc_std": std(runs, pr),
        "recall": mean(runs, at(key, "recall")),
        "fpr": mean(runs, at(key, "fpr")),
        "precision": mean(runs, at(key, "precision")),
        "fp_per_hour": mean(runs, at(key, "fp_per_hour")) if hourly else None,
    }


def table(title, models, hourly=True):
    out = [
        f"\n### {title}\n",
        "| Model | PR-AUC (mean ± sd) | 95% CI (block bootstrap, seed 0) | recall @0.1% | real FPR @0.1% | recall @1% | real FPR @1% "
        "| F1 @1% | MCC @1% | accuracy @1% |" + (" FP/h @1% |" if hourly else ""),
        "|---|---|---|---|---|---|---|---|---|---|" + ("---|" if hourly else ""),
    ]
    for n, runs in models.items():
        ci = runs[0]["ranking"].get("pr_auc_ci95", [float("nan")] * 2)
        cells = [n, f"{mean(runs, pr):.4f} ± {std(runs, pr):.4f}", f"{ci[0]:.3f}–{ci[1]:.3f}"]
        for k in ("fpr_0.1%", "fpr_1%"):
            cells += [f"{100 * mean(runs, at(k, 'recall')):.2f}%", f"{100 * mean(runs, at(k, 'fpr')):.3f}%"]
        cells += [f"{mean(runs, at('fpr_1%', m)):.3f}" for m in ("f1", "mcc", "accuracy")]
        if hourly:
            cells.append(f"{mean(runs, at('fpr_1%', 'fp_per_hour')):.0f}")
        out.append("| " + " | ".join(cells) + " |")
    return out


def families(models, key):
    fams = list(next(iter(models.values()))[0]["at"][key]["families"])
    m = np.array([[mean(r, lambda x: x["at"][key]["families"][f]["recall"]) for r in models.values()] for f in fams])
    n = [next(iter(models.values()))[0]["at"][key]["families"][f]["n"] for f in fams]
    return [f"{f} (n={k:,})" for f, k in zip(fams, n)], m


def main():
    md, summary = ["# Generated result tables", "", "Do not edit: written by `python -m netproof.ml.report`."], []
    eda = load("eda")
    items = [(k, v) for k, v in eda["labels_total"].items() if "Attempted" not in k]
    fig, ax = plt.subplots(figsize=(7, 4.6))
    hbars(ax, [k for k, _ in items], [v for _, v in items], fmt="{:,.0f}", log=True)
    ax.set_title("Flows per label in the corrected CICIDS2017 (log scale, without “Attempted”)")
    save(fig, "class_counts")

    a = load("a")
    if a:
        models = a["models"]
        md += table("Protocol A: trained on Monday's benign traffic, tested on Tuesday–Friday", models)
        order = sorted(models, key=lambda n: -mean(models[n], pr))
        v = [mean(models[n], pr) for n in order]
        ci = [models[n][0]["ranking"]["pr_auc_ci95"] for n in order]
        # The interval belongs to seed 0; clip so it also covers the mean over seeds.
        err = [[max(0, x - c[0]) for x, c in zip(v, ci)], [max(0, c[1] - x) for x, c in zip(v, ci)]]
        fig, ax = plt.subplots(figsize=(7, 2.8))
        hbars(ax, order, v, err)
        ax.axvline(models[order[0]][0]["ranking"]["base_rate"], color=INK2, lw=1)
        ax.text(models[order[0]][0]["ranking"]["base_rate"] + 0.01, -0.62, "random guess", fontsize=9, color=INK2)
        ax.set_xlim(0, 1.05)
        ax.set_title("Protocol A: PR-AUC (bars: mean of 5 seeds; whiskers: 95% block bootstrap)\n")
        save(fig, "protocol_a")

        fig, ax = plt.subplots(figsize=(6.4, 4.4))
        for c, n in zip(PALETTE, models):
            p = np.array(models[n][0]["pr_curve"])
            ax.plot(p[:, 0], p[:, 1], color=c, label=n)
        ax.set(xlabel="recall", ylabel="precision", xlim=(0, 1), ylim=(0, 1.02), title="Protocol A: precision–recall (seed 0)")
        ax.grid()
        ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1), fontsize=9)
        save(fig, "pr_curves_a")
        y, m = families(models, "fpr_1%")
        heat(y, list(models), m, "Protocol A: recall (%) per attack at the 1% validation threshold", "families_a")
        summary.append({
            "id": "a", "title": "پروتکل A: بدون برچسب حمله",
            "note": "آموزش فقط با ترافیک عادی دوشنبه؛ آزمون سه‌شنبه تا جمعه. ستون‌ها در آستانه‌ی ۱٪ validation.",
            "rows": [row(n, r) for n, r in models.items()],
        })  # fmt: skip

    b, day = load("b"), load("day")
    if b and day:
        groups = {
            "random split": {n: x["runs"] for n, x in b["random"]["models"].items()},
            "time split": {n: x["runs"] for n, x in b["time"]["models"].items()},
            "unseen days": {n: x["runs"] for n, x in day["models"].items()},
        }
        md += table("Protocol B, random split (optimistic; for comparison only)", groups["random split"], False)
        md += table("Protocol B, time split", groups["time split"], False)
        md += table("Protocol DAY: trained on Monday–Wednesday, tested on Thursday–Friday", groups["unseen days"])
        fig, axes = plt.subplots(1, 2, figsize=(10, 3.6), sharey=True)
        names = list(groups["random split"])
        for ax, (title, f) in zip(axes, (("PR-AUC", pr), ("recall at the 0.1% threshold", at("fpr_0.1%", "recall")))):
            for k, (g, ms) in enumerate(groups.items()):
                v = [mean(ms[n], f) for n in names]
                x = np.arange(len(names)) + (k - 1) * 0.27
                ax.bar(x, v, width=0.25, color=PALETTE[k], label=g)
                for xi, vi in zip(x, v):
                    ax.text(xi, vi + 0.012, f"{vi:.2f}", ha="center", fontsize=8, color=INK2)
            ax.set_xticks(range(len(names)), names)
            ax.grid(axis="y")
            ax.set_title(title)
            ax.set_ylim(0, 1.12)
        fig.legend(*axes[0].get_legend_handles_labels(), loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.07))
        save(fig, "split_comparison")
        y, m = families(groups["time split"], "fpr_0.1%")
        heat(y, names, m, "Protocol B (time split): recall (%) at the 0.1% threshold", "families_b")
        y, m = families(groups["unseen days"], "fpr_1%")
        heat(y, names, m, "Unseen days: recall (%) at the 1% threshold", "families_day")
        for i, t, note, g in (
            ("day", "روزهای دیده‌نشده", "آموزش دوشنبه تا چهارشنبه، آزمون پنجشنبه و جمعه؛ هیچ خانواده‌ی حمله‌ای مشترک نیست.", "unseen days"),
            ("bt", "پروتکل B: تقسیم زمانی", "بخش انتهایی هر حمله آزمون است.", "time split"),
            ("br", "پروتکل B: تقسیم تصادفی", "فقط برای نشان‌دادن خوش‌بینی تقسیم تصادفی؛ نتیجه‌ی پروژه نیست.", "random split"),
        ):  # fmt: skip
            summary.append({"id": i, "title": t, "note": note + " ستون‌ها در آستانه‌ی ۱٪ validation.",
                            "rows": [row(n, r, hourly=i == "day") for n, r in groups[g].items()]})  # fmt: skip

    c = load("c")
    if c:
        fams = c["families"]
        names = list(next(iter(fams.values()))["models"])
        for key, tag in (("fpr_0.1%", "01"), ("fpr_1%", "1")):
            m = np.array([[mean(fams[f]["models"][n], at(key, "recall")) for n in names] for f in fams])
            heat([f"{f} (n={fams[f]['n']:,})" for f in fams], names, m,
                 f"Protocol C: recall (%) on a family never seen in training, {key[4:]} threshold", f"protocol_c_{tag}")  # fmt: skip
        md += ["\n### Protocol C: leave one attack family out\n",
               "| Held-out family | n | " + " | ".join(f"{n} @0.1% | {n} @1%" for n in names) + " |",
               "|---|---|" + "---|" * (2 * len(names))]  # fmt: skip
        for f, x in fams.items():
            cells = [f"{100 * mean(x['models'][n], at(k, 'recall')):.1f}%" for n in names for k in ("fpr_0.1%", "fpr_1%")]
            md.append(f"| {f} | {x['n']:,} | " + " | ".join(cells) + " |")

    ab = load("ablation")
    if ab:
        md += ["\n### Ablation (3 seeds)\n", "| Variant | Split / model | PR-AUC | recall @0.1% | recall @1% | FPR @1% |", "|---|---|---|---|---|---|"]
        for v, cells in ab.items():
            if v == "_meta":
                continue
            for k, runs in cells.items():
                md.append(f"| {v} | {k} | {mean(runs, pr):.4f} ± {std(runs, pr):.4f} | {100 * mean(runs, at('fpr_0.1%', 'recall')):.2f}% "
                          f"| {100 * mean(runs, at('fpr_1%', 'recall')):.2f}% | {100 * mean(runs, at('fpr_1%', 'fpr')):.3f}% |")  # fmt: skip

    f = load("final_model")
    if f:
        md += ["\n### Deployed bundle on Thursday–Friday\n", "| Detector | recall | precision | FPR | FP/h | Portscan | DDoS | Botnet | Web Attack | Infiltration |",
               "|---|---|---|---|---|---|---|---|---|---|"]  # fmt: skip
        for n, x in f["test"].items():
            if "recall" in x:
                fam = [f"{100 * x['families'][k]['recall']:.1f}%" for k in ("Portscan", "DDoS", "Botnet", "Web Attack", "Infiltration")]
                md.append(f"| {n} | {100 * x['recall']:.2f}% | {100 * x['precision']:.2f}% | {100 * x['fpr']:.3f}% | {x['fp_per_hour']:.0f} | " + " | ".join(fam) + " |")
        keep = ["LightGBM", "IsolationForest", "FanOut", "combined"]
        fams = list(f["test"]["combined"]["families"])
        m = np.array([[f["test"][k]["families"][x]["recall"] for k in keep] for x in fams])
        heat(fams, keep, m, "Deployed bundle, unseen days: recall (%)", "final_model")

    g = load("gas")
    if g:
        n = np.array([1, 2, 5, 10, 50, 100, 500, 1024])
        per_batch = g["merkle"][-1]["gas"]
        fig, ax = plt.subplots(figsize=(6.4, 3.8))
        ax.plot(n, np.full(len(n), g["naive_per_report"]), color=PALETTE[1], label="one transaction per report")
        ax.plot(n, per_batch / n, color=PALETTE[0], label="Merkle batch")
        pts = [(x["count"], x["gas_per_report"]) for x in g["merkle"][1:]]
        ax.plot(*zip(*pts), "o", ms=8, color=PALETTE[0], mec=SURFACE, mew=2, label="measured")
        ax.set(xscale="log", yscale="log", xlabel="reports per batch", ylabel="gas per report", title="Cost of anchoring one report")
        ax.grid()
        ax.legend(fontsize=9)
        save(fig, "gas")

    tam = load("tamper")
    if tam:
        md += ["\n### Tampering with the live system\n", "| Scenario | Expected | Detected | Classification | Notes | Seconds |", "|---|---|---|---|---|---|"]
        for x in tam:
            kinds = ", ".join(f"{k}: {v}" for k, v in x["failures"].items())
            md.append(f"| {x['scenario']} | {x['expected']} | {x['detected']} | {kinds} | {'; '.join(x['notes'])} | {x['seconds']} |")

    (RES / "tables.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    pub = ROOT / "dashboard" / "public"
    pub.mkdir(exist_ok=True)
    (pub / "results.json").write_text(json.dumps({"protocols": summary}, ensure_ascii=False, indent=1), encoding="utf-8")
    print("figures:", sorted(p.name for p in FIG.glob("*.png")))


if __name__ == "__main__":
    main()
