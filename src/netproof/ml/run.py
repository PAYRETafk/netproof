"""Run the experiments: python -m netproof.ml.run [a b day c ablation] [--seeds 5]

Each protocol writes experiments/results/<name>.json. Test data is only scored
after model selection and thresholding on validation data.
"""

from __future__ import annotations

import argparse
import json
import platform
import time

import numpy as np
import sklearn

from netproof.data.prepare import ROOT
from netproof.ml import dataset as ds
from netproof.ml.metrics import (
    at_threshold,
    block_bootstrap_pr_auc,
    per_family,
    ranking,
    threshold_at_fpr,
)
from netproof.ml.models import SUPERVISED, UNSUPERVISED

RESULTS = ROOT / "experiments" / "results"
FPRS = {"fpr_0.1%": 0.001, "fpr_1%": 0.01}


def evaluate(d, model, val, test, with_ci=True) -> dict:
    sv = model.score(d.X[val])
    t0 = time.perf_counter()
    st = model.score(d.X[test])
    dt = time.perf_counter() - t0
    # fp_per_hour is meaningful for protocols A and day, whose test sets contain
    # all traffic of the covered period; the B splits only hold a sample of it.
    y, hours = d.y[test], d.hours(test[d.y[test] == 0])
    out = {
        "ranking": ranking(y, st),
        "score_us_per_flow": dt / len(test) * 1e6,
        "hours": hours,
        "at": {},
    }
    if with_ci:
        out["ranking"]["pr_auc_ci95"] = block_bootstrap_pr_auc(y, st, d.time[test])
    for name, fpr in FPRS.items():
        thr = threshold_at_fpr(sv[d.y[val] == 0], fpr)
        out["at"][name] = at_threshold(y, st, thr, hours)
        out["at"][name]["families"] = per_family(d.family[test], y, st, thr)
    out["pr_curve"] = pr_points(y, st)
    return out


def pr_points(y, s, k=200):
    order = np.argsort(-s, kind="stable")
    tp = np.cumsum(y[order])
    n = np.arange(1, len(y) + 1)
    # last index of each tied group only
    last = np.flatnonzero(np.r_[np.diff(s[order]) != 0, True])
    # Evenly spaced in recall. Evenly spaced in rank would leave almost no points at
    # low recall and draw a straight line there that the model does not follow.
    goal = np.linspace(0, tp[-1], k + 1)[1:]
    pick = last[np.unique(np.minimum(np.searchsorted(tp[last], goal), len(last) - 1))]
    return [[round(float(tp[i] / tp[-1]), 5), round(float(tp[i] / n[i]), 5)] for i in pick]


def fit(cls, d, train, seed, **kw):
    m = cls(seed=seed, **kw)
    t0 = time.perf_counter()
    m.fit(d.X[train], d.y[train])
    return m, time.perf_counter() - t0


def select(cls, d, train, val) -> dict:
    """Grid search on validation PR-AUC only."""
    scored = []
    for kw in cls.grid:
        m, _ = fit(cls, d, train, 0, **kw)
        scored.append((ranking(d.y[val], m.score(d.X[val]))["pr_auc"], kw))
    return {
        "grid": [{"val_pr_auc": a, "params": k} for a, k in scored],
        "best": max(scored, key=lambda t: t[0])[1],
    }


def counts(d, parts) -> dict:
    return {
        n: {"flows": int(len(i)), "attacks": int((d.y[i] == 1).sum())} for n, i in zip(("train", "val", "test"), parts)
    }


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def protocol_a(d, seeds):
    tr, va, te = ds.split_a(d)
    res = {"split": counts(d, (tr, va, te)), "models": {}}
    for name, cls in UNSUPERVISED.items():
        runs = []
        for seed in range(1 if name == "Boxplot" else seeds):
            m, ft = fit(cls, d, tr, seed)
            r = evaluate(d, m, va, te, with_ci=seed == 0)
            r["fit_s"] = ft
            runs.append(r)
            log("A", name, seed, r["ranking"], r["at"]["fpr_1%"]["recall"], r["at"]["fpr_1%"]["fpr"])
        res["models"][name] = runs
    return res


def protocol_a_curves(d):
    """Refit seed 0 of protocol A: refresh its PR curves and check that results reproduce."""
    res = json.loads((RESULTS / "a.json").read_text())
    tr, va, te = ds.split_a(d)
    res["reproduced_pr_auc_difference"] = {}
    for name, cls in UNSUPERVISED.items():
        m, _ = fit(cls, d, tr, 0)
        r = evaluate(d, m, va, te, with_ci=False)
        old = res["models"][name][0]
        res["reproduced_pr_auc_difference"][name] = r["ranking"]["pr_auc"] - old["ranking"]["pr_auc"]
        old["pr_curve"] = r["pr_curve"]
        log(name, res["reproduced_pr_auc_difference"][name])
    return res


def supervised(d, parts, seeds, tag):
    tr, va, te = parts
    models = {}
    for name, cls in SUPERVISED.items():
        sel = select(cls, d, tr, va)
        runs = []
        for seed in range(1 if name == "LogReg" else seeds):
            m, ft = fit(cls, d, tr, seed, **sel["best"])
            r = evaluate(d, m, va, te, with_ci=seed == 0)
            r["fit_s"] = ft
            runs.append(r)
            log(tag, name, seed, r["ranking"], r["at"]["fpr_0.1%"]["recall"])
        models[name] = {"selection": sel, "runs": runs}
    return models


def protocol_b(d, seeds):
    res = {}
    for kind in ("time", "random"):
        parts = ds.split_time(d) if kind == "time" else ds.split_random(d, 0)
        tr, _, te = parts
        res[kind] = {
            "split": counts(d, parts),
            "test_seen_in_train": {
                "attack": ds.seen_fraction(d, tr, te[d.y[te] == 1]),
                "benign": ds.seen_fraction(d, tr, te[d.y[te] == 0]),
            },
            "models": supervised(d, parts, seeds, f"B {kind}"),
        }
    return res


def protocol_day(d, seeds):
    parts = ds.split_day(d)
    return {"split": counts(d, parts), "models": supervised(d, parts, seeds, "DAY")}


def protocol_c(d, seeds):
    """Leave one attack family out of training AND validation."""
    tr, va, te = ds.split_time(d)
    benign_te = te[d.y[te] == 0]
    res = {"families": {}}
    for fam in sorted(set(d.family[d.y == 1])):
        held = np.flatnonzero((d.family == fam) & (d.y == 1))
        tr2, va2 = tr[d.family[tr] != fam], va[d.family[va] != fam]
        te2 = np.sort(np.r_[benign_te, held])
        res["families"][fam] = {"n": int(len(held)), "models": {}}
        for name, cls in SUPERVISED.items():
            runs = []
            for seed in range(1 if name == "LogReg" else min(seeds, 3)):
                m, _ = fit(cls, d, tr2, seed, **cls.grid[-1])
                r = evaluate(d, m, va2, te2, with_ci=False)
                runs.append(
                    {
                        "ranking": r["ranking"],
                        "at": {k: {"recall": v["recall"], "fpr": v["fpr"]} for k, v in r["at"].items()},
                    }
                )
            res["families"][fam]["models"][name] = runs
            log("C", fam, name, runs[0]["at"])
    return res


def ablation(seeds):
    """Effect of shortcut features and of the Attempted decision (RF and LightGBM)."""
    res = {}
    variants = {
        "main": {},
        "with_shortcuts": {"shortcuts": True},
        "attempted_attack": {"attempted": "attack"},
        "attempted_drop": {"attempted": "drop"},
    }
    for vname, kw in variants.items():
        d = ds.load(**kw)
        res[vname] = {}
        for sname, parts in (("time", ds.split_time(d)), ("day", ds.split_day(d))):
            tr, va, te = parts
            for name in ("RandomForest", "LightGBM"):
                runs = []
                for seed in range(min(seeds, 3)):
                    m, _ = fit(SUPERVISED[name], d, tr, seed, **SUPERVISED[name].grid[-1])
                    r = evaluate(d, m, va, te, with_ci=False)
                    del r["pr_curve"]
                    runs.append(r)
                res[vname][f"{sname}/{name}"] = runs
                log("ABL", vname, sname, name, runs[0]["ranking"])
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("protocols", nargs="*", default=["a", "b", "day", "c", "ablation"])
    ap.add_argument("--seeds", type=int, default=5)
    args = ap.parse_args()
    RESULTS.mkdir(parents=True, exist_ok=True)
    d = ds.load()
    jobs = {
        "a": lambda: protocol_a(d, args.seeds),
        "a_curves": lambda: protocol_a_curves(d),
        "b": lambda: protocol_b(d, args.seeds),
        "day": lambda: protocol_day(d, args.seeds),
        "c": lambda: protocol_c(d, args.seeds),
        "ablation": lambda: ablation(args.seeds),
    }
    for p in args.protocols:
        t0 = time.perf_counter()
        res = jobs[p]()
        res.setdefault(
            "_meta",
            {
                "seeds": args.seeds,
                "seconds": time.perf_counter() - t0,
                "python": platform.python_version(),
                "sklearn": sklearn.__version__,
                "cpu": platform.processor(),
                "data_sha256": json.loads((RESULTS / "eda.json").read_text("utf-8"))["zip_sha256"],
            },
        )
        (RESULTS / f"{p.removesuffix('_curves')}.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
        log("wrote", p)


if __name__ == "__main__":
    main()
