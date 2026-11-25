"""Train the deployed bundle: python -m netproof.ml.train_final

Three detectors with separate jobs:
- LightGBM for attack families seen in training
- Isolation Forest (own implementation), fitted on Monday's benign traffic only,
  for traffic unlike anything normal
- FanOut, a counting rule for port scans. Added AFTER seeing that the first two
  miss them on Thursday/Friday, so its gain on those days is not a blind result.

Trained on Monday-Wednesday only (split_day), so Thursday and Friday can be
replayed through the live system. All thresholds come from validation data.
"""

from __future__ import annotations

import json

import numpy as np
import pandas as pd

from netproof.data.prepare import OUT
from netproof.fanout import FanOut
from netproof.ml import bundle as bundles
from netproof.ml import dataset as ds
from netproof.ml.metrics import at_threshold, per_family, ranking, threshold_at_fpr
from netproof.ml.models import LightGBM, OwnIsolationForest
from netproof.ml.run import RESULTS
from netproof.settings import ROOT

ALERT_FPR, HIGH_FPR = 0.001, 0.0001


def fanout_scores() -> np.ndarray:
    """One value per flow, in the row order of ds.load()."""
    df = pd.read_parquet(OUT, columns=["timestamp", "src_ip", "dst_ip", "dst_port"])
    df = df.sort_values("timestamp", kind="stable")
    t = df["timestamp"].astype("datetime64[ns]").astype("int64").to_numpy() / 1e9
    return FanOut().update(t, df["src_ip"].tolist(), df["dst_ip"].tolist(), df["dst_port"].tolist())


def main() -> None:
    d = ds.load()
    tr, va, te = ds.split_day(d)
    tr_a, va_a, _ = ds.split_a(d)
    fan = fanout_scores()
    # The parameters validation selected for this same split in run.py.
    best = json.loads((RESULTS / "day.json").read_text())["models"]["LightGBM"]["selection"]["best"]
    lgbm = LightGBM(seed=0, **best).fit(d.X[tr], d.y[tr])
    iso = OwnIsolationForest(seed=0).fit(d.X[tr_a])

    def detector(name, model, s):
        return bundles.Detector(name, model, threshold_at_fpr(s, ALERT_FPR), threshold_at_fpr(s, HIGH_FPR))

    detectors = [
        detector("LightGBM", lgbm, lgbm.score(d.X[va[d.y[va] == 0]])),
        detector("IsolationForest", iso, iso.score(d.X[va_a])),
        detector(bundles.FANOUT, None, fan[va_a]),
    ]
    q1, med, q3 = np.percentile(d.X[tr_a], [25, 50, 75], axis=0)
    b = bundles.Bundle("netproof-v1", detectors, med, np.maximum(q3 - q1, 0.1))

    y = d.y[te]
    hours = d.hours(te[y == 0])
    scores = {x.name: fan[te] if x.model is None else x.model.score(d.X[te]) for x in detectors}
    ev = {}
    for x in detectors:
        s = scores[x.name]
        ev[x.name] = {"ranking": ranking(y, s), **at_threshold(y, s, x.threshold, hours)}
        ev[x.name]["families"] = per_family(d.family[te], y, s, x.threshold)
    for name, used in (("combined_without_fanout", detectors[:2]), ("combined", detectors)):
        union = np.max([scores[x.name] > x.threshold for x in used], axis=0).astype(float)
        ev[name] = at_threshold(y, union, 0.5, hours)
        ev[name]["families"] = per_family(d.family[te], y, union, 0.5)

    # Who causes FanOut's false positives?
    fp = te[(y == 0) & (scores[bundles.FANOUT] > detectors[2].threshold)]
    ev["fanout_false_positive_labels"] = pd.Series(d.label[fp]).value_counts().head(5).to_dict()

    info = {
        "trained_on": "Monday-Wednesday (split_day)",
        "alert_fpr_target": ALERT_FPR,
        "high_fpr_target": HIGH_FPR,
        "data_sha256": json.loads((RESULTS / "eda.json").read_text("utf-8"))["zip_sha256"],
    }
    manifest = bundles.save(b, ROOT / "models", info)
    out = {"manifest": manifest, "test": ev}
    (RESULTS / "final_model.json").write_text(json.dumps(out, indent=1))
    for k, v in ev.items():
        if "recall" in v:
            fam = {f: round(x["recall"], 4) for f, x in v["families"].items()}
            print(k, {m: round(v[m], 4) for m in ("threshold", "precision", "recall", "fpr", "fp_per_hour")}, fam)
    print(ev["fanout_false_positive_labels"], manifest["detectors"])


if __name__ == "__main__":
    main()
