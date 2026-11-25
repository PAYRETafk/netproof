"""Convert the corrected CICIDS2017 CSVs to one Parquet file and write an EDA summary.

Nothing is dropped or imputed here: problems are counted and reported, and the
decision about them is made in one visible place (`netproof.ml.dataset`).

Usage: python -m netproof.data.prepare
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from netproof.features import CSV_COLUMNS, FEATURES, META_COLUMNS, SHORTCUT_COLUMNS

ROOT = Path(__file__).resolve().parents[3]
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "processed" / "flows.parquet"
SUMMARY = ROOT / "experiments" / "results" / "eda.json"
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 22):
            h.update(chunk)
    return h.hexdigest()


def load_day(day: str) -> pd.DataFrame:
    rename = {v: k for k, v in {**CSV_COLUMNS, **SHORTCUT_COLUMNS, **META_COLUMNS}.items()}
    df = pd.read_csv(RAW / "csv" / f"{day}.csv", usecols=list(rename), low_memory=False)
    df = df.rename(columns=rename)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["day"] = day
    return df


def main() -> None:
    df = pd.concat([load_day(d) for d in DAYS], ignore_index=True)
    feats = df[FEATURES].to_numpy(dtype=np.float64)

    per_label = []
    for (day, label), g in df.groupby(["day", "label"], sort=True):
        per_label.append(
            {
                "day": day,
                "label": label,
                "flows": len(g),
                "first": str(g["timestamp"].min()),
                "last": str(g["timestamp"].max()),
                "src_ips": int(g["src_ip"].nunique()),
            }
        )

    summary = {
        "zip_sha256": sha256(RAW / "CICIDS2017_improved.zip"),
        "rows": len(df),
        "rows_per_day": df["day"].value_counts().to_dict(),
        "attempted_rows": int((df["attempted"] != -1).sum()),
        "labels_total": df["label"].value_counts().to_dict(),
        "per_label": per_label,
        "nan_cells": int(np.isnan(feats).sum()),
        "inf_cells": int(np.isinf(feats).sum()),
        "negative_cells_by_feature": {f: int(c) for f, c in zip(FEATURES, (feats < 0).sum(axis=0)) if c},
        "constant_features": [f for f in FEATURES if df[f].nunique() <= 1],
        "duplicate_rows_all_columns": int(df.duplicated().sum()),
        "duplicate_rows_features_only": int(df.duplicated(subset=FEATURES).sum()),
        "attack_dup_rows_features_only": int(df[df["label"] != "BENIGN"].duplicated(subset=FEATURES).sum()),
    }

    OUT.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(OUT, index=False)
    SUMMARY.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
