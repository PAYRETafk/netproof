"""Replay real, unseen flows from the dataset into the live API.

    python -m netproof.replay --day friday --limit 20000

The API key is read from NETPROOF_INGEST_KEY. Labels are never sent; they are
only used here, afterwards, to report how the live system did.
"""

from __future__ import annotations

import argparse
import os

import httpx
import numpy as np
import pandas as pd

from netproof.data.prepare import OUT
from netproof.features import FEATURES


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--day", default="friday", choices=["thursday", "friday"])
    ap.add_argument("--start", default=None, help="UTC time of day, e.g. 16:50")
    ap.add_argument("--limit", type=int, default=20_000)
    ap.add_argument("--chunk", type=int, default=2000)
    a = ap.parse_args()

    cols = [*FEATURES, "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp", "label", "attempted", "day"]
    df = pd.read_parquet(OUT, columns=cols, filters=[("day", "==", a.day)]).sort_values("timestamp")
    if a.start:
        df = df[df["timestamp"].dt.strftime("%H:%M") >= a.start]
    # The API accepts finite values only; the CSV has a few infinite rates (0-duration flows).
    df[FEATURES] = df[FEATURES].replace([np.inf, -np.inf], 0.0)
    df = df.head(a.limit)

    n_alerts = 0
    with httpx.Client(
        base_url=a.api, headers={"X-API-Key": os.environ.get("NETPROOF_INGEST_KEY", "")}, timeout=120
    ) as c:
        for k in range(0, len(df), a.chunk):
            part = df.iloc[k : k + a.chunk]
            flows = [
                {
                    "src_ip": r.src_ip,
                    "dst_ip": r.dst_ip,
                    "src_port": int(r.src_port),
                    "dst_port": int(r.dst_port),
                    "protocol": int(r.protocol),
                    "start": r.timestamp.isoformat() + "Z",
                    "features": {f: float(getattr(r, f)) for f in FEATURES},
                }
                for r in part.itertuples()
            ]
            resp = c.post("/api/v1/ingest/flows", json={"source": f"replay:{a.day}", "flows": flows})
            resp.raise_for_status()
            job = resp.json()
            n_alerts += job["alerts_total"]
            attacks = int(((part["label"] != "BENIGN") & (part["attempted"] == -1)).sum())
            print(
                f"{part['timestamp'].iloc[0]}  flows {len(part)}  attacks(label) {attacks}  alerts {job['alerts_total']}"
            )
    attacks = int(((df["label"] != "BENIGN") & (df["attempted"] == -1)).sum())
    print(f"total: flows {len(df)}, labelled attacks {attacks}, alerts {n_alerts}")


if __name__ == "__main__":
    main()
