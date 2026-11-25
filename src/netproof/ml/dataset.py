"""Loading and splitting. Every split used in the report is defined here."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from netproof.data.prepare import OUT
from netproof.features import FEATURES, SHORTCUT_COLUMNS, transform

# Labels describing the same behaviour must be held out together in protocol C.
FAMILY = {
    "Portscan": "Portscan",
    "Infiltration - Portscan": "Portscan",
    "Web Attack - Brute Force": "Web Attack",
    "Web Attack - XSS": "Web Attack",
    "Web Attack - SQL Injection": "Web Attack",
}

DAY_ORDER = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4}


@dataclass
class Data:
    X: np.ndarray  # transformed features
    y: np.ndarray  # 1 = attack, 0 = benign, -1 = excluded
    family: np.ndarray
    day: np.ndarray
    time: np.ndarray  # seconds since epoch
    label: np.ndarray
    dup: np.ndarray  # id of the exact feature vector

    def hours(self, idx: np.ndarray) -> float:
        """Capture time covered by idx, summed per day."""
        total = 0.0
        for d in np.unique(self.day[idx]):
            t = self.time[idx][self.day[idx] == d]
            total += float(t.max() - t.min())
        return total / 3600


def load(attempted: str = "benign", shortcuts: bool = False) -> Data:
    """attempted: 'benign' (authors' advice, default), 'attack', or 'drop'."""
    cols = FEATURES + (list(SHORTCUT_COLUMNS) if shortcuts else [])
    df = pd.read_parquet(OUT, columns=[*cols, "timestamp", "label", "attempted", "day"])
    df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)
    raw = df[cols].to_numpy(np.float64)

    is_attempt = (df["attempted"] != -1).to_numpy()
    label = df["label"].str.replace(" - Attempted", "", regex=False).to_numpy(dtype=object)
    y = (label != "BENIGN").astype(np.int8)
    if attempted == "benign":
        y[is_attempt] = 0
    elif attempted == "drop":
        y[is_attempt] = -1
    elif attempted != "attack":
        raise ValueError(attempted)
    family = np.array([FAMILY.get(v, v) for v in label], dtype=object)
    family[y == 0] = "BENIGN"

    dup = pd.util.hash_pandas_object(df[FEATURES], index=False).to_numpy()
    return Data(
        X=transform(raw),
        y=y,
        family=family,
        day=df["day"].map(DAY_ORDER).to_numpy(np.int8),
        time=df["timestamp"].astype("datetime64[ns]").astype("int64").to_numpy() / 1e9,
        label=label,
        dup=dup,
    )


Split = tuple[np.ndarray, np.ndarray, np.ndarray]


def split_a(d: Data) -> Split:
    """Benign-only training. Train/validation from Monday, test on Tuesday-Friday."""
    mon = np.flatnonzero(d.day == 0)  # already time-ordered
    n = len(mon)
    return mon[: int(0.69 * n)], mon[int(0.71 * n) :], np.flatnonzero((d.day > 0) & (d.y >= 0))


def split_random(d: Data, seed: int) -> Split:
    """Optimistic split, kept only to measure how optimistic it is."""
    rng = np.random.default_rng(seed)
    parts: list[list[np.ndarray]] = [[], [], []]
    for fam in np.unique(d.family[d.y >= 0].astype(str)):
        idx = np.flatnonzero((d.family == fam) & (d.y >= 0))
        rng.shuffle(idx)
        a, b = int(0.6 * len(idx)), int(0.8 * len(idx))
        for p, s in zip(parts, (idx[:a], idx[a:b], idx[b:])):
            p.append(s)
    return tuple(np.sort(np.concatenate(p)) for p in parts)  # type: ignore[return-value]


def split_time(d: Data) -> Split:
    """Per day and family: first 59% / 61-79% / last 19% in time order.

    The 2% gaps keep adjacent, near-identical flows out of two parts at once.
    """
    parts: list[list[np.ndarray]] = [[], [], []]
    for day in range(5):
        in_day = (d.day == day) & (d.y >= 0)
        for fam in np.unique(d.family[in_day].astype(str)):
            idx = np.flatnonzero(in_day & (d.family == fam))
            n = len(idx)
            cuts = [int(q * n) for q in (0.59, 0.61, 0.79, 0.81)]
            for p, s in zip(parts, (idx[: cuts[0]], idx[cuts[1] : cuts[2]], idx[cuts[3] :])):
                p.append(s)
    return tuple(np.sort(np.concatenate(p)) for p in parts)  # type: ignore[return-value]


def split_day(d: Data) -> Split:
    """Train on Monday-Wednesday, test on Thursday-Friday. No attack family is shared."""
    tr, va, _ = split_time(d)
    return (
        tr[d.day[tr] <= 2],
        va[d.day[va] <= 2],
        np.flatnonzero((d.day >= 3) & (d.y >= 0)),
    )


def seen_fraction(d: Data, train: np.ndarray, idx: np.ndarray) -> float:
    """Share of idx whose exact feature vector also occurs in train."""
    return float(np.isin(d.dup[idx], np.unique(d.dup[train])).mean()) if len(idx) else 0.0
