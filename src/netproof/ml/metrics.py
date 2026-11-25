from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score, matthews_corrcoef, roc_auc_score


def threshold_at_fpr(benign_scores: np.ndarray, fpr: float) -> float:
    """Smallest threshold with at most `fpr` of benign scores strictly above it."""
    s = np.sort(benign_scores)
    return float(s[min(len(s) - 1, int(np.ceil((1 - fpr) * len(s))) - 1)])


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return float(max(0, mid - half)), float(min(1, mid + half))


def at_threshold(y, s, thr, hours) -> dict:
    pred = s > thr
    tp = int((pred & (y == 1)).sum())
    fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum())
    tn = int((~pred & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {
        "threshold": float(thr),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": prec,
        "recall": rec,
        "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
        "mcc": float(matthews_corrcoef(y, pred)),
        "accuracy": (tp + tn) / len(y),
        "fp_per_hour": fp / hours if hours else None,
    }  # fmt: skip


def per_family(family, y, s, thr) -> dict:
    out = {}
    for f in sorted(set(family[y == 1])):
        m = (family == f) & (y == 1)
        n, k = int(m.sum()), int((s[m] > thr).sum())
        lo, hi = wilson(k, n)
        out[f] = {"n": n, "recall": k / n, "ci95": [lo, hi]}
    return out


def ranking(y, s) -> dict:
    return {
        "pr_auc": float(average_precision_score(y, s)),
        "roc_auc": float(roc_auc_score(y, s)),
        "base_rate": float(y.mean()),
    }


def block_bootstrap_pr_auc(y, s, time, seed=0, n=200, block_s=300) -> list[float]:
    """95% interval resampling 5-minute blocks: flows inside a burst are not independent."""
    rng = np.random.default_rng(seed)
    _, block = np.unique((time // block_s).astype(np.int64), return_inverse=True)
    k = block.max() + 1
    order = np.argsort(-s, kind="stable")
    ys, bs, ss = y[order], block[order], s[order]
    last = np.r_[ss[1:] != ss[:-1], True]  # last element of each tied group
    vals = []
    for _ in range(n):
        w = np.bincount(rng.integers(0, k, k), minlength=k)[bs]
        tp = np.cumsum(w * (ys == 1))
        tot = np.cumsum(w)
        if tp[-1] == 0:
            continue
        tp, tot = tp[last], tot[last]
        prec = tp / np.maximum(tot, 1)
        vals.append(float(np.sum(np.diff(np.r_[0, tp]) * prec) / tp[-1]))
    return [float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))]
