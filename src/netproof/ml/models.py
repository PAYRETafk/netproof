"""Detectors with one interface: fit(X, y) and score(X), higher = more anomalous.

TukeyBoxplot and OwnIsolationForest are written from scratch.
"""

from __future__ import annotations

import numpy as np
import torch
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.kernel_approximation import Nystroem
from sklearn.linear_model import LogisticRegression, SGDOneClassSVM
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from torch import nn


class TukeyBoxplot:
    """Non-learning baseline: how far outside Tukey's whiskers, summed over features."""

    supervised = False

    def __init__(self, seed: int = 0):
        pass

    def fit(self, X, y=None):
        q1, q3 = np.percentile(X, [25, 75], axis=0)
        iqr = q3 - q1
        # Many flag counters have IQR 0; fall back to a small constant scale.
        self.scale = np.where(iqr > 1e-6, iqr, 1.0)
        self.lo, self.hi = q1 - 1.5 * iqr, q3 + 1.5 * iqr
        return self

    def score(self, X):
        out = np.maximum(self.lo - X, 0) + np.maximum(X - self.hi, 0)
        return np.log1p(out / self.scale).sum(axis=1)


class OwnIsolationForest:
    """Isolation Forest (Liu, Ting & Zhou, 2008) in NumPy."""

    supervised = False

    def __init__(self, n_trees: int = 200, psi: int = 256, seed: int = 0):
        self.n_trees, self.psi, self.seed = n_trees, psi, seed

    @staticmethod
    def c(n) -> np.ndarray:
        """Average path length of an unsuccessful search in a BST of n nodes."""
        n = np.asarray(n, dtype=np.float64)
        with np.errstate(divide="ignore", invalid="ignore"):
            full = 2 * (np.log(n - 1) + np.euler_gamma) - 2 * (n - 1) / n
        return np.where(n > 2, full, np.where(n == 2, 1.0, 0.0))

    def _grow(self, X, rng, limit):
        feat, thr, left, right, value = [], [], [], [], []

        def node(rows, depth):
            i = len(feat)
            for col, v in zip((feat, thr, left, right, value), (-1, 0.0, -1, -1, 0.0)):
                col.append(v)
            sub = X[rows]
            lo, hi = sub.min(axis=0), sub.max(axis=0)
            usable = np.flatnonzero(hi > lo)
            if depth >= limit or len(rows) <= 1 or len(usable) == 0:
                value[i] = depth + float(self.c(len(rows)))
                return i
            f = int(rng.choice(usable))
            t = float(rng.uniform(lo[f], hi[f]))
            mask = sub[:, f] < t
            if mask.all() or not mask.any():  # float32 rounding put t on a border
                value[i] = depth + float(self.c(len(rows)))
                return i
            feat[i], thr[i] = f, t
            left[i] = node(rows[mask], depth + 1)
            right[i] = node(rows[~mask], depth + 1)
            return i

        node(np.arange(len(X)), 0)
        return tuple(np.array(a) for a in (feat, thr, left, right, value))

    def fit(self, X, y=None):
        rng = np.random.default_rng(self.seed)
        psi = min(self.psi, len(X))
        self.psi_ = psi
        limit = int(np.ceil(np.log2(max(psi, 2))))
        self.trees = [self._grow(X[rng.choice(len(X), psi, replace=False)], rng, limit) for _ in range(self.n_trees)]
        self.limit = limit
        return self

    def score(self, X, chunk: int = 50_000):
        out = np.empty(len(X))
        for s in range(0, len(X), chunk):
            B = X[s : s + chunk]
            rows = np.arange(len(B))
            total = np.zeros(len(B))
            for feat, thr, left, right, value in self.trees:
                pos = np.zeros(len(B), dtype=np.int64)
                for _ in range(self.limit):
                    f = feat[pos]
                    inner = f >= 0
                    if not inner.any():
                        break
                    r, p, ff = rows[inner], pos[inner], f[inner]
                    pos[inner] = np.where(B[r, ff] < thr[p], left[p], right[p])
                total += value[pos]
            out[s : s + chunk] = 2.0 ** (-(total / self.n_trees) / float(self.c(self.psi_)))
        return out


class SklearnIsolationForest:
    supervised = False

    def __init__(self, n_trees: int = 200, seed: int = 0):
        self.m = IsolationForest(n_estimators=n_trees, max_samples=256, random_state=seed, n_jobs=-1)

    def fit(self, X, y=None):
        self.m.fit(X)
        return self

    def score(self, X):
        return -self.m.score_samples(X)


class ApproxOneClassSVM:
    """RBF One-Class SVM: Nystroem features + SGD. The exact solver is O(n^2)."""

    supervised = False

    def __init__(self, seed: int = 0):
        self.m = make_pipeline(
            StandardScaler(),
            Nystroem(gamma=1 / 45, n_components=200, random_state=seed),
            SGDOneClassSVM(nu=0.01, random_state=seed, shuffle=True),
        )

    def fit(self, X, y=None):
        self.m.fit(X)
        return self

    def score(self, X, chunk: int = 200_000):
        return np.concatenate([-self.m.decision_function(X[i : i + chunk]) for i in range(0, len(X), chunk)])


class Autoencoder:
    supervised = False

    def __init__(self, seed: int = 0, epochs: int = 20, clip: float = 10.0):
        self.seed, self.epochs, self.clip = seed, epochs, clip

    def _z(self, X):
        z = (X - self.mean) / self.std
        return torch.from_numpy(np.clip(z, -self.clip, self.clip).astype(np.float32))

    def fit(self, X, y=None):
        torch.manual_seed(self.seed)
        self.mean, self.std = X.mean(axis=0), X.std(axis=0)
        self.std = np.where(self.std > 1e-6, self.std, 1.0)
        d = X.shape[1]
        self.net = nn.Sequential(
            nn.Linear(d, 32), nn.ReLU(), nn.Linear(32, 8), nn.ReLU(),
            nn.Linear(8, 32), nn.ReLU(), nn.Linear(32, d),
        )  # fmt: skip
        # The last 10% of *training* data drives early stopping, so the
        # threshold-calibration data stays untouched.
        cut = int(0.9 * len(X))
        T, V = self._z(X[:cut]), self._z(X[cut:])
        opt = torch.optim.Adam(self.net.parameters(), lr=1e-3)
        best, best_state, bad = float("inf"), None, 0
        for _ in range(self.epochs):
            perm = torch.randperm(len(T))
            for i in range(0, len(T), 1024):
                b = T[perm[i : i + 1024]]
                opt.zero_grad()
                nn.functional.mse_loss(self.net(b), b).backward()
                opt.step()
            with torch.no_grad():
                v = nn.functional.mse_loss(self.net(V), V).item()
            if v < best - 1e-5:
                best, bad = v, 0
                best_state = {k: t.clone() for k, t in self.net.state_dict().items()}
            else:
                bad += 1
                if bad >= 3:
                    break
        self.net.load_state_dict(best_state)
        return self

    def score(self, X, chunk: int = 200_000):
        out = []
        with torch.no_grad():
            for i in range(0, len(X), chunk):
                z = self._z(X[i : i + chunk])
                out.append(((self.net(z) - z) ** 2).mean(dim=1).numpy())
        return np.concatenate(out)

    def contributions(self, X):
        """Per-feature squared reconstruction error."""
        with torch.no_grad():
            z = self._z(X)
            return ((self.net(z) - z) ** 2).numpy()


class _Proba:
    supervised = True

    def fit(self, X, y):
        self.m.fit(X, y)
        return self

    def score(self, X):
        return self.m.predict_proba(X)[:, 1]


class LogReg(_Proba):
    grid = [{"C": 0.1}, {"C": 1.0}]

    def __init__(self, seed: int = 0, C: float = 1.0):
        self.m = make_pipeline(StandardScaler(), LogisticRegression(C=C, max_iter=300, random_state=seed))

    def score(self, X):
        # Log-odds: probabilities saturate at exactly 1.0, which makes strict
        # false-positive thresholds meaningless.
        return self.m.decision_function(X)


class RandomForest(_Proba):
    grid = [{"max_depth": 16}, {"max_depth": None}]

    def __init__(self, seed: int = 0, max_depth=None):
        # 25% of rows per tree: with 1.2M rows and ~80 fits, full bootstraps took hours.
        self.m = RandomForestClassifier(
            n_estimators=100, max_depth=max_depth, min_samples_leaf=2, max_samples=0.25, n_jobs=-1,
            random_state=seed,
        )  # fmt: skip


class LightGBM(_Proba):
    grid = [{"num_leaves": 31}, {"num_leaves": 127}]

    def __init__(self, seed: int = 0, num_leaves: int = 31):
        self.m = LGBMClassifier(
            n_estimators=200, learning_rate=0.05, num_leaves=num_leaves, min_child_samples=50,
            subsample=0.8, subsample_freq=1, colsample_bytree=0.8, random_state=seed, n_jobs=8,
            verbose=-1,
        )  # fmt: skip

    def score(self, X):
        return self.m.predict_proba(X, raw_score=True)  # log-odds, see LogReg


UNSUPERVISED = {
    "Boxplot": TukeyBoxplot,
    "IsolationForest (own)": OwnIsolationForest,
    "IsolationForest (sklearn)": SklearnIsolationForest,
    "One-Class SVM": ApproxOneClassSVM,
    "Autoencoder": Autoencoder,
}
SUPERVISED = {"LogReg": LogReg, "RandomForest": RandomForest, "LightGBM": LightGBM}
