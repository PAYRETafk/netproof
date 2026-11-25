import numpy as np
import pytest
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score

from netproof.ml import dataset as ds
from netproof.ml.metrics import at_threshold, block_bootstrap_pr_auc, threshold_at_fpr, wilson
from netproof.ml.models import UNSUPERVISED, OwnIsolationForest


@pytest.fixture(scope="module")
def blobs():
    rng = np.random.default_rng(0)
    train = rng.normal(size=(3000, 6)).astype(np.float32)
    test = np.r_[rng.normal(size=(1000, 6)), rng.normal(5, 1, size=(50, 6))].astype(np.float32)
    return train, test, np.r_[np.zeros(1000), np.ones(50)].astype(int)


@pytest.mark.parametrize("name", list(UNSUPERVISED))
def test_detectors_find_an_obvious_outlier_cluster(name, blobs):
    train, test, y = blobs
    assert roc_auc_score(y, UNSUPERVISED[name](seed=0).fit(train).score(test)) > 0.95


def test_own_isolation_forest_agrees_with_sklearn(blobs):
    train, test, _ = blobs
    own = OwnIsolationForest(300, seed=1).fit(train).score(test)
    ref = -IsolationForest(n_estimators=300, max_samples=256, random_state=1).fit(train).score_samples(test)
    assert np.corrcoef(own, ref)[0, 1] > 0.97


def test_threshold_never_exceeds_requested_fpr():
    rng = np.random.default_rng(0)
    for s in (rng.normal(size=1000), rng.integers(0, 4, 1000).astype(float), np.zeros(10)):
        for fpr in (0.001, 0.01, 0.1):
            assert (s > threshold_at_fpr(s, fpr)).mean() <= fpr


def test_confusion_counts():
    r = at_threshold(np.array([1, 1, 0, 0]), np.array([0.9, 0.1, 0.8, 0.2]), 0.5, hours=2)
    assert (r["tp"], r["fp"], r["fn"], r["tn"]) == (1, 1, 1, 1)
    assert r["fp_per_hour"] == 0.5


def test_wilson_is_wide_for_tiny_classes():
    lo, hi = wilson(11, 11)
    assert lo < 0.75 and hi == 1


def test_bootstrap_interval_contains_point_estimate():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, 4000)
    s = y + rng.normal(size=4000)
    lo, hi = block_bootstrap_pr_auc(y, s, np.arange(4000.0))
    assert lo < average_precision_score(y, s) < hi


def fake(n=5000):
    rng = np.random.default_rng(0)
    fam = np.where(rng.random(n) < 0.2, "DoS", "BENIGN").astype(object)
    day = np.sort(rng.integers(0, 5, n)).astype(np.int8)
    fam[day == 0] = "BENIGN"
    return ds.Data(
        X=rng.normal(size=(n, 3)), y=(fam != "BENIGN").astype(np.int8), family=fam, day=day,
        time=np.arange(n, dtype=float), label=fam, dup=np.arange(n, dtype=np.uint64),
    )  # fmt: skip


@pytest.mark.parametrize("split", [ds.split_a, ds.split_time, ds.split_day, lambda d: ds.split_random(d, 1)])
def test_splits_are_disjoint(split):
    parts = split(fake())
    joined = np.concatenate(parts)
    assert len(np.unique(joined)) == len(joined)


def test_split_a_trains_on_benign_only_and_in_order():
    d = fake()
    tr, va, te = ds.split_a(d)
    assert d.y[tr].sum() == 0 and d.y[va].sum() == 0
    assert d.time[tr].max() < d.time[va].min() < d.time[te].min()


def test_split_time_keeps_order_within_day_and_family():
    d = fake()
    tr, va, te = ds.split_time(d)
    for day in range(5):
        for fam in ("BENIGN", "DoS"):
            t = [d.time[p][(d.day[p] == day) & (d.family[p] == fam)] for p in (tr, va, te)]
            if len(t[0]):
                assert t[0].max() < t[1].min() and t[1].max() < t[2].min()


def test_seen_fraction():
    d = fake()
    d.dup[10:20] = d.dup[0:10]
    assert ds.seen_fraction(d, np.arange(10), np.arange(10, 30)) == 0.5
