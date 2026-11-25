import numpy as np

from netproof.fanout import FanOut
from netproof.ml.bundle import FANOUT, Bundle, Detector
from tests.conftest import flow, ingest
from tests.test_api import get


def test_counts_distinct_ports_not_flows():
    f = FanOut()
    assert list(f.update([0, 1, 2, 3], ["a"] * 4, ["b"] * 4, [80, 80, 81, 82])) == [1, 1, 2, 3]


def test_window_expires():
    f = FanOut(window_s=60)
    assert list(f.update([0, 30, 61, 200], ["a"] * 4, ["b"] * 4, [1, 2, 3, 4])) == [1, 2, 2, 1]


def test_pairs_are_independent():
    f = FanOut()
    assert list(f.update([0, 1, 2], ["a", "a", "c"], ["b", "x", "b"], [1, 2, 3])) == [1, 1, 1]


def test_result_is_in_input_order_for_unsorted_input():
    assert list(FanOut().update([5, 0], ["a", "a"], ["b", "b"], [1, 2])) == [2, 1]


def test_state_continues_across_calls_and_is_bounded():
    f = FanOut(max_pairs=3)
    f.update([0], ["a"], ["b"], [1])
    assert f.update([1], ["a"], ["b"], [2])[0] == 2
    f.update(np.arange(10), [f"s{i}" for i in range(10)], ["b"] * 10, [1] * 10)
    assert len(f._pairs) == 3


def test_scan_raises_alerts_through_the_api(client, app, bundle):
    app.state.bundle = Bundle(
        "t", [*bundle.detectors, Detector(FANOUT, None, 10.0, 20.0)], bundle.center, bundle.spread, "ab" * 32
    )
    scan = [flow(dst_port=p, start=f"2026-01-01T00:00:{p:02d}Z") for p in range(1, 16)]
    assert ingest(client, *scan).json()["alerts_total"] == 5
    assert ingest(client, flow(dst_port=99, start="2026-01-01T00:00:20Z")).json()["alerts_total"] == 1
    c = get(client, "/reports/1").json()["content"]
    assert [(d["name"], d["fired"]) for d in c["detectors"]] == [("box", False), ("FanOut", True)]
