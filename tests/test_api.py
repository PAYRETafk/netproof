import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from sqlalchemy import select

from netproof.db import Alert, Counter, IngestJob, Report
from netproof.features import FEATURES
from tests.conftest import flow, ingest


def get(client, path, key="analyst", **params):
    return client.get(f"/api/v1{path}", headers={"X-API-Key": key}, params=params)


# --- auth -------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/alerts", "/reports", "/reports/1", "/batches", "/stats", "/jobs"])
def test_reads_need_a_valid_key(client, path):
    assert client.get(f"/api/v1{path}").status_code == 401
    assert get(client, path, key="wrong").status_code == 401


def test_roles_are_separated(client):
    assert ingest(client, flow(), key="analyst").status_code == 403
    assert get(client, "/alerts", key="ingest").status_code == 403
    assert ingest(client, flow(), key="admin").status_code == 201


def test_disabled_key_is_rejected(client, sessions):
    from netproof.db import ApiKey

    with sessions() as s:
        s.scalars(select(ApiKey).where(ApiKey.name == "analyst")).one().active = False
        s.commit()
    assert get(client, "/alerts").status_code == 401


# --- ingest -----------------------------------------------------------------


def test_ingest_creates_alert_and_summary_reports(client):
    r = ingest(client, flow(), flow(anomalous=True), flow())
    assert r.status_code == 201
    assert (r.json()["flows_total"], r.json()["alerts_total"]) == (3, 1)
    items = get(client, "/reports").json()["items"]
    assert [i["content"]["kind"] for i in items] == ["alert", "summary"]
    assert [i["sequence"] for i in items] == [1, 2]
    assert items[1]["content"]["flows_total"] == 3
    assert items[0]["batch"] is None


def test_no_alert_still_leaves_a_summary(client):
    assert ingest(client, flow()).json()["alerts_total"] == 0
    assert len(get(client, "/reports").json()["items"]) == 1


def test_empty_ingest_is_allowed(client):
    assert ingest(client).json()["flows_total"] == 0


def bad_features(**kw):
    return {**flow()["features"], **kw}


@pytest.mark.parametrize(
    "body",
    [
        flow(src_ip="not-an-ip"),
        flow(dst_port=70000),
        flow(features={"x": 1}),
        flow(features={**dict.fromkeys(FEATURES, 1.0), "extra": 1}),
        flow(features=bad_features(fwd_pkts=-1)),
        flow(unknown="field"),
        flow(start="yesterday"),
    ],
)
def test_invalid_flows_are_rejected(client, body):
    assert ingest(client, body).status_code == 422


@pytest.mark.parametrize("value", ["NaN", "Infinity"])
def test_non_finite_features_are_rejected(client, value):
    import json

    raw = json.dumps({"source": "t", "flows": [flow()]}).replace("100.0", value, 1)
    r = client.post(
        "/api/v1/ingest/flows", content=raw,
        headers={"X-API-Key": "ingest", "Content-Type": "application/json"},
    )  # fmt: skip
    assert r.status_code == 422


def test_one_bad_flow_rejects_the_whole_request(client, sessions):
    ingest(client, flow(anomalous=True), flow(dst_port=-1))
    with sessions() as s:
        assert s.scalars(select(Report)).all() == []


def test_too_many_flows(client):
    assert ingest(client, *[flow()] * 51).status_code == 413


def test_failed_job_leaves_no_gap_in_sequences(client, sessions, monkeypatch, bundle):
    from netproof import service

    ingest(client, flow())
    with sessions() as s:
        service.process(s, bundle, [], "will be rolled back")
        s.rollback()
    ingest(client, flow())
    with sessions() as s:
        assert s.scalars(select(Report.sequence).order_by(Report.sequence)).all() == [1, 2]
        assert s.get(Counter, "report").value == 2


def test_concurrent_ingest_keeps_sequences_contiguous(client, sessions):
    with ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(lambda _: ingest(client, flow(anomalous=True)).status_code, range(24)))
    assert set(codes) == {201}
    with sessions() as s:
        assert s.scalars(select(Report.sequence).order_by(Report.sequence)).all() == list(range(1, 49))
        assert len(s.scalars(select(IngestJob)).all()) == 24


def test_identical_flows_get_different_hashes(client):
    """The salt prevents guessing a report's content from its public hash."""
    ingest(client, flow(anomalous=True), flow(anomalous=True))
    a, b, _ = get(client, "/reports").json()["items"]
    assert a["content_hash"] != b["content_hash"]


# --- pcap -------------------------------------------------------------------


def make_pcap(n=3):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.utils import wrpcap

    pkts = [Ether() / IP(src="1.2.3.4", dst="5.6.7.8") / TCP(sport=1000 + i, dport=80) for i in range(n)]
    for i, p in enumerate(pkts):
        p.time = 1000 + i
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.pcap"
        wrpcap(str(path), pkts)
        return path.read_bytes()


def upload(client, data, name="x.pcap"):
    return client.post("/api/v1/ingest/pcap", files={"file": (name, data)}, headers={"X-API-Key": "ingest"})


def test_pcap_upload(client):
    r = upload(client, make_pcap())
    assert r.status_code == 201 and r.json()["flows_total"] == 3


def test_pcap_name_cannot_escape_directory(client):
    assert upload(client, make_pcap(), "../../../evil.pcap").status_code == 201


def test_garbage_pcap(client):
    assert upload(client, b"this is not a pcap file at all").status_code == 422


def test_oversized_pcap(client):
    assert upload(client, b"\0" * 20_001).status_code == 413


# --- alerts -----------------------------------------------------------------


def test_filter_and_paginate(client):
    ingest(client, *[flow(anomalous=True, src_ip=f"10.0.0.{i}") for i in range(1, 6)])
    r = get(client, "/alerts", limit=2, offset=1).json()
    assert r["total"] == 5 and [a["report_sequence"] for a in r["items"]] == [4, 3]
    assert get(client, "/alerts", src_ip="10.0.0.3").json()["total"] == 1
    assert get(client, "/alerts", status="closed").json()["total"] == 0
    assert get(client, "/alerts", limit=0).status_code == 422


def test_triage_records_history_and_does_not_touch_evidence(client, sessions):
    ingest(client, flow(anomalous=True))
    aid = get(client, "/alerts").json()["items"][0]["id"]
    before = get(client, "/reports/1").json()["content_hash"]
    r = client.patch(
        f"/api/v1/alerts/{aid}", json={"status": "false_positive", "note": "backup job"},
        headers={"X-API-Key": "analyst"},
    )  # fmt: skip
    assert r.json()["status"] == "false_positive"
    d = get(client, f"/alerts/{aid}").json()
    assert d["events"][0]["from"] == "open" and d["events"][0]["actor"] == "analyst"
    assert get(client, "/reports/1").json()["content_hash"] == before


def test_unknown_ids(client):
    assert get(client, "/alerts/00000000-0000-0000-0000-000000000000").status_code == 404
    assert get(client, "/reports/999").status_code == 404
    assert get(client, "/alerts/not-a-uuid").status_code == 422


def test_sql_injection_attempt_is_just_a_string(client, sessions):
    ingest(client, flow(anomalous=True))
    assert get(client, "/alerts", src_ip="' OR 1=1; DROP TABLE alerts;--").json()["total"] == 0
    with sessions() as s:
        assert len(s.scalars(select(Alert)).all()) == 1


def test_stats(client):
    ingest(client, flow(), flow(anomalous=True))
    r = get(client, "/stats").json()
    assert (r["flows_total"], r["alerts_total"], r["reports_total"], r["reports_unanchored"]) == (2, 1, 2, 2)


def test_health_is_public(client):
    assert client.get("/api/v1/health").json() == {"status": "ok"}
