"""Worker behaviour and tamper detection, against an in-memory chain."""

import pytest
from sqlalchemy import select, text

from netproof.db import Batch, BatchStatus, Report
from netproof.integrity.audit import Status, audit
from netproof.integrity.canonical import content_hash
from netproof.worker import AnchorConflict, anchor_once
from tests.conftest import flow, ingest
from tests.test_api import get


def evidence(client):
    return get(client, "/reports", limit=1000).json()["items"]


@pytest.fixture
def anchored(client, sessions, chain):
    """Two batches: sequences 1-4 and 5-8, then 9 (unanchored)."""
    for _ in range(2):
        ingest(client, *[flow(anomalous=True)] * 3)
        anchor_once(sessions, chain)
    ingest(client, flow())
    return client


def run_sql(sessions, sql, **kw):
    with sessions() as s:
        s.execute(text(sql), kw)
        s.commit()


# --- worker -----------------------------------------------------------------


def test_anchors_all_reports_and_proofs_verify(anchored, chain):
    items = evidence(anchored)
    assert [(b.first_seq, b.count) for b in chain.batches] == [(1, 4), (5, 4)]
    for i in items[:8]:
        proof = [bytes.fromhex(p[2:]) for p in i["proof"]]
        assert chain.verify(i["batch"]["chain_batch_id"], i["sequence"], content_hash(i["content"]), proof)
    assert items[8]["batch"] is None


def test_nothing_to_do(sessions, chain):
    assert anchor_once(sessions, chain) is None


def test_max_batch_is_respected(client, sessions, chain):
    ingest(client, *[flow(anomalous=True)] * 9)
    while anchor_once(sessions, chain, max_batch=4):
        pass
    assert [b.count for b in chain.batches] == [4, 4, 2]


def test_crash_after_send_is_not_sent_twice(client, sessions, chain):
    ingest(client, flow(anomalous=True))
    chain.crash_after_send = True
    with pytest.raises(ConnectionError):
        anchor_once(sessions, chain)
    with sessions() as s:
        assert s.scalars(select(Batch)).one().status is BatchStatus.pending
    assert anchor_once(sessions, chain).status is BatchStatus.confirmed
    assert chain.sent == 1


def test_reset_chain_is_reported(anchored, sessions, chain):
    chain.batches.clear()
    with pytest.raises(AnchorConflict, match="wrong or reset chain"):
        anchor_once(sessions, chain)


def test_foreign_data_on_chain_is_a_conflict(client, sessions, chain):
    chain.anchor(b"\x01" * 32, 1, 2)
    ingest(client, flow(anomalous=True))
    for _ in range(2):  # stays in conflict until someone investigates
        with pytest.raises(AnchorConflict):
            anchor_once(sessions, chain)


def test_deleting_before_anchoring_leaves_a_detectable_gap(client, sessions, chain):
    ingest(client, flow())
    ingest(client, flow())
    ingest(client, flow())
    run_sql(sessions, "delete from ingest_jobs where summary_sequence = 2")
    run_sql(sessions, "delete from reports where sequence = 2")
    with pytest.raises(AnchorConflict, match="gap"):
        anchor_once(sessions, chain)


# --- audit ------------------------------------------------------------------


def test_untouched_system_is_intact(anchored, chain):
    r = audit(evidence(anchored), chain.batches)
    assert r.intact and r.counts == {"ok": 8, "unanchored": 1}


def test_changed_content_is_localised(anchored, sessions, chain):
    run_sql(sessions, """update reports set content = jsonb_set(content, '{severity}', '"low"') where sequence = 2""")
    r = audit(evidence(anchored), chain.batches)
    assert {s for s, v in r.statuses.items() if v is Status.modified} == {2}
    assert r.statuses[1] is Status.ok and r.statuses[5] is Status.ok


def test_changed_content_with_recomputed_hash_is_detected(anchored, sessions, chain):
    """A careful attacker also fixes the stored hash: the batch is flagged."""
    with sessions() as s:
        rep = s.get(Report, 2)
        rep.content = {**rep.content, "flow": {**rep.content["flow"], "src_ip": "8.8.8.8"}}
        rep.content_hash = content_hash(rep.content)
        s.commit()
    r = audit(evidence(anchored), chain.batches)
    assert not r.intact and r.statuses[2] is Status.batch_mismatch
    assert all(r.statuses[s] is Status.ok for s in range(5, 9))


def test_deleted_report_is_detected(anchored, sessions, chain):
    run_sql(sessions, "delete from alerts where report_sequence = 2")
    run_sql(sessions, "delete from reports where sequence = 2")
    assert audit(evidence(anchored), chain.batches).statuses[2] is Status.missing


def test_renumbering_to_hide_a_deletion_is_detected(anchored, sessions, chain):
    run_sql(sessions, "delete from alerts where report_sequence in (2, 3)")
    run_sql(sessions, "delete from reports where sequence = 2")
    run_sql(sessions, "update reports set sequence = 2 where sequence = 3")
    r = audit(evidence(anchored), chain.batches)
    assert r.statuses[2] is Status.modified and r.statuses[3] is Status.missing


def test_swapped_reports_are_detected(anchored, sessions, chain):
    with sessions() as s:
        a, b = s.get(Report, 1), s.get(Report, 2)
        a.content, b.content = b.content, a.content
        a.content_hash, b.content_hash = b.content_hash, a.content_hash
        s.commit()
    assert not audit(evidence(anchored), chain.batches).intact


def test_tampered_alert_row_is_detected_though_report_is_intact(anchored, sessions, chain):
    run_sql(sessions, "update alerts set src_ip = '127.0.0.1' where report_sequence = 6")
    assert audit(evidence(anchored), chain.batches).statuses[6] is Status.row_mismatch


def test_tampered_features_are_detected(anchored, sessions, chain):
    run_sql(sessions, "update alerts set features = jsonb_set(features, '{fwd_pkts}', '1') where report_sequence = 6")
    assert audit(evidence(anchored), chain.batches).statuses[6] is Status.row_mismatch


def test_deleted_alert_row_is_detected(anchored, sessions, chain):
    run_sql(sessions, "delete from alerts where report_sequence = 6")
    assert audit(evidence(anchored), chain.batches).statuses[6] is Status.row_mismatch


def test_forged_extra_report_gets_no_proof(anchored, sessions, chain):
    run_sql(
        sessions,
        "insert into reports select 50, kind, content, content_hash, created_at, batch_id from reports where sequence = 1",
    )
    r = audit(evidence(anchored), chain.batches)
    assert not r.intact and r.statuses[50] is Status.unanchored


def test_different_model_is_flagged(anchored, chain):
    assert audit(evidence(anchored), chain.batches, "cd" * 32).notes


def test_lying_server_cannot_clear_a_changed_report(anchored, chain):
    items = evidence(anchored)
    items[1]["content"]["severity"] = "low"
    items[1]["content_hash"] = "0x" + content_hash(items[1]["content"]).hex()
    items[1]["proof"] = items[0]["proof"]
    assert not audit(items, chain.batches).intact


def test_known_limit_change_before_anchoring_is_not_detected(client, sessions, chain):
    """Documented limitation: integrity starts at anchoring, not at creation."""
    ingest(client, flow())
    with sessions() as s:
        rep = s.get(Report, 1)
        rep.content = {**rep.content, "flows_total": 999}
        rep.content_hash = content_hash(rep.content)
        s.commit()
    anchor_once(sessions, chain)
    assert audit(evidence(client), chain.batches).intact


def test_known_limit_deleting_the_newest_unanchored_report_is_not_detected(anchored, sessions, chain):
    run_sql(sessions, "delete from ingest_jobs where summary_sequence = 9")
    run_sql(sessions, "delete from reports where sequence = 9")
    assert audit(evidence(anchored), chain.batches).intact
