"""Anchors unanchored reports. Run: python -m netproof.worker

Crash safety: the batch row is committed as `pending` before the transaction is
sent. After a crash the chain is asked whether that range was recorded, so a
batch is neither sent twice nor lost. (The contract would reject a duplicate too.)
"""

from __future__ import annotations

import logging
import time

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session, sessionmaker

from netproof.chain import ChainError, ReportAnchorClient
from netproof.db import Batch, BatchStatus, Report, make_sessionmaker, now
from netproof.integrity.merkle import MerkleTree, leaf_hash
from netproof.settings import get_settings

log = logging.getLogger("netproof.worker")
LOCK_ID = 7_202_611


class AnchorConflict(RuntimeError):
    pass


def tree_for(reports: list[Report]) -> MerkleTree:
    return MerkleTree([leaf_hash(r.sequence, r.content_hash) for r in reports])


def _confirm(s: Session, b: Batch, batch_id: int, block: int, tx: str | None = None, gas: int | None = None):
    b.chain_batch_id, b.block_number, b.status = batch_id, block, BatchStatus.confirmed
    b.confirmed_at = now()
    if tx:
        b.tx_hash, b.gas_used = tx, gas
    s.commit()


def _settle(s: Session, chain, b: Batch) -> None:
    """Send a pending batch, or adopt it if the chain already has it."""
    nxt = chain.next_seq()
    if nxt > b.first_seq:
        found = chain.find(b.first_seq)
        if not found or found[1].root != b.root or found[1].count != b.count:
            b.status = BatchStatus.conflict
            s.commit()
            raise AnchorConflict(f"chain holds different data for sequence {b.first_seq}")
        _confirm(s, b, found[0], found[1].block_number)
        return
    if nxt < b.first_seq:
        raise AnchorConflict(f"chain expects sequence {nxt}, database is at {b.first_seq}: wrong or reset chain?")
    r = chain.anchor(b.root, b.first_seq, b.count)
    _confirm(s, b, r.batch_id, r.block_number, r.tx_hash, r.gas_used)


def anchor_once(sessions: sessionmaker, chain, max_batch: int = 1024) -> Batch | None:
    """Anchor at most one batch. Returns it, or None if there was nothing to do."""
    with sessions() as lock:
        # Session-level lock on its own connection: held across the commits below.
        if not lock.execute(text("select pg_try_advisory_lock(:i)"), {"i": LOCK_ID}).scalar():
            return None
        try:
            with sessions() as s:
                b = s.scalars(
                    select(Batch).where(Batch.status != BatchStatus.confirmed).order_by(Batch.first_seq)
                ).first()
                if b is not None:
                    if b.status is BatchStatus.conflict:
                        raise AnchorConflict(f"batch {b.id} is in conflict; manual investigation needed")
                    _settle(s, chain, b)
                    return b
                reports = list(
                    s.scalars(
                        select(Report).where(Report.batch_id.is_(None)).order_by(Report.sequence).limit(max_batch)
                    )
                )
                if not reports:
                    return None
                first = reports[0].sequence
                if [r.sequence for r in reports] != list(range(first, first + len(reports))):
                    raise AnchorConflict("gap in report sequence before anchoring: a report was removed")
                b = Batch(first_seq=first, count=len(reports), root=tree_for(reports).root)
                s.add(b)
                s.flush()
                s.execute(
                    update(Report)
                    .where(Report.sequence >= first, Report.sequence < first + len(reports))
                    .values(batch_id=b.id)
                )
                s.commit()
                _settle(s, chain, b)
                return b
        finally:
            lock.execute(text("select pg_advisory_unlock(:i)"), {"i": LOCK_ID})
            lock.commit()


def make_chain() -> ReportAnchorClient:
    st = get_settings()
    return ReportAnchorClient(st.rpc_url, st.contract_address, st.anchorer_key, st.anchorer_address, st.chain_id)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    st = get_settings()
    sessions = make_sessionmaker(st.database_url)
    while True:
        try:
            chain = make_chain()
            while b := anchor_once(sessions, chain, st.anchor_max_batch):
                log.info("anchored seq %d..%d as batch %s", b.first_seq, b.first_seq + b.count - 1, b.chain_batch_id)
        except (ChainError, AnchorConflict) as e:
            log.error("%s", e)
        except Exception:
            log.exception("anchoring failed, will retry")
        time.sleep(st.anchor_interval_s)


if __name__ == "__main__":
    main()
