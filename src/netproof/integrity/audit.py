"""Independent audit: trusts the chain and this code, nothing the server computed."""

from __future__ import annotations

import enum
import hashlib
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

import numpy as np

from netproof.features import FEATURES
from netproof.integrity.canonical import NotCanonical, content_hash
from netproof.integrity.merkle import MerkleTree, leaf_hash, verify


class Status(enum.StrEnum):
    ok = "ok"
    modified = "modified"  # this report's content is not what was anchored
    batch_mismatch = "batch_mismatch"  # its batch was altered, but it cannot be singled out
    missing = "missing"  # anchored, but the server no longer has it
    row_mismatch = "row_mismatch"  # report intact, but the alert row shown to users differs
    unanchored = "unanchored"  # not on chain yet: no guarantee


FAILURES = {Status.modified, Status.batch_mismatch, Status.missing, Status.row_mismatch}


@dataclass
class Result:
    statuses: dict[int, Status] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        return {str(k): v for k, v in Counter(self.statuses.values()).items()}

    @property
    def intact(self) -> bool:
        return not self.notes and not any(s in FAILURES for s in self.statuses.values())


def row_matches(content: dict, alert: dict | None) -> bool:
    """Compare the alert row (what the UI lists) with the anchored evidence."""
    if content.get("kind") != "alert":
        return alert is None
    if alert is None:
        return False
    flow = content["flow"]
    try:
        vec = np.array([alert["features"][f] for f in FEATURES], dtype="<f8")
    except (KeyError, TypeError, ValueError):
        return False
    return (
        all(alert[k] == flow[k] for k in ("src_ip", "dst_ip", "dst_port", "protocol"))
        and alert["severity"] == content["severity"]
        and any(alert["score_ppm"] == d["score_ppm"] for d in content["detectors"] if d["fired"])
        and hashlib.sha256(vec.tobytes()).hexdigest() == flow["features_sha256"]
    )


def _own_hash(item: dict) -> bytes | None:
    c = item["content"]
    try:
        # The number in the content must be the one the server files it under.
        return content_hash(c) if c.get("sequence") == item["sequence"] else None
    except (NotCanonical, AttributeError):
        return None


def audit(items: Iterable[dict], chain_batches: list, model_sha256: str | None = None) -> Result:
    """items: /reports evidence. chain_batches: ordered objects with root, first_seq, count."""
    res = Result()
    by_seq = {i["sequence"]: i for i in items}
    hashes = {s: _own_hash(i) for s, i in by_seq.items()}
    expected = 1

    for bid, b in enumerate(chain_batches):
        if b.first_seq != expected:
            res.notes.append(f"batch {bid} starts at {b.first_seq}, expected {expected}")
        expected = b.first_seq + b.count
        seqs = range(b.first_seq, b.first_seq + b.count)
        present = [s for s in seqs if s in by_seq]
        complete = len(present) == b.count and all(hashes[s] for s in present)
        if complete and MerkleTree([leaf_hash(s, hashes[s]) for s in seqs]).root == b.root:
            for s in seqs:
                ok = row_matches(by_seq[s]["content"], by_seq[s].get("alert"))
                res.statuses[s] = Status.ok if ok else Status.row_mismatch
            continue
        # Something in this batch is wrong. A server-supplied proof can clear a
        # report (a forged proof cannot reach the anchored root) but not accuse one.
        cleared = {s for s in present if hashes[s] and _proof_ok(by_seq[s], hashes[s], b.root)}
        for s in seqs:
            if s not in by_seq:
                res.statuses[s] = Status.missing
            elif s in cleared:
                ok = row_matches(by_seq[s]["content"], by_seq[s].get("alert"))
                res.statuses[s] = Status.ok if ok else Status.row_mismatch
            elif hashes[s] is None or "0x" + hashes[s].hex() != by_seq[s].get("content_hash"):
                res.statuses[s] = Status.modified
            else:
                res.statuses[s] = Status.batch_mismatch

    tail = sorted(s for s in by_seq if s >= expected)
    for s in tail:
        res.statuses[s] = Status.unanchored
    if tail and tail != list(range(expected, expected + len(tail))):
        res.notes.append("gap in the unanchored reports")
    if any(s < 1 for s in by_seq):
        res.notes.append("report with a non-positive sequence")
    if model_sha256:
        other = {i["content"].get("model", {}).get("sha256") for i in by_seq.values()} - {model_sha256}
        if other:
            res.notes.append(f"reports produced by {len(other)} other model(s)")
    return res


def _proof_ok(item: dict, h: bytes, root: bytes) -> bool:
    if not item.get("proof") and item.get("proof") != []:
        return False
    try:
        proof = [bytes.fromhex(p.removeprefix("0x")) for p in item["proof"]]
    except ValueError:
        return False
    return verify(leaf_hash(item["sequence"], h), proof, root)
