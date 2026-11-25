import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from netproof.integrity.canonical import NotCanonical, canonical_bytes, content_hash, scaled
from netproof.integrity.merkle import MerkleTree, leaf_hash, verify

VECTORS = Path(__file__).parent / "vectors" / "merkle.json"


def h(i: int) -> bytes:
    return content_hash({"i": i})


def tree_of(n: int):
    leaves = [leaf_hash(i + 1, h(i)) for i in range(n)]
    return leaves, MerkleTree(leaves)


def test_key_order_does_not_change_hash():
    assert content_hash({"a": 1, "b": "x"}) == content_hash({"b": "x", "a": 1})


@pytest.mark.parametrize("bad", [{"a": 1.5}, {"a": 2**53}, {"a": b"x"}, {"a": [float("nan")]}])
def test_non_canonical_values_are_rejected(bad):
    with pytest.raises(NotCanonical):
        canonical_bytes(bad)


def test_scaled_rejects_nan_and_clamps_infinity():
    with pytest.raises(NotCanonical):
        scaled(float("nan"))
    assert scaled(float("inf")) == 2**53 - 1
    assert scaled(0.1234567) == 123457


@given(st.integers(1, 70))
def test_every_leaf_verifies(n):
    leaves, tree = tree_of(n)
    assert all(verify(leaf, tree.proof(i), tree.root) for i, leaf in enumerate(leaves))


@given(st.integers(2, 40), st.data())
def test_changed_content_does_not_verify(n, data):
    _, tree = tree_of(n)
    i = data.draw(st.integers(0, n - 1))
    assert not verify(leaf_hash(i + 1, h(10_000)), tree.proof(i), tree.root)


@given(st.integers(2, 40), st.data())
def test_changed_sequence_does_not_verify(n, data):
    _, tree = tree_of(n)
    i = data.draw(st.integers(0, n - 1))
    assert not verify(leaf_hash(i + 2, h(i)), tree.proof(i), tree.root)


def test_duplicating_last_leaf_changes_root():
    leaves, tree = tree_of(3)
    assert MerkleTree([*leaves, leaves[-1]]).root != tree.root


def test_empty_tree_is_rejected():
    with pytest.raises(ValueError):
        MerkleTree([])


def test_shared_vectors_match():
    """The same file is checked by the Solidity tests, pinning both languages together."""
    for case in json.loads(VECTORS.read_text()):
        hashes = [bytes.fromhex(x[2:]) for x in case["contentHashes"]]
        seqs = range(case["firstSeq"], case["firstSeq"] + len(hashes))
        tree = MerkleTree([leaf_hash(s, c) for s, c in zip(seqs, hashes)])
        assert "0x" + tree.root.hex() == case["root"]
        for i, proof in enumerate(case["proofs"]):
            assert ["0x" + p.hex() for p in tree.proof(i)] == proof
