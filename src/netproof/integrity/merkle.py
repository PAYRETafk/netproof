"""Merkle tree matching contracts/ReportAnchor.sol.

- leaf = keccak(keccak(abi.encode(uint64 sequence, bytes32 content_hash)))
- node = keccak(min(a, b) || max(a, b))
- an odd node is promoted unchanged. Duplicating it (as Bitcoin does) lets two
  different leaf lists share one root (CVE-2012-2459).
"""

from __future__ import annotations

from eth_hash.auto import keccak


def leaf_hash(sequence: int, content_hash: bytes) -> bytes:
    if len(content_hash) != 32:
        raise ValueError("content_hash must be 32 bytes")
    if not 0 <= sequence < 2**64:
        raise ValueError("sequence must fit in uint64")
    encoded = sequence.to_bytes(32, "big") + content_hash
    return keccak(keccak(encoded))


def _node(a: bytes, b: bytes) -> bytes:
    return keccak(a + b if a < b else b + a)


class MerkleTree:
    def __init__(self, leaves: list[bytes]):
        if not leaves:
            raise ValueError("a Merkle tree needs at least one leaf")
        self._levels = [list(leaves)]
        while len(self._levels[-1]) > 1:
            level = self._levels[-1]
            nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
            if len(level) % 2:
                nxt.append(level[-1])
            self._levels.append(nxt)

    @property
    def root(self) -> bytes:
        return self._levels[-1][0]

    def proof(self, index: int) -> list[bytes]:
        if not 0 <= index < len(self._levels[0]):
            raise IndexError(index)
        out = []
        for level in self._levels[:-1]:
            sibling = index ^ 1
            if sibling < len(level):
                out.append(level[sibling])
            index //= 2
        return out


def verify(leaf: bytes, proof: list[bytes], root: bytes) -> bool:
    h = leaf
    for p in proof:
        h = _node(h, p)
    return h == root
