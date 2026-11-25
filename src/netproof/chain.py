"""Thin client for ReportAnchor."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from web3 import Web3

ABI = json.loads((Path(__file__).parent / "abi" / "ReportAnchor.json").read_text())


@dataclass(frozen=True)
class ChainBatch:
    root: bytes
    first_seq: int
    count: int
    anchored_at: int
    block_number: int


@dataclass(frozen=True)
class Receipt:
    batch_id: int
    tx_hash: str
    block_number: int
    gas_used: int


class ChainError(RuntimeError):
    pass


class ReportAnchorClient:
    def __init__(self, rpc_url: str, address: str, key: str = "", sender: str = "", chain_id: int | None = None):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 15}))
        if not self.w3.is_connected():
            raise ChainError(f"cannot reach {rpc_url}")
        if chain_id is not None and self.w3.eth.chain_id != chain_id:
            raise ChainError(f"expected chain {chain_id}, connected to {self.w3.eth.chain_id}")
        self.address = Web3.to_checksum_address(address)
        if not self.w3.eth.get_code(self.address):
            raise ChainError(f"no contract at {self.address}")
        self.c = self.w3.eth.contract(self.address, abi=ABI)
        self.account = self.w3.eth.account.from_key(key) if key else None
        self.sender = self.account.address if self.account else sender

    def next_seq(self) -> int:
        return self.c.functions.nextSeq().call()

    def batch_count(self) -> int:
        return self.c.functions.batchCount().call()

    def batch(self, batch_id: int) -> ChainBatch:
        return ChainBatch(*self.c.functions.getBatch(batch_id).call())

    def find(self, first_seq: int) -> tuple[int, ChainBatch] | None:
        """Binary search: firstSeq strictly increases with the batch id."""
        lo, hi = 0, self.batch_count() - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            b = self.batch(mid)
            if b.first_seq == first_seq:
                return mid, b
            lo, hi = (mid + 1, hi) if b.first_seq < first_seq else (lo, mid - 1)
        return None

    def verify(self, batch_id: int, sequence: int, content_hash: bytes, proof: list[bytes]) -> bool:
        return self.c.functions.verify(batch_id, sequence, content_hash, proof).call()

    def anchor(self, root: bytes, first_seq: int, count: int) -> Receipt:
        fn = self.c.functions.anchor(root, first_seq, count)
        if self.account:
            tx = fn.build_transaction(
                {"from": self.sender, "nonce": self.w3.eth.get_transaction_count(self.sender, "pending")}
            )
            h = self.w3.eth.send_raw_transaction(self.account.sign_transaction(tx).raw_transaction)
        else:
            h = fn.transact({"from": Web3.to_checksum_address(self.sender)})
        r = self.w3.eth.wait_for_transaction_receipt(h, timeout=180)
        if r["status"] != 1:
            raise ChainError(f"transaction {h.hex()} reverted")
        ev = self.c.events.BatchAnchored().process_receipt(r)[0]["args"]
        return Receipt(ev["batchId"], Web3.to_hex(h), r["blockNumber"], r["gasUsed"])
