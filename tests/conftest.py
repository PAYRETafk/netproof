import hashlib
import os
from pathlib import Path

import numpy as np
import pytest
from dotenv import dotenv_values
from fastapi.testclient import TestClient
from sqlalchemy import text

from netproof.api import create_app
from netproof.chain import ChainBatch, Receipt
from netproof.db import ApiKey, Base, Role, make_sessionmaker
from netproof.features import FEATURES, transform
from netproof.integrity.merkle import leaf_hash
from netproof.integrity.merkle import verify as merkle_verify
from netproof.ml.bundle import Bundle, Detector
from netproof.ml.models import TukeyBoxplot
from netproof.settings import Settings

ROOT = Path(__file__).resolve().parents[1]
KEYS = {"ingest": Role.ingest, "analyst": Role.analyst, "admin": Role.admin}


@pytest.fixture(scope="session")
def db_url():
    url = os.environ.get("NETPROOF_TEST_DATABASE_URL") or dotenv_values(ROOT / ".env").get("NETPROOF_TEST_DATABASE_URL")
    if not url:
        pytest.skip("NETPROOF_TEST_DATABASE_URL is not set")
    assert url.endswith("_test"), "tests erase this database"
    return url


@pytest.fixture(scope="session")
def schema(db_url):
    """Built by the real migrations, so they are tested too."""
    from alembic import command
    from alembic.config import Config

    sessions = make_sessionmaker(db_url)
    with sessions() as s:
        s.execute(text("drop schema public cascade"))
        s.execute(text("create schema public"))
        s.commit()
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.attributes["url"] = db_url
    command.upgrade(cfg, "head")
    return sessions


@pytest.fixture
def sessions(schema):
    with schema() as s:
        names = ", ".join(t.name for t in Base.metadata.sorted_tables)
        s.execute(text(f"truncate {names} restart identity cascade"))
        for name, role in KEYS.items():
            s.add(ApiKey(name=name, role=role, key_sha256=hashlib.sha256(name.encode()).hexdigest()))
        s.commit()
    return schema


@pytest.fixture(scope="session")
def bundle():
    rng = np.random.default_rng(0)
    normal = rng.uniform(50, 150, size=(2000, len(FEATURES)))
    x = transform(normal)
    m = TukeyBoxplot().fit(x)
    q1, med, q3 = np.percentile(x, [25, 50, 75], axis=0)
    return Bundle("test", [Detector("box", m, 1.0, 5.0)], med, np.maximum(q3 - q1, 1e-3), sha256="ab" * 32)


@pytest.fixture
def app(sessions, db_url, bundle):
    return create_app(Settings(database_url=db_url, max_flows_per_request=50, max_pcap_bytes=20_000), bundle)


@pytest.fixture
def client(app):
    return TestClient(app)


def flow(anomalous=False, **kw):
    v = 1e7 if anomalous else 100.0
    return {
        "src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "src_port": 4000, "dst_port": 80, "protocol": 6,
        "start": "2026-01-01T00:00:00Z", "features": dict.fromkeys(FEATURES, v), **kw,
    }  # fmt: skip


def ingest(client, *flows, key="ingest"):
    return client.post("/api/v1/ingest/flows", json={"source": "t", "flows": list(flows)}, headers={"X-API-Key": key})


class FakeChain:
    """In-memory contract with the same rules, plus fault injection."""

    def __init__(self):
        self.batches: list[ChainBatch] = []
        self.crash_after_send = False
        self.sent = 0

    def next_seq(self):
        return self.batches[-1].first_seq + self.batches[-1].count if self.batches else 1

    def find(self, first_seq):
        return next(((i, b) for i, b in enumerate(self.batches) if b.first_seq == first_seq), None)

    def anchor(self, root, first_seq, count):
        assert first_seq == self.next_seq()
        self.batches.append(ChainBatch(root, first_seq, count, 0, len(self.batches) + 1))
        self.sent += 1
        if self.crash_after_send:
            self.crash_after_send = False
            raise ConnectionError("lost connection after the transaction was mined")
        return Receipt(len(self.batches) - 1, "0x" + "11" * 32, len(self.batches), 82_000)

    def verify(self, batch_id, sequence, content_hash, proof):
        return merkle_verify(leaf_hash(sequence, content_hash), proof, self.batches[batch_id].root)


@pytest.fixture
def chain():
    return FakeChain()
