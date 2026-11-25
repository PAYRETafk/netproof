"""Real Hardhat node, real contract, real database, real HTTP, real CLI verifier."""

import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from sqlalchemy import text

from netproof import verify
from netproof.chain import ChainError, ReportAnchorClient
from netproof.integrity.audit import audit
from netproof.ml import bundle as bundles
from netproof.worker import anchor_once
from tests.conftest import ROOT, flow, ingest
from tests.test_api import get

CONTRACTS = ROOT / "contracts"


def node_exe():
    local = sorted((ROOT / ".tools" / "node").glob("*/node.exe"))
    return str(local[-1]) if local else shutil.which("node")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def hardhat():
    node = node_exe()
    cli = CONTRACTS / "node_modules/hardhat/dist/src/cli.js"
    if not node or not cli.exists():
        pytest.skip("Hardhat is not installed")
    port = free_port()
    env = {**os.environ, "PATH": str(Path(node).parent) + os.pathsep + os.environ["PATH"]}
    proc = subprocess.Popen(
        [node, str(cli), "node", "--port", str(port)],
        cwd=CONTRACTS,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        from web3 import Web3

        w3 = Web3(Web3.HTTPProvider(f"http://127.0.0.1:{port}"))
        for _ in range(120):
            if w3.is_connected():
                break
            time.sleep(0.5)
        else:
            pytest.fail("Hardhat node did not start")
        yield w3, f"http://127.0.0.1:{port}"
    finally:
        proc.terminate()
        proc.wait(10)


@pytest.fixture
def real_chain(hardhat):
    w3, url = hardhat
    art = json.loads((CONTRACTS / "artifacts/contracts/ReportAnchor.sol/ReportAnchor.json").read_text())
    owner, anchorer = w3.eth.accounts[:2]
    tx = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]).constructor(anchorer).transact({"from": owner})
    address = w3.eth.wait_for_transaction_receipt(tx)["contractAddress"]
    return ReportAnchorClient(url, address, sender=anchorer, chain_id=31337), url, address


@pytest.fixture
def server(app):
    port = free_port()
    srv = uvicorn.Server(uvicorn.Config(app, port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    srv.should_exit = True
    t.join(10)


def items(client):
    return get(client, "/reports", limit=1000).json()["items"]


def test_full_path_and_contract_agrees_with_python(client, sessions, real_chain):
    chain, _, _ = real_chain
    ingest(client, *[flow(anomalous=True)] * 6)
    ingest(client, flow())
    b = anchor_once(sessions, chain)
    assert b.tx_hash and b.gas_used and chain.next_seq() == 9
    batches = [chain.batch(i) for i in range(chain.batch_count())]
    got = items(client)
    assert audit(got, batches).counts == {"ok": 8}
    for i in got:
        assert chain.verify(
            i["batch"]["chain_batch_id"],
            i["sequence"],
            bytes.fromhex(i["content_hash"][2:]),
            [bytes.fromhex(p[2:]) for p in i["proof"]],
        )


def test_chain_search_finds_every_batch(client, sessions, real_chain):
    chain, _, _ = real_chain
    for _ in range(5):
        ingest(client, flow(anomalous=True))
        anchor_once(sessions, chain)
    for k in range(5):
        assert chain.find(1 + 2 * k)[0] == k
    assert chain.find(2) is None


def test_cli_exit_codes(client, sessions, real_chain, server, monkeypatch, capsys):
    chain, url, address = real_chain
    monkeypatch.setenv("NETPROOF_API_KEY", "analyst")
    args = ["--rpc", url, "--contract", address, "--api", server]
    ingest(client, *[flow(anomalous=True)] * 3)
    anchor_once(sessions, chain)
    assert verify.main(args) == 0
    assert "INTACT" in capsys.readouterr().out
    with sessions() as s:
        s.execute(text("update alerts set severity = 'low', src_ip = '1.1.1.1' where report_sequence = 1"))
        s.execute(text("""update reports set content = jsonb_set(content, '{severity}', '"x"') where sequence = 3"""))
        s.commit()
    assert verify.main([*args, "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["failures"] == {"1": "row_mismatch", "3": "modified"}
    monkeypatch.setenv("NETPROOF_API_KEY", "wrong")
    assert verify.main(args) == 2


def test_wrong_chain_and_missing_contract_are_refused(real_chain):
    _, url, address = real_chain
    with pytest.raises(ChainError, match="expected chain"):
        ReportAnchorClient(url, address, chain_id=1)
    with pytest.raises(ChainError, match="no contract"):
        ReportAnchorClient(url, "0x" + "12" * 20)
    with pytest.raises(ChainError, match="cannot reach"):
        ReportAnchorClient("http://127.0.0.1:1", address)


def test_unauthorised_sender_cannot_anchor(hardhat, real_chain):
    w3, _ = hardhat
    chain, _, _ = real_chain
    chain.sender = w3.eth.accounts[5]
    with pytest.raises(Exception, match="NotAnchorer|revert|0x"):
        chain.anchor(b"\x01" * 32, 1, 1)


def test_modified_model_artifact_is_refused(tmp_path, bundle):
    bundles.save(bundle, tmp_path, {})
    assert bundles.load(tmp_path).name == "test"
    f = tmp_path / "bundle.joblib"
    f.write_bytes(f.read_bytes() + b"\0")
    with pytest.raises(ValueError, match="does not match"):
        bundles.load(tmp_path)


def test_model_with_other_schema_is_refused(tmp_path, bundle):
    bundles.save(bundle, tmp_path, {})
    m = json.loads((tmp_path / "manifest.json").read_text())
    (tmp_path / "manifest.json").write_text(json.dumps({**m, "schema_hash": "0"}))
    with pytest.raises(ValueError, match="schema"):
        bundles.load(tmp_path)
