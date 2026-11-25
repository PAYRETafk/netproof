"""RQ6 on the running demo system: tamper with the live database as an attacker with
full superuser access would, run the real CLI verifier, then restore.

    . .\\.tools\\demo-keys.ps1 ; python experiments/tamper_experiment.py

Only ever use this against the local demo database.
"""

import json
import os
import subprocess
import sys
import time

from sqlalchemy import create_engine, text

from netproof.db import Report, make_sessionmaker
from netproof.integrity.canonical import content_hash
from netproof.settings import ROOT, get_settings

st = get_settings()
assert "127.0.0.1" in st.database_url, "refusing to touch a remote database"
engine = create_engine(st.database_url, isolation_level="AUTOCOMMIT")
sessions = make_sessionmaker(st.database_url)
TABLES = ["reports", "alerts", "ingest_jobs"]


def sql(*statements):
    with engine.connect() as c:
        c.execute(text("set session_replication_role = replica"))  # attacker bypasses foreign keys
        for s in statements:
            c.execute(text(s))


def backup():
    sql("drop schema if exists bak cascade", "create schema bak", *[f"create table bak.{t} as table {t}" for t in TABLES])


def restore():
    sql(*[s for t in TABLES for s in (f"delete from {t}", f"insert into {t} select * from bak.{t}")])


def verify():
    t0 = time.perf_counter()
    r = subprocess.run(
        [sys.executable, "-m", "netproof.verify", "--rpc", st.rpc_url, "--contract", os.environ["DEMO_CONTRACT"],
         "--api", "http://127.0.0.1:8000", "--json"],
        capture_output=True, text=True,
    )  # fmt: skip
    if r.returncode == 2:
        raise SystemExit(r.stderr)
    return {**json.loads(r.stdout), "seconds": round(time.perf_counter() - t0, 2)}


def rewrite(seq, rehash, **changes):
    with sessions() as s:
        r = s.get(Report, seq)
        r.content = {**r.content, **changes}
        if rehash:
            r.content_hash = content_hash(r.content)
        s.commit()


def swap():
    with sessions() as s:
        a, b = s.get(Report, A), s.get(Report, B)
        a.content, b.content = b.content, a.content
        a.content_hash, b.content_hash = b.content_hash, a.content_hash
        s.commit()


with engine.connect() as c:
    A, B = [
        r[0] for r in c.execute(text("select sequence from reports where kind='alert' and batch_id is not null order by 1 limit 2"))
    ]
    # Must differ from the current value, or the "tampering" changes nothing.
    OTHER = "high" if c.execute(text(f"select content->>'severity' from reports where sequence={A}")).scalar() == "low" else "low"
    summary = c.execute(text("select min(sequence) from reports where kind='summary'")).scalar()

SCENARIOS = [
    ("no tampering", False, lambda: None),
    ("triage status changed (legitimate)", False, lambda: sql("update alerts set status = 'closed'")),
    ("severity in report changed", True, lambda: rewrite(A, False, severity=OTHER)),
    ("same, stored hash recomputed", True, lambda: rewrite(A, True, severity=OTHER)),
    ("alert count in summary changed, hash recomputed", True, lambda: rewrite(summary, True, alerts_total=0)),
    ("one report and its alert deleted", True,
     lambda: sql(f"delete from alerts where report_sequence = {A}", f"delete from reports where sequence = {A}")),
    ("report deleted and the next renumbered", True,
     lambda: sql(f"delete from reports where sequence = {A}", f"update reports set sequence = {A} where sequence = {B}")),
    ("two reports swapped", True, swap),
    ("alert row: source IP changed", True, lambda: sql(f"update alerts set src_ip = '127.0.0.1' where report_sequence = {A}")),
    ("alert row: feature changed", True,
     lambda: sql(f"update alerts set features = jsonb_set(features, '{{fwd_pkts}}', '1') where report_sequence = {A}")),
    ("alert row deleted, report kept", True, lambda: sql(f"delete from alerts where report_sequence = {A}")),
    ("forged report appended", True,
     lambda: sql("insert into reports select 9000000, kind, content, content_hash, created_at, batch_id "
                 f"from reports where sequence = {A}")),
    ("all reports deleted", True, lambda: sql("delete from alerts", "delete from reports")),
]  # fmt: skip

backup()
out = []
try:
    for name, should_detect, tamper in SCENARIOS:
        tamper()
        r = verify()
        detected = not r["intact"]
        kinds = {}
        for v in r["failures"].values():
            kinds[v] = kinds.get(v, 0) + 1
        out.append({"scenario": name, "expected": should_detect, "detected": detected, "failures": kinds,
                    "notes": r["notes"], "seconds": r["seconds"], "reports": sum(r["counts"].values())})  # fmt: skip
        print(f"{'OK ' if detected == should_detect else 'BAD'} {name}: detected={detected} {kinds} {r['notes']}")
        restore()
finally:
    restore()
    sql("drop schema bak cascade")

(ROOT / "experiments" / "results" / "tamper.json").write_text(json.dumps(out, indent=1))
sys.exit(any(x["detected"] != x["expected"] for x in out))
