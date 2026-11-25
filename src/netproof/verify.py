"""Command-line verifier.

    python -m netproof.verify --rpc URL --contract 0x... --api URL

The contract address must come from somewhere other than the server under audit.
The API key is read from NETPROOF_API_KEY so it does not end up in shell history.
Exit code: 0 intact, 1 tampering detected, 2 could not check.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import httpx

from netproof.chain import ReportAnchorClient
from netproof.integrity.audit import FAILURES, audit


def fetch_all(api: str, key: str) -> list[dict]:
    items, first = [], 1
    with httpx.Client(base_url=api, headers={"X-API-Key": key}, timeout=60) as c:
        while True:
            r = c.get("/api/v1/reports", params={"first": first, "limit": 1000})
            r.raise_for_status()
            page = r.json()["items"]
            items += page
            if len(page) < 1000:
                return items
            first = page[-1]["sequence"] + 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--contract", required=True)
    ap.add_argument("--api", required=True)
    ap.add_argument("--model-sha256", help="flag reports produced by any other model")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        chain = ReportAnchorClient(a.rpc, a.contract)
        batches = [chain.batch(i) for i in range(chain.batch_count())]
        items = fetch_all(a.api, os.environ.get("NETPROOF_API_KEY", ""))
    except Exception as e:
        print(f"could not check: {e}", file=sys.stderr)
        return 2
    res = audit(items, batches, a.model_sha256)
    bad = {s: st for s, st in res.statuses.items() if st in FAILURES}
    if a.json:
        print(json.dumps({"intact": res.intact, "counts": res.counts, "notes": res.notes,
                          "failures": {str(s): str(st) for s, st in bad.items()}}))  # fmt: skip
    else:
        print(f"{len(batches)} batches on chain, {len(items)} reports on server: {res.counts}")
        for s, st in list(bad.items())[:20]:
            print(f"  report {s}: {st}")
        for n in res.notes:
            print(f"  note: {n}")
        print("INTACT" if res.intact else "TAMPERING DETECTED")
    return 0 if res.intact else 1


if __name__ == "__main__":
    sys.exit(main())
