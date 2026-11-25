"""Regenerate the vectors shared by the Python, Solidity and TypeScript tests."""

import json
from pathlib import Path

from netproof.features import FEATURES
from netproof.integrity.canonical import content_hash
from netproof.integrity.merkle import MerkleTree, leaf_hash
from netproof.service import features_hash

HERE = Path(__file__).parent

cases = []
first = 1
for n in (1, 2, 3, 5, 8, 33):
    hashes = [content_hash({"case": n, "i": i}) for i in range(n)]
    tree = MerkleTree([leaf_hash(first + i, c) for i, c in enumerate(hashes)])
    cases.append(
        {
            "firstSeq": first,
            "contentHashes": ["0x" + c.hex() for c in hashes],
            "root": "0x" + tree.root.hex(),
            "proofs": [["0x" + p.hex() for p in tree.proof(i)] for i in range(n)],
        }
    )
    first += n
(HERE / "merkle.json").write_text(json.dumps(cases, indent=1) + "\n")

contents = [
    {},
    {"b": 1, "a": [True, None, -5], "A": {"z": "", "ä": 2}},
    {"متن": 'گزارش "آزمایشی"\n\t \\', "emoji": "😀", "n": 2**53 - 1},
    {"10": 1, "9": 2, "_": 3, "": 4, "😀": 5},
]
values = {f: (i * 1.1) ** 5 + 1 / 3 for i, f in enumerate(FEATURES)}
(HERE / "content.json").write_text(
    json.dumps(
        {
            "contents": [{"content": c, "hash": "0x" + content_hash(c).hex()} for c in contents],
            "features": {"values": values, "hash": features_hash(values)},
        },
        indent=1,
    )
    + "\n"
)

# The browser needs the same ordered schema.
out = HERE.parents[1] / "dashboard" / "src" / "features.json"
out.write_text(json.dumps(FEATURES, indent=1) + "\n")
