"""The deployable model: one or more detectors, each with its own threshold.

A flow is an alert if any detector exceeds its threshold. Artifacts are pickles,
which can execute code, so a bundle is only loaded if its SHA-256 equals the one
in the manifest next to it.
"""

from __future__ import annotations

import hashlib
import io
import json
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np

from netproof.features import FEATURES, schema_hash, transform

FANOUT = "FanOut"  # scored by netproof.fanout from the flow's neighbours, not its features


@dataclass
class Detector:
    name: str
    model: object  # None for FANOUT
    threshold: float  # alert above this
    high: float  # high severity above this (stricter false-positive target)


@dataclass
class Bundle:
    name: str
    detectors: list[Detector]
    center: np.ndarray  # benign median per transformed feature
    spread: np.ndarray  # benign IQR per transformed feature
    sha256: str = ""

    def score(self, raw: np.ndarray) -> np.ndarray:
        """(n_flows, n_detectors) raw scores."""
        x = transform(raw)
        return np.column_stack([d.model.score(x) for d in self.detectors if d.name != FANOUT])

    @property
    def all_detectors(self) -> list[Detector]:
        """Per-flow detectors in score() order, then the stateful one if present."""
        return sorted(self.detectors, key=lambda d: d.name == FANOUT)

    @property
    def thresholds(self) -> np.ndarray:
        return np.array([d.threshold for d in self.all_detectors])

    def deviations(self, raw: np.ndarray, k: int = 5) -> list[list[tuple[str, float]]]:
        """Features furthest from normal traffic, in IQRs.

        A description of the flow, not a causal explanation of the model.
        """
        z = (transform(raw) - self.center) / self.spread
        out = []
        for row in z:
            top = np.argsort(-np.abs(row))[:k]
            out.append([(FEATURES[i], float(row[i])) for i in top if abs(row[i]) > 1])
        return out


def save(bundle: Bundle, directory: Path, info: dict) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    joblib.dump(bundle, buf, compress=3)
    data = buf.getvalue()
    manifest = {
        "name": bundle.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "schema_hash": schema_hash(),
        "detectors": [{"name": d.name, "threshold": d.threshold, "high": d.high} for d in bundle.detectors],
        **info,
    }
    (directory / "bundle.joblib").write_bytes(data)
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


def load(directory: Path) -> Bundle:
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    data = (directory / "bundle.joblib").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != manifest["sha256"]:
        raise ValueError(f"model artifact {digest} does not match manifest {manifest['sha256']}")
    if manifest["schema_hash"] != schema_hash():
        raise ValueError("model was trained with a different feature schema")
    bundle = joblib.load(io.BytesIO(data))
    bundle.sha256 = digest
    return bundle
