"""Detection and report creation. One transaction per ingest job."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import numpy as np
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from netproof.db import Alert, Counter, IngestJob, Report, now
from netproof.fanout import FanOut
from netproof.features import FEATURES, schema_hash
from netproof.integrity.canonical import content_hash, scaled
from netproof.ml.bundle import FANOUT, Bundle


@dataclass
class FlowIn:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    start: datetime
    features: dict[str, float]


def vector(features: dict[str, float]) -> np.ndarray:
    return np.array([features[f] for f in FEATURES], dtype="<f8")


def features_hash(features: dict[str, float]) -> str:
    """SHA-256 over the feature vector as little-endian doubles in schema order."""
    return hashlib.sha256(vector(features).tobytes()).hexdigest()


def severity(scores, detectors) -> str:
    """For sorting only: how strict a false-positive target the flow still exceeds."""
    if any(sc > d.high for sc, d in zip(scores, detectors)):
        return "high"
    return "medium" if sum(sc > d.threshold for sc, d in zip(scores, detectors)) > 1 else "low"


def iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _reserve(s: Session, n: int) -> int:
    """Return the first of n consecutive sequence numbers; the row lock lasts until commit."""
    s.execute(insert(Counter).values(name="report", value=0).on_conflict_do_nothing())
    row = s.execute(select(Counter).where(Counter.name == "report").with_for_update()).scalar_one()
    first = row.value + 1
    row.value += n
    s.flush()
    return first


def process(
    s: Session, bundle: Bundle, flows: list[FlowIn], source: str, fanout: FanOut | None = None
) -> IngestJob:
    """Score flows, write one report per alert plus one summary report.

    The summary attests how much traffic was examined, so "no alerts" is also a
    verifiable statement.
    """
    t = now()
    detectors = bundle.all_detectors
    has_fanout = detectors[-1].name == FANOUT
    model = {"name": bundle.name, "sha256": bundle.sha256, "schema_sha256": schema_hash()}
    if flows:
        raw = np.stack([vector(f.features) for f in flows])
        scores = bundle.score(raw)
        if has_fanout:
            counts = (fanout or FanOut()).update(
                [f.start.timestamp() for f in flows],
                [f.src_ip for f in flows],
                [f.dst_ip for f in flows],
                [f.dst_port for f in flows],
            )
            scores = np.column_stack([scores, counts])
    else:
        raw = np.empty((0, len(FEATURES)))
        scores = np.empty((0, len(detectors)))
    fired = scores > bundle.thresholds
    hits = np.flatnonzero(fired.any(axis=1))
    input_sha = hashlib.sha256(raw.astype("<f8").tobytes()).hexdigest()
    devs = bundle.deviations(raw[hits]) if len(hits) else []

    job_id = uuid.uuid4()
    first = _reserve(s, len(hits) + 1)
    reports, alerts, alert_hashes = [], [], []
    for k, i in enumerate(hits):
        f, seq = flows[i], first + k
        best = int(np.argmax(np.where(fired[i], scores[i], -np.inf)))
        sev = severity(scores[i], detectors)
        content = {
            "v": 1,
            "kind": "alert",
            "sequence": seq,
            "job_id": str(job_id),
            "created_at": iso(t),
            "salt": secrets.token_hex(16),
            "flow": {
                "src_ip": f.src_ip, "src_port": f.src_port,
                "dst_ip": f.dst_ip, "dst_port": f.dst_port,
                "protocol": f.protocol, "start": iso(f.start),
                "features_sha256": features_hash(f.features),
            },
            "model": model,
            "detectors": [
                {"name": d.name, "score_ppm": scaled(sc), "threshold_ppm": scaled(d.threshold), "fired": bool(on)}
                for d, sc, on in zip(detectors, scores[i], fired[i])
            ],
            "severity": sev,
            "deviations": [{"feature": n, "iqr_milli": scaled(v, 1000)} for n, v in devs[k]],
        }  # fmt: skip
        ch = content_hash(content)
        alert_hashes.append(ch)
        reports.append(Report(sequence=seq, kind="alert", content=content, content_hash=ch, created_at=t))
        alerts.append(
            Alert(
                report_sequence=seq, job_id=job_id, severity=sev, score_ppm=scaled(scores[i][best]),
                src_ip=f.src_ip, dst_ip=f.dst_ip, dst_port=f.dst_port, protocol=f.protocol,
                features={n: float(f.features[n]) for n in FEATURES}, created_at=t,
            )
        )  # fmt: skip

    last = first + len(hits)
    summary = {
        "v": 1,
        "kind": "summary",
        "sequence": last,
        "job_id": str(job_id),
        "created_at": iso(t),
        "salt": secrets.token_hex(16),
        "source": source,
        "flows_total": len(flows),
        "alerts_total": len(hits),
        "input_sha256": input_sha,
        "alert_hashes_sha256": hashlib.sha256(b"".join(alert_hashes)).hexdigest(),
        "model": model,
    }
    reports.append(
        Report(sequence=last, kind="summary", content=summary, content_hash=content_hash(summary), created_at=t)
    )
    job = IngestJob(
        id=job_id, source=source, flows_total=len(flows), alerts_total=len(hits),
        input_sha256=input_sha, summary_sequence=last, created_at=t,
    )  # fmt: skip
    s.add_all(reports)
    s.flush()
    s.add(job)
    s.flush()
    s.add_all(alerts)
    s.flush()
    return job
