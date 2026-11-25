"""HTTP API. Run: uvicorn netproof.api:create_app --factory"""

from __future__ import annotations

import hashlib
import math
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from netproof import service
from netproof.db import (
    Alert,
    AlertEvent,
    AlertStatus,
    ApiKey,
    Batch,
    BatchStatus,
    IngestJob,
    Report,
    Role,
    make_sessionmaker,
)
from netproof.fanout import FanOut
from netproof.features import FEATURES
from netproof.flows.extractor import assemble, read_pcap
from netproof.flows.extractor import features as flow_features
from netproof.ml import bundle as bundles
from netproof.settings import Settings, get_settings
from netproof.worker import tree_for

router = APIRouter(prefix="/api/v1")


# --- dependencies -----------------------------------------------------------


def get_session(request: Request):
    with request.app.state.sessions() as s:
        yield s


SessionDep = Annotated[Session, Depends(get_session)]


def require(*roles: Role):
    def dep(s: SessionDep, x_api_key: Annotated[str, Header()] = "") -> ApiKey:
        # Keys are 256-bit random, so a plain fast hash is sufficient here;
        # slow password hashing protects low-entropy secrets.
        digest = hashlib.sha256(x_api_key.encode()).hexdigest()
        key = s.scalars(select(ApiKey).where(ApiKey.key_sha256 == digest, ApiKey.active)).first()
        if key is None:
            raise HTTPException(401, "missing or invalid API key")
        if key.role is not Role.admin and key.role not in roles:
            raise HTTPException(403, f"role {key.role} may not do this")
        return key

    return Depends(dep)


# --- schemas ----------------------------------------------------------------


class FlowBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: int = Field(ge=0, le=255)
    start: datetime
    features: dict[str, float]

    @field_validator("features")
    @classmethod
    def _schema(cls, v):
        if set(v) != set(FEATURES):
            missing, extra = set(FEATURES) - set(v), set(v) - set(FEATURES)
            raise ValueError(f"missing {sorted(missing)[:5]}, unexpected {sorted(extra)[:5]}")
        if not all(math.isfinite(x) and x >= 0 for x in v.values()):
            raise ValueError("features must be finite and non-negative")
        return v

    @field_validator("start")
    @classmethod
    def _utc(cls, v):
        return v if v.tzinfo else v.replace(tzinfo=UTC)


class IngestBody(BaseModel):
    source: str = Field(min_length=1, max_length=200)
    flows: list[FlowBody]


class JobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    source: str
    flows_total: int
    alerts_total: int
    input_sha256: str
    summary_sequence: int
    created_at: datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    report_sequence: int
    severity: str
    score_ppm: int
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: int
    status: AlertStatus
    created_at: datetime
    anchored: bool = False


class AlertPatch(BaseModel):
    status: AlertStatus
    note: str = Field(default="", max_length=1000)


class BatchOut(BaseModel):
    id: int
    chain_batch_id: int | None
    first_seq: int
    count: int
    root: str
    status: BatchStatus
    tx_hash: str | None
    block_number: int | None
    gas_used: int | None
    created_at: datetime
    confirmed_at: datetime | None


def batch_out(b: Batch) -> BatchOut:
    d = {c.name: getattr(b, c.name) for c in Batch.__table__.columns}
    return BatchOut(**{**d, "root": "0x" + b.root.hex()})


# --- ingest -----------------------------------------------------------------


@router.post("/ingest/flows", status_code=201, response_model=JobOut)
def ingest_flows(body: IngestBody, request: Request, s: SessionDep, _: ApiKey = require(Role.ingest)):
    st: Settings = request.app.state.settings
    if len(body.flows) > st.max_flows_per_request:
        raise HTTPException(413, f"at most {st.max_flows_per_request} flows per request")
    flows = [
        service.FlowIn(str(f.src_ip), str(f.dst_ip), f.src_port, f.dst_port, f.protocol, f.start, f.features)
        for f in body.flows
    ]
    job = service.process(s, request.app.state.bundle, flows, body.source, request.app.state.fanout)
    s.commit()
    return job


@router.post("/ingest/pcap", status_code=201, response_model=JobOut)
def ingest_pcap(file: UploadFile, request: Request, s: SessionDep, _: ApiKey = require(Role.ingest)):
    st: Settings = request.app.state.settings
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "upload.pcap"  # the client's file name is never used as a path
        size = 0
        with path.open("wb") as out:
            while chunk := file.file.read(1 << 20):
                size += len(chunk)
                if size > st.max_pcap_bytes:
                    raise HTTPException(413, f"PCAP larger than {st.max_pcap_bytes} bytes")
                out.write(chunk)
        try:
            flows = [
                service.FlowIn(
                    f.src, f.dst, f.sport, f.dport, f.proto,
                    datetime.fromtimestamp(f.start / 1e6, UTC), flow_features(f),
                )
                for f in assemble(read_pcap(path))
            ]  # fmt: skip
        except Exception as e:  # scapy raises many types on malformed input
            raise HTTPException(422, f"not a readable PCAP: {type(e).__name__}") from e
    job = service.process(s, request.app.state.bundle, flows, f"pcap:{(file.filename or '')[:150]}", request.app.state.fanout)
    s.commit()
    return job


# --- alerts -----------------------------------------------------------------


@router.get("/alerts")
def list_alerts(
    s: SessionDep,
    _: ApiKey = require(Role.analyst),
    status: AlertStatus | None = None,
    severity: Literal["low", "medium", "high"] | None = None,
    src_ip: str | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    where = []
    if status:
        where.append(Alert.status == status)
    if severity:
        where.append(Alert.severity == severity)
    if src_ip:
        where.append(Alert.src_ip == src_ip)
    total = s.scalar(select(func.count()).select_from(Alert).where(*where))
    rows = s.execute(
        select(Alert, Batch.status)
        .join(Report, Report.sequence == Alert.report_sequence)
        .outerjoin(Batch, Batch.id == Report.batch_id)
        .where(*where)
        .order_by(Alert.report_sequence.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    items = []
    for a, bs in rows:
        o = AlertOut.model_validate(a)
        o.anchored = bs == BatchStatus.confirmed
        items.append(o)
    return {"total": total, "items": items}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: uuid.UUID, s: SessionDep, _: ApiKey = require(Role.analyst)):
    a = s.get(Alert, alert_id)
    if a is None:
        raise HTTPException(404, "no such alert")
    events = s.scalars(select(AlertEvent).where(AlertEvent.alert_id == a.id).order_by(AlertEvent.id))
    return {
        "alert": AlertOut.model_validate(a),
        "features": a.features,
        "content": a.report.content,
        "events": [
            {"actor": e.actor, "from": e.from_status, "to": e.to_status, "note": e.note, "at": e.created_at}
            for e in events
        ],
    }


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def triage(alert_id: uuid.UUID, body: AlertPatch, s: SessionDep, key: ApiKey = require(Role.analyst)):
    a = s.get(Alert, alert_id, with_for_update=True)
    if a is None:
        raise HTTPException(404, "no such alert")
    s.add(AlertEvent(alert_id=a.id, actor=key.name, from_status=a.status, to_status=body.status, note=body.note))
    a.status = body.status
    s.commit()
    return a


# --- reports and evidence ---------------------------------------------------


def evidence_for(s: Session, rows: list[Report]) -> list[dict]:
    """Everything needed to check reports without trusting this server."""
    trees: dict[int, tuple] = {}
    alerts = {
        a.report_sequence: a
        for a in s.scalars(select(Alert).where(Alert.report_sequence.in_([r.sequence for r in rows])))
    }
    out = []
    for r in rows:
        a = alerts.get(r.sequence)
        item = {
            "alert": a
            and {
                "id": a.id,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "dst_port": a.dst_port,
                "protocol": a.protocol,
                "severity": a.severity,
                "score_ppm": a.score_ppm,
                "features": a.features,
            },
            "sequence": r.sequence,
            "content": r.content,
            "content_hash": "0x" + r.content_hash.hex(),
            "batch": None,
            "proof": None,
        }
        if r.batch is not None and r.batch.status is BatchStatus.confirmed:
            if r.batch_id not in trees:
                mates = list(s.scalars(select(Report).where(Report.batch_id == r.batch_id).order_by(Report.sequence)))
                trees[r.batch_id] = (tree_for(mates), {m.sequence: i for i, m in enumerate(mates)})
            tree, index = trees[r.batch_id]
            item["batch"] = batch_out(r.batch)
            item["proof"] = ["0x" + p.hex() for p in tree.proof(index[r.sequence])]
        out.append(item)
    return out


@router.get("/reports")
def list_reports(
    s: SessionDep,
    _: ApiKey = require(Role.analyst),
    first: int = Query(1, ge=1),
    limit: int = Query(200, ge=1, le=1000),
):
    rows = list(s.scalars(select(Report).where(Report.sequence >= first).order_by(Report.sequence).limit(limit)))
    return {"items": evidence_for(s, rows)}


@router.get("/reports/{sequence}")
def get_report(sequence: int, s: SessionDep, _: ApiKey = require(Role.analyst)):
    r = s.get(Report, sequence)
    if r is None:
        raise HTTPException(404, "no such report")
    return evidence_for(s, [r])[0]


@router.get("/batches")
def list_batches(s: SessionDep, _: ApiKey = require(Role.analyst), limit: int = Query(50, ge=1, le=500)):
    rows = s.scalars(select(Batch).order_by(Batch.first_seq.desc()).limit(limit))
    return [batch_out(b) for b in rows]


# --- status -----------------------------------------------------------------


@router.get("/stats")
def stats(request: Request, s: SessionDep, _: ApiKey = require(Role.analyst)):
    b = request.app.state.bundle
    flows = s.scalar(select(func.coalesce(func.sum(IngestJob.flows_total), 0)))
    hour = func.date_trunc("minute", Alert.created_at)
    return {
        "flows_total": int(flows),
        "alerts_total": s.scalar(select(func.count()).select_from(Alert)),
        "by_status": dict(s.execute(select(Alert.status, func.count()).group_by(Alert.status)).all()),
        "by_severity": dict(s.execute(select(Alert.severity, func.count()).group_by(Alert.severity)).all()),
        "top_sources": [
            {"ip": ip, "alerts": n}
            for ip, n in s.execute(
                select(Alert.src_ip, func.count().label("n")).group_by(Alert.src_ip).order_by(text("n desc")).limit(8)
            )
        ],
        "timeline": [
            {"minute": t, "alerts": n}
            for t, n in s.execute(select(hour, func.count()).group_by(hour).order_by(hour.desc()).limit(60))
        ][::-1],
        "reports_total": s.scalar(select(func.count()).select_from(Report)),
        "reports_unanchored": s.scalar(
            select(func.count())
            .select_from(Report)
            .outerjoin(Batch, Batch.id == Report.batch_id)
            .where((Report.batch_id.is_(None)) | (Batch.status != BatchStatus.confirmed))
        ),
        "batches_conflict": s.scalar(
            select(func.count()).select_from(Batch).where(Batch.status == BatchStatus.conflict)
        ),
        "model": {
            "name": b.name,
            "sha256": b.sha256,
            "detectors": [{"name": d.name, "threshold": d.threshold} for d in b.detectors],
        },
    }


@router.get("/jobs", response_model=list[JobOut])
def jobs(s: SessionDep, _: ApiKey = require(Role.analyst), limit: int = Query(20, ge=1, le=200)):
    return list(s.scalars(select(IngestJob).order_by(IngestJob.created_at.desc()).limit(limit)))


@router.get("/chain-config")
def chain_config(request: Request):
    """Convenience only. A verifier should get the address from an independent place."""
    st: Settings = request.app.state.settings
    return {"rpc_url": st.rpc_url, "chain_id": st.chain_id, "contract_address": st.contract_address}


@router.get("/health")
def health(s: SessionDep):
    s.execute(text("select 1"))
    return {"status": "ok"}


# --- app --------------------------------------------------------------------


async def _validation_error(_: Request, e: RequestValidationError):
    # The default handler echoes the offending input. That fails on NaN (a 500 instead
    # of a 422) and reflects client data back.
    errors = [{"loc": x["loc"], "msg": x["msg"], "type": x["type"]} for x in e.errors()]
    return JSONResponse(status_code=422, content={"detail": errors})


def create_app(settings: Settings | None = None, bundle: bundles.Bundle | None = None) -> FastAPI:
    st = settings or get_settings()
    app = FastAPI(title="NetProof", version="0.1.0")
    app.state.settings = st
    app.state.sessions = make_sessionmaker(st.database_url)
    # In memory: lost on restart and per process, so run a single API process.
    app.state.fanout = FanOut()
    app.state.bundle = bundle or bundles.load(st.model_dir)
    app.add_middleware(
        CORSMiddleware, allow_origins=st.cors_origins, allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["X-API-Key", "Content-Type"],
    )  # fmt: skip
    app.add_exception_handler(RequestValidationError, _validation_error)
    app.include_router(router)
    return app
