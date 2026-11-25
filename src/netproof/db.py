from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    create_engine,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker


def now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Role(enum.StrEnum):
    ingest = "ingest"
    analyst = "analyst"
    admin = "admin"


class AlertStatus(enum.StrEnum):
    open = "open"
    acknowledged = "acknowledged"
    false_positive = "false_positive"
    closed = "closed"


class BatchStatus(enum.StrEnum):
    pending = "pending"  # written here, not yet confirmed on chain
    confirmed = "confirmed"
    conflict = "conflict"  # the chain holds something else for this range


def _enum(e):
    return Enum(e, native_enum=False, length=20, values_callable=lambda x: [m.value for m in x])


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    key_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[Role] = mapped_column(_enum(Role))
    active: Mapped[bool] = mapped_column(default=True)


class Counter(Base):
    """Gap-free counter. A Postgres sequence would leave gaps on rollback, and a
    gap in report numbers must mean a deleted report."""

    __tablename__ = "counters"
    name: Mapped[str] = mapped_column(String(40), primary_key=True)
    value: Mapped[int] = mapped_column(BigInteger, default=0)


class IngestJob(Base):
    __tablename__ = "ingest_jobs"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(200))
    flows_total: Mapped[int]
    alerts_total: Mapped[int]
    input_sha256: Mapped[str] = mapped_column(String(64))
    summary_sequence: Mapped[int] = mapped_column(ForeignKey("reports.sequence"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class Batch(Base):
    __tablename__ = "batches"
    id: Mapped[int] = mapped_column(primary_key=True)
    chain_batch_id: Mapped[int | None] = mapped_column(BigInteger, unique=True)
    first_seq: Mapped[int] = mapped_column(BigInteger, unique=True)
    count: Mapped[int]
    root: Mapped[bytes] = mapped_column(LargeBinary(32))
    status: Mapped[BatchStatus] = mapped_column(_enum(BatchStatus), default=BatchStatus.pending)
    tx_hash: Mapped[str | None] = mapped_column(String(66))
    block_number: Mapped[int | None] = mapped_column(BigInteger)
    gas_used: Mapped[int | None] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (CheckConstraint("count > 0"),)


class Report(Base):
    """`content` is the evidence; everything else in the database is derived or mutable."""

    __tablename__ = "reports"
    sequence: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    kind: Mapped[str] = mapped_column(String(20))
    content: Mapped[dict] = mapped_column(JSONB)
    content_hash: Mapped[bytes] = mapped_column(LargeBinary(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    batch_id: Mapped[int | None] = mapped_column(ForeignKey("batches.id"), index=True)
    batch: Mapped[Batch | None] = relationship()


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    report_sequence: Mapped[int] = mapped_column(ForeignKey("reports.sequence"), unique=True)
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ingest_jobs.id"))
    severity: Mapped[str] = mapped_column(String(10))
    score_ppm: Mapped[int] = mapped_column(BigInteger)
    src_ip: Mapped[str] = mapped_column(String(45))
    dst_ip: Mapped[str] = mapped_column(String(45))
    dst_port: Mapped[int]
    protocol: Mapped[int]
    features: Mapped[dict] = mapped_column(JSONB)
    status: Mapped[AlertStatus] = mapped_column(_enum(AlertStatus), default=AlertStatus.open)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    report: Mapped[Report] = relationship()

    __table_args__ = (
        Index("ix_alerts_created", "created_at"),
        Index("ix_alerts_status_severity", "status", "severity"),
        Index("ix_alerts_src", "src_ip"),
    )


class AlertEvent(Base):
    """Triage history. Mutable workflow state, deliberately outside the evidence."""

    __tablename__ = "alert_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alerts.id"), index=True)
    actor: Mapped[str] = mapped_column(String(80))
    from_status: Mapped[str] = mapped_column(String(20))
    to_status: Mapped[str] = mapped_column(String(20))
    note: Mapped[str] = mapped_column(String(1000), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


def make_sessionmaker(url: str) -> sessionmaker:
    return sessionmaker(create_engine(url, pool_pre_ping=True), expire_on_commit=False)
