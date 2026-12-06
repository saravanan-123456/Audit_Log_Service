"""Audit event, archive, sensitive vault, redaction, and retention ORM models."""

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

PayloadJSON = JSON().with_variant(JSONB, "postgresql")


class AuditEvent(Base):
    """Active append-only audit log records."""

    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_events_actor_seq", "actor_id", "sequence_number"),
        Index("ix_audit_events_resource_seq", "resource_type", "resource_id", "sequence_number"),
        Index("ix_audit_events_type_seq", "event_type", "sequence_number"),
        Index("ix_audit_events_recorded_at", "recorded_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    event_id: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    sequence_number: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(PayloadJSON, nullable=False)
    integrity_envelope: Mapped[str] = mapped_column(Text, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class RetentionRun(Base):
    """Audit trail of executed retention archival operations."""

    __tablename__ = "retention_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    cutoff_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False)
    archived_count: Mapped[int] = mapped_column(Integer, nullable=False)
    executed_by: Mapped[str] = mapped_column(String(128), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class AuditEventArchive(Base):
    """Archived audit records moved by retention policy while preserving chain evidence."""

    __tablename__ = "audit_events_archive"
    __table_args__ = (
        Index("ix_audit_archive_actor_seq", "actor_id", "sequence_number"),
        Index("ix_audit_archive_resource_seq", "resource_type", "resource_id", "sequence_number"),
        Index("ix_audit_archive_recorded_at", "recorded_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    sequence_number: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(PayloadJSON, nullable=False)
    integrity_envelope: Mapped[str] = mapped_column(Text, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    archived_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
    retention_run_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("retention_runs.id", ondelete="RESTRICT"),
        nullable=False,
    )


class AuditSensitiveField(Base):
    """Encrypted sensitive payload field storage paired with salted commitments."""

    __tablename__ = "audit_sensitive_fields"
    __table_args__ = (UniqueConstraint("event_id", "field_path", name="uq_sensitive_event_path"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    field_path: Mapped[str] = mapped_column(String(255), nullable=False)
    commitment: Mapped[str] = mapped_column(String(64), nullable=False)
    encrypted_blob: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    nonce: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_redacted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    redacted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditRedaction(Base):
    """Audit trail of authorized redaction operations."""

    __tablename__ = "audit_redactions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    event_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    field_paths: Mapped[list[str]] = mapped_column(PayloadJSON, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_by: Mapped[str] = mapped_column(String(128), nullable=False)
    redacted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
