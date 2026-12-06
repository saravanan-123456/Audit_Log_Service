"""Initial audit log service schema and singleton chain_head seed.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-06
"""

from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op
from app.core.constants import GENESIS_HASH

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json_type() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "chain_head",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("current_sequence", sa.BigInteger(), nullable=False),
        sa.Column("current_hash", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_chain_head_singleton"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("sequence_number", sa.BigInteger(), nullable=False),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=100), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=False),
        sa.Column("payload", _json_type(), nullable=False),
        sa.Column("integrity_envelope", sa.Text(), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_redacted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id"),
        sa.UniqueConstraint("sequence_number"),
    )
    op.create_index("ix_audit_events_actor_seq", "audit_events", ["actor_id", "sequence_number"])
    op.create_index(
        "ix_audit_events_resource_seq",
        "audit_events",
        ["resource_type", "resource_id", "sequence_number"],
    )
    op.create_index("ix_audit_events_type_seq", "audit_events", ["event_type", "sequence_number"])
    op.create_index("ix_audit_events_recorded_at", "audit_events", ["recorded_at"])

    op.create_table(
        "retention_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("cutoff_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retention_days", sa.Integer(), nullable=False),
        sa.Column("archived_count", sa.Integer(), nullable=False),
        sa.Column("executed_by", sa.String(length=128), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "audit_events_archive",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("sequence_number", sa.BigInteger(), nullable=False),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=100), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=False),
        sa.Column("payload", _json_type(), nullable=False),
        sa.Column("integrity_envelope", sa.Text(), nullable=False),
        sa.Column("previous_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_redacted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retention_run_id", sa.String(length=36), nullable=False),
        sa.ForeignKeyConstraint(["retention_run_id"], ["retention_runs.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id"),
        sa.UniqueConstraint("sequence_number"),
    )
    op.create_index(
        "ix_audit_archive_actor_seq", "audit_events_archive", ["actor_id", "sequence_number"]
    )
    op.create_index(
        "ix_audit_archive_resource_seq",
        "audit_events_archive",
        ["resource_type", "resource_id", "sequence_number"],
    )
    op.create_index("ix_audit_archive_recorded_at", "audit_events_archive", ["recorded_at"])

    op.create_table(
        "audit_sensitive_fields",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("field_path", sa.String(length=255), nullable=False),
        sa.Column("commitment", sa.String(length=64), nullable=False),
        sa.Column("encrypted_blob", sa.LargeBinary(), nullable=True),
        sa.Column("nonce", sa.LargeBinary(), nullable=True),
        sa.Column("key_id", sa.String(length=64), nullable=True),
        sa.Column("is_redacted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("redacted_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id", "field_path", name="uq_sensitive_event_path"),
    )
    op.create_index(
        "ix_audit_sensitive_fields_event_id", "audit_sensitive_fields", ["event_id"]
    )

    op.create_table(
        "audit_redactions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("field_paths", _json_type(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("redacted_by", sa.String(length=128), nullable=False),
        sa.Column("redacted_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_redactions_event_id", "audit_redactions", ["event_id"])

    op.create_table(
        "audit_checkpoints",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("sequence_number", sa.BigInteger(), nullable=False),
        sa.Column("head_hash", sa.String(length=64), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("algorithm", sa.String(length=32), nullable=False),
        sa.Column("key_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("sequence_number"),
    )

    op.create_table(
        "service_users",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("username"),
    )

    chain_head_table = sa.table(
        "chain_head",
        sa.column("id", sa.Integer),
        sa.column("current_sequence", sa.BigInteger),
        sa.column("current_hash", sa.String),
        sa.column("updated_at", sa.DateTime(timezone=True)),
    )
    op.bulk_insert(
        chain_head_table,
        [
            {
                "id": 1,
                "current_sequence": 0,
                "current_hash": GENESIS_HASH,
                "updated_at": datetime.now(UTC),
            }
        ],
    )


def downgrade() -> None:
    op.drop_table("service_users")
    op.drop_table("audit_checkpoints")
    op.drop_index("ix_audit_redactions_event_id", table_name="audit_redactions")
    op.drop_table("audit_redactions")
    op.drop_index("ix_audit_sensitive_fields_event_id", table_name="audit_sensitive_fields")
    op.drop_table("audit_sensitive_fields")
    op.drop_index("ix_audit_archive_recorded_at", table_name="audit_events_archive")
    op.drop_index("ix_audit_archive_resource_seq", table_name="audit_events_archive")
    op.drop_index("ix_audit_archive_actor_seq", table_name="audit_events_archive")
    op.drop_table("audit_events_archive")
    op.drop_table("retention_runs")
    op.drop_index("ix_audit_events_recorded_at", table_name="audit_events")
    op.drop_index("ix_audit_events_type_seq", table_name="audit_events")
    op.drop_index("ix_audit_events_resource_seq", table_name="audit_events")
    op.drop_index("ix_audit_events_actor_seq", table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_table("chain_head")
