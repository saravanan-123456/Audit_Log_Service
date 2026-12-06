"""Pure deterministic SHA-256 hash-chain envelope construction and verification."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.constants import ENVELOPE_VERSION, GENESIS_HASH
from app.schemas.verification_schema import ViolationType
from app.utils.canonicalization import (
    CanonicalizationError,
    canonicalize_bytes,
    canonicalize_json,
    format_utc_iso,
    values_equivalent,
)


@dataclass(frozen=True, slots=True)
class EnvelopeBuildResult:
    """Output of deterministic envelope construction and SHA-256 hashing."""

    integrity_envelope: str
    record_hash: str


@dataclass(frozen=True, slots=True)
class VerifiableRecordView:
    """Database-agnostic projection of an audit event (active or archived) for verification."""

    sequence_number: int
    event_id: str
    event_type: str
    actor_id: str
    resource_type: str
    resource_id: str
    payload: dict[str, Any]
    integrity_envelope: str
    previous_hash: str
    record_hash: str
    recorded_at: datetime
    occurred_at: datetime | None


class HashChainService:
    """Stateless cryptographic service for SHA-256 hash-chain computation and validation."""

    @staticmethod
    def compute_sha256(data: bytes) -> str:
        """Compute lowercase hexadecimal SHA-256 digest."""
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def build_envelope(
        *,
        sequence_number: int,
        event_id: str,
        event_type: str,
        actor_id: str,
        resource_type: str,
        resource_id: str,
        recorded_at: datetime,
        occurred_at: datetime | None,
        public_payload: dict[str, Any],
        sensitive_commitments: dict[str, str],
        previous_hash: str,
    ) -> EnvelopeBuildResult:
        """Construct the canonical integrity envelope and compute its SHA-256 record hash."""
        envelope_obj: dict[str, Any] = {
            "v": ENVELOPE_VERSION,
            "sequence_number": sequence_number,
            "event_id": event_id,
            "event_type": event_type,
            "actor_id": actor_id,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "recorded_at": format_utc_iso(recorded_at),
            "occurred_at": format_utc_iso(occurred_at) if occurred_at is not None else None,
            "public_payload": public_payload,
            "sensitive_commitments": sensitive_commitments,
            "previous_hash": previous_hash,
        }
        canonical_str = canonicalize_json(envelope_obj)
        record_hash = HashChainService.compute_sha256(canonical_str.encode("utf-8"))
        return EnvelopeBuildResult(integrity_envelope=canonical_str, record_hash=record_hash)

    @staticmethod
    def verify_record(
        record: VerifiableRecordView,
        *,
        expected_sequence: int,
        expected_previous_hash: str,
    ) -> ViolationType | None:
        """Verify sequence continuity, previous_hash link, DB column parity, and record_hash."""
        if record.sequence_number != expected_sequence:
            if record.sequence_number > expected_sequence:
                return ViolationType.MISSING_SEQUENCE
            return ViolationType.SEQUENCE_MISMATCH

        if record.sequence_number == 1 and record.previous_hash != GENESIS_HASH:
            return ViolationType.GENESIS_MISMATCH

        if record.previous_hash != expected_previous_hash:
            return ViolationType.PREVIOUS_HASH_MISMATCH

        try:
            parsed = json.loads(record.integrity_envelope)
        except json.JSONDecodeError:
            return ViolationType.ENVELOPE_CORRUPTED

        if not isinstance(parsed, dict):
            return ViolationType.ENVELOPE_CORRUPTED

        required_keys = {
            "v",
            "sequence_number",
            "event_id",
            "event_type",
            "actor_id",
            "resource_type",
            "resource_id",
            "recorded_at",
            "occurred_at",
            "public_payload",
            "sensitive_commitments",
            "previous_hash",
        }
        if not required_keys.issubset(parsed.keys()):
            return ViolationType.ENVELOPE_CORRUPTED

        # Cross-check DB columns against the signed integrity envelope so direct SQL edits
        # to metadata or payload columns are detected even if integrity_envelope wasn't touched.
        recorded_iso = format_utc_iso(
            record.recorded_at
            if record.recorded_at.tzinfo is not None
            else record.recorded_at.replace(tzinfo=UTC)
        )
        occurred_iso = (
            format_utc_iso(
                record.occurred_at
                if record.occurred_at.tzinfo is not None
                else record.occurred_at.replace(tzinfo=UTC)
            )
            if record.occurred_at is not None
            else None
        )

        column_checks = (
            parsed.get("sequence_number") == record.sequence_number
            and parsed.get("event_id") == record.event_id
            and parsed.get("event_type") == record.event_type
            and parsed.get("actor_id") == record.actor_id
            and parsed.get("resource_type") == record.resource_type
            and parsed.get("resource_id") == record.resource_id
            and parsed.get("recorded_at") == recorded_iso
            and parsed.get("occurred_at") == occurred_iso
            and parsed.get("previous_hash") == record.previous_hash
        )
        if not column_checks:
            return ViolationType.COLUMN_TAMPERING

        public_payload = parsed.get("public_payload")
        sensitive_commitments = parsed.get("sensitive_commitments")
        if not isinstance(public_payload, dict) or not isinstance(sensitive_commitments, dict):
            return ViolationType.ENVELOPE_CORRUPTED

        # Check all non-sensitive payload keys match the DB payload column.
        if not _payload_matches_envelope(record.payload, public_payload, sensitive_commitments):
            return ViolationType.COLUMN_TAMPERING

        try:
            recomputed_hash = HashChainService.compute_sha256(canonicalize_bytes(parsed))
        except CanonicalizationError:
            return ViolationType.ENVELOPE_CORRUPTED

        if recomputed_hash != record.record_hash:
            return ViolationType.HASH_MISMATCH

        return None


def _payload_matches_envelope(
    db_payload: dict[str, Any],
    public_payload: dict[str, Any],
    sensitive_commitments: dict[str, str],
) -> bool:
    """Ensure DB payload matches public_payload and sensitive commitment markers."""
    if not sensitive_commitments:
        return values_equivalent(db_payload, public_payload)

    expected_keys = set(public_payload.keys()) | set(sensitive_commitments.keys())
    if set(db_payload.keys()) != expected_keys:
        return False

    for key, expected_val in public_payload.items():
        if not values_equivalent(db_payload[key], expected_val):
            return False

    for field_path, expected_commitment in sensitive_commitments.items():
        marker = db_payload.get(field_path)
        if not isinstance(marker, dict):
            return False
        if marker.get("__sensitive") is not True:
            return False
        if marker.get("commitment") != expected_commitment:
            return False
        if not isinstance(marker.get("redacted"), bool):
            return False

    return True
