"""Application service for appending and querying immutable audit events."""

import json
import os
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from app.core.config import Settings
from app.core.exceptions import NotFoundError, ValidationFailureError
from app.core.logging import get_logger
from app.core.security import decrypt_aes_gcm, encrypt_aes_gcm
from app.models.audit_event import AuditEvent, AuditEventArchive, AuditSensitiveField
from app.repositories.audit_repository import AuditRepository, PreparedAuditAppend
from app.schemas.audit_schema import (
    AuditEventCreate,
    AuditEventFilter,
    AuditEventListResponse,
    AuditEventResponse,
)
from app.services.hash_chain_service import HashChainService
from app.utils.canonicalization import canonicalize_bytes
from app.utils.pagination import CursorPageParams, PaginationMeta

logger = get_logger(__name__)


class AuditService:
    """Orchestrates audit event ingestion, sensitive-field commitments, and queries."""

    def __init__(self, repository: AuditRepository, settings: Settings) -> None:
        self._repository = repository
        self._settings = settings

    async def create_event(self, data: AuditEventCreate) -> AuditEventResponse:
        """Append a new immutable audit event under chain_head lock."""
        event_id = str(uuid4())
        sensitive_keys = _resolve_sensitive_keys(
            data.payload, data.sensitive_fields, self._settings.sensitive_field_names
        )

        created_holder: list[AuditEvent] = []
        created_sf: list[AuditSensitiveField] = []

        def _build_record(next_sequence: int, previous_hash: str) -> PreparedAuditAppend:
            recorded_at = datetime.now(UTC)
            public_payload: dict[str, Any] = {}
            stored_payload: dict[str, Any] = {}
            sensitive_commitments: dict[str, str] = {}
            sensitive_rows: list[AuditSensitiveField] = []

            for key, value in data.payload.items():
                if key in sensitive_keys:
                    salt_hex = os.urandom(32).hex()
                    commitment = HashChainService.compute_sha256(
                        canonicalize_bytes(
                            {"salt": salt_hex, "field_path": key, "value": value}
                        )
                    )
                    secret_blob = canonicalize_bytes({"salt": salt_hex, "value": value})
                    ciphertext, nonce = encrypt_aes_gcm(
                        secret_blob, self._settings.field_encryption_key
                    )
                    sensitive_commitments[key] = commitment
                    stored_payload[key] = {
                        "__sensitive": True,
                        "redacted": False,
                        "commitment": commitment,
                    }
                    sensitive_rows.append(
                        AuditSensitiveField(
                            id=str(uuid4()),
                            event_id=event_id,
                            field_path=key,
                            commitment=commitment,
                            encrypted_blob=ciphertext,
                            nonce=nonce,
                            key_id="aes-256-gcm-v1",
                            is_redacted=False,
                        )
                    )
                else:
                    public_payload[key] = value
                    stored_payload[key] = value

            envelope = HashChainService.build_envelope(
                sequence_number=next_sequence,
                event_id=event_id,
                event_type=data.event_type,
                actor_id=data.actor_id,
                resource_type=data.resource_type,
                resource_id=data.resource_id,
                recorded_at=recorded_at,
                occurred_at=data.timestamp,
                public_payload=public_payload,
                sensitive_commitments=sensitive_commitments,
                previous_hash=previous_hash,
            )

            event = AuditEvent(
                id=str(uuid4()),
                event_id=event_id,
                sequence_number=next_sequence,
                event_type=data.event_type,
                actor_id=data.actor_id,
                resource_type=data.resource_type,
                resource_id=data.resource_id,
                payload=stored_payload,
                integrity_envelope=envelope.integrity_envelope,
                previous_hash=previous_hash,
                record_hash=envelope.record_hash,
                occurred_at=data.timestamp,
                recorded_at=recorded_at,
                is_redacted=False,
                created_at=recorded_at,
            )
            created_sf.clear()
            created_sf.extend(sensitive_rows)
            return PreparedAuditAppend(event=event, sensitive_fields=sensitive_rows)

        created = await self._repository.append_with_chain_lock(_build_record)
        created_holder.append(created)
        logger.info(
            "Audit event appended",
            extra={
                "event_id": created.event_id,
                "sequence_number": created.sequence_number,
                "event_type": created.event_type,
                "actor_id": created.actor_id,
            },
        )
        return _hydrate_response(
            created,
            is_archived=False,
            sensitive_rows=created_sf,
            encryption_key=self._settings.field_encryption_key,
        )

    async def get_event(self, event_id: str) -> AuditEventResponse:
        """Fetch a single audit event by event_id."""
        found = await self._repository.get_by_event_id(event_id)
        if found is None:
            raise NotFoundError(f"Audit event '{event_id}' not found")
        row, is_archived = found
        sf_map = await self._repository.get_sensitive_fields_for_events([row.event_id])
        return _hydrate_response(
            row,
            is_archived=is_archived,
            sensitive_rows=sf_map.get(row.event_id, []),
            encryption_key=self._settings.field_encryption_key,
        )

    async def query_events(
        self,
        filters: AuditEventFilter,
        page: CursorPageParams,
        *,
        include_archived: bool = False,
    ) -> AuditEventListResponse:
        """Query audit events with filtering and cursor pagination."""
        rows_with_flags, total_count, next_cursor, has_more = await self._repository.query_events(
            filters, page, include_archived=include_archived
        )
        event_ids = [row.event_id for row, _ in rows_with_flags]
        sf_map = await self._repository.get_sensitive_fields_for_events(event_ids)
        return AuditEventListResponse(
            items=[
                _hydrate_response(
                    row,
                    is_archived=is_archived,
                    sensitive_rows=sf_map.get(row.event_id, []),
                    encryption_key=self._settings.field_encryption_key,
                )
                for row, is_archived in rows_with_flags
            ],
            pagination=PaginationMeta(
                limit=page.limit,
                order=page.order,
                next_cursor=next_cursor,
                has_more=has_more,
                total_count=total_count,
            ),
        )


def _resolve_sensitive_keys(
    payload: dict[str, Any],
    explicit_fields: list[str],
    configured_defaults: list[str],
) -> set[str]:
    selected: set[str] = set()
    for raw_path in explicit_fields:
        normalized = raw_path.removeprefix("payload.").strip()
        if not normalized:
            continue
        if normalized not in payload:
            raise ValidationFailureError(
                f"Sensitive field '{raw_path}' does not exist at top level of payload"
            )
        selected.add(normalized)

    for default_key in configured_defaults:
        if default_key in payload:
            selected.add(default_key)

    return selected


def _hydrate_response(
    row: AuditEvent | AuditEventArchive,
    *,
    is_archived: bool,
    sensitive_rows: list[AuditSensitiveField],
    encryption_key: str,
) -> AuditEventResponse:
    hydrated_payload = dict(row.payload)
    sf_by_path = {sf.field_path: sf for sf in sensitive_rows}
    for path, sf in sf_by_path.items():
        if sf.is_redacted or sf.encrypted_blob is None or sf.nonce is None:
            hydrated_payload[path] = {
                "__sensitive": True,
                "redacted": True,
                "value": "[REDACTED]",
                "commitment": sf.commitment,
            }
        else:
            raw_json = decrypt_aes_gcm(sf.encrypted_blob, sf.nonce, encryption_key)
            secret_data = json.loads(raw_json.decode("utf-8"))
            hydrated_payload[path] = {
                "__sensitive": True,
                "redacted": False,
                "value": secret_data["value"],
                "commitment": sf.commitment,
            }

    return AuditEventResponse(
        id=row.id,
        event_id=row.event_id,
        sequence_number=row.sequence_number,
        event_type=row.event_type,
        actor_id=row.actor_id,
        resource_type=row.resource_type,
        resource_id=row.resource_id,
        payload=hydrated_payload,
        previous_hash=row.previous_hash,
        record_hash=row.record_hash,
        occurred_at=row.occurred_at,
        recorded_at=row.recorded_at,
        is_redacted=row.is_redacted,
        is_archived=is_archived,
    )
