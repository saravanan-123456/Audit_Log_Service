"""Application service for appending and querying immutable audit events."""

from datetime import UTC, datetime
from uuid import uuid4

from app.core.exceptions import NotFoundError
from app.core.logging import get_logger
from app.models.audit_event import AuditEvent, AuditEventArchive
from app.repositories.audit_repository import AuditRepository, PreparedAuditAppend
from app.schemas.audit_schema import (
    AuditEventCreate,
    AuditEventFilter,
    AuditEventListResponse,
    AuditEventResponse,
)
from app.services.hash_chain_service import HashChainService
from app.utils.pagination import CursorPageParams, PaginationMeta

logger = get_logger(__name__)


class AuditService:
    """Orchestrates audit event ingestion, canonical hashing, and filtered queries."""

    def __init__(self, repository: AuditRepository) -> None:
        self._repository = repository

    async def create_event(self, data: AuditEventCreate) -> AuditEventResponse:
        """Append a new immutable audit event under chain_head lock."""
        event_id = str(uuid4())

        def _build_record(next_sequence: int, previous_hash: str) -> PreparedAuditAppend:
            recorded_at = datetime.now(UTC)
            public_payload = dict(data.payload)
            sensitive_commitments: dict[str, str] = {}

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
                payload=public_payload,
                integrity_envelope=envelope.integrity_envelope,
                previous_hash=previous_hash,
                record_hash=envelope.record_hash,
                occurred_at=data.timestamp,
                recorded_at=recorded_at,
                is_redacted=False,
                created_at=recorded_at,
            )
            return PreparedAuditAppend(event=event, sensitive_fields=[])

        created = await self._repository.append_with_chain_lock(_build_record)
        logger.info(
            "Audit event appended",
            extra={
                "event_id": created.event_id,
                "sequence_number": created.sequence_number,
                "event_type": created.event_type,
                "actor_id": created.actor_id,
            },
        )
        return _to_response(created, is_archived=False)

    async def get_event(self, event_id: str) -> AuditEventResponse:
        """Fetch a single audit event by event_id."""
        found = await self._repository.get_by_event_id(event_id)
        if found is None:
            raise NotFoundError(f"Audit event '{event_id}' not found")
        row, is_archived = found
        return _to_response(row, is_archived=is_archived)

    async def query_events(
        self,
        filters: AuditEventFilter,
        page: CursorPageParams,
    ) -> AuditEventListResponse:
        """Query audit events with filtering and cursor pagination."""
        rows, total_count, next_cursor, has_more = await self._repository.query_events(
            filters, page
        )
        return AuditEventListResponse(
            items=[_to_response(row, is_archived=False) for row in rows],
            pagination=PaginationMeta(
                limit=page.limit,
                order=page.order,
                next_cursor=next_cursor,
                has_more=has_more,
                total_count=total_count,
            ),
        )


def _to_response(
    row: AuditEvent | AuditEventArchive, *, is_archived: bool
) -> AuditEventResponse:
    return AuditEventResponse(
        id=row.id,
        event_id=row.event_id,
        sequence_number=row.sequence_number,
        event_type=row.event_type,
        actor_id=row.actor_id,
        resource_type=row.resource_type,
        resource_id=row.resource_id,
        payload=dict(row.payload),
        previous_hash=row.previous_hash,
        record_hash=row.record_hash,
        occurred_at=row.occurred_at,
        recorded_at=row.recorded_at,
        is_redacted=row.is_redacted,
        is_archived=is_archived,
    )
