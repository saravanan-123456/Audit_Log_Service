"""Retention policy service moving aged events to audit_events_archive."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.logging import get_logger
from app.models.audit_event import AuditEvent, RetentionRun
from app.repositories.audit_repository import AuditRepository, PreparedAuditAppend
from app.schemas.retention_schema import (
    RetentionRunHistoryItem,
    RetentionRunRequest,
    RetentionRunResponse,
    RetentionStatusResponse,
)
from app.services.hash_chain_service import HashChainService

logger = get_logger(__name__)


class RetentionService:
    """Identifies retention-eligible records, archives them atomically, and logs the run."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._repo = AuditRepository(session)

    async def get_status(self) -> RetentionStatusResponse:
        now = datetime.now(UTC)
        cutoff = now - timedelta(days=self._settings.retention_days)
        active_count, archived_count, eligible_count = await self._repo.count_retention_stats(
            cutoff
        )
        runs = await self._repo.list_retention_runs()
        return RetentionStatusResponse(
            configured_retention_days=self._settings.retention_days,
            cutoff_timestamp=cutoff,
            active_events_count=active_count,
            archived_events_count=archived_count,
            eligible_for_archive_count=eligible_count,
            recent_runs=[RetentionRunHistoryItem.model_validate(r) for r in runs],
        )

    async def execute_retention(
        self,
        request: RetentionRunRequest,
        *,
        executed_by: str,
    ) -> RetentionRunResponse:
        now = datetime.now(UTC)
        effective_days = (
            request.retention_days
            if request.retention_days is not None
            else self._settings.retention_days
        )
        cutoff = now - timedelta(days=effective_days)

        if request.dry_run:
            _, _, eligible_count = await self._repo.count_retention_stats(cutoff)
            return RetentionRunResponse(
                run_id=None,
                cutoff_timestamp=cutoff,
                retention_days=effective_days,
                archived_count=eligible_count,
                dry_run=True,
                executed_by=executed_by,
                executed_at=now,
                audit_event_id=None,
            )

        async with self._session.begin():
            run_id = str(uuid4())
            run = RetentionRun(
                id=run_id,
                cutoff_timestamp=cutoff,
                retention_days=effective_days,
                archived_count=0,
                executed_by=executed_by,
                executed_at=now,
            )
            archived_count = await self._repo.move_eligible_events_to_archive(
                run=run,
                cutoff=cutoff,
                archived_at=now,
            )
            run.archived_count = archived_count

            audit_event_id = str(uuid4())

            def _build_retention_audit_event(
                next_sequence: int, previous_hash: str
            ) -> PreparedAuditAppend:
                recorded_at = datetime.now(UTC)
                public_payload = {
                    "retentionRunId": run_id,
                    "retentionDays": effective_days,
                    "cutoffTimestamp": cutoff.isoformat().replace("+00:00", "Z"),
                    "archivedCount": archived_count,
                }
                envelope = HashChainService.build_envelope(
                    sequence_number=next_sequence,
                    event_id=audit_event_id,
                    event_type="RETENTION_EXECUTED",
                    actor_id=executed_by,
                    resource_type="RETENTION_POLICY",
                    resource_id=run_id,
                    recorded_at=recorded_at,
                    occurred_at=None,
                    public_payload=public_payload,
                    sensitive_commitments={},
                    previous_hash=previous_hash,
                )
                event = AuditEvent(
                    id=str(uuid4()),
                    event_id=audit_event_id,
                    sequence_number=next_sequence,
                    event_type="RETENTION_EXECUTED",
                    actor_id=executed_by,
                    resource_type="RETENTION_POLICY",
                    resource_id=run_id,
                    payload=public_payload,
                    integrity_envelope=envelope.integrity_envelope,
                    previous_hash=previous_hash,
                    record_hash=envelope.record_hash,
                    occurred_at=None,
                    recorded_at=recorded_at,
                    is_redacted=False,
                    created_at=recorded_at,
                )
                return PreparedAuditAppend(event=event, sensitive_fields=[])

            await self._repo.append_with_chain_lock(_build_retention_audit_event)

        logger.info(
            "Retention policy executed",
            extra={
                "run_id": run_id,
                "archived_count": archived_count,
                "executed_by": executed_by,
            },
        )
        return RetentionRunResponse(
            run_id=run_id,
            cutoff_timestamp=cutoff,
            retention_days=effective_days,
            archived_count=archived_count,
            dry_run=False,
            executed_by=executed_by,
            executed_at=now,
            audit_event_id=audit_event_id,
        )
