"""PostgreSQL repository for append-only audit events, chain_head locking, and queries."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Select, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.models.audit_event import (
    AuditEvent,
    AuditEventArchive,
    AuditRedaction,
    AuditSensitiveField,
    RetentionRun,
)
from app.models.chain_head import ChainHead
from app.schemas.audit_schema import AuditEventFilter
from app.services.hash_chain_service import VerifiableRecordView
from app.utils.pagination import CursorPageParams


@dataclass(frozen=True, slots=True)
class PreparedAuditAppend:
    """Data produced by the Service layer inside a locked chain-head transaction."""

    event: AuditEvent
    sensitive_fields: list[AuditSensitiveField]


class AuditRepository:
    """Encapsulates append-only persistence and deterministic queries for audit events."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append_with_chain_lock(
        self,
        builder: Callable[[int, str], PreparedAuditAppend],
    ) -> AuditEvent:
        """Atomically lock chain_head (SELECT FOR UPDATE), build, insert, and advance head."""
        if not self._session.in_transaction():
            async with self._session.begin():
                return await self._execute_locked_append(builder)
        return await self._execute_locked_append(builder)

    async def _execute_locked_append(
        self,
        builder: Callable[[int, str], PreparedAuditAppend],
    ) -> AuditEvent:
        stmt = select(ChainHead).where(ChainHead.id == 1).with_for_update()
        chain_head = (await self._session.execute(stmt)).scalar_one_or_none()
        if chain_head is None:
            raise ConflictError("Chain head row (id=1) is not initialized")

        next_sequence = chain_head.current_sequence + 1
        previous_hash = chain_head.current_hash

        prepared = builder(next_sequence, previous_hash)
        self._session.add(prepared.event)
        for sf in prepared.sensitive_fields:
            self._session.add(sf)

        chain_head.current_sequence = prepared.event.sequence_number
        chain_head.current_hash = prepared.event.record_hash
        chain_head.updated_at = prepared.event.recorded_at

        await self._session.flush()
        return prepared.event

    async def get_by_event_id(
        self, event_id: str
    ) -> tuple[AuditEvent | AuditEventArchive, bool] | None:
        """Retrieve a single audit event from active or archive storage."""
        active_stmt = select(AuditEvent).where(AuditEvent.event_id == event_id)
        active = (await self._session.execute(active_stmt)).scalar_one_or_none()
        if active is not None:
            return active, False

        archive_stmt = select(AuditEventArchive).where(AuditEventArchive.event_id == event_id)
        archived = (await self._session.execute(archive_stmt)).scalar_one_or_none()
        if archived is not None:
            return archived, True

        return None

    async def query_events(
        self,
        filters: AuditEventFilter,
        page: CursorPageParams,
        *,
        include_archived: bool = False,
    ) -> tuple[list[tuple[AuditEvent | AuditEventArchive, bool]], int, int | None, bool]:
        """Query active (and optionally archived) audit events with deterministic pagination."""
        if not include_archived:
            base_stmt = self._apply_filters(select(AuditEvent), AuditEvent, filters)
            count_stmt = select(func.count()).select_from(base_stmt.subquery())
            total_count = int((await self._session.execute(count_stmt)).scalar_one())

            paged_stmt = base_stmt
            if page.cursor is not None:
                if page.order == "desc":
                    paged_stmt = paged_stmt.where(AuditEvent.sequence_number < page.cursor)
                else:
                    paged_stmt = paged_stmt.where(AuditEvent.sequence_number > page.cursor)

            order_col = (
                AuditEvent.sequence_number.desc()
                if page.order == "desc"
                else AuditEvent.sequence_number.asc()
            )
            paged_stmt = paged_stmt.order_by(order_col).limit(page.limit + 1)

            rows = list((await self._session.execute(paged_stmt)).scalars().all())
            has_more = len(rows) > page.limit
            items = [(row, False) for row in rows[: page.limit]]
            next_cursor = items[-1][0].sequence_number if has_more and items else None
            return items, total_count, next_cursor, has_more

        active_rows = list(
            (
                await self._session.execute(
                    self._apply_filters(select(AuditEvent), AuditEvent, filters)
                )
            )
            .scalars()
            .all()
        )
        archived_rows = list(
            (
                await self._session.execute(
                    self._apply_filters(select(AuditEventArchive), AuditEventArchive, filters)
                )
            )
            .scalars()
            .all()
        )
        merged: list[tuple[AuditEvent | AuditEventArchive, bool]] = [
            (r, False) for r in active_rows
        ] + [(r, True) for r in archived_rows]
        merged.sort(key=lambda pair: pair[0].sequence_number, reverse=(page.order == "desc"))
        total_count = len(merged)

        if page.cursor is not None:
            if page.order == "desc":
                merged = [p for p in merged if p[0].sequence_number < page.cursor]
            else:
                merged = [p for p in merged if p[0].sequence_number > page.cursor]

        has_more = len(merged) > page.limit
        items = merged[: page.limit]
        next_cursor = items[-1][0].sequence_number if has_more and items else None
        return items, total_count, next_cursor, has_more

    async def fetch_all_chain_records_ordered(self) -> tuple[list[VerifiableRecordView], int, int]:
        """Fetch active and archived events ordered deterministically by sequence_number ASC."""
        active_rows = list(
            (
                await self._session.execute(
                    select(AuditEvent).order_by(AuditEvent.sequence_number.asc())
                )
            )
            .scalars()
            .all()
        )
        archived_rows = list(
            (
                await self._session.execute(
                    select(AuditEventArchive).order_by(AuditEventArchive.sequence_number.asc())
                )
            )
            .scalars()
            .all()
        )

        combined: list[VerifiableRecordView] = [
            _to_verifiable_view(row) for row in active_rows
        ] + [_to_verifiable_view(row) for row in archived_rows]
        combined.sort(key=lambda r: r.sequence_number)
        return combined, len(active_rows), len(archived_rows)

    async def get_chain_head(self) -> ChainHead | None:
        """Read current chain_head row."""
        return (
            await self._session.execute(select(ChainHead).where(ChainHead.id == 1))
        ).scalar_one_or_none()

    @staticmethod
    def _apply_filters(
        stmt: Select[tuple[Any]],
        model: type[AuditEvent] | type[AuditEventArchive],
        filters: AuditEventFilter,
    ) -> Select[tuple[Any]]:
        if filters.actor_id is not None:
            stmt = stmt.where(model.actor_id == filters.actor_id)
        if filters.resource_type is not None:
            stmt = stmt.where(model.resource_type == filters.resource_type)
        if filters.resource_id is not None:
            stmt = stmt.where(model.resource_id == filters.resource_id)
        if filters.event_type is not None:
            stmt = stmt.where(model.event_type == filters.event_type)
        if filters.from_ts is not None:
            stmt = stmt.where(model.recorded_at >= filters.from_ts)
        if filters.to_ts is not None:
            stmt = stmt.where(model.recorded_at <= filters.to_ts)
        return stmt

    async def get_sensitive_fields_for_events(
        self, event_ids: list[str]
    ) -> dict[str, list[AuditSensitiveField]]:
        """Load sensitive field metadata/vault rows keyed by event_id."""
        if not event_ids:
            return {}
        stmt = select(AuditSensitiveField).where(AuditSensitiveField.event_id.in_(event_ids))
        rows = (await self._session.execute(stmt)).scalars().all()
        grouped: dict[str, list[AuditSensitiveField]] = {}
        for row in rows:
            grouped.setdefault(row.event_id, []).append(row)
        return grouped

    async def count_retention_stats(
        self, cutoff: datetime
    ) -> tuple[int, int, int]:
        """Return (active_count, archived_count, eligible_for_archive_count)."""
        active_count = int(
            (await self._session.execute(select(func.count(AuditEvent.id)))).scalar_one()
        )
        archived_count = int(
            (await self._session.execute(select(func.count(AuditEventArchive.id)))).scalar_one()
        )
        eligible_count = int(
            (
                await self._session.execute(
                    select(func.count(AuditEvent.id)).where(AuditEvent.recorded_at < cutoff)
                )
            ).scalar_one()
        )
        return active_count, archived_count, eligible_count

    async def list_retention_runs(self, limit: int = 20) -> list[RetentionRun]:
        stmt = select(RetentionRun).order_by(RetentionRun.executed_at.desc()).limit(limit)
        return list((await self._session.execute(stmt)).scalars().all())

    async def move_eligible_events_to_archive(
        self,
        *,
        run: RetentionRun,
        cutoff: datetime,
        archived_at: datetime,
    ) -> int:
        """Archive eligible active records into audit_events_archive inside the active tx."""
        self._session.add(run)
        await self._session.flush()

        stmt = (
            select(AuditEvent)
            .where(AuditEvent.recorded_at < cutoff)
            .order_by(AuditEvent.sequence_number.asc())
        )
        eligible = list((await self._session.execute(stmt)).scalars().all())
        if not eligible:
            return 0

        for ev in eligible:
            self._session.add(
                AuditEventArchive(
                    id=ev.id,
                    event_id=ev.event_id,
                    sequence_number=ev.sequence_number,
                    event_type=ev.event_type,
                    actor_id=ev.actor_id,
                    resource_type=ev.resource_type,
                    resource_id=ev.resource_id,
                    payload=dict(ev.payload),
                    integrity_envelope=ev.integrity_envelope,
                    previous_hash=ev.previous_hash,
                    record_hash=ev.record_hash,
                    occurred_at=ev.occurred_at,
                    recorded_at=ev.recorded_at,
                    is_redacted=ev.is_redacted,
                    created_at=ev.created_at,
                    archived_at=archived_at,
                    retention_run_id=run.id,
                )
            )
        await self._session.flush()

        eligible_ids = [ev.id for ev in eligible]
        await self._session.execute(delete(AuditEvent).where(AuditEvent.id.in_(eligible_ids)))
        await self._session.flush()
        return len(eligible)

    async def list_redactions(
        self, event_id: str | None = None, limit: int = 50
    ) -> list[AuditRedaction]:
        stmt = select(AuditRedaction).order_by(AuditRedaction.redacted_at.desc()).limit(limit)
        if event_id is not None:
            stmt = stmt.where(AuditRedaction.event_id == event_id)
        return list((await self._session.execute(stmt)).scalars().all())

    async def query_for_export(
        self,
        *,
        resource_id: str | None,
        actor_id: str | None,
        include_archived: bool,
    ) -> list[tuple[AuditEvent | AuditEventArchive, bool]]:
        """Fetch all matching records ordered by sequence_number ASC for export."""
        active_stmt = select(AuditEvent)
        if resource_id is not None:
            active_stmt = active_stmt.where(AuditEvent.resource_id == resource_id)
        if actor_id is not None:
            active_stmt = active_stmt.where(AuditEvent.actor_id == actor_id)
        active_rows = list((await self._session.execute(active_stmt)).scalars().all())

        results: list[tuple[AuditEvent | AuditEventArchive, bool]] = [
            (r, False) for r in active_rows
        ]
        if include_archived:
            arch_stmt = select(AuditEventArchive)
            if resource_id is not None:
                arch_stmt = arch_stmt.where(AuditEventArchive.resource_id == resource_id)
            if actor_id is not None:
                arch_stmt = arch_stmt.where(AuditEventArchive.actor_id == actor_id)
            arch_rows = list((await self._session.execute(arch_stmt)).scalars().all())
            results.extend((r, True) for r in arch_rows)

        results.sort(key=lambda pair: pair[0].sequence_number)
        return results


def _to_verifiable_view(row: AuditEvent | AuditEventArchive) -> VerifiableRecordView:
    payload: dict[str, Any] = dict(row.payload)
    recorded_at: datetime = row.recorded_at
    occurred_at: datetime | None = row.occurred_at
    return VerifiableRecordView(
        sequence_number=row.sequence_number,
        event_id=row.event_id,
        event_type=row.event_type,
        actor_id=row.actor_id,
        resource_type=row.resource_type,
        resource_id=row.resource_id,
        payload=payload,
        integrity_envelope=row.integrity_envelope,
        previous_hash=row.previous_hash,
        record_hash=row.record_hash,
        recorded_at=recorded_at,
        occurred_at=occurred_at,
    )
