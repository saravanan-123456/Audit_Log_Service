"""PostgreSQL repository for append-only audit events, chain_head locking, and queries."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.models.audit_event import AuditEvent, AuditEventArchive, AuditSensitiveField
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
    ) -> tuple[list[AuditEvent], int, int | None, bool]:
        """Query active audit events with parameterized filters and cursor pagination."""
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
        items = rows[: page.limit]
        next_cursor = items[-1].sequence_number if has_more and items else None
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
        stmt: Select[tuple[AuditEvent]],
        model: type[AuditEvent],
        filters: AuditEventFilter,
    ) -> Select[tuple[AuditEvent]]:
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
