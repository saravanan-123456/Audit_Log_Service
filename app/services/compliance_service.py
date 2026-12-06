"""Compliance reporting (Scenario C) and dashboard summary aggregation service."""

import json
from collections import Counter
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.constants import GENESIS_HASH
from app.core.security import decrypt_aes_gcm
from app.models.audit_event import AuditEvent, AuditEventArchive, AuditSensitiveField
from app.repositories.audit_repository import AuditRepository
from app.schemas.compliance_schema import (
    AccountAccessRecord,
    ComplianceAccountAccessResponse,
    ComplianceSummary,
    CountBucket,
    DashboardSummaryResponse,
)
from app.utils.pagination import CursorPageParams, PaginationMeta

NORMALIZED_REQUIREMENT = (
    "The Audit Log Service shall record and retain an immutable, hash-chained audit event "
    "for every submitted access event targeting a CLIENT_ACCOUNT resource, capturing the "
    "actor, target account ID, optional client ID, action, outcome, and server-assigned UTC "
    "timestamp for authorized COMPLIANCE_ADMIN retrieval and export."
)

SCOPE_DISCLAIMER = (
    "Prototype scoped to events ingested with resourceType='CLIENT_ACCOUNT'. "
    "This report reflects recorded audit events only and does not guarantee capture "
    "completeness for uninstrumented external applications or regulatory certification."
)


class ComplianceService:
    """Produces scoped client-account access reports and dashboard summary metrics."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._repo = AuditRepository(session)

    async def get_account_access_report(
        self,
        *,
        from_ts: datetime | None,
        to_ts: datetime | None,
        actor_id: str | None,
        account_id: str | None,
        client_id: str | None,
        action: str | None,
        outcome: str | None,
        include_archived: bool,
        page: CursorPageParams,
    ) -> ComplianceAccountAccessResponse:
        active_stmt = select(AuditEvent).where(AuditEvent.resource_type == "CLIENT_ACCOUNT")
        if actor_id is not None:
            active_stmt = active_stmt.where(AuditEvent.actor_id == actor_id)
        if account_id is not None:
            active_stmt = active_stmt.where(AuditEvent.resource_id == account_id)
        if from_ts is not None:
            active_stmt = active_stmt.where(AuditEvent.recorded_at >= from_ts)
        if to_ts is not None:
            active_stmt = active_stmt.where(AuditEvent.recorded_at <= to_ts)

        active_rows = list((await self._session.execute(active_stmt)).scalars().all())
        combined: list[tuple[AuditEvent | AuditEventArchive, bool]] = [
            (r, False) for r in active_rows
        ]

        if include_archived:
            arch_stmt = select(AuditEventArchive).where(
                AuditEventArchive.resource_type == "CLIENT_ACCOUNT"
            )
            if actor_id is not None:
                arch_stmt = arch_stmt.where(AuditEventArchive.actor_id == actor_id)
            if account_id is not None:
                arch_stmt = arch_stmt.where(AuditEventArchive.resource_id == account_id)
            if from_ts is not None:
                arch_stmt = arch_stmt.where(AuditEventArchive.recorded_at >= from_ts)
            if to_ts is not None:
                arch_stmt = arch_stmt.where(AuditEventArchive.recorded_at <= to_ts)
            arch_rows = list((await self._session.execute(arch_stmt)).scalars().all())
            combined.extend((r, True) for r in arch_rows)

        event_ids = [r.event_id for r, _ in combined]
        sf_map = await self._repo.get_sensitive_fields_for_events(event_ids)

        normalized_records: list[AccountAccessRecord] = []
        for row, is_archived in combined:
            resolved_payload = _resolve_payload_fields(
                dict(row.payload),
                sf_map.get(row.event_id, []),
                self._settings.field_encryption_key,
            )
            rec_action = str(resolved_payload.get("action") or row.event_type)
            rec_outcome = str(resolved_payload.get("outcome") or "RECORDED")
            raw_client = resolved_payload.get("clientId")
            rec_client = str(raw_client) if raw_client is not None else None
            raw_ip = resolved_payload.get("ipAddress") or resolved_payload.get("sourceIp")
            rec_ip = str(raw_ip) if raw_ip is not None else None

            if client_id is not None and rec_client != client_id:
                continue
            if action is not None and rec_action.upper() != action.upper():
                continue
            if outcome is not None and rec_outcome.upper() != outcome.upper():
                continue

            normalized_records.append(
                AccountAccessRecord(
                    event_id=row.event_id,
                    sequence_number=row.sequence_number,
                    event_type=row.event_type,
                    actor_id=row.actor_id,
                    account_id=row.resource_id,
                    client_id=rec_client,
                    action=rec_action,
                    outcome=rec_outcome,
                    source_ip=rec_ip,
                    recorded_at=row.recorded_at,
                    record_hash=row.record_hash,
                    is_archived=is_archived,
                    is_redacted=row.is_redacted,
                )
            )

        normalized_records.sort(
            key=lambda item: item.sequence_number,
            reverse=(page.order == "desc"),
        )

        action_counts = Counter(item.action for item in normalized_records)
        outcome_counts = Counter(item.outcome for item in normalized_records)
        summary = ComplianceSummary(
            total_matching_events=len(normalized_records),
            unique_actors=len({item.actor_id for item in normalized_records}),
            unique_accounts=len({item.account_id for item in normalized_records}),
            by_action=dict(sorted(action_counts.items())),
            by_outcome=dict(sorted(outcome_counts.items())),
        )

        total_count = len(normalized_records)
        filtered_page = normalized_records
        if page.cursor is not None:
            if page.order == "desc":
                filtered_page = [r for r in filtered_page if r.sequence_number < page.cursor]
            else:
                filtered_page = [r for r in filtered_page if r.sequence_number > page.cursor]

        has_more = len(filtered_page) > page.limit
        items = filtered_page[: page.limit]
        next_cursor = items[-1].sequence_number if has_more and items else None

        return ComplianceAccountAccessResponse(
            normalized_requirement=NORMALIZED_REQUIREMENT,
            scope_disclaimer=SCOPE_DISCLAIMER,
            summary=summary,
            items=items,
            pagination=PaginationMeta(
                limit=page.limit,
                order=page.order,
                next_cursor=next_cursor,
                has_more=has_more,
                total_count=total_count,
            ),
        )

    async def get_dashboard_summary(self) -> DashboardSummaryResponse:
        active_rows = list((await self._session.execute(select(AuditEvent))).scalars().all())
        archived_rows = list(
            (await self._session.execute(select(AuditEventArchive))).scalars().all()
        )
        all_rows: list[AuditEvent | AuditEventArchive] = [*active_rows, *archived_rows]

        chain_head = await self._repo.get_chain_head()
        head_seq = chain_head.current_sequence if chain_head is not None else 0
        head_hash = chain_head.current_hash if chain_head is not None else GENESIS_HASH

        by_type = Counter(row.event_type for row in all_rows)
        by_resource = Counter(row.resource_type for row in all_rows)
        by_day = Counter(row.recorded_at.strftime("%Y-%m-%d") for row in all_rows)
        redacted_count = sum(1 for row in all_rows if row.is_redacted)

        return DashboardSummaryResponse(
            total_events=len(all_rows),
            active_events=len(active_rows),
            archived_events=len(archived_rows),
            redacted_events=redacted_count,
            chain_head_sequence=head_seq,
            chain_head_hash=head_hash,
            events_by_type=[
                CountBucket(name=k, count=v) for k, v in by_type.most_common(10)
            ],
            events_by_resource_type=[
                CountBucket(name=k, count=v) for k, v in by_resource.most_common(10)
            ],
            events_by_day=[
                CountBucket(name=k, count=by_day[k]) for k in sorted(by_day.keys())[-14:]
            ],
        )


def _resolve_payload_fields(
    raw_payload: dict[str, Any],
    sensitive_rows: list[AuditSensitiveField],
    encryption_key: str,
) -> dict[str, Any]:
    resolved = dict(raw_payload)
    for sf in sensitive_rows:
        if sf.is_redacted or sf.encrypted_blob is None or sf.nonce is None:
            resolved[sf.field_path] = "[REDACTED]"
        else:
            decrypted = decrypt_aes_gcm(sf.encrypted_blob, sf.nonce, encryption_key)
            secret_obj = json.loads(decrypted.decode("utf-8"))
            resolved[sf.field_path] = secret_obj["value"]
    return resolved


def validate_compliance_order(order: str) -> Literal["asc", "desc"]:
    return "asc" if order == "asc" else "desc"
