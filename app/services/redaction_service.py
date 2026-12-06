"""Structured redaction service preserving cryptographic hash-chain integrity."""

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError, ValidationFailureError
from app.core.logging import get_logger
from app.models.audit_event import AuditEvent, AuditRedaction
from app.repositories.audit_repository import AuditRepository, PreparedAuditAppend
from app.schemas.retention_schema import (
    RedactionHistoryItem,
    RedactionRequest,
    RedactionResponse,
)
from app.services.hash_chain_service import HashChainService

logger = get_logger(__name__)


class RedactionService:
    """Crypto-shreds sensitive encrypted blobs while keeping chain commitments intact."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._repo = AuditRepository(session)

    async def list_redactions(self, event_id: str | None = None) -> list[RedactionHistoryItem]:
        rows = await self._repo.list_redactions(event_id=event_id)
        return [RedactionHistoryItem.model_validate(r) for r in rows]

    async def redact_event_fields(
        self,
        event_id: str,
        request: RedactionRequest,
        *,
        redacted_by: str,
    ) -> RedactionResponse:
        normalized_paths = [
            p.removeprefix("payload.").strip() for p in request.field_paths if p.strip()
        ]
        if not normalized_paths:
            raise ValidationFailureError("At least one valid fieldPath must be provided")

        async with self._session.begin():
            found = await self._repo.get_by_event_id(event_id)
            if found is None:
                raise NotFoundError(f"Audit event '{event_id}' not found")
            event_row, _ = found

            sf_map = await self._repo.get_sensitive_fields_for_events([event_id])
            sf_by_path = {sf.field_path: sf for sf in sf_map.get(event_id, [])}

            for path in normalized_paths:
                if path not in sf_by_path:
                    raise ValidationFailureError(
                        f"Field '{path}' is not a committed sensitive field on event '{event_id}'. "
                        "Modifying non-committed fields would break the immutable hash chain."
                    )
                if sf_by_path[path].is_redacted:
                    raise ConflictError(f"Field '{path}' on event '{event_id}' is already redacted")

            now = datetime.now(UTC)
            updated_payload = dict(event_row.payload)
            for path in normalized_paths:
                sf = sf_by_path[path]
                # Irrecoverably destroy encrypted plaintext and salt while preserving commitment.
                sf.encrypted_blob = None
                sf.nonce = None
                sf.key_id = None
                sf.is_redacted = True
                sf.redacted_at = now
                updated_payload[path] = {
                    "__sensitive": True,
                    "redacted": True,
                    "commitment": sf.commitment,
                }

            event_row.payload = updated_payload
            event_row.is_redacted = True

            redaction_id = str(uuid4())
            self._session.add(
                AuditRedaction(
                    id=redaction_id,
                    event_id=event_id,
                    field_paths=normalized_paths,
                    reason=request.reason,
                    redacted_by=redacted_by,
                    redacted_at=now,
                )
            )

            audit_event_id = str(uuid4())

            def _build_redaction_audit_event(
                next_sequence: int, previous_hash: str
            ) -> PreparedAuditAppend:
                recorded_at = datetime.now(UTC)
                public_payload = {
                    "redactionId": redaction_id,
                    "targetEventId": event_id,
                    "fieldPaths": normalized_paths,
                    "reason": request.reason,
                }
                envelope = HashChainService.build_envelope(
                    sequence_number=next_sequence,
                    event_id=audit_event_id,
                    event_type="REDACTION_APPLIED",
                    actor_id=redacted_by,
                    resource_type="AUDIT_EVENT",
                    resource_id=event_id,
                    recorded_at=recorded_at,
                    occurred_at=None,
                    public_payload=public_payload,
                    sensitive_commitments={},
                    previous_hash=previous_hash,
                )
                chain_event = AuditEvent(
                    id=str(uuid4()),
                    event_id=audit_event_id,
                    sequence_number=next_sequence,
                    event_type="REDACTION_APPLIED",
                    actor_id=redacted_by,
                    resource_type="AUDIT_EVENT",
                    resource_id=event_id,
                    payload=public_payload,
                    integrity_envelope=envelope.integrity_envelope,
                    previous_hash=previous_hash,
                    record_hash=envelope.record_hash,
                    occurred_at=None,
                    recorded_at=recorded_at,
                    is_redacted=False,
                    created_at=recorded_at,
                )
                return PreparedAuditAppend(event=chain_event, sensitive_fields=[])

            await self._repo.append_with_chain_lock(_build_redaction_audit_event)

        logger.info(
            "Structured redaction applied",
            extra={
                "redaction_id": redaction_id,
                "target_event_id": event_id,
                "field_count": len(normalized_paths),
                "redacted_by": redacted_by,
            },
        )
        return RedactionResponse(
            redaction_id=redaction_id,
            event_id=event_id,
            redacted_fields=normalized_paths,
            reason=request.reason,
            redacted_by=redacted_by,
            redacted_at=now,
            audit_event_id=audit_event_id,
            chain_integrity_preserved=True,
        )
