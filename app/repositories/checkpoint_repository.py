"""Repository for Ed25519-signed chain checkpoints."""

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_checkpoint import AuditCheckpoint


class CheckpointRepository:
    """Persists and retrieves signed chain-head checkpoints."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_sequence(self, sequence_number: int) -> AuditCheckpoint | None:
        stmt = select(AuditCheckpoint).where(AuditCheckpoint.sequence_number == sequence_number)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def create_checkpoint(
        self,
        *,
        sequence_number: int,
        head_hash: str,
        signature: str,
        algorithm: str,
        key_id: str,
    ) -> AuditCheckpoint:
        checkpoint = AuditCheckpoint(
            id=str(uuid4()),
            sequence_number=sequence_number,
            head_hash=head_hash,
            signature=signature,
            algorithm=algorithm,
            key_id=key_id,
            created_at=datetime.now(UTC),
        )
        self._session.add(checkpoint)
        await self._session.flush()
        return checkpoint

    async def list_recent(self, limit: int = 20) -> list[AuditCheckpoint]:
        stmt = (
            select(AuditCheckpoint)
            .order_by(AuditCheckpoint.sequence_number.desc())
            .limit(limit)
        )
        return list((await self._session.execute(stmt)).scalars().all())
