"""Singleton chain_head model used for serialized hash-chain appends."""

from datetime import UTC, datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ChainHead(Base):
    """Singleton row (id=1) tracking the latest sequence_number and record_hash."""

    __tablename__ = "chain_head"
    __table_args__ = (CheckConstraint("id = 1", name="ck_chain_head_singleton"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    current_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    current_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )
