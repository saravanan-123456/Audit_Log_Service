"""Schemas for cryptographic hash-chain verification responses."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ViolationType(StrEnum):
    """Enumeration of integrity violations detectable by chain verification."""

    GENESIS_MISMATCH = "GENESIS_MISMATCH"
    PREVIOUS_HASH_MISMATCH = "PREVIOUS_HASH_MISMATCH"
    HASH_MISMATCH = "HASH_MISMATCH"
    COLUMN_TAMPERING = "COLUMN_TAMPERING"
    ENVELOPE_CORRUPTED = "ENVELOPE_CORRUPTED"
    MISSING_SEQUENCE = "MISSING_SEQUENCE"
    SEQUENCE_MISMATCH = "SEQUENCE_MISMATCH"


class VerificationResponse(BaseModel):
    """Result returned by GET /api/v1/audit/verify."""

    model_config = ConfigDict(populate_by_name=True)

    intact: bool
    total_records: int = Field(alias="totalRecords")
    verified_records: int = Field(alias="verifiedRecords")
    first_broken_record: int | None = Field(default=None, alias="firstBrokenRecord")
    violation_type: ViolationType | None = Field(default=None, alias="violationType")
    message: str
    active_records: int = Field(default=0, alias="activeRecords")
    archived_records: int = Field(default=0, alias="archivedRecords")
