"""Pydantic v2 schemas for audit event ingestion and querying."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.utils.canonicalization import CanonicalizationError, normalize_for_canonical_json
from app.utils.pagination import PaginationMeta


class AuditEventCreate(BaseModel):
    """Request payload for appending an immutable audit event."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    event_type: str = Field(
        alias="eventType",
        min_length=1,
        max_length=100,
        pattern=r"^[A-Za-z0-9_.:-]+$",
    )
    actor_id: str = Field(alias="actorId", min_length=1, max_length=128)
    resource_type: str = Field(alias="resourceType", min_length=1, max_length=100)
    resource_id: str = Field(alias="resourceId", min_length=1, max_length=128)
    payload: dict[str, Any]
    timestamp: datetime | None = Field(default=None)
    sensitive_fields: list[str] = Field(default_factory=list, alias="sensitiveFields")

    @field_validator("actor_id", "resource_type", "resource_id")
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank or whitespace-only")
        return stripped

    @field_validator("timestamp")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("timestamp must include an explicit timezone offset (e.g. 'Z')")
        return value

    @field_validator("payload")
    @classmethod
    def validate_canonical_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            normalized = normalize_for_canonical_json(value)
        except CanonicalizationError as exc:
            raise ValueError(str(exc)) from exc
        if not isinstance(normalized, dict):
            raise ValueError("payload must be a JSON object")
        return normalized


class AuditEventResponse(BaseModel):
    """Serialized audit event record returned by API endpoints."""

    model_config = ConfigDict(populate_by_name=True, from_attributes=True)

    id: str
    event_id: str = Field(alias="eventId")
    sequence_number: int = Field(alias="sequenceNumber")
    event_type: str = Field(alias="eventType")
    actor_id: str = Field(alias="actorId")
    resource_type: str = Field(alias="resourceType")
    resource_id: str = Field(alias="resourceId")
    payload: dict[str, Any]
    previous_hash: str = Field(alias="previousHash")
    record_hash: str = Field(alias="recordHash")
    occurred_at: datetime | None = Field(default=None, alias="occurredAt")
    recorded_at: datetime = Field(alias="recordedAt")
    is_redacted: bool = Field(default=False, alias="isRedacted")
    is_archived: bool = Field(default=False, alias="isArchived")


class AuditEventListResponse(BaseModel):
    """Paginated response wrapper for audit event queries."""

    model_config = ConfigDict(populate_by_name=True)

    items: list[AuditEventResponse]
    pagination: PaginationMeta


class AuditEventFilter(BaseModel):
    """Validated query filter parameters."""

    actor_id: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    event_type: str | None = None
    from_ts: datetime | None = None
    to_ts: datetime | None = None

    @model_validator(mode="after")
    def validate_time_range(self) -> "AuditEventFilter":
        if self.from_ts is not None and self.from_ts.tzinfo is None:
            raise ValueError("'from' timestamp must include timezone offset")
        if self.to_ts is not None and self.to_ts.tzinfo is None:
            raise ValueError("'to' timestamp must include timezone offset")
        if self.from_ts is not None and self.to_ts is not None and self.from_ts > self.to_ts:
            raise ValueError("'from' timestamp must be less than or equal to 'to' timestamp")
        return self
