"""Pydantic schemas for retention execution and structured redaction."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class RetentionRunRequest(BaseModel):
    """Optional parameters for triggering a retention archival run."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    retention_days: int | None = Field(default=None, alias="retentionDays", ge=1, le=36500)
    dry_run: bool = Field(default=False, alias="dryRun")


class RetentionRunResponse(BaseModel):
    """Result of executing or previewing a retention run."""

    model_config = ConfigDict(populate_by_name=True)

    run_id: str | None = Field(default=None, alias="runId")
    cutoff_timestamp: datetime = Field(alias="cutoffTimestamp")
    retention_days: int = Field(alias="retentionDays")
    archived_count: int = Field(alias="archivedCount")
    dry_run: bool = Field(alias="dryRun")
    executed_by: str = Field(alias="executedBy")
    executed_at: datetime = Field(alias="executedAt")
    audit_event_id: str | None = Field(default=None, alias="auditEventId")


class RetentionRunHistoryItem(BaseModel):
    """Historical retention run summary."""

    model_config = ConfigDict(populate_by_name=True, from_attributes=True)

    id: str
    cutoff_timestamp: datetime = Field(alias="cutoffTimestamp")
    retention_days: int = Field(alias="retentionDays")
    archived_count: int = Field(alias="archivedCount")
    executed_by: str = Field(alias="executedBy")
    executed_at: datetime = Field(alias="executedAt")


class RetentionStatusResponse(BaseModel):
    """Current retention policy configuration, counts, and run history."""

    model_config = ConfigDict(populate_by_name=True)

    configured_retention_days: int = Field(alias="configuredRetentionDays")
    cutoff_timestamp: datetime = Field(alias="cutoffTimestamp")
    active_events_count: int = Field(alias="activeEventsCount")
    archived_events_count: int = Field(alias="archivedEventsCount")
    eligible_for_archive_count: int = Field(alias="eligibleForArchiveCount")
    recent_runs: list[RetentionRunHistoryItem] = Field(alias="recentRuns")


class RedactionRequest(BaseModel):
    """Authorized request to irrecoverably redact committed sensitive payload fields."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    field_paths: list[str] = Field(alias="fieldPaths", min_length=1, max_length=50)
    reason: str = Field(min_length=5, max_length=500)


class RedactionResponse(BaseModel):
    """Result of applying structured redaction without breaking the hash chain."""

    model_config = ConfigDict(populate_by_name=True)

    redaction_id: str = Field(alias="redactionId")
    event_id: str = Field(alias="eventId")
    redacted_fields: list[str] = Field(alias="redactedFields")
    reason: str
    redacted_by: str = Field(alias="redactedBy")
    redacted_at: datetime = Field(alias="redactedAt")
    audit_event_id: str = Field(alias="auditEventId")
    chain_integrity_preserved: bool = Field(default=True, alias="chainIntegrityPreserved")


class RedactionHistoryItem(BaseModel):
    """Redaction audit record."""

    model_config = ConfigDict(populate_by_name=True, from_attributes=True)

    id: str
    event_id: str = Field(alias="eventId")
    field_paths: list[str] = Field(alias="fieldPaths")
    reason: str
    redacted_by: str = Field(alias="redactedBy")
    redacted_at: datetime = Field(alias="redactedAt")
