"""Schemas for Scenario C compliance reporting and dashboard summary aggregations."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.utils.pagination import PaginationMeta


class AccountAccessRecord(BaseModel):
    """Normalized client-account access record for compliance reporting."""

    model_config = ConfigDict(populate_by_name=True)

    event_id: str = Field(alias="eventId")
    sequence_number: int = Field(alias="sequenceNumber")
    event_type: str = Field(alias="eventType")
    actor_id: str = Field(alias="actorId")
    account_id: str = Field(alias="accountId")
    client_id: str | None = Field(default=None, alias="clientId")
    action: str
    outcome: str
    source_ip: str | None = Field(default=None, alias="sourceIp")
    recorded_at: datetime = Field(alias="recordedAt")
    record_hash: str = Field(alias="recordHash")
    is_archived: bool = Field(alias="isArchived")
    is_redacted: bool = Field(alias="isRedacted")


class ComplianceSummary(BaseModel):
    """Aggregated counts across matching client-account access events."""

    model_config = ConfigDict(populate_by_name=True)

    total_matching_events: int = Field(alias="totalMatchingEvents")
    unique_actors: int = Field(alias="uniqueActors")
    unique_accounts: int = Field(alias="uniqueAccounts")
    by_action: dict[str, int] = Field(alias="byAction")
    by_outcome: dict[str, int] = Field(alias="byOutcome")


class ComplianceAccountAccessResponse(BaseModel):
    """Response for GET /api/v1/compliance/account-access."""

    model_config = ConfigDict(populate_by_name=True)

    normalized_requirement: str = Field(alias="normalizedRequirement")
    scope_disclaimer: str = Field(alias="scopeDisclaimer")
    summary: ComplianceSummary
    items: list[AccountAccessRecord]
    pagination: PaginationMeta


class CountBucket(BaseModel):
    """Name-count aggregation bucket for dashboard visualizations."""

    name: str
    count: int


class DashboardSummaryResponse(BaseModel):
    """Real-time aggregated metrics for the audit dashboard."""

    model_config = ConfigDict(populate_by_name=True)

    total_events: int = Field(alias="totalEvents")
    active_events: int = Field(alias="activeEvents")
    archived_events: int = Field(alias="archivedEvents")
    redacted_events: int = Field(alias="redactedEvents")
    chain_head_sequence: int = Field(alias="chainHeadSequence")
    chain_head_hash: str = Field(alias="chainHeadHash")
    events_by_type: list[CountBucket] = Field(alias="eventsByType")
    events_by_resource_type: list[CountBucket] = Field(alias="eventsByResourceType")
    events_by_day: list[CountBucket] = Field(alias="eventsByDay")
