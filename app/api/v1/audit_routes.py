"""Append-only audit event ingestion, query, and chain verification endpoints."""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query, status
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_app_settings, get_db_session, require_roles
from app.core.config import Settings
from app.core.exceptions import ValidationFailureError
from app.core.security import AuthenticatedUser, Role
from app.repositories.audit_repository import AuditRepository
from app.schemas.audit_schema import (
    AuditEventCreate,
    AuditEventFilter,
    AuditEventListResponse,
    AuditEventResponse,
)
from app.schemas.verification_schema import VerificationResponse
from app.services.audit_service import AuditService
from app.services.verification_service import VerificationService
from app.utils.pagination import CursorPageParams

router = APIRouter(prefix="/audit", tags=["Audit Events"])


def _get_audit_service(
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> AuditService:
    return AuditService(AuditRepository(db), settings)


def _get_verification_service(
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> VerificationService:
    return VerificationService(AuditRepository(db))


@router.post(
    "/events",
    response_model=AuditEventResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Append an immutable audit event",
)
async def create_audit_event(
    body: AuditEventCreate,
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_WRITER, Role.COMPLIANCE_ADMIN)),
    ],
    service: Annotated[AuditService, Depends(_get_audit_service)],
) -> AuditEventResponse:
    """Append a new event to the tamper-evident hash chain."""
    return await service.create_event(body)


@router.get(
    "/events",
    response_model=AuditEventListResponse,
    summary="Query audit events with filters and cursor pagination",
)
async def list_audit_events(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    service: Annotated[AuditService, Depends(_get_audit_service)],
    actor_id: Annotated[str | None, Query(alias="actorId", max_length=128)] = None,
    resource_type: Annotated[str | None, Query(alias="resourceType", max_length=100)] = None,
    resource_id: Annotated[str | None, Query(alias="resourceId", max_length=128)] = None,
    event_type: Annotated[str | None, Query(alias="eventType", max_length=100)] = None,
    from_ts: Annotated[datetime | None, Query(alias="from")] = None,
    to_ts: Annotated[datetime | None, Query(alias="to")] = None,
    include_archived: Annotated[bool, Query(alias="includeArchived")] = False,
    cursor: Annotated[int | None, Query(ge=0)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    order: Annotated[Literal["asc", "desc"], Query()] = "desc",
) -> AuditEventListResponse:
    """Query audit events ordered deterministically by sequence_number."""
    try:
        filters = AuditEventFilter(
            actor_id=actor_id,
            resource_type=resource_type,
            resource_id=resource_id,
            event_type=event_type,
            from_ts=from_ts,
            to_ts=to_ts,
        )
    except PydanticValidationError as exc:
        raise ValidationFailureError(
            "Invalid query filter parameters",
            details={"errors": exc.errors()},
        ) from exc

    page = CursorPageParams(cursor=cursor, limit=limit, order=order)
    return await service.query_events(filters, page, include_archived=include_archived)


@router.get(
    "/events/{event_id}",
    response_model=AuditEventResponse,
    summary="Retrieve a single audit event by eventId",
)
async def get_audit_event(
    event_id: str,
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    service: Annotated[AuditService, Depends(_get_audit_service)],
) -> AuditEventResponse:
    """Fetch a single active or archived audit event by its UUID eventId."""
    return await service.get_event(event_id)


@router.get(
    "/verify",
    response_model=VerificationResponse,
    summary="Verify integrity of the complete audit hash chain",
)
async def verify_audit_chain(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    service: Annotated[VerificationService, Depends(_get_verification_service)],
) -> VerificationResponse:
    """Walk the full audit chain and report intact status or first inconsistency."""
    return await service.verify_chain()
