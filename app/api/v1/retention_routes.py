"""Retention execution, status, and authorized structured redaction endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_app_settings, get_db_session, require_roles
from app.core.config import Settings
from app.core.security import AuthenticatedUser, Role
from app.schemas.retention_schema import (
    RedactionHistoryItem,
    RedactionRequest,
    RedactionResponse,
    RetentionRunRequest,
    RetentionRunResponse,
    RetentionStatusResponse,
)
from app.services.redaction_service import RedactionService
from app.services.retention_service import RetentionService

router = APIRouter(prefix="/audit", tags=["Retention & Redaction"])


@router.get(
    "/retention/status",
    response_model=RetentionStatusResponse,
    summary="Inspect retention policy configuration, archive counts, and recent runs",
)
async def get_retention_status(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> RetentionStatusResponse:
    return await RetentionService(db, settings).get_status()


@router.post(
    "/retention/run",
    response_model=RetentionRunResponse,
    summary="Execute configurable retention archival policy",
)
async def run_retention_policy(
    current_user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.COMPLIANCE_ADMIN)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    body: RetentionRunRequest | None = None,
) -> RetentionRunResponse:
    req = body or RetentionRunRequest()
    return await RetentionService(db, settings).execute_retention(
        req, executed_by=current_user.username
    )


@router.post(
    "/events/{event_id}/redact",
    response_model=RedactionResponse,
    summary="Apply authorized structured redaction without breaking hash chain",
)
async def redact_audit_event(
    event_id: str,
    body: RedactionRequest,
    current_user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.COMPLIANCE_ADMIN)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> RedactionResponse:
    return await RedactionService(db).redact_event_fields(
        event_id, body, redacted_by=current_user.username
    )


@router.get(
    "/redactions",
    response_model=list[RedactionHistoryItem],
    summary="List authorized redaction audit trail",
)
async def list_redactions(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    event_id: Annotated[str | None, Query(alias="eventId")] = None,
) -> list[RedactionHistoryItem]:
    return await RedactionService(db).list_redactions(event_id=event_id)
