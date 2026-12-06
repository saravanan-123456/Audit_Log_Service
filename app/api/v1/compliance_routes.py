"""Scenario C compliance reporting and dashboard summary API routes."""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import ValidationError as PydanticValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_app_settings, get_db_session, require_roles
from app.core.config import Settings
from app.core.exceptions import ValidationFailureError
from app.core.security import AuthenticatedUser, Role
from app.schemas.audit_schema import AuditEventFilter
from app.schemas.compliance_schema import (
    ComplianceAccountAccessResponse,
    DashboardSummaryResponse,
)
from app.services.compliance_service import ComplianceService
from app.utils.pagination import CursorPageParams

router = APIRouter(tags=["Compliance & Dashboard"])


@router.get(
    "/compliance/account-access",
    response_model=ComplianceAccountAccessResponse,
    summary="Scenario C: Query client-account access audit report (COMPLIANCE_ADMIN only)",
)
async def get_client_account_access_report(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.COMPLIANCE_ADMIN)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    from_ts: Annotated[datetime | None, Query(alias="from")] = None,
    to_ts: Annotated[datetime | None, Query(alias="to")] = None,
    actor_id: Annotated[str | None, Query(alias="actorId", max_length=128)] = None,
    account_id: Annotated[str | None, Query(alias="accountId", max_length=128)] = None,
    client_id: Annotated[str | None, Query(alias="clientId", max_length=128)] = None,
    action: Annotated[str | None, Query(max_length=64)] = None,
    outcome: Annotated[str | None, Query(max_length=64)] = None,
    include_archived: Annotated[bool, Query(alias="includeArchived")] = True,
    cursor: Annotated[int | None, Query(ge=0)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    order: Annotated[Literal["asc", "desc"], Query()] = "desc",
) -> ComplianceAccountAccessResponse:
    try:
        AuditEventFilter(from_ts=from_ts, to_ts=to_ts)
    except PydanticValidationError as exc:
        raise ValidationFailureError(
            "Invalid time range parameters",
            details={"errors": exc.errors()},
        ) from exc

    page = CursorPageParams(cursor=cursor, limit=limit, order=order)
    return await ComplianceService(db, settings).get_account_access_report(
        from_ts=from_ts,
        to_ts=to_ts,
        actor_id=actor_id,
        account_id=account_id,
        client_id=client_id,
        action=action,
        outcome=outcome,
        include_archived=include_archived,
        page=page,
    )


@router.get(
    "/audit/summary",
    response_model=DashboardSummaryResponse,
    summary="Aggregated metrics and chart breakdowns for the audit dashboard",
)
async def get_dashboard_summary(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> DashboardSummaryResponse:
    return await ComplianceService(db, settings).get_dashboard_summary()
