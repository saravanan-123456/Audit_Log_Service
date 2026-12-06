"""Verifiable bulk export and bundle verification endpoints."""

from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_app_settings, get_db_session, require_roles
from app.core.config import Settings
from app.core.security import AuthenticatedUser, Role
from app.schemas.export_schema import ExportBundleResponse, ExportVerifyResult
from app.services.export_service import ExportService
from app.services.export_verifier import verify_export_bundle

router = APIRouter(prefix="/audit", tags=["Bulk Export"])


@router.get(
    "/export",
    response_model=ExportBundleResponse,
    summary="Export filtered audit records as a self-contained verifiable bundle",
)
async def export_audit_bundle(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    resource_id: Annotated[str | None, Query(alias="resourceId", max_length=128)] = None,
    actor_id: Annotated[str | None, Query(alias="actorId", max_length=128)] = None,
    include_archived: Annotated[bool, Query(alias="includeArchived")] = True,
) -> ExportBundleResponse:
    return await ExportService(db, settings).export_bundle(
        resource_id=resource_id,
        actor_id=actor_id,
        include_archived=include_archived,
    )


@router.post(
    "/export/verify",
    response_model=ExportVerifyResult,
    summary="Verify a previously exported audit bundle against trusted public key",
)
async def verify_exported_bundle_endpoint(
    _user: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.AUDIT_READER, Role.COMPLIANCE_ADMIN)),
    ],
    settings: Annotated[Settings, Depends(get_app_settings)],
    bundle: Annotated[dict[str, Any], Body(...)],
) -> ExportVerifyResult:
    """Verify an exported bundle using the server's configured trusted Ed25519 public key."""
    return verify_export_bundle(
        bundle, trusted_public_key_b64=settings.checkpoint_signing_public_key
    )
