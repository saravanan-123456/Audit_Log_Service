"""Liveness and database readiness endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Response, status
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_app_settings, get_db_session
from app.core.config import Settings
from app.core.logging import get_logger

router = APIRouter(prefix="/health", tags=["Health"])
logger = get_logger(__name__)


class HealthResponse(BaseModel):
    status: str
    service: str
    environment: str


class ReadinessResponse(BaseModel):
    status: str
    database: str
    chain_head_initialized: bool


@router.get("", response_model=HealthResponse, summary="Liveness check")
async def health_check(
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> HealthResponse:
    """Return basic service liveness information."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        environment=settings.app_env,
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness check (database connectivity & chain_head)",
)
async def readiness_check(
    response: Response,
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> ReadinessResponse:
    """Verify database connectivity and chain_head initialization."""
    try:
        await db.execute(text("SELECT 1"))
        row = await db.execute(text("SELECT 1 FROM chain_head WHERE id = 1"))
        initialized = row.scalar_one_or_none() == 1
        if not initialized:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return ReadinessResponse(
                status="not_ready",
                database="connected",
                chain_head_initialized=False,
            )
        return ReadinessResponse(
            status="ready",
            database="connected",
            chain_head_initialized=True,
        )
    except Exception as exc:
        logger.warning("Readiness check failed", extra={"error": str(exc)})
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return ReadinessResponse(
            status="not_ready",
            database="unavailable",
            chain_head_initialized=False,
        )
