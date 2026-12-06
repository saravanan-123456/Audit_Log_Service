"""Authentication endpoints for prototype RBAC token issuance."""

from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import get_app_settings, get_current_user, get_db_session
from app.core.config import Settings
from app.core.exceptions import AuthenticationError
from app.core.logging import get_logger
from app.core.security import (
    AuthenticatedUser,
    Role,
    create_access_token,
    verify_password,
)
from app.models.audit_checkpoint import ServiceUser

router = APIRouter(prefix="/auth", tags=["Authentication"])
logger = get_logger(__name__)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token scheme name, not a credential
    username: str
    role: Role


@router.post("/token", response_model=TokenResponse, summary="Obtain JWT access token")
async def login_for_access_token(
    body: LoginRequest,
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> TokenResponse:
    """Authenticate service user credentials and issue a signed JWT."""
    stmt = select(ServiceUser).where(ServiceUser.username == body.username)
    user = (await db.execute(stmt)).scalar_one_or_none()
    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        logger.warning("Failed login attempt", extra={"username": body.username})
        raise AuthenticationError("Invalid username or password")

    role = Role(user.role)
    token = create_access_token(user.username, role, settings)
    logger.info("User authenticated", extra={"username": user.username, "role": role.value})
    return TokenResponse(
        access_token=token,
        username=user.username,
        role=role,
    )


@router.get("/me", response_model=AuthenticatedUser, summary="Get current authenticated user")
async def read_current_user(
    current_user: Annotated[AuthenticatedUser, Depends(get_current_user)],
) -> AuthenticatedUser:
    """Return the authenticated caller's username and role."""
    return current_user
