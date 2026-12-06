"""FastAPI dependency injection helpers for database sessions and RBAC."""

from collections.abc import AsyncGenerator, Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import AuthenticatedUser, Role, decode_access_token

_bearer_scheme = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    """Return Settings attached to app state or cached settings."""
    settings = getattr(request.app.state, "settings", None)
    if isinstance(settings, Settings):
        return settings
    return get_settings()


async def get_db_session(request: Request) -> AsyncGenerator[AsyncSession, None]:
    """Yield an async database session from the application's DatabaseManager."""
    db_manager: DatabaseManager = request.app.state.db_manager
    async for session in db_manager.session():
        yield session


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> AuthenticatedUser:
    """Authenticate caller from Bearer JWT."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Missing bearer authentication token")
    return decode_access_token(credentials.credentials, settings)


def require_roles(*allowed_roles: Role) -> Callable[..., AuthenticatedUser]:
    """Return a dependency enforcing that the caller holds one of the allowed roles."""

    def _checker(
        current_user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    ) -> AuthenticatedUser:
        if current_user.role not in allowed_roles:
            raise AuthorizationError(
                "Insufficient permissions for this operation",
                details={"requiredRoles": [r.value for r in allowed_roles]},
            )
        return current_user

    return _checker
