"""FastAPI application factory, middleware, and router registration."""

import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1 import (
    audit_routes,
    auth_routes,
    compliance_routes,
    export_routes,
    health_routes,
    retention_routes,
)
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger

logger = get_logger(__name__)


class _InMemoryRateLimiter:
    """Simple per-client sliding-window rate limiter for prototype API protection."""

    def __init__(self, max_requests_per_minute: int) -> None:
        self._max_requests = max_requests_per_minute
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, client_key: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        bucket = self._hits[client_key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self._max_requests:
            return False
        bucket.append(now)
        return True


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()
    configure_logging(resolved_settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        resolved_settings.validate_runtime_secrets()
        db_manager = DatabaseManager(resolved_settings.database_url)
        app.state.settings = resolved_settings
        app.state.db_manager = db_manager
        logger.info("Application startup complete", extra={"env": resolved_settings.app_env})
        try:
            yield
        finally:
            await db_manager.dispose()
            logger.info("Application shutdown complete")

    app = FastAPI(
        title=resolved_settings.app_name,
        version="0.1.0",
        description="Tamper-evident append-only audit log service with SHA-256 hash chain.",
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    rate_limiter = _InMemoryRateLimiter(resolved_settings.rate_limit_requests_per_minute)

    @app.middleware("http")
    async def security_guard_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > resolved_settings.max_request_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": {
                                "code": "PAYLOAD_TOO_LARGE",
                                "message": "Request body exceeds maximum allowed size",
                            }
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": {
                            "code": "INVALID_CONTENT_LENGTH",
                            "message": "Invalid Content-Length header",
                        }
                    },
                )

        if request.method in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > resolved_settings.max_request_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "PAYLOAD_TOO_LARGE",
                            "message": "Request body exceeds maximum allowed size",
                        }
                    },
                )

        if (
            resolved_settings.app_env != "test"
            and not request.url.path.startswith("/api/v1/health")
        ):
            client_host = request.client.host if request.client else "unknown"
            if not rate_limiter.allow(client_host):
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "code": "RATE_LIMIT_EXCEEDED",
                            "message": "Too many requests; please retry shortly",
                        }
                    },
                )

        return await call_next(request)

    register_exception_handlers(app)

    app.include_router(health_routes.router, prefix="/api/v1")
    app.include_router(auth_routes.router, prefix="/api/v1")
    app.include_router(audit_routes.router, prefix="/api/v1")
    app.include_router(retention_routes.router, prefix="/api/v1")
    app.include_router(export_routes.router, prefix="/api/v1")
    app.include_router(compliance_routes.router, prefix="/api/v1")

    return app


app = create_app()
