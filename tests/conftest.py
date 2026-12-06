"""Shared pytest fixtures for unit, API, and security tests."""

import asyncio
import base64
import os
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.core.constants import GENESIS_HASH
from app.core.database import Base, DatabaseManager
from app.core.security import Role, create_access_token, hash_password
from app.main import create_app
from app.models.audit_checkpoint import ServiceUser
from app.models.chain_head import ChainHead


def build_test_settings(database_url: str) -> Settings:
    """Create isolated Settings with freshly generated ephemeral cryptographic keys."""
    ed_priv = Ed25519PrivateKey.generate()
    ed_priv_b64 = base64.b64encode(ed_priv.private_bytes_raw()).decode("ascii")
    ed_pub_b64 = base64.b64encode(ed_priv.public_key().public_bytes_raw()).decode("ascii")
    aes_key_b64 = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    jwt_secret = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")

    return Settings(
        app_env="test",
        log_level="WARNING",
        database_url=database_url,
        jwt_secret_key=jwt_secret,
        field_encryption_key=aes_key_b64,
        checkpoint_signing_private_key=ed_priv_b64,
        checkpoint_signing_public_key=ed_pub_b64,
        retention_days=30,
    )


@pytest.fixture
async def db_and_app(
    tmp_path: Path,
) -> AsyncIterator[tuple[DatabaseManager, FastAPI, Settings]]:
    """Provide an isolated database, initialized schema, and FastAPI app per test."""
    db_file = tmp_path / "test_audit.db"
    settings = build_test_settings(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    app = create_app(settings)
    db_manager = DatabaseManager(settings.database_url)
    app.state.db_manager = db_manager

    async with db_manager.engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with db_manager.session_factory() as session:
        session.add(
            ChainHead(
                id=1,
                current_sequence=0,
                current_hash=GENESIS_HASH,
                updated_at=datetime.now(UTC),
            )
        )
        session.add_all(
            [
                ServiceUser(
                    username="writer_user",
                    password_hash=hash_password("writer-test-pass"),
                    role=Role.AUDIT_WRITER.value,
                    is_active=True,
                ),
                ServiceUser(
                    username="reader_user",
                    password_hash=hash_password("reader-test-pass"),
                    role=Role.AUDIT_READER.value,
                    is_active=True,
                ),
                ServiceUser(
                    username="admin_user",
                    password_hash=hash_password("admin-test-pass"),
                    role=Role.COMPLIANCE_ADMIN.value,
                    is_active=True,
                ),
            ]
        )
        await session.commit()

    try:
        yield db_manager, app, settings
    finally:
        await db_manager.dispose()


@pytest.fixture
async def client(
    db_and_app: tuple[DatabaseManager, FastAPI, Settings],
) -> AsyncIterator[AsyncClient]:
    """Return an httpx AsyncClient wired directly to the FastAPI ASGI app."""
    _, app, _ = db_and_app
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
def auth_headers(
    db_and_app: tuple[DatabaseManager, FastAPI, Settings],
) -> dict[str, dict[str, str]]:
    """Return Bearer Authorization headers per role."""
    _, _, settings = db_and_app
    writer_tok = create_access_token("writer_user", Role.AUDIT_WRITER, settings)
    reader_tok = create_access_token("reader_user", Role.AUDIT_READER, settings)
    admin_tok = create_access_token("admin_user", Role.COMPLIANCE_ADMIN, settings)
    return {
        Role.AUDIT_WRITER.value: {"Authorization": f"Bearer {writer_tok}"},
        Role.AUDIT_READER.value: {"Authorization": f"Bearer {reader_tok}"},
        Role.COMPLIANCE_ADMIN.value: {"Authorization": f"Bearer {admin_tok}"},
    }
