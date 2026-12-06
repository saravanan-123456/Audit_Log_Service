"""PostgreSQL integration tests for SELECT FOR UPDATE concurrency & tampering."""

import asyncio
import os
import sys
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from app.core.constants import GENESIS_HASH
from app.core.database import Base, DatabaseManager
from app.core.security import Role, create_access_token
from app.main import create_app
from app.models.chain_head import ChainHead
from tests.conftest import build_test_settings


@pytest.fixture(scope="module")
def event_loop_policy() -> asyncio.AbstractEventLoopPolicy:
    if sys.platform == "win32":
        return asyncio.WindowsSelectorEventLoopPolicy()
    return asyncio.DefaultEventLoopPolicy()


def _get_postgres_url() -> str | None:
    env_url = os.environ.get("TEST_POSTGRES_URL")
    if env_url:
        return env_url
    try:
        import docker  # type: ignore[import-untyped]

        client = docker.from_env()
        client.ping()
        return "TESTCONTAINERS"
    except Exception:
        return None


@pytest.mark.asyncio
async def test_postgres_concurrent_appends_preserve_chain_integrity() -> None:
    """Verify concurrent POST /events under PostgreSQL SELECT FOR UPDATE never forks chain."""
    pg_source = _get_postgres_url()
    if pg_source is None:
        pytest.skip("PostgreSQL/Docker daemon unavailable; set TEST_POSTGRES_URL or start Docker.")

    container = None
    if pg_source == "TESTCONTAINERS":
        from testcontainers.postgres import PostgresContainer

        container = PostgresContainer("postgres:16-alpine")
        container.start()
        raw_url = container.get_connection_url().replace("postgresql+psycopg2://", "postgresql+psycopg://")
        if raw_url.startswith("postgresql://"):
            raw_url = raw_url.replace("postgresql://", "postgresql+psycopg://", 1)
        db_url = raw_url
    else:
        db_url = pg_source

    settings = build_test_settings(db_url)
    app = create_app(settings)
    db_manager = DatabaseManager(settings.database_url)
    app.state.db_manager = db_manager

    try:
        async with db_manager.engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)

        async with db_manager.session_factory() as s:
            s.add(
                ChainHead(
                    id=1,
                    current_sequence=0,
                    current_hash=GENESIS_HASH,
                    updated_at=datetime.now(UTC),
                )
            )
            await s.commit()

        writer_tok = create_access_token("pg_writer", Role.AUDIT_WRITER, settings)
        reader_tok = create_access_token("pg_reader", Role.AUDIT_READER, settings)
        writer_headers = {"Authorization": f"Bearer {writer_tok}"}
        reader_headers = {"Authorization": f"Bearer {reader_tok}"}

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
            async def _post_one(idx: int) -> int:
                r = await ac.post(
                    "/api/v1/audit/events",
                    headers=writer_headers,
                    json={
                        "eventType": "CONCURRENT_EVENT",
                        "actorId": f"worker-{idx}",
                        "resourceType": "ACCOUNT",
                        "resourceId": f"acct-{idx}",
                        "payload": {"worker": idx},
                    },
                )
                assert r.status_code == 201
                return int(r.json()["sequenceNumber"])

            sequences = await asyncio.gather(*[_post_one(i) for i in range(20)])
            assert sorted(sequences) == list(range(1, 21))

            verify = await ac.get("/api/v1/audit/verify", headers=reader_headers)
            assert verify.status_code == 200
            assert verify.json()["intact"] is True
            assert verify.json()["totalRecords"] == 20
            assert verify.json()["verifiedRecords"] == 20

            # Tamper directly in PostgreSQL and re-verify
            async with db_manager.session_factory() as s:
                await s.execute(
                    text(
                        "UPDATE audit_events SET actor_id = 'pg_hacker' "
                        "WHERE sequence_number = 10"
                    )
                )
                await s.commit()

            tampered = await ac.get("/api/v1/audit/verify", headers=reader_headers)
            assert tampered.json()["intact"] is False
            assert tampered.json()["firstBrokenRecord"] == 10
            assert tampered.json()["violationType"] == "COLUMN_TAMPERING"
    finally:
        await db_manager.dispose()
        if container is not None:
            container.stop()
