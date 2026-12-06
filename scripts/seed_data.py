"""Seed local development users and sample audit events."""

import asyncio
import os
from datetime import UTC, datetime

from sqlalchemy import select

from app.core.config import get_settings
from app.core.constants import GENESIS_HASH
from app.core.database import DatabaseManager
from app.core.security import Role, hash_password
from app.models.audit_checkpoint import ServiceUser
from app.models.chain_head import ChainHead
from app.repositories.audit_repository import AuditRepository
from app.schemas.audit_schema import AuditEventCreate
from app.services.audit_service import AuditService


async def main() -> None:
    settings = get_settings()
    db_manager = DatabaseManager(settings.database_url)

    dev_users = [
        (
            "audit_writer",
            os.environ.get("SEED_WRITER_PASSWORD", "WriterDevPass!2026"),
            Role.AUDIT_WRITER.value,
        ),
        (
            "audit_reader",
            os.environ.get("SEED_READER_PASSWORD", "ReaderDevPass!2026"),
            Role.AUDIT_READER.value,
        ),
        (
            "compliance_admin",
            os.environ.get("SEED_ADMIN_PASSWORD", "AdminDevPass!2026"),
            Role.COMPLIANCE_ADMIN.value,
        ),
    ]

    try:
        async with db_manager.session_factory() as session:
            head = (
                await session.execute(select(ChainHead).where(ChainHead.id == 1))
            ).scalar_one_or_none()
            if head is None:
                session.add(
                    ChainHead(
                        id=1,
                        current_sequence=0,
                        current_hash=GENESIS_HASH,
                        updated_at=datetime.now(UTC),
                    )
                )

            for username, password, role in dev_users:
                stmt = select(ServiceUser).where(ServiceUser.username == username)
                existing = (await session.execute(stmt)).scalar_one_or_none()
                if existing is None:
                    session.add(
                        ServiceUser(
                            username=username,
                            password_hash=hash_password(password),
                            role=role,
                            is_active=True,
                        )
                    )
            await session.commit()

            sample_events = [
                AuditEventCreate(
                    event_type="USER_LOGIN",
                    actor_id="advisor-101",
                    resource_type="CLIENT_ACCOUNT",
                    resource_id="account-5001",
                    payload={"action": "LOGIN_SUCCESS", "outcome": "SUCCESS"},
                ),
                AuditEventCreate(
                    event_type="CLIENT_ACCOUNT_VIEW",
                    actor_id="advisor-101",
                    resource_type="CLIENT_ACCOUNT",
                    resource_id="account-5001",
                    payload={
                        "action": "VIEW",
                        "outcome": "SUCCESS",
                        "clientId": "client-9001",
                    },
                ),
                AuditEventCreate(
                    event_type="CLIENT_ACCOUNT_EXPORT",
                    actor_id="analyst-202",
                    resource_type="CLIENT_ACCOUNT",
                    resource_id="account-5002",
                    payload={
                        "action": "EXPORT",
                        "outcome": "DENIED",
                        "clientId": "client-9002",
                    },
                ),
            ]
            for ev in sample_events:
                async with db_manager.session_factory() as ev_session:
                    ev_service = AuditService(AuditRepository(ev_session), settings)
                    await ev_service.create_event(ev)

        print("Seeded development users and 3 sample audit events.")
    finally:
        await db_manager.dispose()


if __name__ == "__main__":
    asyncio.run(main())
