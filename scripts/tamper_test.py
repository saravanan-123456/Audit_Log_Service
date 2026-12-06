"""Repeatable direct database tampering demonstration script."""

import asyncio

from sqlalchemy import update

from app.core.config import get_settings
from app.core.database import DatabaseManager
from app.models.audit_event import AuditEvent
from app.repositories.audit_repository import AuditRepository
from app.schemas.audit_schema import AuditEventCreate
from app.services.audit_service import AuditService
from app.services.verification_service import VerificationService


async def main() -> None:
    settings = get_settings()
    db_manager = DatabaseManager(settings.database_url)

    try:
        async with db_manager.session_factory() as session:
            audit_service = AuditService(AuditRepository(session), settings)
            verify_service = VerificationService(AuditRepository(session))

            e1 = await audit_service.create_event(
                AuditEventCreate(
                    event_type="TAMPER_DEMO",
                    actor_id="demo-user",
                    resource_type="ACCOUNT",
                    resource_id="demo-acct-1",
                    payload={"step": "before_tamper"},
                )
            )
            before = await verify_service.verify_chain()
            print("Before tamper:", before.model_dump(by_alias=True))

            await session.execute(
                update(AuditEvent)
                .where(AuditEvent.sequence_number == e1.sequence_number)
                .values(actor_id="unauthorized-editor")
            )
            await session.commit()

            after = await verify_service.verify_chain()
            print("After tamper:", after.model_dump(by_alias=True))
    finally:
        await db_manager.dispose()


if __name__ == "__main__":
    asyncio.run(main())
