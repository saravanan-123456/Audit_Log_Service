"""Scenario B tests: retention archival, structured redaction, and offline export verification."""

import base64
import copy
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select, update

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.security import Role
from app.models.audit_event import AuditEvent, AuditEventArchive, AuditSensitiveField
from app.services.export_verifier import verify_export_bundle


async def test_scenario_b_retention_preserves_chain_and_detects_archive_tampering(
    db_and_app: tuple[DatabaseManager, FastAPI, Settings],
    client: AsyncClient,
    auth_headers: dict[str, dict[str, str]],
) -> None:
    db_manager, _, _ = db_and_app
    writer = auth_headers[Role.AUDIT_WRITER.value]
    reader = auth_headers[Role.AUDIT_READER.value]
    admin = auth_headers[Role.COMPLIANCE_ADMIN.value]

    created_events = []
    for i in range(3):
        r = await client.post(
            "/api/v1/audit/events",
            headers=writer,
            json={
                "eventType": "ACCOUNT_VIEW",
                "actorId": f"user-{i}",
                "resourceType": "CLIENT_ACCOUNT",
                "resourceId": "acct-ret-1",
                "payload": {"step": i},
            },
        )
        assert r.status_code == 201
        created_events.append(r.json())

    # Age events 1 and 2 beyond 30-day retention window while keeping integrity_envelope consistent
    old_ts = datetime.now(UTC) - timedelta(days=45)
    async with db_manager.session_factory() as s:
        from app.services.hash_chain_service import HashChainService

        rows = list(
            (
                await s.execute(select(AuditEvent).order_by(AuditEvent.sequence_number.asc()))
            )
            .scalars()
            .all()
        )
        prev_hash = rows[0].previous_hash
        for idx, row in enumerate(rows):
            if idx < 2:
                row.recorded_at = old_ts
            env = HashChainService.build_envelope(
                sequence_number=row.sequence_number,
                event_id=row.event_id,
                event_type=row.event_type,
                actor_id=row.actor_id,
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                recorded_at=row.recorded_at,
                occurred_at=row.occurred_at,
                public_payload=dict(row.payload),
                sensitive_commitments={},
                previous_hash=prev_hash,
            )
            row.previous_hash = prev_hash
            row.integrity_envelope = env.integrity_envelope
            row.record_hash = env.record_hash
            prev_hash = env.record_hash
        from app.models.chain_head import ChainHead

        head = (await s.execute(select(ChainHead).where(ChainHead.id == 1))).scalar_one()
        head.current_hash = prev_hash
        await s.commit()

    # Non-admin cannot execute retention
    assert (
        await client.post("/api/v1/audit/retention/run", headers=reader, json={})
    ).status_code == 403

    # Dry run shows 2 eligible
    dry = await client.post(
        "/api/v1/audit/retention/run",
        headers=admin,
        json={"dryRun": True},
    )
    assert dry.status_code == 200
    assert dry.json()["archivedCount"] == 2
    assert dry.json()["dryRun"] is True

    # Real retention run moves 2 events to archive + appends RETENTION_EXECUTED event (#4)
    run = await client.post(
        "/api/v1/audit/retention/run",
        headers=admin,
        json={"dryRun": False},
    )
    assert run.status_code == 200
    assert run.json()["archivedCount"] == 2
    assert run.json()["auditEventId"] is not None

    # Chain verification passes cleanly with archived records present (no false positive!)
    verify = await client.get("/api/v1/audit/verify", headers=reader)
    assert verify.status_code == 200
    vdata = verify.json()
    assert vdata["intact"] is True
    assert vdata["totalRecords"] == 4
    assert vdata["verifiedRecords"] == 4
    assert vdata["archivedRecords"] == 2
    assert vdata["activeRecords"] == 2

    # Tampering directly with an archived record MUST be detected
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEventArchive)
            .where(AuditEventArchive.sequence_number == 1)
            .values(actor_id="tampered-archive-actor")
        )
        await s.commit()

    tampered = await client.get("/api/v1/audit/verify", headers=reader)
    assert tampered.json()["intact"] is False
    assert tampered.json()["firstBrokenRecord"] == 1
    assert tampered.json()["violationType"] == "COLUMN_TAMPERING"


async def test_scenario_b_structured_redaction_and_verifiable_export(
    db_and_app: tuple[DatabaseManager, FastAPI, Settings],
    client: AsyncClient,
    auth_headers: dict[str, dict[str, str]],
) -> None:
    db_manager, _, settings = db_and_app
    writer = auth_headers[Role.AUDIT_WRITER.value]
    reader = auth_headers[Role.AUDIT_READER.value]
    admin = auth_headers[Role.COMPLIANCE_ADMIN.value]

    create_resp = await client.post(
        "/api/v1/audit/events",
        headers=writer,
        json={
            "eventType": "WIRE_TRANSFER",
            "actorId": "advisor-77",
            "resourceType": "CLIENT_ACCOUNT",
            "resourceId": "account-5001",
            "payload": {
                "action": "TRANSFER_INITIATED",
                "accountNumber": "9988776655",
                "ssn": "123-45-6789",
            },
            "sensitiveFields": ["accountNumber", "ssn"],
        },
    )
    assert create_resp.status_code == 201
    event = create_resp.json()
    event_id = event["eventId"]

    # Confirm DB audit_events.payload does NOT hold plaintext sensitive values
    async with db_manager.session_factory() as s:
        db_row = (
            await s.execute(select(AuditEvent).where(AuditEvent.event_id == event_id))
        ).scalar_one()
        assert "9988776655" not in str(db_row.payload)
        assert "123-45-6789" not in str(db_row.payload)
        assert db_row.payload["accountNumber"]["__sensitive"] is True
        assert db_row.payload["accountNumber"]["redacted"] is False

    # Non-admin cannot redact
    assert (
        await client.post(
            f"/api/v1/audit/events/{event_id}/redact",
            headers=reader,
            json={"fieldPaths": ["accountNumber"], "reason": "Unauthorized try"},
        )
    ).status_code == 403

    # Attempting to redact non-committed public field is rejected (would break chain)
    non_committed = await client.post(
        f"/api/v1/audit/events/{event_id}/redact",
        headers=admin,
        json={"fieldPaths": ["action"], "reason": "Trying public field"},
    )
    assert non_committed.status_code == 422

    # Authorized redaction of 'accountNumber'
    redact_resp = await client.post(
        f"/api/v1/audit/events/{event_id}/redact",
        headers=admin,
        json={"fieldPaths": ["accountNumber"], "reason": "GDPR customer erasure #104"},
    )
    assert redact_resp.status_code == 200
    rdata = redact_resp.json()
    assert rdata["chainIntegrityPreserved"] is True
    assert rdata["redactedFields"] == ["accountNumber"]

    # Verify encrypted_blob & nonce are destroyed for accountNumber, while ssn stays intact
    async with db_manager.session_factory() as s:
        sf_acct = (
            await s.execute(
                select(AuditSensitiveField).where(
                    AuditSensitiveField.event_id == event_id,
                    AuditSensitiveField.field_path == "accountNumber",
                )
            )
        ).scalar_one()
        assert sf_acct.is_redacted is True
        assert sf_acct.encrypted_blob is None
        assert sf_acct.nonce is None

    # Fetch event via API: accountNumber shows [REDACTED], ssn still decrypted
    fetched = (await client.get(f"/api/v1/audit/events/{event_id}", headers=reader)).json()
    assert fetched["isRedacted"] is True
    assert fetched["payload"]["accountNumber"]["value"] == "[REDACTED]"
    assert fetched["payload"]["accountNumber"]["redacted"] is True
    assert fetched["payload"]["ssn"]["value"] == "123-45-6789"
    assert fetched["payload"]["ssn"]["redacted"] is False

    # Full chain verification MUST remain intact after redaction + REDACTION_APPLIED event
    verify_after = (await client.get("/api/v1/audit/verify", headers=reader)).json()
    assert verify_after["intact"] is True
    assert verify_after["totalRecords"] == 2
    assert verify_after["verifiedRecords"] == 2

    # Export requires at least one filter
    assert (await client.get("/api/v1/audit/export", headers=reader)).status_code == 422

    # Bulk export for resourceId=account-5001
    exp_resp = await client.get(
        "/api/v1/audit/export?resourceId=account-5001",
        headers=reader,
    )
    assert exp_resp.status_code == 200
    bundle = exp_resp.json()
    assert bundle["manifest"]["recordCount"] == 1
    assert bundle["records"][0]["redactedFields"] == ["accountNumber"]
    assert "ssn" in bundle["records"][0]["revealedSensitiveFields"]

    # Independent offline verification succeeds with trusted Ed25519 public key
    offline_ok = verify_export_bundle(
        bundle, trusted_public_key_b64=settings.checkpoint_signing_public_key
    )
    assert offline_ok.valid is True
    assert offline_ok.verified_records == 1
    assert offline_ok.checkpoint_signature_valid is True
    assert offline_ok.manifest_signature_valid is True

    # Endpoint verification also succeeds
    api_verify = await client.post("/api/v1/audit/export/verify", headers=reader, json=bundle)
    assert api_verify.status_code == 200
    assert api_verify.json()["valid"] is True

    # Tampering exported record breaks offline verification
    tampered_actor = copy.deepcopy(bundle)
    tampered_actor["records"][0]["actorId"] = "forged-actor"
    res1 = verify_export_bundle(
        tampered_actor, trusted_public_key_b64=settings.checkpoint_signing_public_key
    )
    assert res1.valid is False

    # Tampering revealed sensitive value breaks commitment check
    tampered_secret = copy.deepcopy(bundle)
    tampered_secret["records"][0]["revealedSensitiveFields"]["ssn"]["value"] = "000-00-0000"
    res2 = verify_export_bundle(
        tampered_secret, trusted_public_key_b64=settings.checkpoint_signing_public_key
    )
    assert res2.valid is False

    # Wrong trusted Ed25519 public key fails signature verification
    other_pub = base64.b64encode(
        Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    ).decode("ascii")
    res3 = verify_export_bundle(bundle, trusted_public_key_b64=other_pub)
    assert res3.valid is False
    assert res3.checkpoint_signature_valid is False
    assert res3.manifest_signature_valid is False
