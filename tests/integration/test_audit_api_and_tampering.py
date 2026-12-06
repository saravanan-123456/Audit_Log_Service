"""API, RBAC, Scenario A workflow, and direct database tampering tests."""

import json
from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import delete, update

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.security import Role
from app.models.audit_event import AuditEvent


async def _create_sample_event(
    client: AsyncClient,
    headers: dict[str, str],
    *,
    event_type: str = "USER_LOGIN",
    actor_id: str = "user-1001",
    resource_type: str = "ACCOUNT",
    resource_id: str = "account-5001",
    action: str = "LOGIN_SUCCESS",
) -> dict[str, object]:
    resp = await client.post(
        "/api/v1/audit/events",
        headers=headers,
        json={
            "eventType": event_type,
            "actorId": actor_id,
            "resourceType": resource_type,
            "resourceId": resource_id,
            "payload": {"ipAddress": "192.168.1.10", "action": action},
        },
    )
    assert resp.status_code == 201
    result: dict[str, object] = resp.json()
    return result


async def test_append_only_methods_rejected_and_rbac_enforced(
    client: AsyncClient,
    auth_headers: dict[str, dict[str, str]],
) -> None:
    writer = auth_headers[Role.AUDIT_WRITER.value]
    reader = auth_headers[Role.AUDIT_READER.value]

    # Reader cannot create events
    forbidden_write = await client.post(
        "/api/v1/audit/events",
        headers=reader,
        json={
            "eventType": "USER_LOGIN",
            "actorId": "u1",
            "resourceType": "ACCOUNT",
            "resourceId": "a1",
            "payload": {"action": "VIEW"},
        },
    )
    assert forbidden_write.status_code == 403

    created = await _create_sample_event(client, writer)

    # Writer cannot read or verify events
    assert (await client.get("/api/v1/audit/events", headers=writer)).status_code == 403
    assert (await client.get("/api/v1/audit/verify", headers=writer)).status_code == 403

    # Update and delete methods must not exist
    event_id = created["eventId"]
    assert (await client.put(f"/api/v1/audit/events/{event_id}", headers=writer)).status_code == 405
    assert (
        await client.patch(f"/api/v1/audit/events/{event_id}", headers=writer)
    ).status_code == 405
    assert (
        await client.delete(f"/api/v1/audit/events/{event_id}", headers=writer)
    ).status_code == 405


async def test_input_validation_oversized_and_malformed_json(
    client: AsyncClient,
    auth_headers: dict[str, dict[str, str]],
) -> None:
    writer = auth_headers[Role.AUDIT_WRITER.value]

    # Missing required field
    missing = await client.post(
        "/api/v1/audit/events",
        headers=writer,
        json={"eventType": "USER_LOGIN", "actorId": "u1"},
    )
    assert missing.status_code == 422

    # Naive timestamp rejected
    naive_ts = await client.post(
        "/api/v1/audit/events",
        headers=writer,
        json={
            "eventType": "USER_LOGIN",
            "actorId": "u1",
            "resourceType": "ACCOUNT",
            "resourceId": "a1",
            "payload": {"ok": True},
            "timestamp": "2026-12-06T10:00:00",
        },
    )
    assert naive_ts.status_code == 422

    # Malformed JSON
    malformed = await client.post(
        "/api/v1/audit/events",
        headers={**writer, "Content-Type": "application/json"},
        content="{bad json",
    )
    assert malformed.status_code == 422

    # Oversized payload (>256 KB)
    huge_text = "x" * 300_000
    oversized = await client.post(
        "/api/v1/audit/events",
        headers=writer,
        content=json.dumps(
            {
                "eventType": "USER_LOGIN",
                "actorId": "u1",
                "resourceType": "ACCOUNT",
                "resourceId": "a1",
                "payload": {"blob": huge_text},
            }
        ),
    )
    assert oversized.status_code == 413


async def test_query_filters_and_cursor_pagination(
    client: AsyncClient,
    auth_headers: dict[str, dict[str, str]],
) -> None:
    writer = auth_headers[Role.AUDIT_WRITER.value]
    reader = auth_headers[Role.AUDIT_READER.value]

    e1 = await _create_sample_event(client, writer, actor_id="alice", resource_id="acct-1")
    e2 = await _create_sample_event(client, writer, actor_id="bob", resource_id="acct-2")
    e3 = await _create_sample_event(
        client, writer, actor_id="alice", resource_id="acct-1", event_type="RECORD_UPDATED"
    )
    assert e1["sequenceNumber"] == 1
    assert e2["sequenceNumber"] == 2
    assert e3["sequenceNumber"] == 3

    # Filter by actorId + pagination
    p1 = await client.get("/api/v1/audit/events?actorId=alice&limit=1&order=asc", headers=reader)
    assert p1.status_code == 200
    body1 = p1.json()
    assert body1["pagination"]["totalCount"] == 2
    assert body1["pagination"]["hasMore"] is True
    assert body1["items"][0]["sequenceNumber"] == 1
    next_cursor = body1["pagination"]["nextCursor"]

    p2 = await client.get(
        f"/api/v1/audit/events?actorId=alice&limit=1&order=asc&cursor={next_cursor}",
        headers=reader,
    )
    assert p2.status_code == 200
    body2 = p2.json()
    assert body2["pagination"]["hasMore"] is False
    assert body2["items"][0]["sequenceNumber"] == 3

    # Single-event retrieval
    single = await client.get(f"/api/v1/audit/events/{e2['eventId']}", headers=reader)
    assert single.status_code == 200
    assert single.json()["actorId"] == "bob"

    missing = await client.get("/api/v1/audit/events/non-existent-id", headers=reader)
    assert missing.status_code == 404

    # Invalid time range
    now = datetime.now(UTC)
    bad_range = await client.get(
        "/api/v1/audit/events",
        headers=reader,
        params={
            "from": (now + timedelta(days=1)).isoformat(),
            "to": now.isoformat(),
        },
    )
    assert bad_range.status_code == 422


async def test_direct_db_tampering_detection_all_vectors(
    db_and_app: tuple[DatabaseManager, FastAPI, Settings],
    client: AsyncClient,
    auth_headers: dict[str, dict[str, str]],
) -> None:
    """Scenario A mandatory test: detect all 7 direct DB tampering modes."""
    db_manager, _, _ = db_and_app
    writer = auth_headers[Role.AUDIT_WRITER.value]
    reader = auth_headers[Role.AUDIT_READER.value]

    for i in range(1, 5):
        await _create_sample_event(
            client, writer, actor_id=f"user-{i}", resource_id=f"acct-{i}"
        )

    ok_resp = await client.get("/api/v1/audit/verify", headers=reader)
    assert ok_resp.status_code == 200
    assert ok_resp.json()["intact"] is True
    assert ok_resp.json()["totalRecords"] == 4
    assert ok_resp.json()["verifiedRecords"] == 4

    async def _assert_tamper_detected(
        expected_first_broken: int, expected_violation: str
    ) -> None:
        resp = await client.get("/api/v1/audit/verify", headers=reader)
        assert resp.status_code == 200
        data = resp.json()
        assert data["intact"] is False
        assert data["firstBrokenRecord"] == expected_first_broken
        assert data["violationType"] == expected_violation

    # 1. Tamper payload directly on sequence 2
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 2)
            .values(payload={"ipAddress": "10.0.0.99", "action": "TAMPERED"})
        )
        await s.commit()
    await _assert_tamper_detected(2, "COLUMN_TAMPERING")

    # Restore payload and verify clean before next vector
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 2)
            .values(payload={"ipAddress": "192.168.1.10", "action": "LOGIN_SUCCESS"})
        )
        await s.commit()
    assert (await client.get("/api/v1/audit/verify", headers=reader)).json()["intact"] is True

    # 2. Tamper event_type on sequence 3
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 3)
            .values(event_type="ADMIN_OVERRIDE")
        )
        await s.commit()
    await _assert_tamper_detected(3, "COLUMN_TAMPERING")

    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 3)
            .values(event_type="USER_LOGIN")
        )
        await s.commit()

    # 3. Tamper actor_id on sequence 2
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 2)
            .values(actor_id="impostor")
        )
        await s.commit()
    await _assert_tamper_detected(2, "COLUMN_TAMPERING")

    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent).where(AuditEvent.sequence_number == 2).values(actor_id="user-2")
        )
        await s.commit()

    # 4. Tamper previous_hash on sequence 3
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 3)
            .values(previous_hash="f" * 64)
        )
        await s.commit()
    await _assert_tamper_detected(3, "PREVIOUS_HASH_MISMATCH")

    # Fetch seq 2 hash to restore seq 3 previous_hash
    async with db_manager.session_factory() as s:
        from sqlalchemy import select

        seq2_hash = (
            await s.execute(
                select(AuditEvent.record_hash).where(AuditEvent.sequence_number == 2)
            )
        ).scalar_one()
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 3)
            .values(previous_hash=seq2_hash)
        )
        await s.commit()

    # 5. Tamper record_hash on sequence 1
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 1)
            .values(record_hash="e" * 64)
        )
        await s.commit()
    await _assert_tamper_detected(1, "HASH_MISMATCH")

    # Restore seq 1 hash using seq 2 previous_hash
    async with db_manager.session_factory() as s:
        from sqlalchemy import select

        seq1_hash = (
            await s.execute(
                select(AuditEvent.previous_hash).where(AuditEvent.sequence_number == 2)
            )
        ).scalar_one()
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 1)
            .values(record_hash=seq1_hash)
        )
        await s.commit()
    assert (await client.get("/api/v1/audit/verify", headers=reader)).json()["intact"] is True

    # 6. Manipulate sequence_number on sequence 4 -> 99
    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 4)
            .values(sequence_number=99)
        )
        await s.commit()
    await _assert_tamper_detected(4, "MISSING_SEQUENCE")

    async with db_manager.session_factory() as s:
        await s.execute(
            update(AuditEvent)
            .where(AuditEvent.sequence_number == 99)
            .values(sequence_number=4)
        )
        await s.commit()

    # 7. Delete sequence 2 directly from database
    async with db_manager.session_factory() as s:
        await s.execute(delete(AuditEvent).where(AuditEvent.sequence_number == 2))
        await s.commit()
    await _assert_tamper_detected(2, "MISSING_SEQUENCE")
