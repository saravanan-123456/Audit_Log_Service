"""Scenario C tests: scoped client-account access compliance reporting & dashboard summary."""

from datetime import UTC, datetime, timedelta

from httpx import AsyncClient

from app.core.security import Role


async def test_scenario_c_compliance_reporting_rbac_filtering_and_summary(
    client: AsyncClient,
    auth_headers: dict[str, dict[str, str]],
) -> None:
    writer = auth_headers[Role.AUDIT_WRITER.value]
    reader = auth_headers[Role.AUDIT_READER.value]
    admin = auth_headers[Role.COMPLIANCE_ADMIN.value]

    # Seed mixed events: 2 CLIENT_ACCOUNT + 1 non-client-account system event
    events_to_create = [
        {
            "eventType": "CLIENT_ACCOUNT_VIEW",
            "actorId": "advisor-1",
            "resourceType": "CLIENT_ACCOUNT",
            "resourceId": "acct-901",
            "payload": {
                "action": "VIEW",
                "outcome": "SUCCESS",
                "clientId": "client-A",
                "ipAddress": "10.1.1.5",
            },
        },
        {
            "eventType": "CLIENT_ACCOUNT_EXPORT",
            "actorId": "advisor-2",
            "resourceType": "CLIENT_ACCOUNT",
            "resourceId": "acct-902",
            "payload": {
                "action": "EXPORT",
                "outcome": "DENIED",
                "clientId": "client-B",
            },
        },
        {
            "eventType": "SYSTEM_CONFIG_CHANGE",
            "actorId": "ops-1",
            "resourceType": "SYSTEM_SETTING",
            "resourceId": "cfg-1",
            "payload": {"action": "UPDATE", "outcome": "SUCCESS"},
        },
    ]
    for ev in events_to_create:
        r = await client.post("/api/v1/audit/events", headers=writer, json=ev)
        assert r.status_code == 201

    # Only COMPLIANCE_ADMIN may query compliance account-access report
    assert (
        await client.get("/api/v1/compliance/account-access", headers=writer)
    ).status_code == 403
    assert (
        await client.get("/api/v1/compliance/account-access", headers=reader)
    ).status_code == 403

    # Full report returns only CLIENT_ACCOUNT events (2 of 3)
    report = await client.get("/api/v1/compliance/account-access", headers=admin)
    assert report.status_code == 200
    body = report.json()
    assert "CLIENT_ACCOUNT" in body["scopeDisclaimer"]
    assert body["summary"]["totalMatchingEvents"] == 2
    assert body["summary"]["uniqueActors"] == 2
    assert body["summary"]["uniqueAccounts"] == 2
    assert body["summary"]["byOutcome"] == {"DENIED": 1, "SUCCESS": 1}
    assert body["summary"]["byAction"] == {"EXPORT": 1, "VIEW": 1}
    assert len(body["items"]) == 2

    # Filter by outcome=DENIED and clientId=client-B
    denied = await client.get(
        "/api/v1/compliance/account-access?outcome=DENIED&clientId=client-B",
        headers=admin,
    )
    assert denied.status_code == 200
    assert denied.json()["summary"]["totalMatchingEvents"] == 1
    assert denied.json()["items"][0]["accountId"] == "acct-902"

    # Invalid time range rejected
    now = datetime.now(UTC)
    bad = await client.get(
        "/api/v1/compliance/account-access",
        headers=admin,
        params={"from": (now + timedelta(days=1)).isoformat(), "to": now.isoformat()},
    )
    assert bad.status_code == 422

    # Dashboard summary accessible to AUDIT_READER and COMPLIANCE_ADMIN
    summary = await client.get("/api/v1/audit/summary", headers=reader)
    assert summary.status_code == 200
    sdata = summary.json()
    assert sdata["totalEvents"] == 3
    assert sdata["activeEvents"] == 3
    assert sdata["archivedEvents"] == 0
    assert sdata["chainHeadSequence"] == 3
