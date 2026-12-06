"""Phase 3 tests covering health, readiness, JWT auth, encryption, and safe logging."""

import logging

from httpx import AsyncClient

from app.core.config import Settings
from app.core.database import DatabaseManager
from app.core.logging import SafeJsonFormatter
from app.core.security import (
    Role,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    sign_ed25519,
    verify_ed25519,
)


async def test_health_and_readiness(client: AsyncClient) -> None:
    liveness = await client.get("/api/v1/health")
    assert liveness.status_code == 200
    assert liveness.json()["status"] == "ok"

    readiness = await client.get("/api/v1/health/ready")
    assert readiness.status_code == 200
    body = readiness.json()
    assert body["status"] == "ready"
    assert body["database"] == "connected"
    assert body["chain_head_initialized"] is True


async def test_auth_token_issuance_and_me(client: AsyncClient) -> None:
    resp = await client.post(
        "/api/v1/auth/token",
        json={"username": "admin_user", "password": "admin-test-pass"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["token_type"] == "bearer"
    assert data["role"] == Role.COMPLIANCE_ADMIN.value

    me_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {data['access_token']}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json() == {"username": "admin_user", "role": Role.COMPLIANCE_ADMIN.value}


async def test_auth_rejects_invalid_credentials_and_missing_token(client: AsyncClient) -> None:
    bad_login = await client.post(
        "/api/v1/auth/token",
        json={"username": "admin_user", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401
    assert bad_login.json()["error"]["code"] == "AUTHENTICATION_FAILED"

    unauth = await client.get("/api/v1/auth/me")
    assert unauth.status_code == 401


def test_aes_gcm_and_ed25519_round_trip(
    db_and_app: tuple[DatabaseManager, object, Settings],
) -> None:
    _, _, settings = db_and_app
    plaintext = b'{"accountNumber":"1234567890"}'
    ciphertext, nonce = encrypt_aes_gcm(plaintext, settings.field_encryption_key)
    assert ciphertext != plaintext
    assert decrypt_aes_gcm(ciphertext, nonce, settings.field_encryption_key) == plaintext

    msg = b"checkpoint:1:abc"
    sig = sign_ed25519(msg, settings.checkpoint_signing_private_key)
    assert verify_ed25519(msg, sig, settings.checkpoint_signing_public_key) is True
    assert verify_ed25519(b"tampered", sig, settings.checkpoint_signing_public_key) is False


def test_safe_json_logger_redacts_sensitive_fields() -> None:
    formatter = SafeJsonFormatter()
    record = logging.LogRecord(
        name="audit.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Event processed",
        args=(),
        exc_info=None,
    )
    record.payload = {"ssn": "123-45-6789"}
    record.event_id = "evt-1"
    formatted = formatter.format(record)
    assert "123-45-6789" not in formatted
    assert '"payload": "[REDACTED]"' in formatted
    assert '"event_id": "evt-1"' in formatted
