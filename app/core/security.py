"""Authentication, RBAC, symmetric encryption, and Ed25519 signature utilities."""

import base64
import os
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import bcrypt
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel

from app.core.config import Settings
from app.core.exceptions import AuthenticationError


class Role(StrEnum):
    """Application authorization roles."""

    AUDIT_WRITER = "AUDIT_WRITER"
    AUDIT_READER = "AUDIT_READER"
    COMPLIANCE_ADMIN = "COMPLIANCE_ADMIN"


class AuthenticatedUser(BaseModel):
    """Authenticated caller identity extracted from JWT."""

    username: str
    role: Role


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def create_access_token(username: str, role: Role, settings: Settings) -> str:
    """Issue a signed JWT access token."""
    now = datetime.now(UTC)
    payload = {
        "sub": username,
        "role": role.value,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str, settings: Settings) -> AuthenticatedUser:
    """Validate a JWT bearer token and return the authenticated user."""
    try:
        decoded = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "role", "exp"]},
        )
        return AuthenticatedUser(
            username=str(decoded["sub"]),
            role=Role(str(decoded["role"])),
        )
    except (jwt.PyJWTError, ValueError) as exc:
        raise AuthenticationError("Invalid or expired authentication token") from exc


def _decode_b64_key(key_b64: str, expected_bytes: int, label: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(key_b64.encode("ascii"))
    except Exception:
        try:
            raw = base64.b64decode(key_b64.encode("ascii"))
        except Exception as exc:
            raise ValueError(f"Invalid base64 encoding for {label}") from exc
    if len(raw) != expected_bytes:
        raise ValueError(f"{label} must decode to exactly {expected_bytes} bytes")
    return raw


def encrypt_aes_gcm(plaintext: bytes, key_b64: str) -> tuple[bytes, bytes]:
    """Encrypt bytes using AES-256-GCM; returns (ciphertext_with_tag, nonce_12_bytes)."""
    key = _decode_b64_key(key_b64, 32, "FIELD_ENCRYPTION_KEY")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return ciphertext, nonce


def decrypt_aes_gcm(ciphertext: bytes, nonce: bytes, key_b64: str) -> bytes:
    """Decrypt AES-256-GCM ciphertext using 12-byte nonce."""
    key = _decode_b64_key(key_b64, 32, "FIELD_ENCRYPTION_KEY")
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def sign_ed25519(message: bytes, private_key_b64: str) -> str:
    """Sign message bytes with Ed25519 private key and return base64 signature."""
    raw_priv = _decode_b64_key(private_key_b64, 32, "CHECKPOINT_SIGNING_PRIVATE_KEY")
    priv = Ed25519PrivateKey.from_private_bytes(raw_priv)
    sig = priv.sign(message)
    return base64.b64encode(sig).decode("ascii")


def verify_ed25519(message: bytes, signature_b64: str, public_key_b64: str) -> bool:
    """Verify an Ed25519 base64 signature against message bytes."""
    try:
        raw_pub = _decode_b64_key(public_key_b64, 32, "CHECKPOINT_SIGNING_PUBLIC_KEY")
        sig = base64.b64decode(signature_b64.encode("ascii"))
        pub = Ed25519PublicKey.from_public_bytes(raw_pub)
        pub.verify(sig, message)
        return True
    except Exception:
        return False
