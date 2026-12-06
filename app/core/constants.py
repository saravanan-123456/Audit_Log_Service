"""Shared cryptographic and domain constants."""

import hashlib

GENESIS_INPUT = b"AUDIT_LOG_GENESIS_V1"
GENESIS_HASH: str = hashlib.sha256(GENESIS_INPUT).hexdigest()
ENVELOPE_VERSION: int = 1
EXPORT_FORMAT_VERSION: str = "1.0"
