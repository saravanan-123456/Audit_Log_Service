"""Structured JSON logging with automatic sensitive-key redaction."""

import json
import logging
from datetime import UTC, datetime
from typing import Any

_REDACTED_KEYS = frozenset(
    {
        "payload",
        "password",
        "password_hash",
        "token",
        "access_token",
        "secret",
        "jwt_secret_key",
        "authorization",
        "encrypted_blob",
        "salt",
        "private_key",
        "field_encryption_key",
        "checkpoint_signing_private_key",
    }
)

_STANDARD_RECORD_ATTRS = frozenset(
    {
        "name",
        "msg",
        "args",
        "levelname",
        "levelno",
        "pathname",
        "filename",
        "module",
        "exc_info",
        "exc_text",
        "stack_info",
        "lineno",
        "funcName",
        "created",
        "msecs",
        "relativeCreated",
        "thread",
        "threadName",
        "processName",
        "process",
        "message",
        "asctime",
    }
)


def _sanitize_value(key: str, value: Any) -> Any:
    if key.lower() in _REDACTED_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: _sanitize_value(str(k), v) for k, v in value.items()}
    return value


class SafeJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON while scrubbing sensitive fields."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD_RECORD_ATTRS and not key.startswith("_"):
                log_entry[key] = _sanitize_value(key, value)
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_entry, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger with SafeJsonFormatter."""
    root = logging.getLogger()
    root.setLevel(level.upper())
    handler = logging.StreamHandler()
    handler.setFormatter(SafeJsonFormatter())
    root.handlers.clear()
    root.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Return a named module logger."""
    return logging.getLogger(name)
