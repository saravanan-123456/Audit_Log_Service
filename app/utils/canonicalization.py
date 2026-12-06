"""Deterministic canonical JSON serialization for cryptographic hashing."""

import json
import math
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID


class CanonicalizationError(ValueError):
    """Raised when an object contains unsupported or non-finite values."""


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 with microsecond precision and trailing 'Z'."""
    if dt.tzinfo is None:
        utc_dt = dt.replace(tzinfo=UTC)
    else:
        utc_dt = dt.astimezone(UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_for_canonical_json(value: Any) -> Any:
    """Recursively validate and normalize values for deterministic JSON encoding."""
    if value is None or isinstance(value, bool | str | int):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise CanonicalizationError("Non-finite float values (NaN/Infinity) are not allowed")
        return 0.0 if value == 0.0 else value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise CanonicalizationError("Non-finite Decimal values are not allowed")
        if value == value.to_integral_value():
            return int(value)
        return float(value)
    if isinstance(value, datetime):
        return format_utc_iso(value)
    if isinstance(value, UUID):
        return str(value).lower()
    if isinstance(value, list):
        return [normalize_for_canonical_json(item) for item in value]
    if isinstance(value, tuple):
        return [normalize_for_canonical_json(item) for item in value]
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise CanonicalizationError(
                    f"JSON object keys must be strings, got {type(k).__name__}"
                )
            normalized[k] = normalize_for_canonical_json(v)
        return normalized
    raise CanonicalizationError(f"Unsupported type for canonicalization: {type(value).__name__}")


def canonicalize_json(obj: Any) -> str:
    """Serialize obj into a deterministic canonical JSON string."""
    normalized = normalize_for_canonical_json(obj)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonicalize_bytes(obj: Any) -> bytes:
    """Serialize obj into UTF-8 canonical JSON bytes."""
    return canonicalize_json(obj).encode("utf-8")


def values_equivalent(left: Any, right: Any) -> bool:
    """Compare JSON-deserialized DB values against canonical envelope values.

    Handles PostgreSQL JSONB numeric normalization (e.g., 100.0 vs 100) while
    strictly distinguishing booleans from integers and checking exact structure.
    """
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, int | float | Decimal) and isinstance(right, int | float | Decimal):
        return float(left) == float(right)
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        return all(values_equivalent(left[k], right[k]) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(values_equivalent(a, b) for a, b in zip(left, right, strict=True))
    return bool(left == right)
