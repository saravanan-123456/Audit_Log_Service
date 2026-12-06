"""Unit tests for canonical JSON serialization and SHA-256 hash-chain verification."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from app.core.constants import GENESIS_HASH
from app.schemas.verification_schema import ViolationType
from app.services.hash_chain_service import HashChainService, VerifiableRecordView
from app.utils.canonicalization import (
    CanonicalizationError,
    canonicalize_json,
    values_equivalent,
)


def test_canonical_json_key_order_and_utf8_determinism() -> None:
    obj1 = {"z": 1, "a": {"d": None, "c": [1, 2, "€"]}, "b": True}
    obj2 = {"b": True, "a": {"c": [1, 2, "€"], "d": None}, "z": 1}
    assert canonicalize_json(obj1) == canonicalize_json(obj2)
    assert canonicalize_json(obj1) == '{"a":{"c":[1,2,"€"],"d":null},"b":true,"z":1}'


def test_canonical_json_rejects_non_finite_and_unsupported_types() -> None:
    with pytest.raises(CanonicalizationError):
        canonicalize_json({"bad": float("nan")})
    with pytest.raises(CanonicalizationError):
        canonicalize_json({"bad": float("inf")})
    with pytest.raises(CanonicalizationError):
        canonicalize_json({"bad": {1, 2, 3}})


def test_canonical_json_normalizes_timezone_offsets_to_utc() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    dt_ist = datetime(2026, 12, 6, 14, 30, 0, tzinfo=ist)
    dt_utc = datetime(2026, 12, 6, 9, 0, 0, tzinfo=UTC)
    assert canonicalize_json({"ts": dt_ist}) == canonicalize_json({"ts": dt_utc})
    assert canonicalize_json({"ts": dt_utc}) == '{"ts":"2026-12-06T09:00:00.000000Z"}'


def test_values_equivalent_handles_jsonb_numeric_and_bool_distinction() -> None:
    assert values_equivalent({"x": 100}, {"x": 100.0}) is True
    assert values_equivalent({"x": True}, {"x": 1}) is False
    assert values_equivalent({"x": False}, {"x": 0}) is False


def test_hash_chain_build_and_verify_happy_path_and_violations() -> None:
    ts1 = datetime(2026, 12, 6, 9, 0, 0, tzinfo=UTC)
    env1 = HashChainService.build_envelope(
        sequence_number=1,
        event_id="evt-1",
        event_type="USER_LOGIN",
        actor_id="user-1",
        resource_type="ACCOUNT",
        resource_id="acct-1",
        recorded_at=ts1,
        occurred_at=None,
        public_payload={"action": "LOGIN"},
        sensitive_commitments={},
        previous_hash=GENESIS_HASH,
    )
    rec1 = VerifiableRecordView(
        sequence_number=1,
        event_id="evt-1",
        event_type="USER_LOGIN",
        actor_id="user-1",
        resource_type="ACCOUNT",
        resource_id="acct-1",
        payload={"action": "LOGIN"},
        integrity_envelope=env1.integrity_envelope,
        previous_hash=GENESIS_HASH,
        record_hash=env1.record_hash,
        recorded_at=ts1,
        occurred_at=None,
    )
    assert (
        HashChainService.verify_record(
            rec1, expected_sequence=1, expected_previous_hash=GENESIS_HASH
        )
        is None
    )

    # Genesis mismatch
    bad_genesis = replace(rec1, previous_hash="0" * 64)
    assert (
        HashChainService.verify_record(
            bad_genesis, expected_sequence=1, expected_previous_hash=GENESIS_HASH
        )
        == ViolationType.GENESIS_MISMATCH
    )

    # Column tampering
    bad_actor = replace(rec1, actor_id="attacker")
    assert (
        HashChainService.verify_record(
            bad_actor, expected_sequence=1, expected_previous_hash=GENESIS_HASH
        )
        == ViolationType.COLUMN_TAMPERING
    )

    # Hash mismatch
    bad_hash = replace(rec1, record_hash="a" * 64)
    assert (
        HashChainService.verify_record(
            bad_hash, expected_sequence=1, expected_previous_hash=GENESIS_HASH
        )
        == ViolationType.HASH_MISMATCH
    )

    # Missing sequence
    assert (
        HashChainService.verify_record(
            rec1, expected_sequence=0, expected_previous_hash=GENESIS_HASH
        )
        == ViolationType.MISSING_SEQUENCE
    )
