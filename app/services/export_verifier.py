"""Pure offline verification utility for exported audit bundles (zero DB dependency)."""

import json
from datetime import datetime
from typing import Any

from app.core.security import verify_ed25519
from app.schemas.export_schema import ExportVerifyResult
from app.services.hash_chain_service import HashChainService, VerifiableRecordView
from app.utils.canonicalization import canonicalize_bytes, format_utc_iso


def verify_export_bundle(
    bundle: dict[str, Any],
    *,
    trusted_public_key_b64: str | None = None,
) -> ExportVerifyResult:
    """Independently verify an exported audit bundle without any database connection."""
    errors: list[str] = []

    if bundle.get("formatVersion") != "1.0":
        errors.append(f"Unsupported formatVersion: {bundle.get('formatVersion')!r}")

    pub_key = trusted_public_key_b64 or bundle.get("publicKeyB64")
    if not isinstance(pub_key, str) or not pub_key:
        errors.append("Missing Ed25519 public key for signature verification")
        return ExportVerifyResult(
            valid=False,
            record_count=0,
            verified_records=0,
            checkpoint_signature_valid=False,
            manifest_signature_valid=False,
            errors=errors,
        )

    checkpoint = bundle.get("checkpoint")
    checkpoint_sig_valid = False
    if isinstance(checkpoint, dict):
        cp_payload = {
            "v": 1,
            "sequence_number": checkpoint.get("sequenceNumber"),
            "head_hash": checkpoint.get("headHash"),
            "key_id": checkpoint.get("keyId"),
        }
        cp_sig = checkpoint.get("signature")
        if isinstance(cp_sig, str):
            checkpoint_sig_valid = verify_ed25519(canonicalize_bytes(cp_payload), cp_sig, pub_key)
        if not checkpoint_sig_valid:
            errors.append("Checkpoint Ed25519 signature verification failed")
    else:
        errors.append("Missing or invalid checkpoint object")

    manifest = bundle.get("manifest")
    manifest_sig = bundle.get("manifestSignature")
    manifest_sig_valid = False
    if isinstance(manifest, dict) and isinstance(manifest_sig, str):
        manifest_sig_valid = verify_ed25519(canonicalize_bytes(manifest), manifest_sig, pub_key)
        if not manifest_sig_valid:
            errors.append("Export manifest Ed25519 signature verification failed")
    else:
        errors.append("Missing or invalid manifest / manifestSignature")

    records = bundle.get("records")
    if not isinstance(records, list):
        errors.append("Missing records list in export bundle")
        return ExportVerifyResult(
            valid=False,
            record_count=0,
            verified_records=0,
            checkpoint_signature_valid=checkpoint_sig_valid,
            manifest_signature_valid=manifest_sig_valid,
            errors=errors,
        )

    record_count = len(records)
    if isinstance(manifest, dict):
        if manifest.get("recordCount") != record_count:
            errors.append(
                f"Manifest recordCount ({manifest.get('recordCount')}) "
                f"does not match actual records ({record_count})"
            )
        digests = manifest.get("recordDigests", [])
        if not isinstance(digests, list) or len(digests) != record_count:
            errors.append("Manifest recordDigests length mismatch")
        else:
            for idx, (rec, dig) in enumerate(zip(records, digests, strict=True)):
                if (
                    not isinstance(dig, dict)
                    or dig.get("sequenceNumber") != rec.get("sequenceNumber")
                    or dig.get("recordHash") != rec.get("recordHash")
                ):
                    errors.append(f"Manifest digest mismatch at exported record index {idx}")

    verified_records = 0
    prev_seq: int | None = None
    prev_hash: str | None = None

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(f"Record at index {idx} is not an object")
            continue
        try:
            recorded_at = _parse_iso(str(rec["recordedAt"]))
            occurred_raw = rec.get("occurredAt")
            occurred_at = _parse_iso(str(occurred_raw)) if occurred_raw is not None else None
            seq = int(rec["sequenceNumber"])
            view = VerifiableRecordView(
                sequence_number=seq,
                event_id=str(rec["eventId"]),
                event_type=str(rec["eventType"]),
                actor_id=str(rec["actorId"]),
                resource_type=str(rec["resourceType"]),
                resource_id=str(rec["resourceId"]),
                payload=dict(rec["payload"]),
                integrity_envelope=str(rec["integrityEnvelope"]),
                previous_hash=str(rec["previousHash"]),
                record_hash=str(rec["recordHash"]),
                recorded_at=recorded_at,
                occurred_at=occurred_at,
            )
        except Exception as exc:
            errors.append(f"Malformed exported record at index {idx}: {exc}")
            continue

        # Verify record hash and internal column parity against integrityEnvelope.
        violation = HashChainService.verify_record(
            view,
            expected_sequence=seq,
            expected_previous_hash=view.previous_hash,
        )
        if violation is not None:
            errors.append(
                f"Record sequence {seq} failed integrity check: {violation.value}"
            )
            continue

        # If adjacent sequence numbers exist in the export, verify hash linkage directly.
        if prev_seq is not None and seq == prev_seq + 1 and view.previous_hash != prev_hash:
            errors.append(
                f"Adjacent records {prev_seq} -> {seq} have broken previousHash linkage"
            )
            continue

        # Verify any revealed (unredacted) sensitive field salts against envelope commitments.
        revealed = rec.get("revealedSensitiveFields") or {}
        if isinstance(revealed, dict) and revealed:
            try:
                env_dict = json.loads(view.integrity_envelope)
                commitments = env_dict.get("sensitive_commitments", {})
                for field_path, item in revealed.items():
                    expected_c = commitments.get(field_path)
                    recomputed_c = HashChainService.compute_sha256(
                        canonicalize_bytes(
                            {
                                "salt": item["salt"],
                                "field_path": field_path,
                                "value": item["value"],
                            }
                        )
                    )
                    if expected_c is None or recomputed_c != expected_c:
                        errors.append(
                            f"Sensitive field commitment mismatch on seq {seq} field '{field_path}'"
                        )
                        raise ValueError("commitment mismatch")
            except ValueError:
                continue
            except Exception as exc:
                errors.append(f"Failed checking revealed sensitive fields on seq {seq}: {exc}")
                continue

        verified_records += 1
        prev_seq = seq
        prev_hash = view.record_hash

    if (
        isinstance(manifest, dict)
        and isinstance(checkpoint, dict)
        and (
            manifest.get("checkpointSequence") != checkpoint.get("sequenceNumber")
            or manifest.get("checkpointHeadHash") != checkpoint.get("headHash")
        )
    ):
        errors.append("Manifest checkpoint anchor does not match embedded checkpoint")

    # Normalize timestamp check in manifest if present
    if isinstance(manifest, dict) and "exportedAt" in manifest:
        try:
            dt = _parse_iso(str(manifest["exportedAt"]))
            _ = format_utc_iso(dt)
        except Exception:
            errors.append("Invalid manifest exportedAt timestamp")

    return ExportVerifyResult(
        valid=(
            len(errors) == 0
            and checkpoint_sig_valid
            and manifest_sig_valid
            and verified_records == record_count
        ),
        record_count=record_count,
        verified_records=verified_records,
        checkpoint_signature_valid=checkpoint_sig_valid,
        manifest_signature_valid=manifest_sig_valid,
        errors=errors,
    )


def _parse_iso(raw: str) -> datetime:
    normalized = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
    return datetime.fromisoformat(normalized)
