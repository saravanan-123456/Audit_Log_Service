"""Verifiable bulk export service producing Ed25519-signed bundles and checkpoints."""

import json
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.constants import EXPORT_FORMAT_VERSION
from app.core.exceptions import ConflictError, ValidationFailureError
from app.core.logging import get_logger
from app.core.security import decrypt_aes_gcm, sign_ed25519
from app.repositories.audit_repository import AuditRepository
from app.repositories.checkpoint_repository import CheckpointRepository
from app.schemas.export_schema import (
    ExportBundleResponse,
    ExportCheckpointSchema,
    ExportedRecordSchema,
    ExportManifest,
    ExportRecordDigest,
    RevealedSensitiveField,
)
from app.utils.canonicalization import canonicalize_bytes, format_utc_iso

logger = get_logger(__name__)


class ExportService:
    """Exports filtered audit records bundled with Ed25519-signed checkpoints and manifest."""

    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._audit_repo = AuditRepository(session)
        self._checkpoint_repo = CheckpointRepository(session)

    async def export_bundle(
        self,
        *,
        resource_id: str | None,
        actor_id: str | None,
        include_archived: bool = True,
    ) -> ExportBundleResponse:
        if resource_id is None and actor_id is None:
            raise ValidationFailureError(
                "At least one filter parameter ('resourceId' or 'actorId') is required for export"
            )

        chain_head = await self._audit_repo.get_chain_head()
        if chain_head is None:
            raise ConflictError("Chain head row (id=1) is not initialized")

        checkpoint = await self._checkpoint_repo.get_by_sequence(chain_head.current_sequence)
        if checkpoint is None:
            cp_payload = {
                "v": 1,
                "sequence_number": chain_head.current_sequence,
                "head_hash": chain_head.current_hash,
                "key_id": self._settings.checkpoint_key_id,
            }
            cp_sig = sign_ed25519(
                canonicalize_bytes(cp_payload),
                self._settings.checkpoint_signing_private_key,
            )
            checkpoint = await self._checkpoint_repo.create_checkpoint(
                sequence_number=chain_head.current_sequence,
                head_hash=chain_head.current_hash,
                signature=cp_sig,
                algorithm="Ed25519",
                key_id=self._settings.checkpoint_key_id,
            )
            await self._session.commit()

        rows_with_flags = await self._audit_repo.query_for_export(
            resource_id=resource_id,
            actor_id=actor_id,
            include_archived=include_archived,
        )
        event_ids = [row.event_id for row, _ in rows_with_flags]
        sf_map = await self._audit_repo.get_sensitive_fields_for_events(event_ids)

        exported_records: list[ExportedRecordSchema] = []
        digests: list[ExportRecordDigest] = []

        for row, is_archived in rows_with_flags:
            revealed: dict[str, RevealedSensitiveField] = {}
            redacted_fields: list[str] = []
            for sf in sf_map.get(row.event_id, []):
                if sf.is_redacted or sf.encrypted_blob is None or sf.nonce is None:
                    redacted_fields.append(sf.field_path)
                else:
                    decrypted = decrypt_aes_gcm(
                        sf.encrypted_blob, sf.nonce, self._settings.field_encryption_key
                    )
                    secret_obj = json.loads(decrypted.decode("utf-8"))
                    revealed[sf.field_path] = RevealedSensitiveField(
                        salt=secret_obj["salt"],
                        value=secret_obj["value"],
                        commitment=sf.commitment,
                    )

            exported_records.append(
                ExportedRecordSchema(
                    event_id=row.event_id,
                    sequence_number=row.sequence_number,
                    event_type=row.event_type,
                    actor_id=row.actor_id,
                    resource_type=row.resource_type,
                    resource_id=row.resource_id,
                    payload=dict(row.payload),
                    integrity_envelope=row.integrity_envelope,
                    previous_hash=row.previous_hash,
                    record_hash=row.record_hash,
                    occurred_at=row.occurred_at,
                    recorded_at=row.recorded_at,
                    is_redacted=row.is_redacted,
                    is_archived=is_archived,
                    revealed_sensitive_fields=revealed,
                    redacted_fields=sorted(redacted_fields),
                )
            )
            digests.append(
                ExportRecordDigest(
                    sequence_number=row.sequence_number,
                    record_hash=row.record_hash,
                )
            )

        exported_at = datetime.now(UTC)
        manifest = ExportManifest(
            format_version=EXPORT_FORMAT_VERSION,
            exported_at=exported_at,
            filters={
                "resourceId": resource_id,
                "actorId": actor_id,
                "includeArchived": include_archived,
            },
            record_count=len(exported_records),
            checkpoint_sequence=checkpoint.sequence_number,
            checkpoint_head_hash=checkpoint.head_hash,
            record_digests=digests,
        )

        # Canonical dict matches JSON representation sent to clients so offline verification
        # reproduces the exact byte preimage signed here.
        manifest_json_obj = {
            "formatVersion": manifest.format_version,
            "exportedAt": format_utc_iso(manifest.exported_at),
            "filters": manifest.filters,
            "recordCount": manifest.record_count,
            "checkpointSequence": manifest.checkpoint_sequence,
            "checkpointHeadHash": manifest.checkpoint_head_hash,
            "recordDigests": [
                {"sequenceNumber": d.sequence_number, "recordHash": d.record_hash}
                for d in manifest.record_digests
            ],
        }
        manifest_sig = sign_ed25519(
            canonicalize_bytes(manifest_json_obj),
            self._settings.checkpoint_signing_private_key,
        )

        logger.info(
            "Verifiable audit export generated",
            extra={
                "record_count": len(exported_records),
                "checkpoint_sequence": checkpoint.sequence_number,
            },
        )

        return ExportBundleResponse(
            format_version=EXPORT_FORMAT_VERSION,
            manifest=manifest,
            manifest_signature=manifest_sig,
            signature_algorithm="Ed25519",
            signing_key_id=self._settings.checkpoint_key_id,
            public_key_b64=self._settings.checkpoint_signing_public_key,
            checkpoint=ExportCheckpointSchema(
                id=checkpoint.id,
                sequence_number=checkpoint.sequence_number,
                head_hash=checkpoint.head_hash,
                signature=checkpoint.signature,
                algorithm=checkpoint.algorithm,
                key_id=checkpoint.key_id,
                created_at=checkpoint.created_at,
            ),
            records=exported_records,
            verification_instructions=[
                "1. Verify checkpoint.signature with trusted Ed25519 public key over "
                "canonical {v:1, sequence_number, head_hash, key_id}.",
                "2. Verify manifestSignature with trusted Ed25519 public key over "
                "canonical manifest JSON.",
                "3. For each record, parse integrityEnvelope, cross-check fields against "
                "record columns, and verify SHA256(canonical(envelope)) == recordHash.",
                "4. For any unredacted revealedSensitiveFields, verify "
                "SHA256(canonical({salt, field_path, value})) == "
                "envelope.sensitive_commitments[field_path].",
                "5. Run: python scripts/verify_export.py --bundle export.json "
                "--public-key <ED25519_PUBLIC_KEY_B64>.",
            ],
            completeness_limitations=(
                "This bundle cryptographically proves post-export integrity (no record was "
                "altered or omitted after export) and anchors records to an Ed25519-signed "
                "chain checkpoint. Because filtered queries omit unrelated sequence numbers, "
                "this bundle alone does not prove negative query completeness against a "
                "malicious database operator who omitted matching rows prior to signing."
            ),
        )
