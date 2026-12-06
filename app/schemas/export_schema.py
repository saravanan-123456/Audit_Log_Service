"""Pydantic schemas for verifiable bulk exports and offline verification."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ExportCheckpointSchema(BaseModel):
    """Signed chain-head anchor embedded in an export bundle."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    sequence_number: int = Field(alias="sequenceNumber")
    head_hash: str = Field(alias="headHash")
    signature: str
    algorithm: str
    key_id: str = Field(alias="keyId")
    created_at: datetime = Field(alias="createdAt")


class RevealedSensitiveField(BaseModel):
    """Unredacted sensitive field value and salt included for authorized verification."""

    salt: str
    value: Any
    commitment: str


class ExportedRecordSchema(BaseModel):
    """Self-contained audit record inside an export bundle."""

    model_config = ConfigDict(populate_by_name=True)

    event_id: str = Field(alias="eventId")
    sequence_number: int = Field(alias="sequenceNumber")
    event_type: str = Field(alias="eventType")
    actor_id: str = Field(alias="actorId")
    resource_type: str = Field(alias="resourceType")
    resource_id: str = Field(alias="resourceId")
    payload: dict[str, Any]
    integrity_envelope: str = Field(alias="integrityEnvelope")
    previous_hash: str = Field(alias="previousHash")
    record_hash: str = Field(alias="recordHash")
    occurred_at: datetime | None = Field(default=None, alias="occurredAt")
    recorded_at: datetime = Field(alias="recordedAt")
    is_redacted: bool = Field(alias="isRedacted")
    is_archived: bool = Field(alias="isArchived")
    revealed_sensitive_fields: dict[str, RevealedSensitiveField] = Field(
        default_factory=dict, alias="revealedSensitiveFields"
    )
    redacted_fields: list[str] = Field(default_factory=list, alias="redactedFields")


class ExportRecordDigest(BaseModel):
    """Ordered digest entry inside the signed export manifest."""

    model_config = ConfigDict(populate_by_name=True)

    sequence_number: int = Field(alias="sequenceNumber")
    record_hash: str = Field(alias="recordHash")


class ExportManifest(BaseModel):
    """Canonical manifest signed by the service's Ed25519 private key."""

    model_config = ConfigDict(populate_by_name=True)

    format_version: str = Field(alias="formatVersion")
    exported_at: datetime = Field(alias="exportedAt")
    filters: dict[str, Any]
    record_count: int = Field(alias="recordCount")
    checkpoint_sequence: int = Field(alias="checkpointSequence")
    checkpoint_head_hash: str = Field(alias="checkpointHeadHash")
    record_digests: list[ExportRecordDigest] = Field(alias="recordDigests")


class ExportBundleResponse(BaseModel):
    """Self-contained verifiable export bundle returned by GET /api/v1/audit/export."""

    model_config = ConfigDict(populate_by_name=True)

    format_version: str = Field(alias="formatVersion")
    manifest: ExportManifest
    manifest_signature: str = Field(alias="manifestSignature")
    signature_algorithm: str = Field(alias="signatureAlgorithm")
    signing_key_id: str = Field(alias="signingKeyId")
    public_key_b64: str = Field(alias="publicKeyB64")
    checkpoint: ExportCheckpointSchema
    records: list[ExportedRecordSchema]
    verification_instructions: list[str] = Field(alias="verificationInstructions")
    completeness_limitations: str = Field(alias="completenessLimitations")


class ExportVerifyResult(BaseModel):
    """Result returned by the offline export verification utility."""

    model_config = ConfigDict(populate_by_name=True)

    valid: bool
    record_count: int = Field(alias="recordCount")
    verified_records: int = Field(alias="verifiedRecords")
    checkpoint_signature_valid: bool = Field(alias="checkpointSignatureValid")
    manifest_signature_valid: bool = Field(alias="manifestSignatureValid")
    errors: list[str] = Field(default_factory=list)
