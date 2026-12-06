# Scenario B — Retention, Structured Redaction, and Verifiable Bulk Export

## 1. Retention Policy (`app/services/retention_service.py`)
- **Configuration:** `RETENTION_DAYS` environment variable (default `90`, overridable per admin run).
- **Mechanism:** `POST /api/v1/audit/retention/run` (`COMPLIANCE_ADMIN` only, supports `dryRun: true`) moves rows where `recorded_at < now - timedelta(days)` transactionally from `audit_events` to `audit_events_archive` (preserving `integrity_envelope`, `previous_hash`, `record_hash`), logs a `RetentionRun` row, and appends a `RETENTION_EXECUTED` event to the hash chain.
- **Chain Verification:** `VerificationService` loads both `audit_events` and `audit_events_archive` ordered by `sequence_number ASC`. Legitimately archived records never trigger false positives, while direct tampering in `audit_events_archive` is detected immediately.

---

## 2. Structured Redaction (`app/services/redaction_service.py`)
### Approach Selected (Approved Option 1)
1. **At Ingestion (`AuditService.create_event`):** Fields listed in `sensitiveFields` or matching `DEFAULT_SENSITIVE_FIELDS` (`accountNumber,ssn,taxId,email`) are separated from `public_payload`. A 256-bit CSPRNG `salt` is generated per field; `commitment = SHA256(canonical({"salt": salt, "field_path": key, "value": value}))` is placed in `integrity_envelope.sensitive_commitments`; and `(salt, value)` is encrypted with AES-256-GCM into `audit_sensitive_fields`.
2. **At Redaction (`POST /api/v1/audit/events/{event_id}/redact`):** `COMPLIANCE_ADMIN` supplies `fieldPaths` and `reason`. The service sets `encrypted_blob = NULL`, `nonce = NULL`, `key_id = NULL`, updates the payload marker to `redacted: true`, writes an `AuditRedaction` record, and appends a `REDACTION_APPLIED` event to the chain.

### Security & Verification Guarantees
- **Preserved:** `sequence_number`, `integrity_envelope`, `commitment`, `previous_hash`, `record_hash`, and `audit_redactions` trail.
- **Irrecoverably Removed:** Ciphertext (`encrypted_blob`), `nonce`, and the 256-bit `salt` (preventing offline dictionary attacks against low-entropy values like SSNs/account numbers).
- **Verifiable After Redaction:** Full hash-chain verification (`GET /api/v1/audit/verify`) and offline export verification remain 100% intact.
- **Limitation:** Non-committed fields cannot be retroactively redacted without breaking the original hash (`422` returned with explanation).

---

## 3. Verifiable Bulk Export (`app/services/export_service.py` & `scripts/verify_export.py`)
- **Endpoint:** `GET /api/v1/audit/export?resourceId=...` (or `actorId=...`).
- **Bundle Contents:** `formatVersion: "1.0"`, Ed25519-signed `AuditCheckpoint` anchoring `chain_head`, canonical `ExportManifest` + Ed25519 `manifestSignature`, matching `records` (with `integrityEnvelope`, hashes, `revealedSensitiveFields` for unredacted fields, `redactedFields` list), `verificationInstructions`, and `completenessLimitations`.
- **Offline Verifier (`app/services/export_verifier.py` / `scripts/verify_export.py`):** Requires zero DB connection—verifies checkpoint & manifest Ed25519 signatures against trusted public key, recomputes `SHA256(integrityEnvelope) == recordHash`, checks column parity, and checks unredacted `revealedSensitiveFields` against `sensitive_commitments`.
- **Completeness Limitation:** Proves post-export integrity and checkpoint anchoring, not negative completeness against a malicious DB operator omitting matching rows before signing.
