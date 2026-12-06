# Interview & Live Defense Preparation Guide

This guide prepares you to explain, defend, and modify the actual implemented **Tamper-Evident Audit Log Service** during the live review session.

---

## 1. Core Technical Questions & Answers

### 1. What problem does the audit log service solve?
It provides a centralized, append-only ledger for security and compliance events where unauthorized edits, deletions, or reordering of historical records are cryptographically detectable via a SHA-256 hash chain, while supporting privacy-compliant redaction, retention archival, and verifiable exports.

### 2. Why is an append-only design important?
If historical audit logs can be updated or deleted via API (`PUT`/`PATCH`/`DELETE`), an attacker or compromised caller can erase tracks after an incident. The API layer exposes only `POST` (append) and `GET` (read/verify/export), rejecting `PUT`/`PATCH`/`DELETE` with `405 Method Not Allowed`.

### 3. How does a SHA-256 hash chain work?
Each event builds a versioned canonical JSON `integrity_envelope` (`app/services/hash_chain_service.py`) containing `sequence_number`, `event_id`, `event_type`, `actor_id`, `resource_type`, `resource_id`, `recorded_at`, `occurred_at`, `public_payload`, `sensitive_commitments`, and `previous_hash` (with sequence 1 anchored to `GENESIS_HASH = SHA256("AUDIT_LOG_GENESIS_V1")`). `record_hash = SHA256(canonical_json(envelope))`. Modifying any record invalidates its own `record_hash` and breaks every subsequent `previous_hash` link.

### 4. Why is canonical JSON serialization necessary?
Hash functions operate on exact bytes. Dictionary key reordering (`{"a":1,"b":2}` vs `{"b":2,"a":1}`), whitespace differences, timezone representation differences, or `NaN`/`Infinity` values would produce completely different SHA-256 digests. `app/utils/canonicalization.py` enforces sorted keys, `(",", ":")` separators, UTF-8 encoding, microsecond UTC `Z` timestamps, and rejects non-finite floats. It also includes `values_equivalent()` to handle PostgreSQL `JSONB` numeric equivalence (`100` vs `100.0`) while distinguishing `bool` from `int`.

### 5. How do you prevent concurrent append requests from corrupting the chain?
In `app/repositories/audit_repository.py` (`append_with_chain_lock`), every write transaction first locks the singleton `chain_head` row (`id = 1`) using `SELECT ... FROM chain_head WHERE id = 1 FOR UPDATE`. Concurrent transactions block at the lock until the active transaction computes `next_sequence`, inserts `AuditEvent`, updates `chain_head`, and commits. This prevents duplicate `sequence_number` values or forked `previous_hash` chains.

### 6. How does the verification endpoint detect tampering?
`GET /api/v1/audit/verify` (`app/services/verification_service.py`) loads active (`audit_events`) and archived (`audit_events_archive`) records sorted by `sequence_number ASC`, then calls `HashChainService.verify_record()` on each row to check:
1. Sequence continuity (`MISSING_SEQUENCE` / `SEQUENCE_MISMATCH`).
2. Genesis anchor on seq 1 (`GENESIS_MISMATCH`).
3. `previous_hash` link (`PREVIOUS_HASH_MISMATCH`).
4. `integrity_envelope` JSON validity (`ENVELOPE_CORRUPTED`).
5. Exact parity between all DB columns (including `payload`) and `integrity_envelope` (`COLUMN_TAMPERING`).
6. `SHA256(canonical(envelope)) == record_hash` (`HASH_MISMATCH`).
7. Final record matches `chain_head`.

### 7. What happens if a database administrator modifies a historical record?
Direct SQL `UPDATE` on `payload`, `actor_id`, `event_type`, `previous_hash`, `record_hash`, `sequence_number`, or `DELETE` on a row is detected immediately on the next `GET /api/v1/audit/verify` call, which reports `intact: false`, `firstBrokenRecord`, and the exact `violationType` (demonstrated in `tests/integration/test_audit_api_and_tampering.py` and `scripts/tamper_test.py`).

### 8. Can a hash chain prevent someone from rewriting the entire database?
**No.** A hash chain provides **tamper detection**, not **tamper prevention** against a privileged DB superuser who also controls the application's signing keys and rewrites every row plus `chain_head`. Production hardening requires periodically exporting Ed25519-signed `audit_checkpoints` to external immutable WORM storage (e.g., AWS S3 Object Lock) and revoking `UPDATE`/`DELETE` privileges on `audit_events` from the application DB role.

### 9. How does the redaction approach preserve integrity?
At ingestion (`app/services/audit_service.py`), sensitive fields (`sensitiveFields` or `DEFAULT_SENSITIVE_FIELDS`) are omitted from `public_payload`, committed via `SHA256(256-bit-CSPRNG-salt || field_path || canonical_value)` inside `integrity_envelope.sensitive_commitments`, and encrypted with AES-256-GCM in `audit_sensitive_fields`. During redaction (`app/services/redaction_service.py`), `encrypted_blob`, `nonce`, and `key_id` are set to `NULL` (destroying both plaintext and salt to defeat dictionary attacks), `payload` updates only its `redacted: true` marker, and `REDACTION_APPLIED` is appended. Because `integrity_envelope` and `commitment` never change, chain verification stays `intact: true`.

### 10. How does retention work without breaking verification?
`RetentionService` (`app/services/retention_service.py`) copies eligible records (`recorded_at < now - retention_days`) to `audit_events_archive`, deletes them from active `audit_events`, logs `retention_runs`, and appends `RETENTION_EXECUTED` to the active chain—all atomically. `VerificationService` verifies `audit_events` + `audit_events_archive` together in sequence order, so legitimately archived records cause zero false positives while archive tampering is still caught.

### 11. How can an exported subset be independently verified?
`GET /api/v1/audit/export` (`app/services/export_service.py`) bundles matching records with an Ed25519-signed `AuditCheckpoint` and an Ed25519-signed `ExportManifest`. The standalone offline verifier (`app/services/export_verifier.py`, `scripts/verify_export.py`) verifies both Ed25519 signatures using only the trusted public key, recomputes each record's SHA-256 hash, and checks unredacted sensitive-field commitments. **Limitation:** Filtered subsets prove post-export integrity and checkpoint anchoring, not negative completeness against a malicious operator omitting matching rows before signing.

### 12. What assumptions did you make in Scenario C?
Documented in `docs/SCENARIO_C.md`: scoped to `resourceType = "CLIENT_ACCOUNT"`, standardized on server UTC `recorded_at`, normalized `action`/`outcome`/`clientId` payload attributes, restricted `GET /api/v1/compliance/account-access` to `COMPLIANCE_ADMIN`, and explicitly excluded upstream application instrumentation and legal-hold WORM storage.

### 13. What did AI generate, what did you modify/reject, and how did you validate?
Tracked chronologically in `AI_USAGE_LOG.md` and `AI_ENGINEERING_WORKFLOW.md`:
- Rejected `python-jose` in favor of `PyJWT` + `cryptography`; upgraded dependencies after `pip-audit` flagged 2026 CVEs (`fastapi 0.165.2`, `cryptography 51.0.1`, `PyJWT 2.15.1`, `pytest 9.2.0`).
- Modified DI signatures to `Annotated[..., Depends(...)]` for Ruff `B008`, fixed `JSONResponse` serialization of Pydantic `ValueError`/`datetime` details via `jsonable_encoder`, added `greenlet` concurrency tracking in `pyproject.toml` so `coverage` accurately measured async SQLAlchemy code, and fixed `vite/client` types in `frontend/tsconfig.json`.
- Validated everything via `ruff`, `mypy --strict`, `bandit`, `pip-audit`, `pytest --cov`, `vitest`, and `tsc -b && vite build`.

---

## 2. Important Code Locations (Quick Navigation)
- Canonicalization: `app/utils/canonicalization.py`
- Hash-chain & verification rules: `app/services/hash_chain_service.py`
- Concurrency lock (`SELECT FOR UPDATE`): `app/repositories/audit_repository.py` (`_execute_locked_append`)
- Full-chain walk: `app/services/verification_service.py` (`verify_chain`)
- Retention archival: `app/services/retention_service.py` (`execute_retention`)
- Crypto-shredding redaction: `app/services/redaction_service.py` (`redact_event_fields`)
- Export signing & offline verifier: `app/services/export_service.py`, `app/services/export_verifier.py`
- Scenario C compliance report: `app/services/compliance_service.py`
- Frontend RBAC & pages: `frontend/src/App.tsx`, `frontend/src/pages/*`

---

## 3. Live Change Exercise Ideas (Practice Before Defense)
1. **Add a new query filter** (e.g., `isRedacted: bool | None`) to `GET /api/v1/audit/events` across `AuditEventFilter`, `AuditRepository._apply_filters`, `audit_routes.py`, and `AuditEventsPage.tsx`.
2. **Add a new compliance summary metric** (e.g., `deniedCount` / breakdown by `actorId`) to `ComplianceSummary` in `app/schemas/compliance_schema.py` and `ComplianceService.get_account_access_report`.
3. **Add a verification endpoint detail field** (e.g., `checkedAt: datetime` UTC timestamp) to `VerificationResponse` and render it on `VerificationPage.tsx`.
