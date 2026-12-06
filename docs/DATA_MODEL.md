# Database Data Model (`PostgreSQL 16`)

**Migration:** [alembic/versions/0001_initial_schema.py](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/alembic/versions/0001_initial_schema.py)  
**ORM Models:** [app/models/chain_head.py](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/app/models/chain_head.py), [app/models/audit_event.py](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/app/models/audit_event.py), [app/models/audit_checkpoint.py](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/app/models/audit_checkpoint.py)

---

## 1. Entity Overview

| Table | Purpose | Mutability Model |
|---|---|---|
| `chain_head` | Singleton row (`id = 1`) holding latest `current_sequence` and `current_hash`, locked via `SELECT ... FOR UPDATE` on every append. | Updated atomically inside append transaction only. |
| `audit_events` | Primary active append-only audit log records. | Append-only (`INSERT` only; retention moves aged rows to archive; redaction updates `payload` markers/`is_redacted` without altering `integrity_envelope` or hashes). |
| `audit_events_archive` | Retention-archived audit records preserving full integrity columns (`integrity_envelope`, `previous_hash`, `record_hash`). | Append-only archive (`INSERT` during retention). |
| `retention_runs` | Audit history of retention policy executions. | Append-only. |
| `audit_sensitive_fields` | Encrypted AES-256-GCM vault storing `(salt, value)` alongside SHA-256 salted `commitment`. | `encrypted_blob`, `nonce`, `key_id` set to `NULL` on authorized redaction. |
| `audit_redactions` | Audit history of authorized redaction requests. | Append-only. |
| `audit_checkpoints` | Ed25519-signed chain-head anchors used by verifiable bulk exports. | Append-only. |
| `service_users` | Prototype RBAC accounts (`AUDIT_WRITER`, `AUDIT_READER`, `COMPLIANCE_ADMIN`) with bcrypt password hashes. | Admin-managed. |

---

## 2. Table Specifications & Constraints

### 2.1 `chain_head`
- **PK:** `id` (`INTEGER`, `CHECK (id = 1)`) — seeded at migration time with `current_sequence = 0` and `current_hash = GENESIS_HASH` (`SHA256("AUDIT_LOG_GENESIS_V1")`).
- **Columns:** `current_sequence` (`BIGINT NOT NULL`), `current_hash` (`VARCHAR(64) NOT NULL`), `updated_at` (`TIMESTAMPTZ NOT NULL`).

### 2.2 `audit_events` & `audit_events_archive`
- **PK:** `id` (`VARCHAR(36)`)
- **Unique Constraints:** `event_id` (`VARCHAR(36) UNIQUE`), `sequence_number` (`BIGINT UNIQUE`)
- **Identity & Domain Columns:** `event_type` (`VARCHAR(100)`), `actor_id` (`VARCHAR(128)`), `resource_type` (`VARCHAR(100)`), `resource_id` (`VARCHAR(128)`)
- **Payload & Integrity Columns:**
  - `payload` (`JSONB` on PostgreSQL, `JSON` variant for SQLite unit tests) — stores non-sensitive fields and commitment markers `{"__sensitive": true, "redacted": bool, "commitment": "<hex>"}` for committed fields.
  - `integrity_envelope` (`TEXT NOT NULL`) — exact canonical JSON v1 string hashed to produce `record_hash`.
  - `previous_hash` (`VARCHAR(64) NOT NULL`) — links to prior event's `record_hash` (or `GENESIS_HASH` for sequence 1).
  - `record_hash` (`VARCHAR(64) NOT NULL`) — lowercase hex SHA-256 digest of `integrity_envelope`.
- **Timestamps:** `recorded_at` (`TIMESTAMPTZ NOT NULL`, authoritative server UTC), `occurred_at` (`TIMESTAMPTZ NULL`, optional caller timestamp), `created_at` (`TIMESTAMPTZ NOT NULL`).
- **Archive Additions (`audit_events_archive`):** `archived_at` (`TIMESTAMPTZ NOT NULL`), `retention_run_id` (`VARCHAR(36) FK -> retention_runs.id ON DELETE RESTRICT`).

### 2.3 `audit_sensitive_fields`
- **PK:** `id` (`VARCHAR(36)`)
- **Unique Constraint:** `uq_sensitive_event_path (event_id, field_path)`
- **Columns:** `commitment` (`VARCHAR(64)`), `encrypted_blob` (`BYTEA NULL`), `nonce` (`BYTEA NULL`), `key_id` (`VARCHAR(64) NULL`), `is_redacted` (`BOOLEAN`), `redacted_at` (`TIMESTAMPTZ NULL`).

### 2.4 Indexes
- `audit_events`:
  - `ix_audit_events_actor_seq (actor_id, sequence_number)`
  - `ix_audit_events_resource_seq (resource_type, resource_id, sequence_number)`
  - `ix_audit_events_type_seq (event_type, sequence_number)`
  - `ix_audit_events_recorded_at (recorded_at)`
- `audit_events_archive`:
  - `ix_audit_archive_actor_seq (actor_id, sequence_number)`
  - `ix_audit_archive_resource_seq (resource_type, resource_id, sequence_number)`
  - `ix_audit_archive_recorded_at (recorded_at)`

---

## 3. Transaction Boundaries & Tamper Detection

1. **Append Transaction:** `AuditRepository.append_with_chain_lock` executes `SELECT ... FROM chain_head WHERE id = 1 FOR UPDATE`, builds `sequence_number = current_sequence + 1` and `record_hash`, inserts `AuditEvent` and any `AuditSensitiveField` rows, updates `chain_head`, and commits atomically.
2. **Retention Transaction:** `RetentionService.execute_retention` inserts `RetentionRun`, copies eligible `AuditEvent` rows to `AuditEventArchive`, deletes migrated rows from `audit_events`, and appends a `RETENTION_EXECUTED` event under `chain_head` lock inside one transaction.
3. **Redaction Transaction:** `RedactionService.redact_event_fields` nullifies `encrypted_blob`, `nonce`, `key_id` in `audit_sensitive_fields`, flips `redacted = true` in `payload`, inserts `AuditRedaction`, and appends `REDACTION_APPLIED` under `chain_head` lock.
4. **Tamper Detection:** `VerificationService.verify_chain` loads `audit_events` + `audit_events_archive` sorted by `sequence_number ASC`, checks sequence continuity, `GENESIS_HASH`, `previous_hash` links, DB column parity against `integrity_envelope`, `SHA256(canonical(integrity_envelope)) == record_hash`, and `chain_head` tail parity.
