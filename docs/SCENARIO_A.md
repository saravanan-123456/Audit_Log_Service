# Scenario A — Core Audit Log Service

## 1. Objective & Decomposition
Implement an append-only audit log service backed by PostgreSQL with deterministic SHA-256 hash chaining, race-free concurrent appends, filtered cursor-paginated queries, full-chain verification, and automated direct-database tampering detection.

### Task Decomposition
1. **Canonical JSON (`app/utils/canonicalization.py`):** Deterministic key ordering, compact separators, UTF-8 encoding, strict UTC ISO-8601 formatting, rejection of `NaN`/`Infinity` and unsupported types, and `values_equivalent()` for `JSONB` numeric comparison.
2. **Hash-Chain Service (`app/services/hash_chain_service.py`):** Build `v: 1` `integrity_envelope` containing `previous_hash` (seeded from `GENESIS_HASH = SHA256("AUDIT_LOG_GENESIS_V1")`) and compute `record_hash = SHA256(integrity_envelope)`.
3. **Concurrency Protection (`app/repositories/audit_repository.py`):** Lock singleton `chain_head` (`id = 1`) via `SELECT ... FOR UPDATE`, assign `sequence_number = current_sequence + 1`, insert `AuditEvent`, and advance `chain_head` atomically.
4. **Query & Verification (`app/api/v1/audit_routes.py`, `app/services/verification_service.py`):** Expose `POST /api/v1/audit/events`, `GET /api/v1/audit/events`, `GET /api/v1/audit/events/{event_id}`, and `GET /api/v1/audit/verify`.
5. **Direct DB Tampering Validation (`tests/integration/test_audit_api_and_tampering.py`, `scripts/tamper_test.py`):** Test all 7 tamper vectors directly via SQL.

---

## 2. Key Engineering Decisions
- **Authoritative Server Timestamp (`recorded_at`):** Assigned inside the locked write transaction (`datetime.now(UTC)`), preventing callers from backdating records; optional caller `timestamp` is stored separately as `occurred_at`.
- **Envelope + Column Cross-Check:** Verification checks both `SHA256(canonical(integrity_envelope)) == record_hash` and parity between every database column (including `payload`) and `integrity_envelope`. This prevents false positives from PostgreSQL `JSONB` numeric normalization while catching direct SQL edits to any column.
- **Cursor Pagination:** Uses immutable `sequence_number` cursors (`cursor`, `order`, `limit`), avoiding `OFFSET` drift when new events arrive concurrently.

---

## 3. Validation Summary
- **Unit Tests ([test_canonicalization_and_hashing.py](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/tests/unit/test_canonicalization_and_hashing.py)):** 5 tests covering key order, UTF-8, NaN/Inf rejection, timezone normalization, JSONB numeric/bool distinction, and violation types (`GENESIS_MISMATCH`, `COLUMN_TAMPERING`, `HASH_MISMATCH`, `MISSING_SEQUENCE`).
- **API & 7-Vector Tamper Tests ([test_audit_api_and_tampering.py](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/tests/integration/test_audit_api_and_tampering.py)):** Verified RBAC, `405` on `PUT`/`PATCH`/`DELETE`, `413` oversized payload, `422` malformed JSON/naive timestamp/invalid range, cursor pagination, and detection of direct DB modifications to `payload`, `event_type`, `actor_id`, `previous_hash`, `record_hash`, `sequence_number`, and row deletion.
- **PostgreSQL Concurrency Test ([test_postgres_concurrency.py](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/tests/integration/test_postgres_concurrency.py)):** Exercises 20 concurrent `POST /api/v1/audit/events` requests via `asyncio.gather` against PostgreSQL (skipped locally when Docker engine / `TEST_POSTGRES_URL` is absent; enabled in CI).
