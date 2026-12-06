# System Architecture Proposal

**Project:** Tamper-Evident Audit Log Service  
**Style:** Modular Monolith (FastAPI + PostgreSQL) + Decoupled React SPA  
**Status:** Proposed — Awaiting Engineer Approval

---

## 1. Architectural Overview

The system is designed as a **modular monolith** backed by **PostgreSQL**, paired with an independently runnable **React + TypeScript** dashboard. A modular monolith avoids distributed-system complexity (message brokers, consensus protocols, distributed transactions) while preserving strict separation of concerns, atomic ACID guarantees for the hash chain, and straightforward local execution via Docker Compose.

```
+-------------------------------------------------------------------+
|                   Frontend SPA (React + Vite)                     |
|  Dashboard | Events | Details | Verify | Retention | Redact | ... |
+---------------------------------+---------------------------------+
                                  | HTTPS / JSON (JWT Bearer)
                                  v
+-------------------------------------------------------------------+
|                  FastAPI Application (Modular Monolith)           |
|                                                                   |
|  +-------------------------------------------------------------+  |
|  | API Layer (app/api/v1/*, dependencies.py)                   |  |
|  | - HTTP validation, RBAC enforcement, size limits, DTO map   |  |
|  +------------------------------+------------------------------+  |
|                                 |                                 |
|  +------------------------------v------------------------------+  |
|  | Service Layer (app/services/*)                              |  |
|  | - AuditService, HashChainService, VerificationService       |  |
|  | - RedactionService, RetentionService, ExportService         |  |
|  | - ComplianceService                                         |  |
|  +------------------------------+------------------------------+  |
|                                 |                                 |
|  +------------------------------v------------------------------+  |
|  | Repository Layer (app/repositories/*)                       |  |
|  | - Deterministic ordered queries, transaction boundaries     |  |
|  | - Row-level locking (SELECT FOR UPDATE), no update/delete   |  |
|  +------------------------------+------------------------------+  |
|                                 |                                 |
|  +------------------------------v------------------------------+  |
|  | Core & Utils (app/core/*, app/utils/*)                      |  |
|  | - Config, DB Engine, Security/Crypto, Canonicalization      |  |
|  +-------------------------------------------------------------+  |
+---------------------------------+---------------------------------+
                                  | SQLAlchemy 2.0 + psycopg (async)
                                  v
+-------------------------------------------------------------------+
|                        PostgreSQL 16                              |
|  audit_events | audit_events_archive | chain_head                 |
|  audit_checkpoints | audit_sensitive_fields | audit_redactions    |
|  retention_runs | service_users                                   |
+-------------------------------------------------------------------+
```

---

## 2. Backend Layer Responsibilities

1. **API Layer (`app/api/`)**
   - Handles HTTP routing, Pydantic v2 request/response validation, RBAC dependency checks, and standardized error responses.
   - Contains **no cryptographic logic** and **no raw SQL**.
   - Explicitly exposes **no `PUT`, `PATCH`, or `DELETE` routes** for audit events.
2. **Service Layer (`app/services/`)**
   - Implements domain workflows: event ingestion, canonical JSON hashing, full-chain verification, structured redaction, retention archiving, signed checkpoints, verifiable bulk exports, and Scenario C compliance reporting.
   - `HashChainService` and `VerificationService` are pure/deterministic around canonical envelopes so unit tests can verify cryptographic behavior independently of the database.
3. **Repository Layer (`app/repositories/`)**
   - Encapsulates all SQLAlchemy 2.0 `AsyncSession` operations.
   - Enforces deterministic ordering (`ORDER BY sequence_number ASC` or `DESC`).
   - Provides **no update or delete methods** on `audit_events` (except transactional archival move in `RetentionService` under controlled admin workflow, preserving immutable integrity metadata).
4. **Core & Utils (`app/core/`, `app/utils/`)**
   - `config.py`: Pydantic `BaseSettings` loading environment variables (fail-fast on missing secrets in non-test environments).
   - `database.py`: SQLAlchemy async engine (`postgresql+psycopg://`) and session lifecycle.
   - `security.py`: JWT verification (`PyJWT`), password verification (`argon2-cffi` / `bcrypt`), Ed25519 signing/verification, AES-256-GCM field encryption (`cryptography`).
   - `canonicalization.py`: Deterministic JSON encoder (`sort_keys=True`, compact separators, UTF-8, `allow_nan=False`, strict type checks).
   - `pagination.py`: Sequence-number cursor pagination (`cursor` = last seen `sequence_number`).

---

## 3. Database Schema Design

### 3.1 Tables

1. **`chain_head`** (Singleton concurrency lock & tip pointer)
   - `id` (`INTEGER PRIMARY KEY`, constrained `CHECK (id = 1)`)
   - `current_sequence` (`BIGINT NOT NULL`, starts at `0`)
   - `current_hash` (`VARCHAR(64) NOT NULL`, starts at genesis hash)
   - `updated_at` (`TIMESTAMPTZ NOT NULL`)

2. **`audit_events`** (Active append-only audit log)
   - `id` (`UUID PRIMARY KEY`)
   - `event_id` (`UUID UNIQUE NOT NULL`)
   - `sequence_number` (`BIGINT UNIQUE NOT NULL`)
   - `event_type` (`VARCHAR(100) NOT NULL`)
   - `actor_id` (`VARCHAR(128) NOT NULL`)
   - `resource_type` (`VARCHAR(100) NOT NULL`)
   - `resource_id` (`VARCHAR(128) NOT NULL`)
   - `payload` (`JSONB NOT NULL`) — stores non-sensitive fields and redacted placeholders (`"[REDACTED]"` or commitment marker) while preserving structure.
   - `integrity_envelope` (`TEXT NOT NULL`) — exact canonical JSON string that was hashed (contains sequence, event_id, event_type, actor_id, resource_type, resource_id, timestamps, non-sensitive payload, sensitive-field commitments, and `previous_hash`).
   - `previous_hash` (`VARCHAR(64) NOT NULL`)
   - `record_hash` (`VARCHAR(64) NOT NULL`)
   - `occurred_at` (`TIMESTAMPTZ NULL`) — optional caller-supplied event timestamp.
   - `recorded_at` (`TIMESTAMPTZ NOT NULL`) — authoritative server-assigned UTC timestamp.
   - `is_redacted` (`BOOLEAN NOT NULL DEFAULT FALSE`)
   - `created_at` (`TIMESTAMPTZ NOT NULL DEFAULT NOW()`)

3. **`audit_events_archive`** (Retention-archived events, identical integrity columns + archival metadata)
   - Same immutable columns as `audit_events` (`id`, `event_id`, `sequence_number`, `event_type`, `actor_id`, `resource_type`, `resource_id`, `payload`, `integrity_envelope`, `previous_hash`, `record_hash`, `occurred_at`, `recorded_at`, `is_redacted`, `created_at`)
   - `archived_at` (`TIMESTAMPTZ NOT NULL`)
   - `retention_run_id` (`UUID NOT NULL REFERENCES retention_runs(id)`)
   - *Design choice:* Moving aged records to `audit_events_archive` (instead of hard deletion) keeps hot queries fast while `VerificationService` queries the union of `audit_events` and `audit_events_archive` ordered by `sequence_number`, eliminating false positives.

4. **`audit_sensitive_fields`** (Encrypted sensitive field vault — Scenario B)
   - `id` (`UUID PRIMARY KEY`)
   - `event_id` (`UUID NOT NULL`)
   - `field_path` (`VARCHAR(255) NOT NULL`, e.g., `payload.accountNumber`)
   - `commitment` (`VARCHAR(64) NOT NULL`) — `SHA256(salt || field_path || canonical_value)`
   - `encrypted_blob` (`BYTEA NULL`) — AES-256-GCM encrypted JSON `{"salt": hex, "value": original_value}` using a per-record or master KEK-wrapped DEK; set to `NULL` upon redaction.
   - `nonce` (`BYTEA NULL`) — 96-bit AES-GCM nonce; set to `NULL` upon redaction.
   - `key_id` (`VARCHAR(64) NULL`) — key identifier; cleared upon redaction.
   - `is_redacted` (`BOOLEAN NOT NULL DEFAULT FALSE`)
   - `redacted_at` (`TIMESTAMPTZ NULL`)
   - `UNIQUE (event_id, field_path)`

5. **`audit_redactions`** (Redaction audit trail)
   - `id` (`UUID PRIMARY KEY`)
   - `event_id` (`UUID NOT NULL`)
   - `field_paths` (`JSONB NOT NULL`)
   - `reason` (`TEXT NOT NULL`)
   - `redacted_by` (`VARCHAR(128) NOT NULL`)
   - `redacted_at` (`TIMESTAMPTZ NOT NULL`)
   - *(Plus a `REDACTION_APPLIED` event appended to the hash chain!)*

6. **`retention_runs`** (Retention audit trail)
   - `id` (`UUID PRIMARY KEY`)
   - `cutoff_timestamp` (`TIMESTAMPTZ NOT NULL`)
   - `archived_count` (`INTEGER NOT NULL`)
   - `executed_by` (`VARCHAR(128) NOT NULL`)
   - `executed_at` (`TIMESTAMPTZ NOT NULL`)
   - *(Plus a `RETENTION_EXECUTED` event appended to the hash chain!)*

7. **`audit_checkpoints`** (Signed chain anchors for independent export verification)
   - `id` (`UUID PRIMARY KEY`)
   - `sequence_number` (`BIGINT UNIQUE NOT NULL`)
   - `head_hash` (`VARCHAR(64) NOT NULL`)
   - `signature` (`TEXT NOT NULL`) — Base64 Ed25519 signature over canonical checkpoint payload
   - `algorithm` (`VARCHAR(32) NOT NULL DEFAULT 'Ed25519'`)
   - `key_id` (`VARCHAR(64) NOT NULL`)
   - `created_at` (`TIMESTAMPTZ NOT NULL`)

8. **`service_users`** (Prototype RBAC credentials)
   - `id` (`UUID PRIMARY KEY`)
   - `username` (`VARCHAR(64) UNIQUE NOT NULL`)
   - `password_hash` (`TEXT NOT NULL`)
   - `role` (`VARCHAR(32) NOT NULL`) — `AUDIT_WRITER`, `AUDIT_READER`, `COMPLIANCE_ADMIN`
   - `is_active` (`BOOLEAN NOT NULL DEFAULT TRUE`)
   - `created_at` (`TIMESTAMPTZ NOT NULL`)

### 3.2 Indexes
On `audit_events` (and matching query indexes on `audit_events_archive`):
- `UNIQUE (sequence_number)` — enforces chain continuity and supports `O(log N)` cursor pagination & verification scan.
- `UNIQUE (event_id)` — fast single-record lookup.
- `INDEX (actor_id, sequence_number DESC)` — supports actor filtering + deterministic sort.
- `INDEX (resource_type, resource_id, sequence_number DESC)` — supports resource filtering + bulk export.
- `INDEX (event_type, sequence_number DESC)` — supports event-type & Scenario C compliance filtering.
- `INDEX (recorded_at)` — supports time-range queries and retention eligibility scans.

---

## 4. Key Architectural Decisions & Trade-offs

| Decision | Chosen Approach | Alternative Considered | Rationale & Trade-off |
|---|---|---|---|
| **Framework & DB Driver** | FastAPI + SQLAlchemy 2.0 Async + `psycopg` v3 | Sync SQLAlchemy / Flask | Async `psycopg` 3 supports modern FastAPI concurrency and native `SELECT ... FOR UPDATE`; slightly more care needed with session lifecycle in tests. |
| **Timestamp Authority** | Server-assigned UTC (`recorded_at`); optional caller `occurred_at` kept separate | Trust caller `timestamp` as primary | Prevents callers from backdating/reordering audit history; preserves source time when provided. |
| **Concurrency Control** | Singleton `chain_head` locked via `SELECT ... FOR UPDATE` | `SERIALIZABLE` retry loop or advisory locks | `SELECT FOR UPDATE` strictly serializes chain appends cleanly with zero retry storms under contention. Trade-off: write throughput is bounded by single-row lock latency (~hundreds/thousands TPS, adequate for audit prototype; production high-throughput would use sharded chains or batch Merkle trees). |
| **Pagination** | Cursor pagination based on `sequence_number` (plus optional `limit`) | `OFFSET / LIMIT` | `sequence_number` is unique and immutable; cursor pagination is stable even as new events arrive and avoids `OFFSET` scan degradation on large tables. |
| **JWT Library** | `PyJWT` (`cryptography`) | `python-jose` | `PyJWT` is actively maintained and avoids known `python-jose` CVEs flagged by `pip-audit`. |
| **Frontend Packaging** | `frontend/` Vite + React + TS in same repo, independent dev server + Nginx/Docker Compose service | Server-rendered templates | Meets full-stack SPA requirement cleanly while keeping frontend and backend independently runnable. |
