# Final Engineering Summary

**Assignment:** Interview Assignment: Build an AI-Assisted Software Engineering System — Audit Log Service (Version 2.0)  
**Status:** Prototype Complete & Validated (Pending Final Candidate Attestation Fields & Live Docker/PostgreSQL Smoke Run)

---

## 1. Project Objective & Requirement Understanding
Build a production-quality prototype of an append-only, **Tamper-Evident Audit Log Service** with a full-stack React + TypeScript operational console. The system records immutable events linked by a SHA-256 hash chain, enforces concurrency safety, detects direct database tampering, supports policy-driven retention and privacy-preserving redaction, exports independently verifiable evidence bundles, and addresses an ambiguous regulatory compliance requirement through disciplined requirement clarification.

---

## 2. Architecture & Rationale
- **Backend (`app/`):** Layered modular monolith (`API -> Service -> Repository -> PostgreSQL`) using **Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0 (async `psycopg` v3), and Alembic**. A modular monolith preserves ACID transaction boundaries around hash-chain writes without distributed-system complexity.
- **Frontend (`frontend/`):** Independently runnable **React 18 + TypeScript + Vite + Tailwind CSS** SPA (8 screens) using **Axios**, **Recharts**, **React Hook Form + Zod**, and **React Router**, orchestrated via Nginx in `docker-compose.yml`.
- **Zero Runtime LLM Dependency:** Every cryptographic operation, verification check, retention move, redaction, and export validation executes deterministically in Python without external AI API calls.

---

## 3. Implemented Outcomes Across Scenarios

### Scenario A — Core Audit Log Service ([SCENARIO_A.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/SCENARIO_A.md))
- Append-only `POST /api/v1/audit/events` with server-assigned UTC `recorded_at`, optional caller `occurred_at`, monotonic `sequence_number`, 256 KB body limit (`413`), and zero `PUT`/`PATCH`/`DELETE` routes (`405`).
- Canonical JSON v1 `integrity_envelope` chained from `GENESIS_HASH = SHA256("AUDIT_LOG_GENESIS_V1")`.
- Singleton `chain_head` row (`id = 1`) locked via `SELECT ... FOR UPDATE` inside `AuditRepository.append_with_chain_lock`.
- Filtered queries (`GET /api/v1/audit/events`) with `sequence_number` cursor pagination.
- Full-chain verification (`GET /api/v1/audit/verify`) validated against **7 direct database tampering vectors** (`payload`, `event_type`, `actor_id`, `previous_hash`, `record_hash`, `sequence_number`, and row deletion).

### Scenario B — Retention, Structured Redaction & Verifiable Export ([SCENARIO_B.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/SCENARIO_B.md))
- **Retention:** Configurable `RETENTION_DAYS`, dry-run & live archival (`POST /api/v1/audit/retention/run`) moving aged rows to `audit_events_archive` while logging `retention_runs` + `RETENTION_EXECUTED` chain event. `VerificationService` spans active + archive tables with zero false positives and catches archive tampering.
- **Structured Redaction:** Per-field 256-bit CSPRNG salt + SHA-256 commitment in `integrity_envelope.sensitive_commitments`, paired with AES-256-GCM encrypted `(salt, value)` in `audit_sensitive_fields`. Authorized redaction (`POST /api/v1/audit/events/{event_id}/redact`) destroys ciphertext and salt while keeping chain verification `intact: true`.
- **Verifiable Export:** `GET /api/v1/audit/export` returns an Ed25519-signed `AuditCheckpoint`, canonical `ExportManifest` + Ed25519 `manifestSignature`, records, and offline verification utility (`scripts/verify_export.py` / `app/services/export_verifier.py`).

### Scenario C — Ambiguous Compliance Requirement ([SCENARIO_C.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/SCENARIO_C.md))
- Analyzed *"Regulators need to be able to audit access to client account data"* before implementation, separating 10 open questions, 6 assumptions, normalized requirement, and out-of-scope boundaries.
- Implemented `GET /api/v1/compliance/account-access` (`COMPLIANCE_ADMIN` only) with filters (`from`, `to`, `actorId`, `accountId`, `clientId`, `action`, `outcome`, `includeArchived`), summary aggregations, and explicit scope disclaimer.

---

## 4. AI-Assisted Engineering & Human Governance
All meaningful AI-assisted steps, modifications, rejected options, and validations are logged in [AI_USAGE_LOG.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/AI_USAGE_LOG.md) and governed by [AI_ENGINEERING_WORKFLOW.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/AI_ENGINEERING_WORKFLOW.md). Key human-directed engineering adjustments included:
1. Choosing `PyJWT` over `python-jose` and upgrading dependencies (`fastapi 0.165.2`, `cryptography 51.0.1`, `PyJWT 2.15.1`, `pytest 9.2.0`) after `pip-audit` surfaced 2026 CVEs.
2. Wrapping validation error payloads in `jsonable_encoder` after API tests revealed `ValueError`/`datetime` serialization failures.
3. Adding `greenlet` concurrency tracking in `pyproject.toml` so `coverage` accurately measured SQLAlchemy async methods.
4. Scoping `DEFAULT_SENSITIVE_FIELDS` to `accountNumber,ssn,taxId,email` so Scenario A payloads stay transparent unless `sensitiveFields` is explicitly supplied.

---

## 5. Observed Validation & Security Results
- `ruff check app tests scripts alembic`: **0 issues**
- `mypy app scripts` (`strict = true`): **0 issues across 46 files**
- `bandit -r app`: **0 issues across 3,271 lines**
- `pip-audit`: **No known vulnerabilities found**
- `pytest --cov=app --cov-report=term-missing tests/`: **17 passed, 1 skipped** (`test_postgres_concurrent_appends_preserve_chain_integrity` skipped locally pending Docker daemon), **89% statement coverage**
- Frontend `vitest run`: **5 passed (5)**; `tsc -b && vite build`: **0 errors**

---

## 6. Known Limitations & Next Steps Before Production
1. **External WORM Checkpoint Sink:** Local signed checkpoints reside in PostgreSQL; production needs external WORM storage (e.g., S3 Object Lock) to defeat a privileged DB superuser who also compromises signing keys.
2. **KMS/HSM & Enterprise SSO:** Replace `.env` keys and local `service_users` bcrypt credentials with KMS/HSM and OIDC/JWKS.
3. **Live Docker & Postgres Verification:** Run `docker compose up --build` and `pytest tests/integration/test_postgres_concurrency.py` in an environment with Docker Engine active (or push to GitHub Actions CI).
4. **Candidate Attestation:** Fill in `Full name`, `Email`, and `Submission date` in [ATTESTATION.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/ATTESTATION.md).
