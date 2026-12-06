# Requirements Analysis & Traceability Matrix

**Assignment Title:** Interview Assignment: Build an AI-Assisted Software Engineering System — Audit Log Service (Version 2.0, Date: 2026-08-03)  
**Assessment Timeline:** 2–3 days  
**Document Purpose:** Extract all mandatory requirements, optional/additional requirements, ambiguities, and deliverables from the assignment specification and user requirements, and establish a Requirements Traceability Matrix (RTM).

---

## 1. Executive Summary

The objective is to build a production-quality prototype of a **Tamper-Evident Audit Log Service** using an AI-assisted, engineer-led workflow. The system must maintain an append-only history of audit events in PostgreSQL backed by a cryptographic SHA-256 hash chain so that unauthorized modification or deletion of historical records is reliably detected. In addition to the core backend requirements (Scenarios A, B, and C), the project includes a full-stack React + TypeScript enterprise dashboard connected to the FastAPI backend.

---

## 2. Extracted Requirements

### 2.1 Core Engineering & Process Requirements (Assignment §0, §4, §7, §8)

| ID | Category | Requirement | Source | Priority |
|---|---|---|---|---|
| REQ-PROC-01 | Repository & Git | Initialize Git from the start; make incremental commits reflecting actual development history under individual identity; keep repo private. | PDF §0.1, §7 | Mandatory |
| REQ-PROC-02 | Attestation | Include `ATTESTATION.md` at repository root with full name, email, exact assignment title, start/submission dates, and required statement. | PDF §0.4, §7 | Mandatory |
| REQ-PROC-03 | AI Traceability | Maintain `AI_USAGE_LOG.md` and `AI_ENGINEERING_WORKFLOW.md` documenting prompts, AI suggestions, accepted/modified/rejected decisions, and human validation. | PDF §0.3, §4.3, §7 | Mandatory |
| REQ-PROC-04 | Engineer Ownership | Engineer leads execution, reviews/approves high-impact changes (crypto, auth, retention), and owns correctness and live defense readiness. | PDF §4.3, §4.6, §6 | Mandatory |
| REQ-PROC-05 | No External LLM Dependency | Core audit log service must operate deterministically without calling any external AI/LLM APIs. | Prompt §1, §21 | Mandatory |
| REQ-PROC-06 | Final Engineering Summary | Deliver `docs/FINAL_ENGINEERING_SUMMARY.md` covering plan, rationale, artifacts, risks, trade-offs, validation, assumptions, and limitations. | PDF §4.7, §7 | Mandatory |

### 2.2 Scenario A — Core Audit Log Service (PDF §5A, Prompt §6, §9, §10)

| ID | Category | Requirement | Source | Priority |
|---|---|---|---|---|
| REQ-A-01 | Write API | Expose `POST /api/v1/audit/events` accepting `eventType`, `actorId`, `resourceType`, `resourceId`, `payload`, and optional/documented `timestamp`. | PDF §5A, Prompt §6.1 | Mandatory |
| REQ-A-02 | Append-Only Enforcement | Do not expose `PUT`, `PATCH`, or `DELETE` endpoints for audit event records. Reject invalid payloads and oversized requests. | PDF §5A, Prompt §6.1, §9 | Mandatory |
| REQ-A-03 | Timestamp Authority | Document and implement authoritative server-assigned UTC timestamp (`recorded_at`); keep optional caller `occurred_at` separate if supported. | PDF §5A, Prompt §6.1 | Mandatory |
| REQ-A-04 | Sequence Monotonicity | Assign unique `event_id` and strictly monotonically increasing `sequence_number` to every appended event. | Prompt §6.1, §6.2 | Mandatory |
| REQ-A-05 | SHA-256 Hash Chain | Compute `record_hash` using deterministic canonical JSON serialization over the immutable event envelope including `previous_hash` (genesis value for seq 1). | PDF §5A, Prompt §6.2 | Mandatory |
| REQ-A-06 | Concurrency Protection | Prevent race conditions during concurrent appends (duplicate sequence numbers or forked `previous_hash`) using PostgreSQL transactions and row locking (`SELECT ... FOR UPDATE` on singleton `chain_head`). | Prompt §6.3 | Mandatory |
| REQ-A-07 | Query API | Expose `GET /api/v1/audit/events` supporting combined filters (`actorId`, `resourceType`, `resourceId`, `eventType`, `from`, `to`), deterministic ordering, and pagination. | PDF §5A, Prompt §6.4 | Mandatory |
| REQ-A-08 | Single Record Retrieval | Expose `GET /api/v1/audit/events/{event_id}` to fetch a single audit record. | Prompt §9 | Mandatory |
| REQ-A-09 | Verification API | Expose `GET /api/v1/audit/verify` that walks the complete chain in sequence order, validates genesis, recalculates hashes, checks `previous_hash` links and sequence continuity, and reports `intact`, `firstBrokenRecord`, and `violationType`. | PDF §5A, Prompt §6.5 | Mandatory |
| REQ-A-10 | Direct DB Tampering Test | Repeatable test & demonstration script proving direct SQL modification/deletion (payload, metadata, hashes, sequence, row delete) is detected by `/audit/verify`. | PDF §5A, Prompt §6.6 | Mandatory |

### 2.3 Scenario B — Retention, Redaction, and Bulk Export (PDF §5B, Prompt §7)

| ID | Category | Requirement | Source | Priority |
|---|---|---|---|---|
| REQ-B-01 | Configurable Retention | Implement configurable retention window (`RETENTION_DAYS`); identify eligible records and archive/soft-delete without destructive hard deletion. | PDF §5B, Prompt §7.1 | Mandatory |
| REQ-B-02 | Retention-Safe Verification | Chain verification must include archived records properly and never report false-positive breaks for legitimately archived records; retention runs must be auditable. | PDF §5B, Prompt §7.1 | Mandatory |
| REQ-B-03 | Structured Redaction | Allow authorized redaction of sensitive `payload` fields (e.g., account numbers, PII) via `POST /api/v1/audit/events/{event_id}/redact` without invalidating the hash chain. | PDF §5B, Prompt §7.2 | Mandatory |
| REQ-B-04 | Cryptographic Privacy | Protect low-entropy redacted fields against dictionary attacks (no raw unsalted SHA-256); preserve integrity commitment while destroying recoverable plaintext/keys; record redaction audit metadata. | Prompt §7.2 | Mandatory |
| REQ-B-05 | Verifiable Bulk Export | Expose `GET /api/v1/audit/export` filtered by `resourceId` or `actorId`, returning a self-contained bundle with records, chain/checkpoint metadata, redaction state, and verification instructions. | PDF §5B, Prompt §7.3 | Mandatory |
| REQ-B-06 | Independent Export Verifier | Provide an offline verification utility/module that verifies an exported bundle without database access, and document completeness limitations of filtered subsets. | PDF §5B, Prompt §7.3 | Mandatory |

### 2.4 Scenario C — Ambiguous Compliance Requirement (PDF §5C, Prompt §8)

| ID | Category | Requirement | Source | Priority |
|---|---|---|---|---|
| REQ-C-01 | Ambiguity Analysis | Analyze *"Regulators need to be able to audit access to client account data"* before coding (`docs/SCENARIO_C.md`), separating open questions, assumptions, in-scope, and out-of-scope items. | PDF §5C, Prompt §8 | Mandatory |
| REQ-C-02 | Normalized Requirement | Define a clear normalized engineering requirement statement based on documented assumptions. | PDF §5C, Prompt §8 | Mandatory |
| REQ-C-03 | Scoped Prototype | Implement and test a clearly scoped compliance reporting capability (query/summary/export of client account access events) without overclaiming regulatory compliance. | PDF §5C, Prompt §8 | Mandatory |

### 2.5 Security, Quality, Infrastructure & Full-Stack Frontend

| ID | Category | Requirement | Source | Priority |
|---|---|---|---|---|
| REQ-SEC-01 | Auth & RBAC | Implement authentication and role-based access control (`AUDIT_WRITER`, `AUDIT_READER`, `COMPLIANCE_ADMIN`) protecting write, query, compliance, retention, and redaction endpoints. | Prompt §11 | Mandatory |
| REQ-SEC-02 | Secure Coding & Limits | Input validation, request size limits, parameterized SQL (ORM), env-based secrets, safe structured logging (no sensitive payload leakage), and rate limiting. | Prompt §11 | Mandatory |
| REQ-QA-01 | Automated Testing | Unit, API, integration (PostgreSQL), security/tampering, and Scenario A/B/C tests via `pytest`, `pytest-asyncio`, `httpx`, `pytest-cov`. | Prompt §12 | Mandatory |
| REQ-QA-02 | Static & Vuln Checks | Run `ruff`, `mypy`, `bandit`, and `pip-audit`; resolve real issues without unjustified suppressions. | Prompt §2, §14 | Mandatory |
| REQ-INF-01 | Docker & Migrations | Provide `Dockerfile`, `docker-compose.yml`, `.env.example`, Alembic migrations, health/readiness endpoints (`/api/v1/health`, `/api/v1/health/ready`), and `README.md`. | Prompt §9, §10, §16 | Mandatory |
| REQ-FE-01 | React + TS Dashboard | Build enterprise financial-services UI (React, TypeScript, Vite, Tailwind, React Router, Axios, Recharts, React Hook Form + Zod) with 8 required screens connected to live APIs. | Additional Req | Mandatory |
| REQ-FE-02 | Frontend UX & Security | Loading/error/empty/success states, filters/search/sorting/pagination, confirmation dialogs for retention/redaction, role-aware UI (backed by server RBAC), responsive layout, and frontend tests. | Additional Req | Mandatory |

### 2.6 Optional / Deferred Enhancements (Documented, Not Prioritized Over Core)

| ID | Feature | Rationale for Deferral / Optional Status |
|---|---|---|
| OPT-01 | External WORM / S3 Object Lock Checkpoint Sink | Documented in architecture & security design; local prototype signs checkpoints in PostgreSQL (`audit_checkpoints`) using Ed25519 rather than provisioning AWS S3. |
| OPT-02 | Optional AI Anomaly Triage Assistant | Explicitly optional per Prompt §1; core service has zero LLM dependency. May be documented as a future read-only offline log-triage idea. |

---

## 3. Requirements Traceability Matrix (RTM)

| Req ID | Target Component / Module | API / UI Touchpoint | Verification Method | Target Phase |
|---|---|---|---|---|
| REQ-PROC-01..06 | Root docs, `.git`, `AI_USAGE_LOG.md`, `ATTESTATION.md` | N/A | Manual audit & Git log review | All Phases |
| REQ-A-01..04 | `app/api/v1/audit_routes.py`, `app/schemas/audit_schema.py`, `app/services/audit_service.py` | `POST /api/v1/audit/events` | Unit + API validation tests | Phase 4 |
| REQ-A-05 | `app/utils/canonicalization.py`, `app/services/hash_chain_service.py` | Internal + `record_hash` | Unit tests (edge cases, NaN, ordering) | Phase 4 |
| REQ-A-06 | `app/models/chain_head.py`, `app/repositories/audit_repository.py` | `SELECT ... FOR UPDATE` | Concurrent `asyncio.gather` integration test | Phase 4 |
| REQ-A-07..08 | `app/api/v1/audit_routes.py`, `app/utils/pagination.py`, `app/repositories/audit_repository.py` | `GET /api/v1/audit/events`, `/{event_id}` | API filter + pagination tests | Phase 4 |
| REQ-A-09..10 | `app/services/verification_service.py`, `scripts/tamper_test.py` | `GET /api/v1/audit/verify` | Direct PostgreSQL tamper security tests | Phase 4 |
| REQ-B-01..02 | `app/services/retention_service.py`, `app/api/v1/retention_routes.py`, `audit_events_archive` | `POST /api/v1/audit/retention/run` | Integration + verify-with-archive tests | Phase 5 |
| REQ-B-03..04 | `app/services/redaction_service.py`, `audit_sensitive_fields`, `audit_redactions` | `POST /api/v1/audit/events/{event_id}/redact` | Unit + crypto + verify-after-redact tests | Phase 5 |
| REQ-B-05..06 | `app/services/export_service.py`, `app/api/v1/export_routes.py`, `scripts/verify_export.py` | `GET /api/v1/audit/export` | Offline export verification unit/integration tests | Phase 5 |
| REQ-C-01..03 | `docs/SCENARIO_C.md`, `app/api/v1/compliance_routes.py`, `app/services/compliance_service.py` | `GET /api/v1/compliance/account-access` | Scenario C API + integration tests | Phase 6 |
| REQ-SEC-01..02 | `app/core/security.py`, `app/core/config.py`, `app/core/logging.py`, middleware | `POST /api/v1/auth/token`, RBAC deps | Security tests (401/403, oversized, log leak) | Phase 3–7 |
| REQ-QA-01..02 | `tests/`, `.github/workflows/ci.yml`, `pyproject.toml` | CI & local commands | `pytest --cov`, `ruff`, `mypy`, `bandit`, `pip-audit` | Phase 7 |
| REQ-INF-01 | `Dockerfile`, `docker-compose.yml`, `alembic/`, `app/api/v1/health_routes.py` | `/api/v1/health`, `/api/v1/health/ready` | `docker compose up --build` smoke test | Phase 3, 7 |
| REQ-FE-01..02 | `frontend/src/` (8 pages, API client, auth context, Vitest tests) | Vite SPA (`http://localhost:5173` / `:3000`) | Vitest + RTL tests + live E2E verification | Phase 6B |

---

## 4. Deliverables Checklist (PDF §7)

- [ ] Private GitHub repository with incremental commit history
- [ ] `ATTESTATION.md` at repository root
- [ ] Working end-to-end prototype (Backend + Frontend + PostgreSQL via Docker Compose)
- [ ] Architecture overview (`docs/ARCHITECTURE.md`, `docs/DATA_MODEL.md`, `docs/API_DOCUMENTATION.md`)
- [ ] Scenario A, B, and C design, implementation, and documentation (`docs/SCENARIO_A.md`, `docs/SCENARIO_B.md`, `docs/SCENARIO_C.md`)
- [ ] Setup instructions (`README.md`, `.env.example`, `alembic.ini`)
- [ ] Testing & validation report (`docs/TESTING_AND_VALIDATION.md`)
- [ ] Security & risk documentation (`docs/SECURITY_DESIGN.md`, `docs/RISKS_AND_TRADEOFFS.md`)
- [ ] AI usage log & workflow (`AI_USAGE_LOG.md`, `AI_ENGINEERING_WORKFLOW.md`)
- [ ] Final engineering summary (`docs/FINAL_ENGINEERING_SUMMARY.md`) & Interview defense guide (`docs/INTERVIEW_PREPARATION.md`)
