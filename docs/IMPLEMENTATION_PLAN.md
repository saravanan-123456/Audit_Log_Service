# Phased Implementation Plan

**Assignment Duration Target:** 2–3 Days  
**Workflow Rule:** Incremental, reviewable stages with engineer approval gates before major architectural/security-sensitive implementations, paired with real Git commits and `AI_USAGE_LOG.md` updates at each step.

---

## Phase Overview & Dependencies

```
Phase 1-2: Requirements, Architecture & Security Design (Docs)  <-- [CURRENT]
    |  (Approval Gate 1)
    v
Phase 3: Project Init, Git, Docker, DB Migrations, Auth & Health
    |
    v
Phase 4: Scenario A — Core Audit Log, Hash Chain, Concurrency, Verify & Tamper Tests
    |  (Approval Gate 2: Review Scenario A + Approve Scenario B Redaction/Retention Design)
    v
Phase 5: Scenario B — Retention Policy, Structured Redaction & Verifiable Bulk Export
    |
    v
Phase 6A: Scenario C — Compliance Ambiguity Analysis (SCENARIO_C.md) & Backend Reporting
    |
    v
Phase 6B: Full-Stack Frontend (React + TS + Vite + Tailwind + 8 Screens + Tests)
    |
    v
Phase 7: Quality & Security Gates (Ruff, MyPy, Pytest+Cov, Bandit, pip-audit, Vitest)
    |
    v
Phase 8-9: Final Documentation, Attestation, Interview Prep & Gap Analysis
```

---

## Detailed Phase Breakdown

### Phase 1 & 2 — Requirements, Architecture & Security Design *(Current)*
- **Tasks:**
  - Inspect assignment PDF and extract all mandatory/ambiguous requirements.
  - Create `docs/REQUIREMENTS_ANALYSIS.md`, `docs/ARCHITECTURE.md`, `docs/IMPLEMENTATION_PLAN.md`, `docs/SECURITY_DESIGN.md`, `docs/ASSUMPTIONS_AND_OPEN_QUESTIONS.md`.
  - Initialize `AI_USAGE_LOG.md`.
- **Exit Gate:** Engineer reviews and approves architecture, timestamp decision, concurrency locking, and proposed redaction/export design.

### Phase 3 — Project Initialization & Skeleton
- **Tasks:**
  - Initialize Git repository and `.gitignore` (commit Phase 1–2 docs first).
  - Create `pyproject.toml`, `requirements.txt`, `.env.example`, `Dockerfile`, `docker-compose.yml`.
  - Set up FastAPI app (`app/main.py`), settings (`app/core/config.py`), async DB (`app/core/database.py`), structured safe logging (`app/core/logging.py`), exception handlers (`app/core/exceptions.py`), and JWT/RBAC (`app/core/security.py`).
  - Create Alembic configuration and initial schema migration (`chain_head`, `audit_events`, `audit_events_archive`, `audit_sensitive_fields`, `audit_redactions`, `retention_runs`, `audit_checkpoints`, `service_users`).
  - Add `/api/v1/health`, `/api/v1/health/ready`, and `/api/v1/auth/token`.
- **Validation:** App starts cleanly; PostgreSQL migration applies; health/readiness endpoints return `200 OK`; initial tests pass.

### Phase 4 — Scenario A (Core Audit Log Service)
- **Tasks:**
  - Implement `app/utils/canonicalization.py` and `app/services/hash_chain_service.py`.
  - Implement `AuditRepository` (`SELECT ... FOR UPDATE` on `chain_head` + append-only insert + deterministic cursor-paginated queries).
  - Implement `AuditService` and `VerificationService`.
  - Implement `POST /api/v1/audit/events`, `GET /api/v1/audit/events`, `GET /api/v1/audit/events/{event_id}`, `GET /api/v1/audit/verify`.
  - Create `scripts/seed_data.py` and `scripts/tamper_test.py`.
  - Write unit tests (canonicalization, genesis, hashing, verification), API tests, concurrency integration tests, and direct PostgreSQL tampering tests (all 7 tamper scenarios).
- **Exit Gate:** All Scenario A tests pass against real PostgreSQL; engineer approves before Scenario B implementation.

### Phase 5 — Scenario B (Retention, Redaction & Bulk Export)
- **Tasks:**
  - Confirm engineer sign-off on Option 1 redaction design (`SECURITY_DESIGN.md` §3).
  - Implement `RetentionService` and `POST /api/v1/audit/retention/run`; update `VerificationService` to seamlessly verify across `audit_events` + `audit_events_archive`.
  - Implement `RedactionService` and `POST /api/v1/audit/events/{event_id}/redact` (AES-256-GCM vault + 256-bit salt destruction + `REDACTION_APPLIED` chain event).
  - Implement `ExportService`, `CheckpointRepository` (Ed25519 signed checkpoints), `GET /api/v1/audit/export`, and standalone `scripts/verify_export.py`.
  - Write unit, integration, and Scenario B end-to-end tests.

### Phase 6A — Scenario C (Ambiguous Compliance Requirement — Backend)
- **Tasks:**
  - Author `docs/SCENARIO_C.md` analyzing `"Regulators need to be able to audit access to client account data"`.
  - Define normalized engineering requirement statement and explicit scope boundary.
  - Implement `ComplianceService` and `GET /api/v1/compliance/account-access` (reporting filtered by date range, actor, client account, action/outcome, plus summary metrics & export link), restricted to `COMPLIANCE_ADMIN`.
  - Write Scenario C tests.

### Phase 6B — Full-Stack Frontend (React + TypeScript + Vite)
- **Tasks:**
  - Scaffold `frontend/` with Vite, React, TypeScript, Tailwind CSS, React Router, Axios, Recharts, React Hook Form + Zod.
  - Implement authentication flow, role-aware navigation, API client with Axios interceptors, and reusable UI states (loading, error, empty, confirmation modal).
  - Build all 8 required screens connected to real FastAPI endpoints:
    1. Dashboard (metrics & Recharts visualizations + chain status banner)
    2. Audit Events (filters, search, sorting, cursor pagination, event creation modal for `AUDIT_WRITER`)
    3. Event Details (envelope viewer, payload/redacted field indicators, copy/inspect hashes)
    4. Hash Chain Verification (live verify trigger, intact/broken visual status, highlighted `firstBrokenRecord` & violation type)
    5. Retention Management (policy config view, eligible count, confirmation dialog, retention run history)
    6. Redaction Management (field selector, reason form with Zod validation, confirmation dialog, redaction log)
    7. Bulk Export (resourceId/actorId filter, JSON bundle download + client/server verification guide)
    8. Compliance Reports (Scenario C client-account access report table, filters, summary chart, scope disclaimer)
  - Write Vitest + React Testing Library tests for key user flows.
  - Update `docker-compose.yml` to run PostgreSQL + FastAPI backend + React frontend cleanly.

### Phase 7 — Quality, Security & Integration Gates
- **Tasks:**
  - Run `ruff check`, `mypy`, `pytest --cov`, `bandit`, `pip-audit`, and frontend `npm test` / `npm run build`.
  - Fix any real findings; document any unavoidable tool notes honestly.
  - Verify clean `docker compose up --build` end-to-end startup.

### Phase 8 & 9 — Documentation, Attestation & Live Defense Prep
- **Tasks:**
  - Complete `README.md`, `docs/DATA_MODEL.md`, `docs/API_DOCUMENTATION.md`, `docs/SCENARIO_A.md`, `docs/SCENARIO_B.md`, `docs/TESTING_AND_VALIDATION.md`, `docs/RISKS_AND_TRADEOFFS.md`, `docs/FINAL_ENGINEERING_SUMMARY.md`, `docs/INTERVIEW_PREPARATION.md`, `AI_ENGINEERING_WORKFLOW.md`, and `ATTESTATION.md`.
  - Perform final senior-engineer gap analysis across every assignment rubric item.
