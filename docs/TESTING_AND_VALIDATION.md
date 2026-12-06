# Testing and Validation Report

All results reported below were observed directly from running the respective tools against the final codebase.

---

## 1. Test Pyramid & Coverage Scope

| Suite | Location | What Is Tested | Status |
|---|---|---|---|
| **Unit Tests** | `tests/unit/test_phase3_startup.py`, `tests/unit/test_canonicalization_and_hashing.py` | Health/readiness, JWT issuance & auth errors, AES-256-GCM & Ed25519 round-trips, safe JSON log redaction, canonical JSON determinism & `NaN`/`Infinity` rejection, UTC offset normalization, `JSONB` numeric vs bool distinction, hash-chain violation types. | **10 passed** |
| **API & Security Tests** | `tests/integration/test_audit_api_and_tampering.py` | RBAC enforcement (`403`/`401`), append-only enforcement (`405` on `PUT`/`PATCH`/`DELETE`), validation (`422` missing fields/naive timestamp/malformed JSON/invalid range), `413` oversized body, cursor pagination, and **7 direct-DB tampering vectors**. | **4 passed** |
| **Scenario B Tests** | `tests/scenarios/test_scenario_b.py` | Retention dry-run & archival without false-positive breaks, direct tampering in `audit_events_archive`, structured redaction (ciphertext/salt erasure + chain preservation + `422` on non-committed fields), verifiable bulk export, and offline verifier tamper/wrong-key checks. | **2 passed** |
| **Scenario C Tests** | `tests/scenarios/test_scenario_c.py` | `COMPLIANCE_ADMIN` RBAC on `/api/v1/compliance/account-access`, filtering by outcome/client/time-range, summary counts, and `/api/v1/audit/summary` aggregations. | **1 passed** |
| **PostgreSQL Concurrency Test** | `tests/integration/test_postgres_concurrency.py` | 20 concurrent `POST /api/v1/audit/events` requests via `asyncio.gather` against PostgreSQL (`SELECT ... FOR UPDATE` on `chain_head`) + direct SQL tampering. | **1 passed** (Testcontainers `postgres:16-alpine`) |
| **Frontend Flow Tests** | `frontend/src/test/AppFlows.test.tsx` | Login validation & submission, Verification broken-chain display (`firstBrokenRecord`, `violationType`), Redaction confirmation dialog guard, Role-based nav hiding (`AUDIT_WRITER`), Scenario C compliance disclaimer rendering. | **5 passed** |

---

## 2. Observed Tooling & Coverage Metrics

### Backend (`pytest --cov=app --cov-report=term-missing tests/`)
- **Test Summary:** `18 passed` (in `29.74s`, including PostgreSQL 16 Testcontainers concurrency test)
- **Total Statement Coverage:** **89%** (`1,683` statements, `182` missed)
  - `app/services/audit_service.py`: **98%**
  - `app/services/export_service.py`: **98%**
  - `app/services/redaction_service.py`: **91%**
  - `app/services/retention_service.py`: **88%**
  - `app/services/verification_service.py`: **85%**
  - `app/services/hash_chain_service.py`: **85%**
  - `app/repositories/audit_repository.py`: **81%**
  - `app/services/compliance_service.py`: **81%**
  - `app/utils/canonicalization.py`: **81%**
  - `app/api/v1/{audit,auth,compliance,export}_routes.py`: **100%**
- *Note on `coverage` configuration:* `pyproject.toml` configures `concurrency = ["greenlet", "thread"]` because SQLAlchemy 2.0 `AsyncSession` uses `greenlet_spawn` internally.

### Static Analysis & Security Gates
- **Ruff (`ruff check app tests scripts alembic`):** `All checks passed!` (0 issues)
- **MyPy (`mypy app scripts`):** `Success: no issues found in 46 source files` (`strict = true`)
- **Bandit (`bandit -r app`):** `0 issues` across `3,275` lines of code (`0` `#nosec` skips)
- **pip-audit (`pip-audit`):** `No known vulnerabilities found` (after upgrading `fastapi==0.165.2`, `cryptography==51.0.1`, `PyJWT==2.15.1`, `pytest==9.2.0`, `pytest-asyncio==1.5.0`, `pytest-cov==7.1.0`, `pip==26.3`)

### Frontend (`frontend/`)
- **Vitest (`npm test`):** `5 passed (5)`
- **TypeScript + Vite (`npm run build`):** `0` TypeScript errors (`dist/assets/index-*.js` built cleanly)

### Live Docker Compose Stack
- Verified `docker compose up -d --build` starting `audit-log-postgres` (healthy), `audit-log-backend` (healthy on `:8000`, migrations applied), and `audit-log-frontend` (Nginx on `:3000` proxying `/api/`), with `scripts/seed_data.py` seeding 3 RBAC users and sample events verified intact via `GET /api/v1/audit/verify`.

---

## 3. Limitations & Uncovered Paths
- **Frontend API Mocking:** `AppFlows.test.tsx` mocks `auditApi.ts` for isolated Vitest component/flow verification rather than running headless browser E2E tests against Uvicorn.
