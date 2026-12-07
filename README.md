<<<<<<< HEAD
# Tamper-Evident Audit Log Service

An enterprise-grade, full-stack prototype of an append-only, cryptographically tamper-evident **Audit Log Service** built with **Python 3.12, FastAPI, SQLAlchemy 2.0, PostgreSQL 16**, and a **React + TypeScript + Tailwind CSS** operational dashboard.

---

## 1. Project Overview & Problem Statement
Financial and regulated platforms require audit logs that cannot be silently altered or deleted—even by users with database read/write access. This service maintains a strictly append-only event ledger chained via deterministic **SHA-256** hashes, supports privacy-compliant **structured redaction** and **archival retention** without breaking verification, generates **Ed25519-signed verifiable exports**, and demonstrates disciplined **AI-assisted engineering** without any runtime LLM dependency.

---

## 2. Key Features
- **Append-Only Ingestion (`POST /api/v1/audit/events`):** Server-assigned UTC `recordedAt`, optional source `occurredAt`, monotonic `sequenceNumber`, strict Pydantic v2 validation, 256 KB body size limit (`413`), and zero `PUT`/`PATCH`/`DELETE` endpoints (`405`).
- **SHA-256 Hash Chain & Concurrency Protection:** Canonical JSON v1 `integrity_envelope` chained from `GENESIS_HASH`, serialized atomically across concurrent requests using `SELECT ... FOR UPDATE` on a singleton `chain_head` row.
- **Full-Chain Verification (`GET /api/v1/audit/verify`):** Detects payload edits, metadata changes, `previous_hash` / `record_hash` tampering, sequence manipulation, and deleted rows across both active and archived tables.
- **Archival Retention (`POST /api/v1/audit/retention/run`):** Moves aged events to `audit_events_archive` transactionally, appends `RETENTION_EXECUTED`, and avoids false-positive verification failures.
- **Structured Redaction (`POST /api/v1/audit/events/{event_id}/redact`):** Commits sensitive fields via `SHA256(256-bit-CSPRNG-salt || field_path || canonical_value)`, encrypts `(salt, value)` with AES-256-GCM, and irreversibly destroys ciphertexts/salts on redaction while keeping chain verification intact.
- **Verifiable Bulk Export (`GET /api/v1/audit/export` & `scripts/verify_export.py`):** Produces Ed25519-signed checkpoints and manifests verifiable offline without database access.
- **Scoped Compliance Reporting (Scenario C — `GET /api/v1/compliance/account-access`):** Normalized `CLIENT_ACCOUNT` access reporting (`COMPLIANCE_ADMIN` only) with explicit scope boundaries.
- **Full-Stack Enterprise UI (`frontend/`):** 8-screen React + TypeScript dashboard (Dashboard, Audit Events, Event Details, Hash Chain Verification, Retention, Redaction, Bulk Export, Compliance Reports).

---

## 3. Technology Stack
- **Backend:** Python 3.12, FastAPI 0.165, Uvicorn, Pydantic v2, SQLAlchemy 2.0 (async), Alembic, PostgreSQL 16, `psycopg` 3.
- **Security & Crypto:** `hashlib` (SHA-256), `cryptography` (AES-256-GCM, Ed25519), `PyJWT`, `bcrypt`.
- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, React Router, Axios, Recharts, React Hook Form + Zod.
- **Testing & Quality:** `pytest`, `pytest-asyncio`, `pytest-cov`, `httpx`, `testcontainers[postgres]`, `vitest`, `@testing-library/react`, `ruff`, `mypy --strict`, `bandit`, `pip-audit`.
- **Infrastructure:** Docker, Docker Compose, Nginx, GitHub Actions CI.

---

## 4. Architecture & Project Structure
Layered modular monolith: `API Layer (app/api/v1)` → `Service Layer (app/services)` → `Repository Layer (app/repositories)` → `PostgreSQL` + `Core/Utils`.

```text
audit-log-service/
├── app/
│   ├── api/v1/          # audit, retention, export, compliance, auth, health routes
│   ├── core/            # config, async database, JWT/AES/Ed25519 security, safe JSON logs
│   ├── models/          # SQLAlchemy 2.0 ORM tables (8 tables)
│   ├── repositories/    # chain_head SELECT FOR UPDATE lock & deterministic queries
│   ├── schemas/         # Pydantic v2 request/response DTOs
│   ├── services/        # hash chain, verify, retention, redaction, export, compliance
│   └── utils/           # canonical JSON serializer & cursor pagination
├── alembic/             # 0001_initial_schema migration + chain_head genesis seed
├── frontend/            # Independently runnable React + TS + Vite SPA (8 screens)
├── scripts/             # seed_data.py, tamper_test.py, verify_export.py
├── tests/               # unit/, integration/, scenarios/
├── docs/                # Requirements, Architecture, Security, Scenarios A/B/C, Summary
├── AI_USAGE_LOG.md
├── AI_ENGINEERING_WORKFLOW.md
├── ATTESTATION.md
├── Dockerfile
└── docker-compose.yml
```

See [ARCHITECTURE.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/ARCHITECTURE.md), [DATA_MODEL.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/DATA_MODEL.md), and [API_DOCUMENTATION.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/API_DOCUMENTATION.md).

---

## 5. Setup & Execution

### Prerequisites
- Docker & Docker Compose (for full-stack container run), **or**
- Python 3.12+ and Node.js 20+ (for independent local backend & frontend execution).

### Environment Configuration
Copy `.env.example` to `.env` and generate strong cryptographic secrets (never commit `.env`):
```bash
cp .env.example .env
```
Key generation commands are documented inside [.env.example](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/.env.example).

### Run Full Stack with Docker Compose
```bash
docker compose up --build
```
- Frontend Dashboard: `http://localhost:3000`
- Backend API & OpenAPI Docs: `http://localhost:8000/docs`
- PostgreSQL: `localhost:5432` (migrations run automatically on backend startup; run `docker compose exec backend python scripts/seed_data.py` to seed dev users and sample events).

### Run Independently (Local Dev)
**Backend:**
```bash
python -m venv .venv
.venv\Scripts\activate      # Windows (or source .venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
alembic upgrade head
python scripts/seed_data.py
uvicorn app.main:app --reload --port 8000
```
**Frontend:**
```bash
cd frontend
npm install
npm run dev                 # http://localhost:5173 (proxies /api -> localhost:8000)
```

---

## 6. Sample API Usage (`curl`)
```bash
# 1. Obtain JWT token
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username":"compliance_admin","password":"<YOUR_SEED_PASSWORD>"}' | jq -r .access_token)

# 2. Append an audit event
curl -s -X POST http://localhost:8000/api/v1/audit/events \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"eventType":"CLIENT_ACCOUNT_VIEW","actorId":"advisor-101","resourceType":"CLIENT_ACCOUNT","resourceId":"account-5001","payload":{"action":"VIEW","outcome":"SUCCESS","accountNumber":"9988776655"},"sensitiveFields":["accountNumber"]}'

# 3. Verify complete hash chain
curl -s http://localhost:8000/api/v1/audit/verify -H "Authorization: Bearer $TOKEN"

# 4. Export verifiable bundle & verify offline
curl -s "http://localhost:8000/api/v1/audit/export?resourceId=account-5001" \
  -H "Authorization: Bearer $TOKEN" > export.json
python scripts/verify_export.py --bundle export.json
```

---

## 7. Automated Testing & Quality Gates
**Backend:**
```bash
pytest --cov=app --cov-report=term-missing
ruff check app tests scripts alembic
mypy app scripts
bandit -r app
pip-audit
```
**Direct Database Tampering Demonstration:**
```bash
python scripts/tamper_test.py
```
**Frontend:**
```bash
cd frontend
npm test
npm run build
```

---

## 8. Security, Scenarios & AI Process Documentation
- **Scenario A (Core Chain & Tampering):** [SCENARIO_A.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/SCENARIO_A.md)
- **Scenario B (Retention, Redaction & Export):** [SCENARIO_B.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/SCENARIO_B.md)
- **Scenario C (Compliance Ambiguity & Assumptions):** [SCENARIO_C.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/SCENARIO_C.md)
- **Security & Threat Model:** [SECURITY_DESIGN.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/SECURITY_DESIGN.md)
- **Risks & Trade-offs:** [RISKS_AND_TRADEOFFS.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/RISKS_AND_TRADEOFFS.md)
- **Testing & Validation:** [TESTING_AND_VALIDATION.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/TESTING_AND_VALIDATION.md)
- **AI Engineering Workflow & Usage Log:** [AI_ENGINEERING_WORKFLOW.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/AI_ENGINEERING_WORKFLOW.md), [AI_USAGE_LOG.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/AI_USAGE_LOG.md)
- **Final Engineering Summary:** [FINAL_ENGINEERING_SUMMARY.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/FINAL_ENGINEERING_SUMMARY.md)
- **Live Defense Guide:** [INTERVIEW_PREPARATION.md](file:///c:/Vimal/Naruto%20Shippuden/movies/audit-log-service/docs/INTERVIEW_PREPARATION.md)
=======
# Audit_Log_Service
The Audit Log Service is a tamper-evident event recording system designed to maintain a reliable, append-only history of important application activities.
>>>>>>> c890ed4f30a9e71b53db112939fed97c87121c21
