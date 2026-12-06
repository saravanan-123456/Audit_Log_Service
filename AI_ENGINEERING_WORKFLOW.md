# AI-Assisted Engineering Workflow

This document defines how AI (Antigravity) is used as an engineering partner in building the **Tamper-Evident Audit Log Service**, while keeping the human engineer in full ownership of architecture, security decisions, validation, and final code.

---

## 1. Core Principles

1. **Engineer-Led, AI-Accelerated:** AI assists within clearly scoped phases and tasks; the engineer reviews, approves, modifies, or rejects every major design and implementation step.
2. **Understand Before Coding:** Requirements analysis, traceability mapping, architecture design, and threat modeling precede application code generation.
3. **No Blind Generation:** Work proceeds in small, reviewable stages (`Phase 1-2 -> Phase 3 -> Phase 4 -> Phase 5 -> Phase 6 -> Phase 7 -> Phase 8-9`) with explicit validation gates.
4. **No External LLM Dependency in Runtime:** The service's cryptography, hash chain, verification, redaction, retention, and export verification run 100% deterministically without external AI APIs.
5. **Honest Traceability:** Every meaningful AI interaction—including modified or rejected suggestions—is recorded in `AI_USAGE_LOG.md` alongside actual validation evidence.

---

## 2. Task Framing Template

Each AI-assisted engineering task is framed with:
- **Intent & Scope:** Specific problem or module to design/implement.
- **Requirements Mapping:** Traceability IDs from `docs/REQUIREMENTS_ANALYSIS.md`.
- **Constraints:** Security rules, immutability invariants, schema/API contracts, no hardcoded secrets.
- **Acceptance Criteria:** Concrete unit, API, integration, or security tests that must pass.

---

## 3. Review & Approval Gates for High-Impact Changes

The engineer must explicitly review and approve changes affecting:
1. **Cryptographic Logic:** Canonical JSON rules, `GENESIS_HASH`, `integrity_envelope` structure, SHA-256 verification, AES-256-GCM encryption, and Ed25519 checkpoint signing.
2. **Concurrency & Persistence:** PostgreSQL transaction boundaries and `chain_head` row-level locking (`SELECT ... FOR UPDATE`).
3. **Authorization & Authentication:** JWT verification, RBAC role enforcement (`AUDIT_WRITER`, `AUDIT_READER`, `COMPLIANCE_ADMIN`), and secret management.
4. **Data Lifecycle (Retention & Redaction):** Ensuring archival and crypto-shredding/erasure never break historical chain integrity or introduce false-positive verification failures.

---

## 4. Validation & Quality Gates

AI-generated code is never assumed correct on inspection alone. Every phase requires:
- **Automated Tests:** `pytest` covering unit, API, PostgreSQL integration, concurrency, and tampering scenarios.
- **Static & Type Analysis:** `ruff` (linting & security rules) and `mypy --strict` (type safety).
- **Security Scanning:** `bandit` (SAST) and `pip-audit` (dependency CVEs).
- **Frontend Verification:** TypeScript compilation, Vite build, and Vitest + React Testing Library flow tests.

---

## 5. Handling Rejected or Modified AI Suggestions

When an AI suggestion is suboptimal or introduces risk (e.g., library CVE risk, non-deterministic `JSONB` numeric re-serialization, or insufficient export proof):
- The engineer rejects or modifies the approach.
- The rationale and final chosen design are logged in `AI_USAGE_LOG.md` and `docs/RISKS_AND_TRADEOFFS.md`.
