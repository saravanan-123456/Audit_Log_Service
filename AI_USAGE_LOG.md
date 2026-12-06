# AI Usage Log

This log documents genuine AI-assisted engineering interactions throughout the development of the **Tamper-Evident Audit Log Service**, including prompts/intent, AI suggestions, human decisions (Accepted / Modified / Rejected), and validation performed.

| Date | Task | AI Prompt / Intent | AI Suggestion | Decision | Human Validation |
|---|---|---|---|---|---|
| 2026-12-06 | Requirements & Architecture (Phase 1–2) | Inspect assignment PDF, extract all mandatory/ambiguous requirements, design modular monolith architecture, hash chain, concurrency locking, redaction, and export verification. | Proposed layered FastAPI + async `psycopg` 3 + PostgreSQL modular monolith; `chain_head` `SELECT FOR UPDATE` locking; `PyJWT` over `python-jose` to avoid CVEs; Option 1 per-field 256-bit CSPRNG salt + SHA-256 commitment + AES-256-GCM vault for redaction; Ed25519 signed checkpoints for export verification. | **Pending Engineer Review** (Awaiting approval before Phase 3/5 implementation) | Engineer to review `docs/REQUIREMENTS_ANALYSIS.md`, `docs/ARCHITECTURE.md`, `docs/SECURITY_DESIGN.md`, `docs/IMPLEMENTATION_PLAN.md`, and `docs/ASSUMPTIONS_AND_OPEN_QUESTIONS.md`. |
