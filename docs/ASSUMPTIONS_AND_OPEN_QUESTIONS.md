# Assumptions and Open Questions

**Project:** Tamper-Evident Audit Log Service  
**Purpose:** Explicitly track engineering assumptions, design questions awaiting user/product confirmation, and known prototype boundaries before coding begins.

---

## 1. Decisions Requiring Engineer Approval Before Phase 3 / Phase 5

1. **Timestamp Authority (Phase 4):**
   - **Proposed:** Authoritative `recorded_at` is server-assigned UTC (`datetime.now(timezone.utc)`). Caller may optionally send `occurredAt`, stored separately as `occurred_at`. Both are included in the hashed `integrity_envelope`.
   - **Confirm?** Approve or request caller-required timestamp.

2. **Sensitive Field Identification & Redaction Design (Phase 5):**
   - **Proposed (Option 1):** Callers may mark `sensitiveFields` paths on ingestion (and a configurable default list such as `accountNumber`, `ssn`, `taxId` is also supported). Sensitive fields are committed using `SHA256(256-bit-CSPRNG-salt || field_path || canonical_value)` inside `integrity_envelope`, and `(salt, plaintext)` is encrypted via AES-256-GCM in `audit_sensitive_fields`. Redaction erases the encrypted blob & salt while preserving the commitment so the hash chain remains valid and brute-force attacks against low-entropy values are prevented.
   - **Alternative (Option 2):** Server-keyed HMAC-SHA256 commitments (limits external verifier capability for unredacted records).
   - **Confirm?** Approve Option 1 vs Option 2.

3. **Retention Archival Model (Phase 5):**
   - **Proposed:** Move records older than `RETENTION_DAYS` from `audit_events` to `audit_events_archive` inside a transaction, log the run in `retention_runs`, and append a `RETENTION_EXECUTED` event to the hash chain. `VerificationService` verifies `audit_events UNION ALL audit_events_archive` ordered by `sequence_number`.
   - **Confirm?** Approve separate archive table vs in-place `is_archived` flag.

4. **Authentication Mode for Prototype & Frontend (Phase 3 & 6B):**
   - **Proposed:** Implement JWT authentication (`PyJWT`) with 3 roles (`AUDIT_WRITER`, `AUDIT_READER`, `COMPLIANCE_ADMIN`) and seeded dev accounts (configured via env/seed script, never hardcoded in production config) so RBAC can be demonstrated and tested in both API tests and the React UI.
   - **Confirm?** Approve JWT + RBAC prototype setup.

5. **Personal Details for `ATTESTATION.md` (Before Final Submission):**
   - **Needed from you:** Your Full Name, Email Address, Start Date, and Submission Date (we have the exact assignment title from the PDF: `Interview Assignment: Build an AI-Assisted Software Engineering System — Audit Log Service`).

---

## 2. Scenario C — Initial Ambiguity & Open Questions (Expanded in `docs/SCENARIO_C.md`)

Prompt requirement: *"Regulators need to be able to audit access to client account data."*

### Questions Requiring Product / Compliance Confirmation
1. What operations qualify as "access" (read/view, list/search, export/download, update, failed authorization attempts)?
2. Are both human advisors/employees and automated service accounts in scope?
3. What canonical client/account identifiers (`clientId`, `accountId`, `accountMask`) must be captured?
4. What regulatory jurisdiction / retention period applies (e.g., SEC Rule 17a-4 WORM 6–7 years vs FINRA 4511 vs GDPR right-to-erasure tension)?
5. What report format do regulators expect (CSV, JSON verifiable bundle, PDF summary)?
6. How is completeness of capture enforced when upstream source applications fail to emit an audit event (outbox pattern, fail-closed vs fail-open)?
7. Who is authorized to generate and download regulatory reports, and must report generation itself be audited?

### Prototype Assumptions (Pending Confirmation)
- "Access" covers authenticated events targeting `resourceType = "CLIENT_ACCOUNT"` (or configured client-account resource types) with actions such as `VIEW`, `EXPORT`, `UPDATE`, and `ACCESS_DENIED` stored in structured payload fields (`action`, `outcome`, `clientId`, `sourceIp`).
- All timestamps are standardized to UTC (`recorded_at`).
- Only `COMPLIANCE_ADMIN` users can run compliance access reports, and every report query/export can itself emit an audit event.
- Upstream source application instrumentation is **out of scope** (simulated via API calls / seed data); completeness is strictly bounded to events actually ingested by the Audit Log Service.

---

## 3. Technical Assumptions & Prototype Boundaries

- **Single-Region PostgreSQL:** The prototype assumes a single PostgreSQL primary database. Multi-region active-active replication would break single-row `chain_head` locking.
- **Scale Target:** `SELECT ... FOR UPDATE` on `chain_head` guarantees strict linearizability for prototype/moderate write rates; high-volume production workloads (>2,000 events/sec) would require sharded chains or batched Merkle-tree anchoring.
- **Local Key Storage:** AES-256-GCM and Ed25519 keys are loaded from environment variables for local Docker execution; production deployment requires KMS/HSM integration and key rotation.
- **Database Permissions:** A privileged DB superuser can rewrite both `audit_events` and `chain_head` if checkpoints are only stored locally in PostgreSQL; production requires external immutable checkpoint storage (e.g., S3 Object Lock / WORM).
