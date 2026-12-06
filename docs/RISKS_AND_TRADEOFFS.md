# Risks, Trade-offs, and Production Readiness Gaps

## 1. Security & Cryptographic Risks

| Risk / Limitation | Current Prototype Behavior | Production Mitigation Required |
|---|---|---|
| **Privileged DB Superuser Rewriting Full Chain** | A DBA with PostgreSQL superuser access *and* access to the Ed25519 signing key could rewrite `audit_events` and `chain_head` consistently. | Store periodic signed checkpoints in external WORM storage (e.g., AWS S3 Object Lock, Azure Immutable Blob, or external transparency log) and `REVOKE UPDATE, DELETE` on `audit_events` for the app DB role. |
| **Static Environment Keys** | `JWT_SECRET_KEY`, `FIELD_ENCRYPTION_KEY`, and Ed25519 keys are loaded from `.env` environment variables. | Migrate to KMS/HSM (envelope key rotation, hardware-backed Ed25519 signing). |
| **Retroactive Redaction of Non-Committed Fields** | Only fields committed into `sensitive_commitments` at ingestion time can be redacted without breaking historical hashes (`422` otherwise). | Enforce strict PII schema classification at producer gateways so sensitive fields are always tagged on ingestion. |
| **Filtered Export Negative Completeness** | Export bundle proves post-export integrity and checkpoint anchoring, not that a malicious operator didn't omit matching rows pre-export. | Implement a verifiable Sparse Merkle Tree or indexed transparency log with non-inclusion proofs. |
| **Prototype User Store & Rate Limiter** | Local `service_users` table with bcrypt + in-memory single-process sliding-window rate limiter. | Integrate enterprise OIDC/SSO (RS256 JWKS) and Redis-backed distributed rate limiting at API gateway. |

---

## 2. Architecture & Scalability Trade-offs

| Decision | Benefit | Trade-off |
|---|---|---|
| **Singleton `chain_head` (`SELECT FOR UPDATE`)** | Zero-fork linearizable hash chain with simple ACID rollback semantics. | Global write serialization limits sustained throughput to single-row lock latency; high-volume systems (>2k TPS) would shard chains per tenant/stream with periodic cross-shard Merkle roots. |
| **Separate `audit_events_archive` Table** | Keeps active query tables smaller while `VerificationService` spans active + archive seamlessly. | Cross-archive queries with `includeArchived=true` merge two result sets in application memory when paginated; production partitioning (`pg_partman` by month) would scale better for billions of rows. |
| **Modular Monolith vs. Microservices** | Minimal operational overhead, atomic single-DB transactions, easy to run and explain. | Tighter coupling of read/write scaling inside one FastAPI process (can still scale horizontally behind LB since state is in PostgreSQL). |
| **Cursor Pagination (`sequence_number`)** | Stable pages under concurrent appends and `O(log N)` indexed seeks. | Does not support jumping directly to arbitrary page `N` without scanning/bookmarking cursors. |
