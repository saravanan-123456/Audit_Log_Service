# Security & Cryptographic Design

**Project:** Tamper-Evident Audit Log Service  
**Status:** Proposed — High-Impact Cryptographic & Security Controls Require Engineer Sign-Off

---

## 1. Threat Model

### 1.1 Assets to Protect
- **Audit Log Integrity:** Event sequence, metadata, timestamps, and payload commitments.
- **Sensitive Payload Confidentiality:** PII and financial identifiers (e.g., account numbers, tax IDs, IP addresses) subject to privacy/redaction requirements.
- **Administrative Capabilities:** Retention execution, redaction requests, and compliance exports.
- **Cryptographic Keys:** Ed25519 checkpoint signing key, AES-256-GCM field encryption key (KEK/DEK), JWT signing secret.

### 1.2 Threat Actors & Attack Vectors
1. **External Unauthenticated / Low-Privilege Attacker:** Attempts unauthorized writes, reads, exports, redactions, oversized payload DoS, malformed JSON, or SQL injection.
2. **Malicious or Compromised Insider / DBA:** Directly executes `UPDATE`, `DELETE`, or `INSERT` SQL statements against PostgreSQL to alter history or delete incriminating events.
3. **Dictionary / Inference Attacker:** Inspects commitments or redacted records to guess low-entropy sensitive values (e.g., 4-digit codes, small account numbers).
4. **Privileged Full-Database Rewriter (Explicit Limitation):** An attacker with both PostgreSQL superuser access AND control over the application's signing keys could recompute the entire chain and chain head.

---

## 2. Cryptographic Hash Chain Design

### 2.1 Genesis Value
- **Definition:** `GENESIS_HASH = SHA256(b"AUDIT_LOG_GENESIS_V1").hexdigest()` (a fixed, documented 64-character lowercase hex string).
- **Rule:** Record `sequence_number = 1` must have `previous_hash == GENESIS_HASH`.

### 2.2 Canonical Serialization (`app/utils/canonicalization.py`)
Hash verification fails if two serializers emit different bytes for the same logical object. Canonicalization enforces:
- UTF-8 byte encoding (`ensure_ascii=False` then `.encode("utf-8")`).
- Lexicographically sorted dictionary keys (`sort_keys=True`).
- Minimal separators (`separators=(",", ":")`) — no insignificant whitespace.
- Explicit rejection of non-finite floats (`allow_nan=False` — rejects `NaN`, `Infinity`, `-Infinity`).
- Rejection of unsupported Python types (only JSON primitives `dict`, `list`, `str`, `int`, `float`, `bool`, `None`; `datetime` normalized strictly to UTC ISO-8601 `YYYY-MM-DDTHH:MM:SS.ffffffZ`; `UUID` as lowercase hyphenated string).
- **JSONB Numeric Normalization Subtlety:** PostgreSQL `JSONB` parses and stores numbers as `numeric`, which can change `100.0` or `1e2` representation if re-serialized naively. To prevent false-positive verification failures while still detecting any payload tampering:
  1. The authoritative canonical JSON string is stored in `integrity_envelope` AND `record_hash = SHA256(integrity_envelope.encode("utf-8"))`.
  2. During `verify`, the verifier executes a **two-step check** on every record:
     - **Step A (Envelope Integrity):** Parse `integrity_envelope` and cross-check **every column** (`sequence_number`, `event_id`, `event_type`, `actor_id`, `resource_type`, `resource_id`, `recorded_at`, `occurred_at`, `previous_hash`, and non-sensitive `payload` values) against the database columns! This guarantees direct SQL `UPDATE` on *any* column (even `payload` JSONB or `actor_id`) is caught immediately.
     - **Step B (Hash Integrity):** Recompute `SHA256(canonical_json(parsed_envelope))` and verify it equals `record_hash` and that `previous_hash` equals the prior record's `record_hash` (or `GENESIS_HASH` for seq 1).

### 2.3 Integrity Envelope Structure
```json
{
  "v": 1,
  "sequence_number": 42,
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "event_type": "ACCOUNT_ACCESS",
  "actor_id": "user-1001",
  "resource_type": "CLIENT_ACCOUNT",
  "resource_id": "acct-5001",
  "recorded_at": "2026-12-06T08:45:12.123456Z",
  "occurred_at": null,
  "public_payload": {
    "action": "VIEW",
    "outcome": "SUCCESS"
  },
  "sensitive_commitments": {
    "payload.accountNumber": "a3f9...c012"
  },
  "previous_hash": "7b2e...98f1"
}
```
- **Why `previous_hash` is inside the canonical JSON object:** Avoids fragile string-concatenation ambiguity and guarantees a single canonical serialization step produces the exact preimage of `record_hash`.

---

## 3. Structured Redaction Design (Requires Approval Before Phase 5)

### 3.1 The Engineering Problem
Replacing a field in `payload` with `"[REDACTED]"` and rehashing breaks every subsequent `previous_hash` in the chain. Keeping the original hash without changing how sensitive values are hashed breaks verification once the plaintext is removed, and unsalted SHA-256 of low-entropy fields (e.g., SSN, account number) is vulnerable to offline dictionary/rainbow attacks.

### 3.2 Options Evaluated

| Option | Mechanism | Dictionary Attack Resistance | Independent Verification After Redaction? | Key Management Complexity |
|---|---|---|---|---|
| **Option 1 (Recommended): Per-Field CSPRNG Salt + SHA-256 Commitment + AES-256-GCM Encrypted Vault** | On write, sensitive fields are removed from `public_payload`. Generate a 256-bit CSPRNG `salt` per field. Compute `commitment = SHA256(salt \|\| field_path \|\| canonical(value))` inside `integrity_envelope`. Encrypt `(salt, value)` with AES-256-GCM into `audit_sensitive_fields`. On redaction, overwrite/nullify `encrypted_blob`, `nonce`, and `key_id` in `audit_sensitive_fields` and mark redacted. | **Strong:** 256-bit random salt is destroyed on redaction; without `salt`, low-entropy values cannot be brute-forced from `commitment`. | **Yes (Chain) / Partial (Value):** Chain verification (`integrity_envelope` -> `record_hash`) works identically before and after redaction with zero server secrets. Before redaction, authorized recipients who receive `(salt, value)` in an export can verify `commitment`. After redaction, the field is irrecoverable and only the commitment's presence in the intact chain is verified. | **Moderate:** Single AES-256 master key (loaded from env / KMS in prod) encrypts blobs; redaction deletes ciphertext + salt directly. |
| **Option 2: Server HMAC-SHA256 Commitment + Encrypted Vault** | Compute `commitment = HMAC-SHA256(hmac_secret, field_path \|\| canonical(value))`. Store encrypted value separately; delete encrypted value on redaction. | **Strong** as long as `hmac_secret` stays secret. | **Limited:** External verifiers cannot verify unredacted field commitments against plaintext unless given `hmac_secret` (which compromises confidentiality for all other records). | **Higher:** Requires managing both encryption key and `hmac_secret` rotation. |
| **Option 3: Per-Record DEK + Crypto-Shredding** | Encrypt sensitive JSON with unique DEK per event; delete DEK on redaction. | Needs commitment/hash of ciphertext or salted commitment in chain. | Similar to Option 1 if ciphertext hash is in envelope, but exposes ciphertext-length side channels unless padded. | **High:** Requires secure per-record key store lifecycle. |

### 3.3 Recommendation & Trade-offs
We recommend **Option 1 (Per-Field 256-bit CSPRNG Salt + SHA-256 Commitment + AES-256-GCM Vault)**:
- **What is preserved:** `sequence_number`, `event_id`, `integrity_envelope`, `commitment`, `record_hash`, `previous_hash`, and `audit_redactions` trail.
- **What is irrecoverably removed:** `encrypted_blob` (containing `salt` and plaintext value) and `nonce` in `audit_sensitive_fields`; any `payload` placeholder shows `{"__redacted": true, "commitment": "..."}`.
- **What can still be verified:** Full hash chain integrity (`record_hash` and `previous_hash` continuity) remains 100% intact for both database verification and offline export verification.
- **What cannot be verified after redaction:** The original plaintext value of the redacted field can no longer be checked against its commitment (by design — erasure is irreversible).
- **Limitation:** Sensitive fields must be identified at ingestion time (via explicit `sensitiveFields` paths on the request or configurable sensitive-key policy such as `accountNumber`, `ssn`, `taxId`, `email`, `ipAddress`). Retroactive redaction of a field *not* originally stored as a sensitive commitment would require re-keying or cannot preserve the original hash without breaking the chain — this trade-off is explicitly documented.

---

## 4. Independent Bulk Export Verification Design

### 4.1 Why Hash-Per-Row Alone Is Insufficient for Filtered Exports
A filtered export (e.g., `resourceId=account-5001`) contains non-contiguous sequence numbers (e.g., seq 4, 19, 87). A recipient cannot link `record[4].record_hash` directly to `record[19].previous_hash`.

### 4.2 Defensible Verification Strategy
1. **Ed25519 Signed Checkpoints (`audit_checkpoints`):**
   - At export time (and periodically/on checkpoint creation), the service creates or references a checkpoint at the current `chain_head` (`sequence_number`, `head_hash`, `created_at`), signed with an **Ed25519 private key**.
2. **Signed Export Bundle (`version: "1.0"`):**
   - Contains: `export_metadata` (query filter, `exported_at`, total chain sequence at export time), `checkpoint` (signed `chain_head` anchor), `records` (each with `integrity_envelope`, `record_hash`, `previous_hash`, `payload`, `redaction_status`), `verification_instructions`, and an **Ed25519 bundle signature** over the canonical export manifest (including the ordered list of exported `(sequence_number, record_hash)` pairs).
3. **Offline Verification Utility (`scripts/verify_export.py`):**
   - Takes the exported JSON bundle + trusted Ed25519 **public key** (no DB access):
     - Verifies the Ed25519 signature on the checkpoint and export manifest (proving the bundle came from the audit service and has not been altered since export).
     - Recomputes `SHA256(integrity_envelope) == record_hash` for every record and checks column consistency.
     - Verifies unredacted sensitive-field commitments where `(salt, value)` is included for authorized export.
     - If adjacent sequence numbers happen to appear in the export, verifies `record[i].record_hash == record[i+1].previous_hash`.
4. **Explicit Completeness Limitation:**
   - The signed manifest proves **post-export integrity** (none of the exported records were altered or removed after export) and **anchor validity** (each record belongs to the service's signed chain state). It does **not** independently prove **query completeness** against a malicious database operator who omitted matching rows *before* signing the export (which would require a cryptographic authenticated data structure like a sparse Merkle tree or full chain audit). We document this clearly.

---

## 5. Application & API Security Controls

| Control | Prototype Implementation | Production Upgrade Needed |
|---|---|---|
| **Authentication** | JWT Bearer tokens (`PyJWT`, HS256, short expiry) issued via `/api/v1/auth/token`, passwords hashed with Argon2/bcrypt | OIDC / Enterprise IdP (e.g., Ping/Okta/Azure AD) with RS256 JWKS |
| **Authorization (RBAC)** | 3 roles: `AUDIT_WRITER` (POST events), `AUDIT_READER` (GET events, verify, export), `COMPLIANCE_ADMIN` (retention, redaction, compliance reports + read) | Fine-grained resource/tenant scopes & dual-approval workflow for redaction |
| **Input & Size Limits** | Pydantic v2 strict validation + middleware rejecting bodies > 256 KB (`413 Payload Too Large`) | WAF + API Gateway rate/size enforcement |
| **Rate Limiting** | Lightweight sliding-window rate limiter on write/auth endpoints | Redis-backed distributed rate limiting |
| **Safe Logging** | Structured JSON logging via `app/core/logging.py`; logs only `event_id`, `sequence_number`, `event_type`, `actor_id` — **never** `payload` or secrets | Centralized SIEM forwarding |
| **Key Management** | Env vars (`JWT_SECRET_KEY`, `FIELD_ENCRYPTION_KEY`, `CHECKPOINT_SIGNING_PRIVATE_KEY`) in `.env` (gitignored) | Hardware Security Module (HSM) / AWS KMS / HashiCorp Vault |
| **Database Hardening** | Parameterized SQLAlchemy ORM queries; no update/delete API routes | Separate DB role with `REVOKE UPDATE, DELETE ON audit_events` + WORM external checkpoint sink |
