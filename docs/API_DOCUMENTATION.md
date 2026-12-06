# API Documentation (`v1`)

Base URL: `/api/v1`  
Interactive OpenAPI Docs: `/docs` (Swagger UI) and `/openapi.json`  
Error Format: `{"error": {"code": "<ERROR_CODE>", "message": "<human-readable>", "details": {...}}}`

---

## 1. Endpoint Summary

| Method | Endpoint | Auth / Roles | Purpose |
|---|---|---|---|
| `GET` | `/api/v1/health` | Public | Service liveness check |
| `GET` | `/api/v1/health/ready` | Public | PostgreSQL connectivity & `chain_head` check |
| `POST` | `/api/v1/auth/token` | Public | Exchange credentials for signed JWT Bearer token |
| `GET` | `/api/v1/auth/me` | Any authenticated | Inspect current caller username & role |
| `POST` | `/api/v1/audit/events` | `AUDIT_WRITER`, `COMPLIANCE_ADMIN` | Append an immutable audit event to hash chain |
| `GET` | `/api/v1/audit/events` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | Query events with filters & sequence cursor pagination |
| `GET` | `/api/v1/audit/events/{event_id}` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | Retrieve a single active or archived event |
| `GET` | `/api/v1/audit/verify` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | Verify complete SHA-256 hash chain |
| `GET` | `/api/v1/audit/summary` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | Dashboard KPI & chart aggregations |
| `GET` | `/api/v1/audit/retention/status` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | Retention config, counts, and recent runs |
| `POST` | `/api/v1/audit/retention/run` | `COMPLIANCE_ADMIN` | Execute or dry-run retention archival policy |
| `POST` | `/api/v1/audit/events/{event_id}/redact` | `COMPLIANCE_ADMIN` | Crypto-shred committed sensitive payload fields |
| `GET` | `/api/v1/audit/redactions` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | List authorized redaction audit trail |
| `GET` | `/api/v1/audit/export` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | Export Ed25519-signed verifiable bundle |
| `POST` | `/api/v1/audit/export/verify` | `AUDIT_READER`, `COMPLIANCE_ADMIN` | Verify an exported bundle against trusted public key |
| `GET` | `/api/v1/compliance/account-access` | `COMPLIANCE_ADMIN` | Scenario C client-account access report |

**Append-Only Guarantee:** No `PUT`, `PATCH`, or `DELETE` endpoints exist for audit events (`405 Method Not Allowed`).

---

## 2. Key Request & Response Contracts

### 2.1 `POST /api/v1/audit/events` (`201 Created`)
Request:
```json
{
  "eventType": "CLIENT_ACCOUNT_VIEW",
  "actorId": "advisor-101",
  "resourceType": "CLIENT_ACCOUNT",
  "resourceId": "account-5001",
  "payload": {
    "action": "VIEW",
    "outcome": "SUCCESS",
    "accountNumber": "9988776655"
  },
  "sensitiveFields": ["accountNumber"]
}
```
- Optional `timestamp` must be timezone-aware ISO-8601 (`occurredAt`); authoritative `recordedAt` is always server-assigned UTC.
- Requests larger than `MAX_REQUEST_BODY_BYTES` (default 262,144 bytes) return `413 Payload Too Large`.

### 2.2 `GET /api/v1/audit/events` (`200 OK`)
Query parameters: `actorId`, `resourceType`, `resourceId`, `eventType`, `from` (ISO-8601 TZ-aware), `to` (ISO-8601 TZ-aware), `includeArchived` (`false`), `cursor` (sequence number), `limit` (`1..200`, default `50`), `order` (`desc` | `asc`).

### 2.3 `GET /api/v1/audit/verify` (`200 OK`)
Returns:
```json
{
  "intact": false,
  "totalRecords": 4,
  "verifiedRecords": 1,
  "firstBrokenRecord": 2,
  "violationType": "COLUMN_TAMPERING",
  "message": "Audit record integrity verification failed",
  "activeRecords": 4,
  "archivedRecords": 0
}
```
Possible `violationType` values: `GENESIS_MISMATCH`, `PREVIOUS_HASH_MISMATCH`, `HASH_MISMATCH`, `COLUMN_TAMPERING`, `ENVELOPE_CORRUPTED`, `MISSING_SEQUENCE`, `SEQUENCE_MISMATCH`.

### 2.4 `GET /api/v1/audit/export` (`200 OK`)
Requires `resourceId` or `actorId` (`422` if both omitted). Returns `formatVersion: "1.0"`, `manifest`, `manifestSignature` (`Ed25519`), `checkpoint`, `records` (with `integrityEnvelope`, hashes, `revealedSensitiveFields`, `redactedFields`), `verificationInstructions`, and `completenessLimitations`.
