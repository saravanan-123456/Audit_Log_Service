# Scenario C — Ambiguous Compliance Requirement Analysis

**Original Product Statement:**  
> *"Regulators need to be able to audit access to client account data."*

**Status:** Analyzed prior to implementation; scoped prototype defined below.  
**Important Disclaimer:** This prototype demonstrates an engineering interpretation of the requirement based on explicit assumptions. It does **not** constitute certified regulatory compliance (e.g., SEC Rule 17a-4, FINRA 4511, SOX, or GDPR) and cannot guarantee completeness of event capture without instrumenting and testing all upstream source applications.

---

## 1. Ambiguity Analysis (Product, Compliance & Engineering Perspectives)

The single-sentence requirement leaves critical operational, legal, and technical questions unspecified:

### 1.1 Questions Requiring Product & Compliance Confirmation
1. **Definition of "Access":** Does "access" include read/view operations, list/search results, bulk exports, downloads, updates, and failed/denied authorization attempts?
2. **Actor Scope:** Which actors must be tracked—only human wealth advisors/operations staff, or also internal microservices, batch jobs, and support administrators?
3. **Canonical Identifiers:** What specific client and account identifiers must be recorded (`clientId`, `accountId`, masked account number, advisor ID, session/correlation ID)?
4. **Authoritative Timezone & Clock:** Are regulatory reports standardized to UTC, market local time (`America/New_York`), or caller-supplied timestamps?
5. **Filtering & Report Granularity:** Must regulators query by date window, specific client, specific account, specific employee/actor, action type, or outcome (`SUCCESS` / `DENIED`)?
6. **Retention & Legal Hold:** Which statutory retention duration applies (e.g., 5–7 years), and how do legal holds interact with automated archival or GDPR/CCPA erasure requests?
7. **Privacy & Redaction Interaction:** When client PII is redacted under privacy law, what metadata must remain visible to financial regulators?
8. **Access Control Over Compliance Reports:** Which internal compliance officers or external auditor roles may view or export regulatory reports, and must report generation itself be audited?
9. **Output Format & Tamper Evidence:** Do regulators require human-readable summaries (CSV/UI tables) or cryptographically verifiable evidence bundles (JSON + Ed25519 signature)?
10. **Completeness & Upstream Failure Modes:** How is completeness proven if an upstream application fails to emit an audit event (fail-closed blocking vs. transactional outbox vs. best-effort)?

---

## 2. Explicit Engineering Assumptions for the Prototype

| Area | Prototype Assumption | Rationale |
|---|---|---|
| **Resource Classification** | Client account access events use `resourceType = "CLIENT_ACCOUNT"` (and related `CLIENT_PROFILE` if configured; prototype scopes specifically to `CLIENT_ACCOUNT`). | Creates an unambiguous filter boundary without requiring an external asset catalog. |
| **Access Taxonomy** | Captured via structured payload fields `action` (`VIEW`, `UPDATE`, `EXPORT`, `SEARCH`, `ACCESS_DENIED`, or event-type mapping) and `outcome` (`SUCCESS`, `DENIED`, `ERROR`), plus optional `clientId` and `sourceIp`. | Allows both successful reads/exports and denied attempts to be reported consistently. |
| **Authoritative Timestamp** | Server-assigned UTC `recorded_at` is the authoritative audit timestamp. | Prevents caller clock skew or backdating. |
| **Access Control** | Only callers holding `COMPLIANCE_ADMIN` role may query compliance access reports. | Enforces least privilege over cross-client regulatory views. |
| **Tamper Evidence & Redaction** | Reports include both active and archived (`audit_events_archive`) records, preserve `recordHash` / `isRedacted` indicators, and link directly to the verifiable bulk export endpoint. | Ensures aged or redacted events remain auditable without breaking the hash chain. |
| **Capture Completeness** | Upstream applications are assumed to call `POST /api/v1/audit/events` synchronously or via an outbox. | Source application instrumentation is outside this service's repository boundary. |

---

## 3. Normalized Requirement Statement (Engineering Assumption)

> *"The Audit Log Service shall record and retain an immutable, hash-chained audit event for every submitted access event targeting a `CLIENT_ACCOUNT` resource (including views, updates, exports, and denied access attempts), capturing the authenticated actor, target account ID, optional client ID, action, outcome, and server-assigned UTC timestamp. Authorized `COMPLIANCE_ADMIN` users shall be able to query, summarize, and export these client-account access records across active and archived storage filtered by time range, actor, account, client, action, and outcome, with clear disclosure of redaction state and completeness boundaries."*

---

## 4. Scope Boundary: In-Scope vs. Explicitly Out-of-Scope

### 4.1 Included in Prototype Implementation
- **Endpoint:** `GET /api/v1/compliance/account-access` restricted to `COMPLIANCE_ADMIN`.
- **Filters:** `from`, `to`, `actorId`, `accountId` (`resourceId`), `clientId`, `action`, `outcome`, `includeArchived` (default `true`), and `limit` / `cursor` pagination.
- **Aggregated Summary:** Total matching events, breakdown by `action`, breakdown by `outcome` (`SUCCESS` vs `DENIED`), unique actors, and unique client accounts.
- **Traceability:** Each row returns `eventId`, `sequenceNumber`, `recordedAt`, `actorId`, `resourceId` (account), `clientId`, `action`, `outcome`, `recordHash`, `isArchived`, `isRedacted`, and a `scopeDisclaimer` field.
- **UI Integration:** Dedicated **Compliance Reports** dashboard screen with filters, summary visualizations, and verifiable bundle export trigger.

### 4.2 Explicitly Out of Scope (Requires Production Infrastructure / Org Decisions)
- Instrumenting external banking/brokerage microservices or enforcing fail-closed interception proxies.
- Multi-year WORM cold storage (AWS S3 Object Lock / Glacier Vault Lock) and legal-hold override workflows.
- Regulatory-formatted PDF/FINRA CAT/XBRL filing templates.
- External auditor SSO/federated portal accounts and automated scheduled delivery.

---

## 5. Remaining Gaps & Production Path
1. **Proof of Upstream Capture Completeness:** Production systems should use a transactional outbox or API-gateway sidecar emitting events reliably, plus periodic reconciliation against core account-read logs.
2. **Jurisdiction-Specific Retention Profiles:** Support per-resource-type retention policies and legal-hold flags preventing archival/erasure during active regulatory investigations.
3. **Audit of Compliance Queries:** Log an explicit `COMPLIANCE_REPORT_EXPORTED` event whenever a regulator evidence bundle is generated.
