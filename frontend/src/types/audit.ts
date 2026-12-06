export type Role = "AUDIT_WRITER" | "AUDIT_READER" | "COMPLIANCE_ADMIN";

export interface AuthUser {
  username: string;
  role: Role;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  username: string;
  role: Role;
}

export interface PaginationMeta {
  limit: number;
  order: "asc" | "desc";
  nextCursor: number | null;
  hasMore: boolean;
  totalCount: number;
}

export interface AuditEvent {
  id: string;
  eventId: string;
  sequenceNumber: number;
  eventType: string;
  actorId: string;
  resourceType: string;
  resourceId: string;
  payload: Record<string, unknown>;
  previousHash: string;
  recordHash: string;
  occurredAt: string | null;
  recordedAt: string;
  isRedacted: boolean;
  isArchived: boolean;
}

export interface AuditEventListResponse {
  items: AuditEvent[];
  pagination: PaginationMeta;
}

export interface AuditEventCreatePayload {
  eventType: string;
  actorId: string;
  resourceType: string;
  resourceId: string;
  payload: Record<string, unknown>;
  timestamp?: string | null;
  sensitiveFields?: string[];
}

export interface VerificationResult {
  intact: boolean;
  totalRecords: number;
  verifiedRecords: number;
  firstBrokenRecord: number | null;
  violationType: string | null;
  message: string;
  activeRecords: number;
  archivedRecords: number;
}

export interface RetentionRunHistoryItem {
  id: string;
  cutoffTimestamp: string;
  retentionDays: number;
  archivedCount: number;
  executedBy: string;
  executedAt: string;
}

export interface RetentionStatusResponse {
  configuredRetentionDays: number;
  cutoffTimestamp: string;
  activeEventsCount: number;
  archivedEventsCount: number;
  eligibleForArchiveCount: number;
  recentRuns: RetentionRunHistoryItem[];
}

export interface RetentionRunResponse {
  runId: string | null;
  cutoffTimestamp: string;
  retentionDays: number;
  archivedCount: number;
  dryRun: boolean;
  executedBy: string;
  executedAt: string;
  auditEventId: string | null;
}

export interface RedactionResponse {
  redactionId: string;
  eventId: string;
  redactedFields: string[];
  reason: string;
  redactedBy: string;
  redactedAt: string;
  auditEventId: string;
  chainIntegrityPreserved: boolean;
}

export interface RedactionHistoryItem {
  id: string;
  eventId: string;
  fieldPaths: string[];
  reason: string;
  redactedBy: string;
  redactedAt: string;
}

export interface ExportBundle {
  formatVersion: string;
  manifest: {
    formatVersion: string;
    exportedAt: string;
    filters: Record<string, unknown>;
    recordCount: number;
    checkpointSequence: number;
    checkpointHeadHash: string;
    recordDigests: Array<{ sequenceNumber: number; recordHash: string }>;
  };
  manifestSignature: string;
  signatureAlgorithm: string;
  signingKeyId: string;
  publicKeyB64: string;
  checkpoint: {
    id: string;
    sequenceNumber: number;
    headHash: string;
    signature: string;
    algorithm: string;
    keyId: string;
    createdAt: string;
  };
  records: Array<Record<string, unknown>>;
  verificationInstructions: string[];
  completenessLimitations: string;
}

export interface ExportVerifyResult {
  valid: boolean;
  recordCount: number;
  verifiedRecords: number;
  checkpointSignatureValid: boolean;
  manifestSignatureValid: boolean;
  errors: string[];
}

export interface CountBucket {
  name: string;
  count: number;
}

export interface DashboardSummary {
  totalEvents: number;
  activeEvents: number;
  archivedEvents: number;
  redactedEvents: number;
  chainHeadSequence: number;
  chainHeadHash: string;
  eventsByType: CountBucket[];
  eventsByResourceType: CountBucket[];
  eventsByDay: CountBucket[];
}

export interface AccountAccessRecord {
  eventId: string;
  sequenceNumber: number;
  eventType: string;
  actorId: string;
  accountId: string;
  clientId: string | null;
  action: string;
  outcome: string;
  sourceIp: string | null;
  recordedAt: string;
  recordHash: string;
  isArchived: boolean;
  isRedacted: boolean;
}

export interface ComplianceAccountAccessResponse {
  normalizedRequirement: string;
  scopeDisclaimer: string;
  summary: {
    totalMatchingEvents: number;
    uniqueActors: number;
    uniqueAccounts: number;
    byAction: Record<string, number>;
    byOutcome: Record<string, number>;
  };
  items: AccountAccessRecord[];
  pagination: PaginationMeta;
}
