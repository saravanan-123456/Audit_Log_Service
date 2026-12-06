import { apiClient } from "./client";
import type {
  AuditEvent,
  AuditEventCreatePayload,
  AuditEventListResponse,
  AuthUser,
  ComplianceAccountAccessResponse,
  DashboardSummary,
  ExportBundle,
  ExportVerifyResult,
  RedactionHistoryItem,
  RedactionResponse,
  RetentionRunResponse,
  RetentionStatusResponse,
  TokenResponse,
  VerificationResult,
} from "../types/audit";

export async function loginWithCredentials(
  username: string,
  password: string
): Promise<TokenResponse> {
  const { data } = await apiClient.post<TokenResponse>("/auth/token", { username, password });
  return data;
}

export async function fetchCurrentUser(): Promise<AuthUser> {
  const { data } = await apiClient.get<AuthUser>("/auth/me");
  return data;
}

export async function fetchDashboardSummary(): Promise<DashboardSummary> {
  const { data } = await apiClient.get<DashboardSummary>("/audit/summary");
  return data;
}

export interface EventQueryParams {
  actorId?: string;
  resourceType?: string;
  resourceId?: string;
  eventType?: string;
  from?: string;
  to?: string;
  includeArchived?: boolean;
  cursor?: number | null;
  limit?: number;
  order?: "asc" | "desc";
}

export async function fetchAuditEvents(
  params: EventQueryParams
): Promise<AuditEventListResponse> {
  const cleaned = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== "" && v !== null)
  );
  const { data } = await apiClient.get<AuditEventListResponse>("/audit/events", {
    params: cleaned,
  });
  return data;
}

export async function fetchAuditEventById(eventId: string): Promise<AuditEvent> {
  const { data } = await apiClient.get<AuditEvent>(`/audit/events/${eventId}`);
  return data;
}

export async function createAuditEvent(payload: AuditEventCreatePayload): Promise<AuditEvent> {
  const { data } = await apiClient.post<AuditEvent>("/audit/events", payload);
  return data;
}

export async function verifyAuditChain(): Promise<VerificationResult> {
  const { data } = await apiClient.get<VerificationResult>("/audit/verify");
  return data;
}

export async function fetchRetentionStatus(): Promise<RetentionStatusResponse> {
  const { data } = await apiClient.get<RetentionStatusResponse>("/audit/retention/status");
  return data;
}

export async function runRetentionPolicy(params: {
  retentionDays?: number;
  dryRun: boolean;
}): Promise<RetentionRunResponse> {
  const { data } = await apiClient.post<RetentionRunResponse>("/audit/retention/run", params);
  return data;
}

export async function redactEventFields(
  eventId: string,
  payload: { fieldPaths: string[]; reason: string }
): Promise<RedactionResponse> {
  const { data } = await apiClient.post<RedactionResponse>(
    `/audit/events/${eventId}/redact`,
    payload
  );
  return data;
}

export async function fetchRedactions(eventId?: string): Promise<RedactionHistoryItem[]> {
  const { data } = await apiClient.get<RedactionHistoryItem[]>("/audit/redactions", {
    params: eventId ? { eventId } : undefined,
  });
  return data;
}

export async function exportAuditBundle(params: {
  resourceId?: string;
  actorId?: string;
  includeArchived?: boolean;
}): Promise<ExportBundle> {
  const cleaned = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== "")
  );
  const { data } = await apiClient.get<ExportBundle>("/audit/export", { params: cleaned });
  return data;
}

export async function verifyExportBundleApi(bundle: ExportBundle): Promise<ExportVerifyResult> {
  const { data } = await apiClient.post<ExportVerifyResult>("/audit/export/verify", bundle);
  return data;
}

export interface ComplianceQueryParams {
  from?: string;
  to?: string;
  actorId?: string;
  accountId?: string;
  clientId?: string;
  action?: string;
  outcome?: string;
  includeArchived?: boolean;
  cursor?: number | null;
  limit?: number;
  order?: "asc" | "desc";
}

export async function fetchComplianceAccountAccess(
  params: ComplianceQueryParams
): Promise<ComplianceAccountAccessResponse> {
  const cleaned = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== "" && v !== null)
  );
  const { data } = await apiClient.get<ComplianceAccountAccessResponse>(
    "/compliance/account-access",
    { params: cleaned }
  );
  return data;
}
