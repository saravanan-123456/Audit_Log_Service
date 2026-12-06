import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import * as auditApi from "../api/auditApi";
import { setStoredToken } from "../api/client";
import { AuthProvider } from "../context/AuthContext";
import { CompliancePage } from "../pages/CompliancePage";
import { LoginPage } from "../pages/LoginPage";
import { RedactionPage } from "../pages/RedactionPage";
import { VerificationPage } from "../pages/VerificationPage";
import { AppRoutes } from "../App";

vi.mock("../api/auditApi");

const mockedApi = vi.mocked(auditApi);

describe("Audit Log Service Frontend Flows", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    sessionStorage.clear();
  });

  it("validates login form and signs in via API", async () => {
    mockedApi.loginWithCredentials.mockResolvedValue({
      access_token: "test-jwt",
      token_type: "bearer",
      username: "compliance_admin",
      role: "COMPLIANCE_ADMIN",
    });
    mockedApi.fetchDashboardSummary.mockResolvedValue({
      totalEvents: 2,
      activeEvents: 2,
      archivedEvents: 0,
      redactedEvents: 0,
      chainHeadSequence: 2,
      chainHeadHash: "abc123def4567890abc123def4567890",
      eventsByType: [{ name: "USER_LOGIN", count: 2 }],
      eventsByResourceType: [{ name: "ACCOUNT", count: 2 }],
      eventsByDay: [{ name: "2026-12-06", count: 2 }],
    });
    mockedApi.verifyAuditChain.mockResolvedValue({
      intact: true,
      totalRecords: 2,
      verifiedRecords: 2,
      firstBrokenRecord: null,
      violationType: null,
      message: "Audit chain verification successful",
      activeRecords: 2,
      archivedRecords: 0,
    });

    const user = userEvent.setup();
    render(
      <AuthProvider>
        <LoginPage />
      </AuthProvider>
    );

    await user.click(screen.getByRole("button", { name: /sign in/i }));
    expect(await screen.findByText(/username is required/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/username/i), "compliance_admin");
    await user.type(screen.getByLabelText(/password/i), "test-pass");
    await user.click(screen.getByRole("button", { name: /sign in/i }));

    await waitFor(() => {
      expect(mockedApi.loginWithCredentials).toHaveBeenCalledWith(
        "compliance_admin",
        "test-pass"
      );
    });
  });

  it("displays tampered record sequence and violation type on VerificationPage", async () => {
    mockedApi.verifyAuditChain.mockResolvedValue({
      intact: false,
      totalRecords: 10,
      verifiedRecords: 4,
      firstBrokenRecord: 5,
      violationType: "COLUMN_TAMPERING",
      message: "Audit record integrity verification failed",
      activeRecords: 10,
      archivedRecords: 0,
    });

    render(
      <MemoryRouter>
        <VerificationPage />
      </MemoryRouter>
    );

    expect(
      await screen.findByText(/CHAIN INTEGRITY VIOLATION DETECTED/i)
    ).toBeInTheDocument();
    expect(screen.getByText("5")).toBeInTheDocument();
    expect(screen.getByText("COLUMN_TAMPERING")).toBeInTheDocument();
  });

  it("requires confirmation modal before executing irreversible redaction", async () => {
    setStoredToken("admin-token");
    mockedApi.fetchCurrentUser.mockResolvedValue({
      username: "compliance_admin",
      role: "COMPLIANCE_ADMIN",
    });
    mockedApi.fetchRedactions.mockResolvedValue([]);
    mockedApi.redactEventFields.mockResolvedValue({
      redactionId: "red-1",
      eventId: "evt-99",
      redactedFields: ["accountNumber"],
      reason: "GDPR deletion request",
      redactedBy: "compliance_admin",
      redactedAt: "2026-12-06T10:00:00Z",
      auditEventId: "evt-100",
      chainIntegrityPreserved: true,
    });

    const user = userEvent.setup();
    render(
      <AuthProvider>
        <MemoryRouter>
          <RedactionPage />
        </MemoryRouter>
      </AuthProvider>
    );

    const eventInput = await screen.findByPlaceholderText(/uuid eventid/i);
    await user.type(eventInput, "evt-99");
    await user.type(screen.getByPlaceholderText(/accountNumber/i), "accountNumber");
    await user.type(screen.getByPlaceholderText(/GDPR/i), "GDPR deletion request");

    await user.click(screen.getByRole("button", { name: /redact sensitive fields/i }));
    expect(
      await screen.findByText(/Confirm Irreversible Crypto-Shredding/i)
    ).toBeInTheDocument();
    expect(mockedApi.redactEventFields).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: /permanently redact/i }));
    await waitFor(() => {
      expect(mockedApi.redactEventFields).toHaveBeenCalledWith("evt-99", {
        fieldPaths: ["accountNumber"],
        reason: "GDPR deletion request",
      });
    });
  });

  it("enforces role-based navigation hiding Compliance Reports from AUDIT_WRITER", async () => {
    setStoredToken("writer-token");
    mockedApi.fetchCurrentUser.mockResolvedValue({
      username: "audit_writer",
      role: "AUDIT_WRITER",
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/"]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    );

    expect(await screen.findByText(/Welcome, audit_writer/i)).toBeInTheDocument();
    expect(screen.queryByText(/Compliance Reports/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Retention Policy/i)).not.toBeInTheDocument();
  });

  it("renders Scenario C normalized requirement and scope disclaimer on CompliancePage", async () => {
    mockedApi.fetchComplianceAccountAccess.mockResolvedValue({
      normalizedRequirement: "Normalized CLIENT_ACCOUNT requirement text",
      scopeDisclaimer: "Prototype scoped to CLIENT_ACCOUNT only.",
      summary: {
        totalMatchingEvents: 1,
        uniqueActors: 1,
        uniqueAccounts: 1,
        byAction: { VIEW: 1 },
        byOutcome: { SUCCESS: 1 },
      },
      items: [
        {
          eventId: "evt-1",
          sequenceNumber: 1,
          eventType: "CLIENT_ACCOUNT_VIEW",
          actorId: "advisor-1",
          accountId: "acct-5001",
          clientId: "client-9",
          action: "VIEW",
          outcome: "SUCCESS",
          sourceIp: null,
          recordedAt: "2026-12-06T10:00:00Z",
          recordHash: "deadbeef1234567890deadbeef1234567890",
          isArchived: false,
          isRedacted: false,
        },
      ],
      pagination: {
        limit: 50,
        order: "desc",
        nextCursor: null,
        hasMore: false,
        totalCount: 1,
      },
    });

    render(
      <MemoryRouter>
        <CompliancePage />
      </MemoryRouter>
    );

    expect(
      await screen.findByText(/Normalized CLIENT_ACCOUNT requirement text/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/Prototype scoped to CLIENT_ACCOUNT only/i)).toBeInTheDocument();
    expect(screen.getByText("acct-5001")).toBeInTheDocument();
  });
});
