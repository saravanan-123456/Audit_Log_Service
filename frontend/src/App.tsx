import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { LoadingState } from "./components/StateViews";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { AuditEventsPage } from "./pages/AuditEventsPage";
import { CompliancePage } from "./pages/CompliancePage";
import { DashboardPage } from "./pages/DashboardPage";
import { EventDetailsPage } from "./pages/EventDetailsPage";
import { ExportPage } from "./pages/ExportPage";
import { LoginPage } from "./pages/LoginPage";
import { RedactionPage } from "./pages/RedactionPage";
import { RetentionPage } from "./pages/RetentionPage";
import { VerificationPage } from "./pages/VerificationPage";
import type { Role } from "./types/audit";

function RequireRole({ roles, children }: { roles: Role[]; children: React.ReactNode }) {
  const { hasRole } = useAuth();
  if (!hasRole(...roles)) {
    return <Navigate to="/" replace />;
  }
  return <>{children}</>;
}

export function AppRoutes() {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="p-8">
        <LoadingState message="Restoring authenticated session..." />
      </div>
    );
  }

  if (!user) {
    return <LoginPage />;
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/events" element={<AuditEventsPage />} />
        <Route
          path="/events/:eventId"
          element={
            <RequireRole roles={["AUDIT_READER", "COMPLIANCE_ADMIN"]}>
              <EventDetailsPage />
            </RequireRole>
          }
        />
        <Route
          path="/verify"
          element={
            <RequireRole roles={["AUDIT_READER", "COMPLIANCE_ADMIN"]}>
              <VerificationPage />
            </RequireRole>
          }
        />
        <Route
          path="/retention"
          element={
            <RequireRole roles={["AUDIT_READER", "COMPLIANCE_ADMIN"]}>
              <RetentionPage />
            </RequireRole>
          }
        />
        <Route
          path="/redaction"
          element={
            <RequireRole roles={["AUDIT_READER", "COMPLIANCE_ADMIN"]}>
              <RedactionPage />
            </RequireRole>
          }
        />
        <Route
          path="/export"
          element={
            <RequireRole roles={["AUDIT_READER", "COMPLIANCE_ADMIN"]}>
              <ExportPage />
            </RequireRole>
          }
        />
        <Route
          path="/compliance"
          element={
            <RequireRole roles={["COMPLIANCE_ADMIN"]}>
              <CompliancePage />
            </RequireRole>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}
