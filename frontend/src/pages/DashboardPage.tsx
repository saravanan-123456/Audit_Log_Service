import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, Archive, EyeOff, FilePlus2, ShieldAlert, ShieldCheck } from "lucide-react";
import { fetchDashboardSummary, verifyAuditChain } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import { EmptyState, ErrorBanner, HashChip, LoadingState } from "../components/StateViews";
import { useAuth } from "../context/AuthContext";
import type { DashboardSummary, VerificationResult } from "../types/audit";

export function DashboardPage() {
  const { user, hasRole } = useAuth();
  const canRead = hasRole("AUDIT_READER", "COMPLIANCE_ADMIN");

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [verification, setVerification] = useState<VerificationResult | null>(null);
  const [loading, setLoading] = useState<boolean>(canRead);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    if (!canRead) return;
    setLoading(true);
    setError(null);
    try {
      const [sumRes, verRes] = await Promise.all([
        fetchDashboardSummary(),
        verifyAuditChain(),
      ]);
      setSummary(sumRes);
      setVerification(verRes);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [canRead]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  if (!canRead) {
    return (
      <div className="space-y-6">
        <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <h2 className="text-xl font-bold text-slate-900">
            Welcome, {user?.username} ({user?.role})
          </h2>
          <p className="mt-2 text-sm text-slate-600">
            Your account is scoped to appending immutable audit events. Use the Audit Events
            console to submit new records to the cryptographic chain.
          </p>
          <Link
            to="/events"
            className="mt-4 inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700"
          >
            <FilePlus2 className="h-4 w-4" />
            Append Audit Event
          </Link>
        </div>
      </div>
    );
  }

  if (loading) {
    return <LoadingState message="Loading audit telemetry and chain integrity..." />;
  }

  if (error) {
    return <ErrorBanner message={error} onRetry={loadData} />;
  }

  if (!summary) {
    return <EmptyState title="No telemetry" description="No summary data returned from API." />;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-900">Executive Audit Dashboard</h2>
          <p className="text-sm text-slate-500">
            Real-time cryptographic ledger metrics from PostgreSQL
          </p>
        </div>
        <button
          type="button"
          onClick={loadData}
          className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
        >
          Refresh Telemetry
        </button>
      </div>

      {verification && (
        <div
          className={`flex flex-wrap items-center justify-between gap-4 rounded-xl border p-4 ${
            verification.intact
              ? "border-emerald-200 bg-emerald-50 text-emerald-900"
              : "border-rose-300 bg-rose-50 text-rose-900"
          }`}
        >
          <div className="flex items-center gap-3">
            {verification.intact ? (
              <ShieldCheck className="h-6 w-6 text-emerald-600" />
            ) : (
              <ShieldAlert className="h-6 w-6 text-rose-600" />
            )}
            <div>
              <p className="text-sm font-bold">
                {verification.intact
                  ? "Hash Chain Intact"
                  : `TAMPERING DETECTED at Sequence #${verification.firstBrokenRecord}`}
              </p>
              <p className="text-xs opacity-90">
                {verification.message} ({verification.verifiedRecords}/{verification.totalRecords}{" "}
                records verified)
              </p>
            </div>
          </div>
          <Link
            to="/verify"
            className="rounded-lg bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 shadow-sm hover:bg-slate-100"
          >
            Inspect Verification
          </Link>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Total Events</span>
            <Activity className="h-4 w-4 text-brand-600" />
          </div>
          <p className="mt-2 text-3xl font-bold text-slate-900">{summary.totalEvents}</p>
          <p className="mt-1 text-xs text-slate-500">
            Active: {summary.activeEvents} | Chain Head: #{summary.chainHeadSequence}
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Archived Events</span>
            <Archive className="h-4 w-4 text-amber-600" />
          </div>
          <p className="mt-2 text-3xl font-bold text-slate-900">{summary.archivedEvents}</p>
          <p className="mt-1 text-xs text-slate-500">Retained with intact chain proofs</p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Redacted Records</span>
            <EyeOff className="h-4 w-4 text-indigo-600" />
          </div>
          <p className="mt-2 text-3xl font-bold text-slate-900">{summary.redactedEvents}</p>
          <p className="mt-1 text-xs text-slate-500">Crypto-shredded sensitive blobs</p>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-semibold uppercase tracking-wide">Chain Tip Hash</span>
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
          </div>
          <div className="mt-3">
            <HashChip hash={summary.chainHeadHash} />
          </div>
          <p className="mt-2 text-xs text-slate-500">Sequence #{summary.chainHeadSequence}</p>
        </div>
      </div>

      {summary.totalEvents === 0 ? (
        <EmptyState
          title="No audit events recorded yet"
          description="Append events via the Audit Events screen or API to populate event charts."
        />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900">Events by Event Type</h3>
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.eventsByType}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#1e40af" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900">Daily Audit Volume (UTC)</h3>
            <div className="mt-4 h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary.eventsByDay}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#0f766e" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
