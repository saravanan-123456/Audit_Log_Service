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
import { Info, Scale } from "lucide-react";
import { fetchComplianceAccountAccess } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import { EmptyState, ErrorBanner, HashChip, LoadingState } from "../components/StateViews";
import type { ComplianceAccountAccessResponse } from "../types/audit";

export function CompliancePage() {
  const [report, setReport] = useState<ComplianceAccountAccessResponse | null>(null);
  const [actorId, setActorId] = useState("");
  const [accountId, setAccountId] = useState("");
  const [clientId, setClientId] = useState("");
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadReport = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchComplianceAccountAccess({
        actorId: actorId.trim() || undefined,
        accountId: accountId.trim() || undefined,
        clientId: clientId.trim() || undefined,
        action: action.trim() || undefined,
        outcome: outcome.trim() || undefined,
        includeArchived: true,
        limit: 50,
      });
      setReport(res);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [actorId, accountId, clientId, action, outcome]);

  useEffect(() => {
    void loadReport();
  }, [loadReport]);

  const outcomeChartData = report
    ? Object.entries(report.summary.byOutcome).map(([name, count]) => ({ name, count }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Scale className="h-6 w-6 text-brand-600" />
          <div>
            <h2 className="text-2xl font-bold text-slate-900">
              Compliance Reports (Scenario C)
            </h2>
            <p className="text-sm text-slate-500">
              Client account access audit trail scoped to <code>CLIENT_ACCOUNT</code> resources
            </p>
          </div>
        </div>
        <Link
          to="/export"
          className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
        >
          Export Verifiable Bundle
        </Link>
      </div>

      {report && (
        <div className="flex items-start gap-3 rounded-xl border border-sky-200 bg-sky-50 p-4 text-xs text-sky-950">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-600" />
          <div className="space-y-1">
            <p>
              <strong>Normalized Requirement:</strong> {report.normalizedRequirement}
            </p>
            <p className="text-sky-800">
              <strong>Scope Boundary:</strong> {report.scopeDisclaimer}
            </p>
          </div>
        </div>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void loadReport();
        }}
        className="grid grid-cols-1 gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:grid-cols-3 lg:grid-cols-6"
      >
        <input
          value={actorId}
          onChange={(e) => setActorId(e.target.value)}
          placeholder="Actor ID"
          className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
        />
        <input
          value={accountId}
          onChange={(e) => setAccountId(e.target.value)}
          placeholder="Account ID"
          className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
        />
        <input
          value={clientId}
          onChange={(e) => setClientId(e.target.value)}
          placeholder="Client ID"
          className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
        />
        <input
          value={action}
          onChange={(e) => setAction(e.target.value)}
          placeholder="Action (VIEW, EXPORT...)"
          className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
        />
        <input
          value={outcome}
          onChange={(e) => setOutcome(e.target.value)}
          placeholder="Outcome (SUCCESS, DENIED)"
          className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
        />
        <button
          type="submit"
          className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-800"
        >
          Run Report
        </button>
      </form>

      {loading ? (
        <LoadingState message="Generating client account access report..." />
      ) : error ? (
        <ErrorBanner message={error} onRetry={loadReport} />
      ) : !report || report.items.length === 0 ? (
        <EmptyState
          title="No client account access events found"
          description="Record events with resourceType='CLIENT_ACCOUNT' or broaden the filters."
        />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-semibold uppercase text-slate-500">Matching Events</p>
              <p className="mt-1 text-2xl font-bold text-slate-900">
                {report.summary.totalMatchingEvents}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-semibold uppercase text-slate-500">Unique Actors</p>
              <p className="mt-1 text-2xl font-bold text-slate-900">
                {report.summary.uniqueActors}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-semibold uppercase text-slate-500">Unique Accounts</p>
              <p className="mt-1 text-2xl font-bold text-slate-900">
                {report.summary.uniqueAccounts}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4">
              <p className="text-xs font-semibold uppercase text-slate-500">Outcomes</p>
              <div className="mt-2 h-16">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={outcomeChartData}>
                    <CartesianGrid strokeDasharray="2 2" />
                    <XAxis dataKey="name" tick={{ fontSize: 10 }} />
                    <YAxis allowDecimals={false} hide />
                    <Tooltip />
                    <Bar dataKey="count" fill="#1e40af" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 font-semibold uppercase text-slate-500">
                  <tr>
                    <th className="px-4 py-3">Seq</th>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Account ID</th>
                    <th className="px-4 py-3">Client ID</th>
                    <th className="px-4 py-3">Action</th>
                    <th className="px-4 py-3">Outcome</th>
                    <th className="px-4 py-3">Recorded (UTC)</th>
                    <th className="px-4 py-3">Record Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {report.items.map((item) => (
                    <tr key={item.eventId} className="hover:bg-slate-50">
                      <td className="px-4 py-3 font-mono font-semibold">
                        <Link
                          to={`/events/${item.eventId}`}
                          className="text-brand-600 hover:underline"
                        >
                          #{item.sequenceNumber}
                        </Link>
                      </td>
                      <td className="px-4 py-3">{item.actorId}</td>
                      <td className="px-4 py-3 font-medium">{item.accountId}</td>
                      <td className="px-4 py-3 text-slate-600">{item.clientId || "—"}</td>
                      <td className="px-4 py-3">{item.action}</td>
                      <td className="px-4 py-3">
                        <span
                          className={`rounded px-2 py-0.5 font-semibold ${
                            item.outcome === "DENIED"
                              ? "bg-rose-100 text-rose-800"
                              : "bg-emerald-100 text-emerald-800"
                          }`}
                        >
                          {item.outcome}
                        </span>
                      </td>
                      <td className="px-4 py-3 font-mono">
                        {new Date(item.recordedAt).toISOString()}
                      </td>
                      <td className="px-4 py-3">
                        <HashChip hash={item.recordHash} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
