import { useCallback, useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Archive } from "lucide-react";
import { z } from "zod";
import { fetchRetentionStatus, runRetentionPolicy } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner, LoadingState, SuccessBanner } from "../components/StateViews";
import { useAuth } from "../context/AuthContext";
import type { RetentionRunResponse, RetentionStatusResponse } from "../types/audit";

const retentionSchema = z.object({
  retentionDays: z.coerce.number().int().min(1, "Must be >= 1 day").max(36500),
  dryRun: z.boolean(),
});

type RetentionFormValues = z.infer<typeof retentionSchema>;

export function RetentionPage() {
  const { hasRole } = useAuth();
  const isAdmin = hasRole("COMPLIANCE_ADMIN");

  const [statusData, setStatusData] = useState<RetentionStatusResponse | null>(null);
  const [lastResult, setLastResult] = useState<RetentionRunResponse | null>(null);
  const [pendingValues, setPendingValues] = useState<RetentionFormValues | null>(null);
  const [loading, setLoading] = useState(true);
  const [executing, setExecuting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors },
  } = useForm<RetentionFormValues>({
    resolver: zodResolver(retentionSchema),
    defaultValues: { retentionDays: 90, dryRun: true },
  });

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchRetentionStatus();
      setStatusData(res);
      setValue("retentionDays", res.configuredRetentionDays);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [setValue]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const executeRun = async (values: RetentionFormValues) => {
    setExecuting(true);
    setError(null);
    setLastResult(null);
    try {
      const res = await runRetentionPolicy(values);
      setLastResult(res);
      await loadStatus();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setExecuting(false);
      setPendingValues(null);
    }
  };

  const onSubmit = (values: RetentionFormValues) => {
    if (values.dryRun) {
      void executeRun(values);
    } else {
      setPendingValues(values);
    }
  };

  if (loading) return <LoadingState message="Loading retention policy status..." />;
  if (error && !statusData) return <ErrorBanner message={error} onRetry={loadStatus} />;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900">Retention Management</h2>
        <p className="text-sm text-slate-500">
          Archive aged events to immutable archive storage without breaking hash-chain verification
        </p>
      </div>

      {error && <ErrorBanner message={error} />}

      {lastResult && (
        <SuccessBanner
          message={
            lastResult.dryRun
              ? `Dry-run preview: ${lastResult.archivedCount} records are eligible for archival before ${new Date(lastResult.cutoffTimestamp).toISOString()}.`
              : `Archived ${lastResult.archivedCount} records (Run ID: ${lastResult.runId}). RETENTION_EXECUTED event appended to chain.`
          }
        />
      )}

      {statusData && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
          <div className="rounded-xl border border-slate-200 bg-white p-4">
            <p className="text-xs font-semibold uppercase text-slate-500">Configured Window</p>
            <p className="mt-1 text-2xl font-bold text-slate-900">
              {statusData.configuredRetentionDays} days
            </p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4">
            <p className="text-xs font-semibold uppercase text-slate-500">Active Events</p>
            <p className="mt-1 text-2xl font-bold text-slate-900">
              {statusData.activeEventsCount}
            </p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4">
            <p className="text-xs font-semibold uppercase text-slate-500">Archived Events</p>
            <p className="mt-1 text-2xl font-bold text-amber-700">
              {statusData.archivedEventsCount}
            </p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4">
            <p className="text-xs font-semibold uppercase text-slate-500">Eligible Now</p>
            <p className="mt-1 text-2xl font-bold text-brand-600">
              {statusData.eligibleForArchiveCount}
            </p>
          </div>
        </div>
      )}

      {isAdmin ? (
        <form
          onSubmit={handleSubmit(onSubmit)}
          className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
        >
          <div className="flex items-center gap-2">
            <Archive className="h-4 w-4 text-brand-600" />
            <h3 className="text-sm font-bold text-slate-900">Execute Retention Run</h3>
          </div>

          <div className="mt-4 flex flex-wrap items-end gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700">
                Retention Window (Days)
              </label>
              <input
                type="number"
                {...register("retentionDays")}
                className="mt-1 w-44 rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
              {errors.retentionDays && (
                <p className="mt-1 text-xs text-rose-600">{errors.retentionDays.message}</p>
              )}
            </div>

            <label className="flex items-center gap-2 pb-2 text-sm text-slate-700">
              <input type="checkbox" {...register("dryRun")} />
              Dry run (preview eligible count only)
            </label>

            <button
              type="submit"
              disabled={executing}
              className="rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:opacity-50"
            >
              {executing ? "Running..." : "Run Retention Policy"}
            </button>
          </div>
        </form>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-slate-100 p-4 text-xs text-slate-600">
          Retention execution requires the <code>COMPLIANCE_ADMIN</code> role.
        </div>
      )}

      {statusData && (
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
          <div className="border-b border-slate-200 px-5 py-3">
            <h3 className="text-sm font-bold text-slate-900">Recent Retention Runs</h3>
          </div>
          {statusData.recentRuns.length === 0 ? (
            <p className="p-5 text-xs text-slate-500">No retention runs executed yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
                <thead className="bg-slate-50 font-semibold uppercase text-slate-500">
                  <tr>
                    <th className="px-4 py-3">Executed At (UTC)</th>
                    <th className="px-4 py-3">Executed By</th>
                    <th className="px-4 py-3">Window</th>
                    <th className="px-4 py-3">Cutoff</th>
                    <th className="px-4 py-3">Archived</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {statusData.recentRuns.map((run) => (
                    <tr key={run.id}>
                      <td className="px-4 py-3 font-mono">
                        {new Date(run.executedAt).toISOString()}
                      </td>
                      <td className="px-4 py-3">{run.executedBy}</td>
                      <td className="px-4 py-3">{run.retentionDays} days</td>
                      <td className="px-4 py-3 font-mono">
                        {new Date(run.cutoffTimestamp).toISOString()}
                      </td>
                      <td className="px-4 py-3 font-semibold">{run.archivedCount}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <ConfirmDialog
        open={pendingValues !== null}
        title="Confirm Retention Archival"
        description={`Move all active audit events older than ${pendingValues?.retentionDays ?? 90} days to the archive table and append a RETENTION_EXECUTED event to the chain?`}
        confirmLabel="Archive Records"
        loading={executing}
        onCancel={() => setPendingValues(null)}
        onConfirm={() => pendingValues && void executeRun(pendingValues)}
      />
    </div>
  );
}
