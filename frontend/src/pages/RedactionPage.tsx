import { useCallback, useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { EyeOff } from "lucide-react";
import { z } from "zod";
import { fetchRedactions, redactEventFields } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner, LoadingState, SuccessBanner } from "../components/StateViews";
import { useAuth } from "../context/AuthContext";
import type { RedactionHistoryItem, RedactionResponse } from "../types/audit";

const redactionSchema = z.object({
  eventId: z.string().min(1, "Target Event ID is required"),
  fieldPaths: z.string().min(1, "Provide at least one sensitive field name"),
  reason: z.string().min(5, "Reason must be at least 5 characters"),
});

type RedactionFormValues = z.infer<typeof redactionSchema>;

export function RedactionPage() {
  const { hasRole } = useAuth();
  const isAdmin = hasRole("COMPLIANCE_ADMIN");

  const [history, setHistory] = useState<RedactionHistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<RedactionResponse | null>(null);
  const [pendingValues, setPendingValues] = useState<RedactionFormValues | null>(null);

  const {
    register,
    handleSubmit,
    reset,
    formState: { errors },
  } = useForm<RedactionFormValues>({
    resolver: zodResolver(redactionSchema),
  });

  const loadHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await fetchRedactions();
      setHistory(items);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const confirmRedact = async (values: RedactionFormValues) => {
    setSubmitting(true);
    setError(null);
    setResult(null);
    const paths = values.fieldPaths
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      const res = await redactEventFields(values.eventId.trim(), {
        fieldPaths: paths,
        reason: values.reason.trim(),
      });
      setResult(res);
      reset();
      await loadHistory();
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setSubmitting(false);
      setPendingValues(null);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900">Structured Redaction</h2>
        <p className="text-sm text-slate-500">
          Irrecoverably destroy encrypted sensitive field ciphertexts and salts while keeping SHA-256
          chain commitments valid
        </p>
      </div>

      {error && <ErrorBanner message={error} />}
      {result && (
        <SuccessBanner
          message={`Redacted [${result.redactedFields.join(", ")}] on event ${result.eventId}. Chain integrity preserved: ${String(result.chainIntegrityPreserved)}.`}
        />
      )}

      {isAdmin ? (
        <form
          onSubmit={handleSubmit((vals) => setPendingValues(vals))}
          className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
        >
          <div className="flex items-center gap-2">
            <EyeOff className="h-4 w-4 text-rose-600" />
            <h3 className="text-sm font-bold text-slate-900">Request Authorized Redaction</h3>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium text-slate-700">Target Event ID</label>
              <input
                {...register("eventId")}
                placeholder="UUID eventId"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
              {errors.eventId && (
                <p className="mt-1 text-xs text-rose-600">{errors.eventId.message}</p>
              )}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700">
                Committed Sensitive Fields (comma-separated)
              </label>
              <input
                {...register("fieldPaths")}
                placeholder="e.g. accountNumber, ssn"
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
              {errors.fieldPaths && (
                <p className="mt-1 text-xs text-rose-600">{errors.fieldPaths.message}</p>
              )}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-700">
              Compliance Justification / Reason
            </label>
            <input
              {...register("reason")}
              placeholder="e.g. GDPR Article 17 erasure request #402"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
            {errors.reason && (
              <p className="mt-1 text-xs text-rose-600">{errors.reason.message}</p>
            )}
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-rose-600 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
          >
            Redact Sensitive Fields
          </button>
        </form>
      ) : (
        <div className="rounded-xl border border-slate-200 bg-slate-100 p-4 text-xs text-slate-600">
          Applying structured redactions requires the <code>COMPLIANCE_ADMIN</code> role.
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
        <div className="border-b border-slate-200 px-5 py-3">
          <h3 className="text-sm font-bold text-slate-900">Redaction Audit History</h3>
        </div>
        {loading ? (
          <LoadingState message="Loading redaction trail..." />
        ) : history.length === 0 ? (
          <p className="p-5 text-xs text-slate-500">No redactions recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 font-semibold uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-3">Redacted At (UTC)</th>
                  <th className="px-4 py-3">Event ID</th>
                  <th className="px-4 py-3">Fields</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {history.map((item) => (
                  <tr key={item.id}>
                    <td className="px-4 py-3 font-mono">
                      {new Date(item.redactedAt).toISOString()}
                    </td>
                    <td className="px-4 py-3 font-mono">{item.eventId}</td>
                    <td className="px-4 py-3 font-semibold">{item.fieldPaths.join(", ")}</td>
                    <td className="px-4 py-3">{item.redactedBy}</td>
                    <td className="px-4 py-3 text-slate-600">{item.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={pendingValues !== null}
        title="Confirm Irreversible Crypto-Shredding"
        description={`This will permanently delete encrypted ciphertexts and 256-bit salts for [${pendingValues?.fieldPaths}] on event ${pendingValues?.eventId}. Plaintext values cannot be recovered afterward, though SHA-256 chain integrity remains intact.`}
        confirmLabel="Permanently Redact"
        danger
        loading={submitting}
        onCancel={() => setPendingValues(null)}
        onConfirm={() => pendingValues && void confirmRedact(pendingValues)}
      />
    </div>
  );
}
