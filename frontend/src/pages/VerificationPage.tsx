import { useCallback, useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { verifyAuditChain } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import { ErrorBanner, LoadingState } from "../components/StateViews";
import type { VerificationResult } from "../types/audit";

export function VerificationPage() {
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const runVerification = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await verifyAuditChain();
      setResult(res);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void runVerification();
  }, [runVerification]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-900">Hash Chain Verification</h2>
          <p className="text-sm text-slate-500">
            Recomputes every SHA-256 envelope across active and archived records from genesis
          </p>
        </div>

        <button
          type="button"
          onClick={runVerification}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          Verify Full Chain
        </button>
      </div>

      {loading ? (
        <LoadingState message="Walking cryptographic hash chain..." />
      ) : error ? (
        <ErrorBanner message={error} onRetry={runVerification} />
      ) : (
        result && (
          <div className="space-y-6">
            <div
              className={`rounded-2xl border-2 p-6 shadow-sm ${
                result.intact
                  ? "border-emerald-300 bg-emerald-50 text-emerald-950"
                  : "border-rose-400 bg-rose-50 text-rose-950"
              }`}
            >
              <div className="flex items-start gap-4">
                {result.intact ? (
                  <ShieldCheck className="h-10 w-10 shrink-0 text-emerald-600" />
                ) : (
                  <ShieldAlert className="h-10 w-10 shrink-0 text-rose-600" />
                )}
                <div>
                  <h3 className="text-xl font-bold">
                    {result.intact
                      ? "CHAIN INTEGRITY VERIFIED"
                      : "CHAIN INTEGRITY VIOLATION DETECTED"}
                  </h3>
                  <p className="mt-1 text-sm">{result.message}</p>

                  {!result.intact && (
                    <div className="mt-4 rounded-xl border border-rose-300 bg-white p-4 text-sm text-rose-900">
                      <p>
                        <strong>First Broken Record (Sequence #):</strong>{" "}
                        <span className="font-mono font-bold text-rose-700">
                          {result.firstBrokenRecord}
                        </span>
                      </p>
                      <p className="mt-1">
                        <strong>Violation Type:</strong>{" "}
                        <code className="rounded bg-rose-100 px-2 py-0.5 font-mono text-xs font-semibold text-rose-800">
                          {result.violationType}
                        </code>
                      </p>
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <p className="text-xs font-semibold uppercase text-slate-500">Total Records</p>
                <p className="mt-1 text-2xl font-bold text-slate-900">{result.totalRecords}</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <p className="text-xs font-semibold uppercase text-slate-500">Verified</p>
                <p className="mt-1 text-2xl font-bold text-emerald-700">{result.verifiedRecords}</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <p className="text-xs font-semibold uppercase text-slate-500">Active Table</p>
                <p className="mt-1 text-2xl font-bold text-slate-900">{result.activeRecords}</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-white p-4">
                <p className="text-xs font-semibold uppercase text-slate-500">Archive Table</p>
                <p className="mt-1 text-2xl font-bold text-amber-700">{result.archivedRecords}</p>
              </div>
            </div>
          </div>
        )
      )}
    </div>
  );
}
