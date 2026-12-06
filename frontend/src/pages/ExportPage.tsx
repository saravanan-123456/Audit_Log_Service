import { useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { CheckCircle2, Download, ShieldAlert, ShieldCheck } from "lucide-react";
import { z } from "zod";
import { exportAuditBundle, verifyExportBundleApi } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import { EmptyState, ErrorBanner } from "../components/StateViews";
import type { ExportBundle, ExportVerifyResult } from "../types/audit";

const exportSchema = z
  .object({
    resourceId: z.string().optional(),
    actorId: z.string().optional(),
    includeArchived: z.boolean(),
  })
  .refine(
    (data) => Boolean(data.resourceId?.trim() || data.actorId?.trim()),
    "Provide at least Resource ID or Actor ID"
  );

type ExportFormValues = z.infer<typeof exportSchema>;

export function ExportPage() {
  const [bundle, setBundle] = useState<ExportBundle | null>(null);
  const [verifyResult, setVerifyResult] = useState<ExportVerifyResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<ExportFormValues>({
    resolver: zodResolver(exportSchema),
    defaultValues: { resourceId: "", actorId: "", includeArchived: true },
  });

  const onSubmit = async (values: ExportFormValues) => {
    setLoading(true);
    setError(null);
    setVerifyResult(null);
    try {
      const res = await exportAuditBundle({
        resourceId: values.resourceId?.trim() || undefined,
        actorId: values.actorId?.trim() || undefined,
        includeArchived: values.includeArchived,
      });
      setBundle(res);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  const handleDownload = () => {
    if (!bundle) return;
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit-export-seq-${bundle.checkpoint.sequenceNumber}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleVerifyBundle = async () => {
    if (!bundle) return;
    setVerifying(true);
    setError(null);
    try {
      const res = await verifyExportBundleApi(bundle);
      setVerifyResult(res);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900">Verifiable Bulk Export</h2>
        <p className="text-sm text-slate-500">
          Generate Ed25519-signed self-contained audit bundles anchored to chain checkpoints
        </p>
      </div>

      {error && <ErrorBanner message={error} />}

      <form
        onSubmit={handleSubmit(onSubmit)}
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
      >
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div>
            <label className="block text-xs font-medium text-slate-700">Resource ID</label>
            <input
              {...register("resourceId")}
              placeholder="e.g. account-5001"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700">Actor ID</label>
            <input
              {...register("actorId")}
              placeholder="e.g. advisor-101"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          <div className="flex items-end pb-2">
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" {...register("includeArchived")} />
              Include Archived Records
            </label>
          </div>
        </div>

        {errors.root?.message && (
          <p className="text-xs text-rose-600">{errors.root.message}</p>
        )}
        {Object.values(errors).map(
          (err, i) =>
            err?.message && (
              <p key={i} className="text-xs text-rose-600">
                {err.message}
              </p>
            )
        )}

        <button
          type="submit"
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700 disabled:opacity-50"
        >
          <Download className="h-4 w-4" />
          {loading ? "Generating Bundle..." : "Generate Verifiable Bundle"}
        </button>
      </form>

      {!bundle ? (
        <EmptyState
          title="No export bundle generated"
          description="Specify a resourceId or actorId above to build a signed audit evidence bundle."
        />
      ) : (
        <div className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
            <div>
              <h3 className="text-base font-bold text-slate-900">
                Export Bundle v{bundle.formatVersion} — {bundle.manifest.recordCount} Records
              </h3>
              <p className="text-xs text-slate-500">
                Anchored to Checkpoint #{bundle.checkpoint.sequenceNumber} ({bundle.signatureAlgorithm} /{" "}
                {bundle.signingKeyId})
              </p>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={handleVerifyBundle}
                disabled={verifying}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-800 hover:bg-emerald-100"
              >
                <ShieldCheck className="h-4 w-4" />
                {verifying ? "Verifying..." : "Verify Bundle Signature"}
              </button>
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-800"
              >
                <Download className="h-4 w-4" />
                Download JSON
              </button>
            </div>
          </div>

          {verifyResult && (
            <div
              className={`rounded-lg border p-3 text-xs ${
                verifyResult.valid
                  ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                  : "border-rose-300 bg-rose-50 text-rose-900"
              }`}
            >
              <div className="flex items-center gap-2 font-bold">
                {verifyResult.valid ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-rose-600" />
                )}
                <span>
                  {verifyResult.valid
                    ? `Bundle Verified (${verifyResult.verifiedRecords}/${verifyResult.recordCount} records, checkpoint & manifest signatures valid)`
                    : `Verification Failed: ${verifyResult.errors.join("; ")}`}
                </span>
              </div>
            </div>
          )}

          <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
            <strong>Completeness Limitation:</strong> {bundle.completenessLimitations}
          </div>

          <pre className="max-h-96 overflow-auto rounded-lg bg-slate-950 p-4 font-mono text-xs text-slate-100">
            {JSON.stringify(bundle, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}
