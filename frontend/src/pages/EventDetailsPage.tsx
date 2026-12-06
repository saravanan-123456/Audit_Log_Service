import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Lock, ShieldCheck } from "lucide-react";
import { fetchAuditEventById, fetchRedactions } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import { EmptyState, ErrorBanner, LoadingState } from "../components/StateViews";
import type { AuditEvent, RedactionHistoryItem } from "../types/audit";

export function EventDetailsPage() {
  const { eventId } = useParams<{ eventId: string }>();
  const [event, setEvent] = useState<AuditEvent | null>(null);
  const [redactions, setRedactions] = useState<RedactionHistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDetails = useCallback(async () => {
    if (!eventId) return;
    setLoading(true);
    setError(null);
    try {
      const [evRes, redRes] = await Promise.all([
        fetchAuditEventById(eventId),
        fetchRedactions(eventId),
      ]);
      setEvent(evRes);
      setRedactions(redRes);
    } catch (err) {
      setError(extractApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [eventId]);

  useEffect(() => {
    void loadDetails();
  }, [loadDetails]);

  if (loading) return <LoadingState message="Loading audit event envelope..." />;
  if (error) return <ErrorBanner message={error} onRetry={loadDetails} />;
  if (!event) return <EmptyState title="Event not found" description="No record matches this ID." />;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Link
            to="/events"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Events
          </Link>
          <h2 className="text-xl font-bold text-slate-900">
            Audit Event #{event.sequenceNumber}
          </h2>
        </div>

        <div className="flex gap-2">
          {event.isArchived && (
            <span className="rounded-full bg-amber-100 px-3 py-1 text-xs font-semibold text-amber-800">
              Archived
            </span>
          )}
          {event.isRedacted && (
            <span className="rounded-full bg-indigo-100 px-3 py-1 text-xs font-semibold text-indigo-800">
              Contains Redacted Fields
            </span>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-bold text-slate-900">Event Metadata</h3>
          <dl className="mt-4 space-y-2.5 text-xs">
            <div className="flex justify-between gap-4 border-b border-slate-100 pb-2">
              <dt className="text-slate-500">Event ID</dt>
              <dd className="font-mono text-slate-900">{event.eventId}</dd>
            </div>
            <div className="flex justify-between gap-4 border-b border-slate-100 pb-2">
              <dt className="text-slate-500">Event Type</dt>
              <dd className="font-semibold text-slate-900">{event.eventType}</dd>
            </div>
            <div className="flex justify-between gap-4 border-b border-slate-100 pb-2">
              <dt className="text-slate-500">Actor ID</dt>
              <dd className="text-slate-900">{event.actorId}</dd>
            </div>
            <div className="flex justify-between gap-4 border-b border-slate-100 pb-2">
              <dt className="text-slate-500">Resource</dt>
              <dd className="text-slate-900">
                {event.resourceType} / {event.resourceId}
              </dd>
            </div>
            <div className="flex justify-between gap-4 border-b border-slate-100 pb-2">
              <dt className="text-slate-500">Authoritative Recorded At (UTC)</dt>
              <dd className="font-mono text-slate-900">
                {new Date(event.recordedAt).toISOString()}
              </dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-slate-500">Source Occurred At</dt>
              <dd className="font-mono text-slate-900">
                {event.occurredAt ? new Date(event.occurredAt).toISOString() : "N/A"}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
            <h3 className="text-sm font-bold text-slate-900">Cryptographic Chain Binding</h3>
          </div>
          <div className="mt-4 space-y-3 text-xs">
            <div>
              <p className="font-medium text-slate-500">Previous Hash (SHA-256)</p>
              <code className="mt-1 block break-all rounded-lg bg-slate-100 p-2.5 font-mono text-[11px] text-slate-800">
                {event.previousHash}
              </code>
            </div>
            <div>
              <p className="font-medium text-slate-500">Record Hash (SHA-256)</p>
              <code className="mt-1 block break-all rounded-lg bg-slate-900 p-2.5 font-mono text-[11px] text-emerald-300">
                {event.recordHash}
              </code>
            </div>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-slate-600" />
          <h3 className="text-sm font-bold text-slate-900">Payload & Commitment State</h3>
        </div>
        <pre className="mt-3 overflow-x-auto rounded-lg bg-slate-950 p-4 font-mono text-xs text-slate-100">
          {JSON.stringify(event.payload, null, 2)}
        </pre>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <h3 className="text-sm font-bold text-slate-900">Redaction Audit Trail</h3>
        {redactions.length === 0 ? (
          <p className="mt-2 text-xs text-slate-500">No redactions applied to this event.</p>
        ) : (
          <ul className="mt-3 space-y-2 text-xs">
            {redactions.map((item) => (
              <li
                key={item.id}
                className="rounded-lg border border-slate-200 bg-slate-50 p-3"
              >
                <p className="font-semibold text-slate-900">
                  Fields: {item.fieldPaths.join(", ")} — by {item.redactedBy}
                </p>
                <p className="mt-1 text-slate-600">Reason: {item.reason}</p>
                <p className="mt-1 text-[11px] text-slate-400">
                  {new Date(item.redactedAt).toISOString()}
                </p>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
