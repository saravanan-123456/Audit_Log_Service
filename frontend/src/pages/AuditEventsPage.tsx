import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Plus, Search, X } from "lucide-react";
import { z } from "zod";
import { createAuditEvent, fetchAuditEvents } from "../api/auditApi";
import { extractApiErrorMessage } from "../api/client";
import {
  EmptyState,
  ErrorBanner,
  HashChip,
  LoadingState,
  SuccessBanner,
} from "../components/StateViews";
import { useAuth } from "../context/AuthContext";
import type { AuditEvent } from "../types/audit";

const createEventSchema = z.object({
  eventType: z
    .string()
    .min(1, "Event type is required")
    .regex(/^[A-Za-z0-9_.:-]+$/, "Use alphanumeric, underscore, dot, colon, or hyphen"),
  actorId: z.string().min(1, "Actor ID is required"),
  resourceType: z.string().min(1, "Resource type is required"),
  resourceId: z.string().min(1, "Resource ID is required"),
  payloadJson: z.string().min(2, "Payload must be valid JSON"),
  sensitiveFields: z.string().optional(),
});

type CreateEventValues = z.infer<typeof createEventSchema>;

export function AuditEventsPage() {
  const { hasRole } = useAuth();
  const canWrite = hasRole("AUDIT_WRITER", "COMPLIANCE_ADMIN");
  const canRead = hasRole("AUDIT_READER", "COMPLIANCE_ADMIN");

  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [nextCursor, setNextCursor] = useState<number | null>(null);
  const [cursorHistory, setCursorHistory] = useState<Array<number | null>>([]);
  const [currentCursor, setCurrentCursor] = useState<number | null>(null);
  const [hasMore, setHasMore] = useState(false);

  const [actorIdFilter, setActorIdFilter] = useState("");
  const [resourceTypeFilter, setResourceTypeFilter] = useState("");
  const [resourceIdFilter, setResourceIdFilter] = useState("");
  const [eventTypeFilter, setEventTypeFilter] = useState("");
  const [includeArchived, setIncludeArchived] = useState(false);
  const [order, setOrder] = useState<"asc" | "desc">("desc");
  const [quickSearch, setQuickSearch] = useState("");

  const [loading, setLoading] = useState(canRead);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);

  const {
    register,
    handleSubmit,
    reset,
    setError: setFormError,
    formState: { errors, isSubmitting },
  } = useForm<CreateEventValues>({
    resolver: zodResolver(createEventSchema),
    defaultValues: {
      eventType: "CLIENT_ACCOUNT_VIEW",
      actorId: "advisor-101",
      resourceType: "CLIENT_ACCOUNT",
      resourceId: "account-5001",
      payloadJson: '{\n  "action": "VIEW",\n  "outcome": "SUCCESS",\n  "accountNumber": "1234567890"\n}',
      sensitiveFields: "accountNumber",
    },
  });

  const loadEvents = useCallback(
    async (cursorOverride: number | null) => {
      if (!canRead) return;
      setLoading(true);
      setError(null);
      try {
        const res = await fetchAuditEvents({
          actorId: actorIdFilter.trim() || undefined,
          resourceType: resourceTypeFilter.trim() || undefined,
          resourceId: resourceIdFilter.trim() || undefined,
          eventType: eventTypeFilter.trim() || undefined,
          includeArchived,
          cursor: cursorOverride,
          limit: 20,
          order,
        });
        setEvents(res.items);
        setTotalCount(res.pagination.totalCount);
        setNextCursor(res.pagination.nextCursor);
        setHasMore(res.pagination.hasMore);
      } catch (err) {
        setError(extractApiErrorMessage(err));
      } finally {
        setLoading(false);
      }
    },
    [
      canRead,
      actorIdFilter,
      resourceTypeFilter,
      resourceIdFilter,
      eventTypeFilter,
      includeArchived,
      order,
    ]
  );

  useEffect(() => {
    void loadEvents(currentCursor);
  }, [loadEvents, currentCursor]);

  const displayedEvents = useMemo(() => {
    const q = quickSearch.trim().toLowerCase();
    if (!q) return events;
    return events.filter(
      (ev) =>
        ev.eventId.toLowerCase().includes(q) ||
        ev.actorId.toLowerCase().includes(q) ||
        ev.resourceId.toLowerCase().includes(q) ||
        ev.eventType.toLowerCase().includes(q)
    );
  }, [events, quickSearch]);

  const handleApplyFilters = (e: React.FormEvent) => {
    e.preventDefault();
    setCursorHistory([]);
    setCurrentCursor(null);
    void loadEvents(null);
  };

  const handleCreateSubmit = async (values: CreateEventValues) => {
    let parsedPayload: Record<string, unknown>;
    try {
      const candidate = JSON.parse(values.payloadJson);
      if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
        setFormError("payloadJson", { message: "Payload must be a JSON object" });
        return;
      }
      parsedPayload = candidate as Record<string, unknown>;
    } catch {
      setFormError("payloadJson", { message: "Invalid JSON syntax" });
      return;
    }

    const sensitiveFields = values.sensitiveFields
      ? values.sensitiveFields
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

    try {
      const created = await createAuditEvent({
        eventType: values.eventType,
        actorId: values.actorId,
        resourceType: values.resourceType,
        resourceId: values.resourceId,
        payload: parsedPayload,
        sensitiveFields,
      });
      setShowCreateModal(false);
      reset();
      setSuccessMsg(
        `Appended event #${created.sequenceNumber} (${created.eventId.slice(0, 8)}...) to hash chain.`
      );
      if (canRead) {
        setCursorHistory([]);
        setCurrentCursor(null);
        await loadEvents(null);
      }
    } catch (err) {
      setFormError("root", { message: extractApiErrorMessage(err) });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-slate-900">Audit Events Ledger</h2>
          <p className="text-sm text-slate-500">
            Append-only sequence-ordered audit records ({totalCount} matching)
          </p>
        </div>

        {canWrite && (
          <button
            type="button"
            onClick={() => setShowCreateModal(true)}
            className="inline-flex items-center gap-2 rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white hover:bg-brand-700"
          >
            <Plus className="h-4 w-4" />
            Append Event
          </button>
        )}
      </div>

      {successMsg && <SuccessBanner message={successMsg} />}

      {canRead && (
        <form
          onSubmit={handleApplyFilters}
          className="grid grid-cols-1 gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm sm:grid-cols-2 lg:grid-cols-6"
        >
          <input
            type="text"
            placeholder="Filter Actor ID"
            value={actorIdFilter}
            onChange={(e) => setActorIdFilter(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
          />
          <input
            type="text"
            placeholder="Filter Resource Type"
            value={resourceTypeFilter}
            onChange={(e) => setResourceTypeFilter(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
          />
          <input
            type="text"
            placeholder="Filter Resource ID"
            value={resourceIdFilter}
            onChange={(e) => setResourceIdFilter(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
          />
          <input
            type="text"
            placeholder="Filter Event Type"
            value={eventTypeFilter}
            onChange={(e) => setEventTypeFilter(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
          />
          <select
            value={order}
            onChange={(e) => {
              setOrder(e.target.value as "asc" | "desc");
              setCursorHistory([]);
              setCurrentCursor(null);
            }}
            aria-label="Sort order"
            className="rounded-lg border border-slate-300 px-3 py-2 text-xs"
          >
            <option value="desc">Newest Sequence First</option>
            <option value="asc">Oldest Sequence First</option>
          </select>
          <div className="flex items-center justify-between gap-2">
            <label className="flex items-center gap-1.5 text-xs text-slate-600">
              <input
                type="checkbox"
                checked={includeArchived}
                onChange={(e) => {
                  setIncludeArchived(e.target.checked);
                  setCursorHistory([]);
                  setCurrentCursor(null);
                }}
              />
              Archived
            </label>
            <button
              type="submit"
              className="rounded-lg bg-slate-900 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-800"
            >
              Apply
            </button>
          </div>
        </form>
      )}

      {canRead && (
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="text"
            value={quickSearch}
            onChange={(e) => setQuickSearch(e.target.value)}
            placeholder="Quick search current page by event ID, actor, resource, or type..."
            className="w-full rounded-lg border border-slate-300 bg-white py-2 pl-9 pr-4 text-sm"
          />
        </div>
      )}

      {!canRead ? (
        <EmptyState
          title="Read access restricted"
          description="Your role (AUDIT_WRITER) can append events using the button above, while querying historical records requires AUDIT_READER or COMPLIANCE_ADMIN."
        />
      ) : loading ? (
        <LoadingState message="Fetching audit events..." />
      ) : error ? (
        <ErrorBanner message={error} onRetry={() => void loadEvents(currentCursor)} />
      ) : displayedEvents.length === 0 ? (
        <EmptyState
          title="No matching audit events"
          description="Adjust your filters or append a new audit event."
        />
      ) : (
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
              <thead className="bg-slate-50 font-semibold uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-4 py-3">Seq</th>
                  <th className="px-4 py-3">Event Type</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Resource</th>
                  <th className="px-4 py-3">Recorded (UTC)</th>
                  <th className="px-4 py-3">Record Hash</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {displayedEvents.map((ev) => (
                  <tr key={ev.eventId} className="hover:bg-slate-50">
                    <td className="px-4 py-3 font-mono font-semibold text-slate-900">
                      #{ev.sequenceNumber}
                    </td>
                    <td className="px-4 py-3 font-medium text-slate-800">{ev.eventType}</td>
                    <td className="px-4 py-3 text-slate-600">{ev.actorId}</td>
                    <td className="px-4 py-3 text-slate-600">
                      <span className="font-medium text-slate-800">{ev.resourceType}</span> /{" "}
                      {ev.resourceId}
                    </td>
                    <td className="px-4 py-3 text-slate-500">
                      {new Date(ev.recordedAt).toISOString()}
                    </td>
                    <td className="px-4 py-3">
                      <HashChip hash={ev.recordHash} />
                    </td>
                    <td className="px-4 py-3 space-x-1">
                      {ev.isRedacted && (
                        <span className="rounded bg-indigo-100 px-2 py-0.5 font-semibold text-indigo-700">
                          Redacted
                        </span>
                      )}
                      {ev.isArchived && (
                        <span className="rounded bg-amber-100 px-2 py-0.5 font-semibold text-amber-800">
                          Archived
                        </span>
                      )}
                      {!ev.isRedacted && !ev.isArchived && (
                        <span className="rounded bg-emerald-100 px-2 py-0.5 font-semibold text-emerald-700">
                          Active
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <Link
                        to={`/events/${ev.eventId}`}
                        className="font-semibold text-brand-600 hover:underline"
                      >
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600">
            <span>Showing {displayedEvents.length} of {totalCount} matching events</span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={cursorHistory.length === 0}
                onClick={() => {
                  const prev = [...cursorHistory];
                  const target = prev.pop() ?? null;
                  setCursorHistory(prev);
                  setCurrentCursor(target);
                }}
                className="rounded border border-slate-300 bg-white px-3 py-1 font-medium disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={!hasMore || nextCursor === null}
                onClick={() => {
                  setCursorHistory((prev) => [...prev, currentCursor]);
                  setCurrentCursor(nextCursor);
                }}
                className="rounded border border-slate-300 bg-white px-3 py-1 font-medium disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      {showCreateModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-lg rounded-xl bg-white p-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <h3 className="text-base font-bold text-slate-900">Append Immutable Audit Event</h3>
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="rounded p-1 text-slate-400 hover:bg-slate-100"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSubmit(handleCreateSubmit)} className="mt-4 space-y-3">
              {errors.root?.message && <ErrorBanner message={errors.root.message} />}

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="block text-xs font-medium text-slate-700">Event Type</label>
                  <input
                    {...register("eventType")}
                    className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
                  />
                  {errors.eventType && (
                    <p className="mt-1 text-xs text-rose-600">{errors.eventType.message}</p>
                  )}
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700">Actor ID</label>
                  <input
                    {...register("actorId")}
                    className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
                  />
                  {errors.actorId && (
                    <p className="mt-1 text-xs text-rose-600">{errors.actorId.message}</p>
                  )}
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700">Resource Type</label>
                  <input
                    {...register("resourceType")}
                    className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
                  />
                  {errors.resourceType && (
                    <p className="mt-1 text-xs text-rose-600">{errors.resourceType.message}</p>
                  )}
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700">Resource ID</label>
                  <input
                    {...register("resourceId")}
                    className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
                  />
                  {errors.resourceId && (
                    <p className="mt-1 text-xs text-rose-600">{errors.resourceId.message}</p>
                  )}
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700">
                  Sensitive Fields (comma-separated top-level keys)
                </label>
                <input
                  {...register("sensitiveFields")}
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-xs"
                  placeholder="accountNumber, ssn"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700">Payload (JSON)</label>
                <textarea
                  rows={5}
                  {...register("payloadJson")}
                  className="mt-1 w-full rounded-lg border border-slate-300 p-3 font-mono text-xs"
                />
                {errors.payloadJson && (
                  <p className="mt-1 text-xs text-rose-600">{errors.payloadJson.message}</p>
                )}
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-xs font-semibold text-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="rounded-lg bg-brand-600 px-4 py-2 text-xs font-semibold text-white hover:bg-brand-700 disabled:opacity-50"
                >
                  {isSubmitting ? "Appending..." : "Append to Chain"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
