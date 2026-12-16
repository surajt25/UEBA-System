import { useEffect, useMemo, useRef, useState } from "react";
import { AlertOctagon, ShieldAlert, X } from "lucide-react";
import { getErrorMessage, isAbortError, uebaApi } from "../api/client";
import type {
  AlertRecord,
  AlertRelatedEventsResponse,
  AlertStatus,
  IncidentRecord,
  Severity,
} from "../types/ueba";
import { entityDisplay, formatUtcTimestamp, SeverityBadge, StatusBadge } from "./Badges";
import {
  Button,
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  INPUT_CLS,
  LoadingBlock,
  PaginationBar,
  SELECT_CLS,
} from "./ui/Primitives";

interface AlertsAndIncidentsPanelProps {
  onSelectEntity: (hash: string) => void;
  onMutated: () => void;
}

const STATUS_OPTIONS: AlertStatus[] = [
  "new",
  "open",
  "investigating",
  "resolved",
  "false_positive",
  "closed",
];

const ALERTS_PAGE_SIZE = 15;
const INCIDENTS_PAGE_SIZE = 10;

export function AlertsAndIncidentsPanel({
  onSelectEntity,
  onMutated,
}: AlertsAndIncidentsPanelProps) {
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<AlertStatus | "">("");
  const [severityFilter, setSeverityFilter] = useState<Severity | "">("");
  const [incidentStatusFilter, setIncidentStatusFilter] = useState<AlertStatus | "">("");
  const [search, setSearch] = useState("");
  const [alertPage, setAlertPage] = useState(1);
  const [incidentPage, setIncidentPage] = useState(1);
  const [selectedAlert, setSelectedAlert] = useState<AlertRecord | null>(null);
  const [relatedEvents, setRelatedEvents] = useState<AlertRelatedEventsResponse | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<IncidentRecord | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [commentText, setCommentText] = useState("");
  const [nextStatus, setNextStatus] = useState<AlertStatus>("investigating");
  const [confirmStatusChange, setConfirmStatusChange] = useState(false);
  const [incNextStatus, setIncNextStatus] = useState<AlertStatus>("investigating");
  const [incNote, setIncNote] = useState("");
  const [confirmIncStatusChange, setConfirmIncStatusChange] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const queueAbortRef = useRef<AbortController | null>(null);
  const detailAbortRef = useRef<AbortController | null>(null);

  async function loadQueue() {
    queueAbortRef.current?.abort();
    const controller = new AbortController();
    queueAbortRef.current = controller;
    setLoading(true);
    try {
      const [alRes, incRes] = await Promise.all([
        uebaApi.alerts(
          {
            status: statusFilter || undefined,
            severity: severityFilter || undefined,
            limit: 200,
          },
          { signal: controller.signal }
        ),
        uebaApi.incidents(
          {
            status: incidentStatusFilter || undefined,
            limit: 200,
          },
          { signal: controller.signal }
        ),
      ]);
      if (controller.signal.aborted) return;
      setAlerts(alRes.alerts);
      setIncidents(incRes.incidents);
      setAlertPage(1);
      setIncidentPage(1);
    } catch (err) {
      if (!controller.signal.aborted && !isAbortError(err)) {
        setError(getErrorMessage(err, "Failed to load alerts & incidents."));
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }

  useEffect(() => {
    loadQueue();
    return () => {
      queueAbortRef.current?.abort();
      detailAbortRef.current?.abort();
    };
  }, [statusFilter, severityFilter, incidentStatusFilter]);

  function clearSelection() {
    detailAbortRef.current?.abort();
    setSelectedAlert(null);
    setRelatedEvents(null);
    setSelectedIncident(null);
    setConfirmStatusChange(false);
    setConfirmIncStatusChange(false);
    setDetailLoading(false);
  }

  async function openAlertDetail(alertId: string) {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setConfirmStatusChange(false);
    setConfirmIncStatusChange(false);
    setSelectedIncident(null);
    setSelectedAlert(null);
    setRelatedEvents(null);
    setDetailLoading(true);
    setError(null);
    try {
      const [detail, rel] = await Promise.all([
        uebaApi.alertDetail(alertId, { signal: controller.signal }),
        uebaApi.alertRelatedEvents(alertId, { signal: controller.signal }),
      ]);
      if (controller.signal.aborted) return;
      const listMatch = alerts.find((a) => a.alert_id === alertId);
      setSelectedAlert({
        ...detail,
        display_label: detail.display_label ?? listMatch?.display_label ?? rel.display_label,
      });
      setRelatedEvents(rel);
      setNextStatus(detail.status);
    } catch (err) {
      if (!controller.signal.aborted && !isAbortError(err)) {
        setError(getErrorMessage(err, "Failed to load alert detail."));
      }
    } finally {
      if (!controller.signal.aborted) setDetailLoading(false);
    }
  }

  async function openIncidentDetail(incidentId: string) {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setConfirmStatusChange(false);
    setConfirmIncStatusChange(false);
    setSelectedAlert(null);
    setRelatedEvents(null);
    setSelectedIncident(null);
    setDetailLoading(true);
    setError(null);
    try {
      const detail = await uebaApi.incidentDetail(incidentId, { signal: controller.signal });
      if (controller.signal.aborted) return;
      const listMatch = incidents.find((i) => i.incident_id === incidentId);
      setSelectedIncident({
        ...detail,
        display_label: detail.display_label ?? listMatch?.display_label,
      });
      setIncNextStatus(detail.status);
      setIncNote("");
    } catch (err) {
      if (!controller.signal.aborted && !isAbortError(err)) {
        setError(getErrorMessage(err, "Failed to load incident detail."));
      }
    } finally {
      if (!controller.signal.aborted) setDetailLoading(false);
    }
  }

  async function commitStatusUpdate() {
    if (!selectedAlert || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      const updated = await uebaApi.updateAlertStatus(
        selectedAlert.alert_id,
        nextStatus,
        commentText || undefined
      );
      setSelectedAlert({
        ...updated,
        display_label: updated.display_label ?? selectedAlert.display_label,
      });
      setCommentText("");
      setConfirmStatusChange(false);
      await loadQueue();
      onMutated();
    } catch (err) {
      setError(getErrorMessage(err, "Status update failed."));
    } finally {
      setSubmitting(false);
    }
  }

  function handleStatusButtonClick() {
    if (nextStatus === "false_positive" || nextStatus === "closed") {
      setConfirmStatusChange(true);
      return;
    }
    commitStatusUpdate();
  }

  async function commitIncidentStatusUpdate() {
    if (!selectedIncident || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      const updated = await uebaApi.updateIncidentStatus(
        selectedIncident.incident_id,
        incNextStatus,
        incNote.trim() || undefined
      );
      setSelectedIncident({
        ...updated,
        display_label: updated.display_label ?? selectedIncident.display_label,
      });
      setIncNote("");
      setConfirmIncStatusChange(false);
      await loadQueue();
      onMutated();
    } catch (err) {
      setError(getErrorMessage(err, "Incident status update failed."));
    } finally {
      setSubmitting(false);
    }
  }

  function handleIncidentStatusButtonClick() {
    if (incNextStatus === "false_positive" || incNextStatus === "closed") {
      setConfirmIncStatusChange(true);
      return;
    }
    commitIncidentStatusUpdate();
  }

  async function handleAddComment() {
    if (!selectedAlert || !commentText.trim() || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      await uebaApi.addAlertComment(selectedAlert.alert_id, commentText.trim());
      setCommentText("");
      await openAlertDetail(selectedAlert.alert_id);
    } catch (err) {
      setError(getErrorMessage(err, "Failed to add comment."));
    } finally {
      setSubmitting(false);
    }
  }

  const filteredAlerts = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return alerts;
    return alerts.filter(
      (al) =>
        al.title.toLowerCase().includes(q) ||
        (al.display_label ?? "").toLowerCase().includes(q) ||
        al.entity_key_hash.toLowerCase().includes(q)
    );
  }, [alerts, search]);

  const filteredIncidents = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return incidents;
    return incidents.filter(
      (inc) =>
        inc.title.toLowerCase().includes(q) ||
        inc.scenario.toLowerCase().includes(q) ||
        (inc.display_label ?? "").toLowerCase().includes(q) ||
        inc.entity_key_hash.toLowerCase().includes(q)
    );
  }, [incidents, search]);

  const pagedAlerts = useMemo(() => {
    const start = (alertPage - 1) * ALERTS_PAGE_SIZE;
    return filteredAlerts.slice(start, start + ALERTS_PAGE_SIZE);
  }, [filteredAlerts, alertPage]);

  const pagedIncidents = useMemo(() => {
    const start = (incidentPage - 1) * INCIDENTS_PAGE_SIZE;
    return filteredIncidents.slice(start, start + INCIDENTS_PAGE_SIZE);
  }, [filteredIncidents, incidentPage]);

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {/* Filter Bar */}
      <Card className="px-4 py-3 flex flex-wrap gap-3 items-center justify-between">
        <div className="flex flex-wrap gap-2.5">
          <input
            type="text"
            aria-label="Search alerts"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setAlertPage(1);
            }}
            placeholder="Filter alerts by title or entity..."
            className={`w-60 ${INPUT_CLS}`}
          />
          <select
            aria-label="Filter alert status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as AlertStatus | "")}
            className={SELECT_CLS}
          >
            <option value="">All Statuses</option>
            {STATUS_OPTIONS.map((s) => (
              <option key={s} value={s}>
                {s.replace("_", " ").toUpperCase()}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter alert severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | "")}
            className={SELECT_CLS}
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
        </div>
        <span className="text-[11px] text-[#687586]">
          Analyst-assisted investigation — no automated enforcement actions.
        </span>
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left Column: Alerts + Correlated Incidents */}
        <div className="xl:col-span-6 space-y-5">
          <Card className="overflow-hidden">
            <CardHeader
              title={`Behavioral Alerts (${filteredAlerts.length})`}
              icon={<AlertOctagon className="w-4 h-4" />}
            />
            {loading ? (
              <LoadingBlock label="Loading alert queue..." />
            ) : (
              <>
                <div className="max-h-96 overflow-y-auto overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider sticky top-0 border-b border-[#28313D]">
                      <tr>
                        <th className="px-3.5 py-2">Title</th>
                        <th className="px-3 py-2">Entity</th>
                        <th className="px-2 py-2 text-right">Risk</th>
                        <th className="px-2.5 py-2">Severity</th>
                        <th className="px-3 py-2">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#28313D]/60">
                      {pagedAlerts.length === 0 ? (
                        <tr>
                          <td colSpan={5}>
                            <EmptyState title="No alerts in queue." />
                          </td>
                        </tr>
                      ) : (
                        pagedAlerts.map((al) => {
                          const label = entityDisplay(al.entity_key_hash, al.display_label);
                          return (
                            <tr
                              key={al.alert_id}
                              tabIndex={0}
                              aria-selected={selectedAlert?.alert_id === al.alert_id}
                              onClick={() => openAlertDetail(al.alert_id)}
                              onKeyDown={(e) => {
                                if (e.key === "Enter" || e.key === " ") {
                                  e.preventDefault();
                                  openAlertDetail(al.alert_id);
                                }
                              }}
                              className={`cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C] ${
                                selectedAlert?.alert_id === al.alert_id
                                  ? "bg-[#1A222C]"
                                  : "hover:bg-[#1A222C]/60"
                              }`}
                            >
                              <td
                                className="px-3.5 py-2 text-[#E2E8F0] font-medium max-w-[180px] truncate"
                                title={al.title}
                              >
                                {al.title}
                              </td>
                              <td
                                className="px-3 py-2 font-mono text-[#5B9E9A] max-w-[130px] truncate"
                                title={label}
                              >
                                {label}
                              </td>
                              <td className="px-2 py-2 text-right font-semibold text-[#E2E8F0] tabular-nums">
                                {al.risk_score}
                              </td>
                              <td className="px-2.5 py-2">
                                <SeverityBadge severity={al.severity} />
                              </td>
                              <td className="px-3 py-2">
                                <StatusBadge status={al.status} />
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
                <PaginationBar
                  page={alertPage}
                  totalItems={filteredAlerts.length}
                  pageSize={ALERTS_PAGE_SIZE}
                  onPageChange={setAlertPage}
                />
              </>
            )}
          </Card>

          <Card className="overflow-hidden">
            <CardHeader
              title={`Correlated Security Incidents (${filteredIncidents.length})`}
              icon={<ShieldAlert className="w-4 h-4" />}
              action={
                <select
                  aria-label="Filter incident status"
                  value={incidentStatusFilter}
                  onChange={(e) => setIncidentStatusFilter(e.target.value as AlertStatus | "")}
                  className={SELECT_CLS}
                >
                  <option value="">All Statuses</option>
                  {STATUS_OPTIONS.map((s) => (
                    <option key={s} value={s}>
                      {s.replace("_", " ").toUpperCase()}
                    </option>
                  ))}
                </select>
              }
            />
            <div className="max-h-72 overflow-y-auto divide-y divide-[#28313D]/60">
              {pagedIncidents.length === 0 ? (
                <EmptyState title="No correlated incidents match current filters." />
              ) : (
                pagedIncidents.map((inc) => {
                  const isSelected = selectedIncident?.incident_id === inc.incident_id;
                  return (
                    <div
                      key={inc.incident_id}
                      tabIndex={0}
                      role="button"
                      aria-selected={isSelected}
                      onClick={() => openIncidentDetail(inc.incident_id)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          openIncidentDetail(inc.incident_id);
                        }
                      }}
                      className={`px-4 py-3 text-xs space-y-1.5 cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C] ${
                        isSelected ? "bg-[#1A222C]" : "hover:bg-[#1A222C]/60"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[#E2E8F0]">{inc.title}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <SeverityBadge severity={inc.severity} />
                          <StatusBadge status={inc.status} />
                        </div>
                      </div>
                      <p className="text-[11px] text-[#929EAD]">
                        Scenario: <span className="text-[#5B9E9A]">{inc.scenario}</span> · Risk:{" "}
                        <strong className="text-[#E2E8F0] tabular-nums">{inc.risk_score}</strong> ·
                        Sources: {inc.sources.join(", ")}
                      </p>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectEntity(inc.entity_key_hash);
                        }}
                        className="text-[#5B9E9A] hover:underline font-mono text-[11px]"
                      >
                        Inspect entity {entityDisplay(inc.entity_key_hash, inc.display_label)}
                      </button>
                    </div>
                  );
                })
              )}
            </div>
            <PaginationBar
              page={incidentPage}
              totalItems={filteredIncidents.length}
              pageSize={INCIDENTS_PAGE_SIZE}
              onPageChange={setIncidentPage}
            />
          </Card>
        </div>

        {/* Right Column: Alert / Incident Investigation Panel */}
        <div className="xl:col-span-6">
          {detailLoading ? (
            <Card>
              <LoadingBlock label="Loading investigation details and related telemetry..." />
            </Card>
          ) : selectedAlert ? (
            <Card className="p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-[#E2E8F0]">{selectedAlert.title}</h3>
                  <button
                    type="button"
                    onClick={() => onSelectEntity(selectedAlert.entity_key_hash)}
                    className="text-[11px] font-mono text-[#5B9E9A] hover:underline mt-0.5 truncate block max-w-full"
                    title={selectedAlert.entity_key_hash}
                  >
                    Entity: {entityDisplay(selectedAlert.entity_key_hash, selectedAlert.display_label)}{" "}
                    ({selectedAlert.entity_key_hash.slice(0, 12)}...)
                  </button>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <SeverityBadge severity={selectedAlert.severity} />
                  <StatusBadge status={selectedAlert.status} />
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={clearSelection}
                    title="Clear alert selection"
                  >
                    <X className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3 text-xs p-3 rounded bg-[#0D1117] border border-[#28313D] tabular-nums">
                <div>
                  <span className="text-[11px] text-[#687586] block">Risk Score</span>
                  <strong className="text-[#E2E8F0]">{selectedAlert.risk_score} / 100</strong>
                </div>
                <div>
                  <span className="text-[11px] text-[#687586] block">Confidence</span>
                  <strong className="text-[#E2E8F0]">
                    {(selectedAlert.confidence * 100).toFixed(0)}%
                  </strong>
                </div>
                <div>
                  <span className="text-[11px] text-[#687586] block">Occurrences</span>
                  <strong className="text-[#E2E8F0]">{selectedAlert.occurrence_count}</strong>
                </div>
              </div>

              <div>
                <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                  Detection Reasons
                </h4>
                <ul className="list-disc list-inside text-xs text-[#E2E8F0] space-y-1">
                  {selectedAlert.reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              </div>

              {selectedAlert.recommended_steps.length > 0 && (
                <div>
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                    Recommended Investigation Steps
                  </h4>
                  <ul className="list-disc list-inside text-xs text-[#5B9E9A] space-y-1">
                    {selectedAlert.recommended_steps.map((s, i) => (
                      <li key={i} className="text-[#E2E8F0]">
                        {s}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {/* Analyst Triage */}
              <div className="pt-3 border-t border-[#28313D] space-y-2.5">
                <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD]">
                  Analyst Triage &amp; Notes
                </h4>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Next alert status"
                    value={nextStatus}
                    onChange={(e) => {
                      setNextStatus(e.target.value as AlertStatus);
                      setConfirmStatusChange(false);
                    }}
                    className={SELECT_CLS}
                  >
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s.replace("_", " ").toUpperCase()}
                      </option>
                    ))}
                  </select>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    onClick={handleStatusButtonClick}
                    disabled={submitting}
                  >
                    Update Status
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    onClick={handleAddComment}
                    disabled={!commentText.trim() || submitting}
                  >
                    Add Note Only
                  </Button>
                </div>

                {confirmStatusChange && (
                  <div className="p-2.5 rounded bg-[#262014] border border-[#574724] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="text-[#D8B56C]">
                      Confirm setting alert status to{" "}
                      <strong>{nextStatus.replace("_", " ").toUpperCase()}</strong>?
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        variant="primary"
                        size="xs"
                        onClick={commitStatusUpdate}
                        disabled={submitting}
                      >
                        Confirm
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => setConfirmStatusChange(false)}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                )}

                <textarea
                  rows={2}
                  value={commentText}
                  onChange={(e) => setCommentText(e.target.value)}
                  placeholder="Optional investigation note..."
                  className={`w-full ${INPUT_CLS}`}
                />
              </div>

              {(selectedAlert.comments?.length ?? 0) > 0 && (
                <div className="pt-3 border-t border-[#28313D]">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                    Analyst Comments
                  </h4>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto">
                    {selectedAlert.comments?.map((c) => (
                      <div
                        key={c.comment_id}
                        className="p-2 rounded bg-[#0D1117] border border-[#28313D] text-xs"
                      >
                        <span className="text-[#5B9E9A] font-medium">{c.author}</span>{" "}
                        <span className="text-[#687586] font-mono text-[10px]">
                          {formatUtcTimestamp(c.created_at)} UTC
                        </span>
                        <p className="text-[#E2E8F0] mt-0.5">{c.comment}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(selectedAlert.audit_trail?.length ?? 0) > 0 && (
                <div className="pt-3 border-t border-[#28313D]">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                    Audit Trail
                  </h4>
                  <div className="space-y-1 max-h-32 overflow-y-auto">
                    {selectedAlert.audit_trail?.map((a) => (
                      <div
                        key={a.audit_id}
                        className="px-2.5 py-1.5 rounded bg-[#0D1117] border border-[#28313D] text-[11px] flex flex-wrap items-center justify-between gap-2"
                      >
                        <span className="text-[#E2E8F0]">
                          <strong className="text-[#5B9E9A]">{a.actor}</strong> · {a.action}
                          {a.old_value && a.new_value && ` (${a.old_value} → ${a.new_value})`}
                        </span>
                        <span className="font-mono text-[#687586] text-[10px]">
                          {formatUtcTimestamp(a.created_at)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Related Anomalies & Entity Context */}
              {relatedEvents && (
                <div className="pt-3 border-t border-[#28313D] space-y-2.5">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD]">
                    Related Anomalies &amp; Entity Context (
                    {relatedEvents.related_anomalies.length} signals /{" "}
                    {relatedEvents.related_event_refs.length} window refs)
                  </h4>

                  {relatedEvents.related_anomalies.length > 0 && (
                    <div className="space-y-1.5 max-h-40 overflow-y-auto">
                      {relatedEvents.related_anomalies.map((anom) => (
                        <div
                          key={anom.anomaly_id}
                          className="px-2.5 py-2 rounded bg-[#0D1117] border border-[#28313D] text-[11px] flex items-start justify-between gap-2"
                        >
                          <div className="min-w-0">
                            <p className="text-[#E2E8F0] font-medium">
                              {anom.anomaly_type}{" "}
                              <span className="text-[#687586] font-mono text-[10px]">
                                ({formatUtcTimestamp(anom.window_start)})
                              </span>
                            </p>
                            <p className="text-[#929EAD] mt-0.5 break-words">{anom.reason}</p>
                          </div>
                          <SeverityBadge severity={anom.severity} />
                        </div>
                      ))}
                    </div>
                  )}

                  {relatedEvents.entity_timeline.length > 0 && (
                    <div>
                      <p className="text-[10px] text-[#687586] uppercase tracking-wider mb-1">
                        Entity Telemetry Timeline ({relatedEvents.entity_timeline.length})
                      </p>
                      <div className="space-y-1 max-h-36 overflow-y-auto">
                        {relatedEvents.entity_timeline.slice(0, 12).map((ev, idx) => (
                          <div
                            key={idx}
                            className="px-2.5 py-1.5 rounded bg-[#0D1117] border border-[#28313D] text-[11px] flex items-center justify-between gap-2"
                          >
                            <span className="truncate text-[#929EAD]">
                              <span className="font-mono text-[#687586] mr-1.5">
                                {formatUtcTimestamp(String(ev.timestamp ?? ""))}
                              </span>
                              <span className="text-[#5B9E9A] uppercase mr-1.5">
                                {String(ev.event_kind ?? "event")}
                              </span>
                              <span className="text-[#E2E8F0]">
                                {String(
                                  ev.reason ?? `source=${ev.source_id} events=${ev.event_count ?? ""}`
                                )}
                              </span>
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </Card>
          ) : selectedIncident ? (
            <Card className="p-5 space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-[10px] uppercase tracking-wider text-[#687586]">
                    Correlated Incident · {selectedIncident.scenario}
                  </p>
                  <h3 className="text-sm font-semibold text-[#E2E8F0] mt-0.5">
                    {selectedIncident.title}
                  </h3>
                  <button
                    type="button"
                    onClick={() => onSelectEntity(selectedIncident.entity_key_hash)}
                    className="text-[11px] font-mono text-[#5B9E9A] hover:underline mt-0.5 truncate block max-w-full"
                    title={selectedIncident.entity_key_hash}
                  >
                    Entity:{" "}
                    {entityDisplay(
                      selectedIncident.entity_key_hash,
                      selectedIncident.display_label
                    )}{" "}
                    ({selectedIncident.entity_key_hash.slice(0, 12)}...)
                  </button>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <SeverityBadge severity={selectedIncident.severity} />
                  <StatusBadge status={selectedIncident.status} />
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={clearSelection}
                    title="Clear incident selection"
                  >
                    <X className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3 text-xs p-3 rounded bg-[#0D1117] border border-[#28313D] tabular-nums">
                <div>
                  <span className="text-[11px] text-[#687586] block">Risk Score</span>
                  <strong className="text-[#E2E8F0]">{selectedIncident.risk_score} / 100</strong>
                </div>
                <div>
                  <span className="text-[11px] text-[#687586] block">Confidence</span>
                  <strong className="text-[#E2E8F0]">
                    {(selectedIncident.confidence * 100).toFixed(0)}%
                  </strong>
                </div>
                <div>
                  <span className="text-[11px] text-[#687586] block">Signals</span>
                  <strong className="text-[#E2E8F0]">
                    {selectedIncident.alert_ids.length} alerts ·{" "}
                    {selectedIncident.anomaly_ids.length} anomalies
                  </strong>
                </div>
              </div>

              <div className="text-[11px] text-[#929EAD] flex flex-wrap gap-4">
                <span>
                  Window:{" "}
                  <strong className="font-mono text-[#E2E8F0]">
                    {formatUtcTimestamp(selectedIncident.time_range_start)} →{" "}
                    {formatUtcTimestamp(selectedIncident.time_range_end)}
                  </strong>
                </span>
                <span>
                  Sources:{" "}
                  <strong className="text-[#E2E8F0]">{selectedIncident.sources.join(", ")}</strong>
                </span>
              </div>

              {selectedIncident.reasons.length > 0 && (
                <div>
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                    Correlation Reasons
                  </h4>
                  <ul className="list-disc list-inside text-xs text-[#E2E8F0] space-y-1">
                    {selectedIncident.reasons.map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                </div>
              )}

              {selectedIncident.recommended_steps.length > 0 && (
                <div>
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                    Recommended Response Steps
                  </h4>
                  <ul className="list-disc list-inside text-xs text-[#E2E8F0] space-y-1">
                    {selectedIncident.recommended_steps.map((s, i) => (
                      <li key={i}>{s}</li>
                    ))}
                  </ul>
                </div>
              )}

              {selectedIncident.alert_ids.length > 0 && (
                <div className="pt-2 border-t border-[#28313D]">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                    Linked Alerts ({selectedIncident.alert_ids.length})
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedIncident.alert_ids.map((alId) => (
                      <button
                        key={alId}
                        type="button"
                        onClick={() => openAlertDetail(alId)}
                        className="px-2 py-0.5 rounded bg-[#0D1117] border border-[#28313D] hover:border-[#5B9E9A] font-mono text-[11px] text-[#5B9E9A]"
                      >
                        {alId.slice(0, 10)}...
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Incident Triage */}
              <div className="pt-3 border-t border-[#28313D] space-y-2.5">
                <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD]">
                  Incident Triage &amp; Status
                </h4>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Next incident status"
                    value={incNextStatus}
                    onChange={(e) => {
                      setIncNextStatus(e.target.value as AlertStatus);
                      setConfirmIncStatusChange(false);
                    }}
                    className={SELECT_CLS}
                  >
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s.replace("_", " ").toUpperCase()}
                      </option>
                    ))}
                  </select>
                  <Button
                    type="button"
                    variant="primary"
                    size="sm"
                    onClick={handleIncidentStatusButtonClick}
                    disabled={submitting}
                  >
                    Update Incident Status
                  </Button>
                </div>

                {confirmIncStatusChange && (
                  <div className="p-2.5 rounded bg-[#262014] border border-[#574724] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="text-[#D8B56C]">
                      Confirm setting incident status to{" "}
                      <strong>{incNextStatus.replace("_", " ").toUpperCase()}</strong>?
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        variant="primary"
                        size="xs"
                        onClick={commitIncidentStatusUpdate}
                        disabled={submitting}
                      >
                        Confirm
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="xs"
                        onClick={() => setConfirmIncStatusChange(false)}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                )}

                <textarea
                  rows={2}
                  value={incNote}
                  onChange={(e) => setIncNote(e.target.value)}
                  placeholder="Optional incident triage note..."
                  className={`w-full ${INPUT_CLS}`}
                />
              </div>

              {(selectedIncident.notes?.length ?? 0) > 0 && (
                <div className="pt-3 border-t border-[#28313D]">
                  <h4 className="text-[11px] font-semibold uppercase tracking-wider text-[#929EAD] mb-1.5">
                    Incident Notes
                  </h4>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto">
                    {selectedIncident.notes?.map((n) => (
                      <div
                        key={n.note_id}
                        className="p-2 rounded bg-[#0D1117] border border-[#28313D] text-xs"
                      >
                        <span className="text-[#5B9E9A] font-medium">{n.author}</span>{" "}
                        <span className="text-[#687586] font-mono text-[10px]">
                          {formatUtcTimestamp(n.created_at)} UTC
                        </span>
                        <p className="text-[#E2E8F0] mt-0.5">{n.note}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </Card>
          ) : (
            <Card>
              <EmptyState
                title="No Alert or Incident Selected"
                description="Select an alert or correlated incident to inspect detection reasons, related entity telemetry, linked alerts, and triage history."
                icon={<AlertOctagon className="w-6 h-6" />}
              />
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
