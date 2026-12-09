import { useEffect, useMemo, useState } from "react";
import { AlertOctagon, ShieldAlert } from "lucide-react";
import { uebaApi } from "../api/client";
import type { AlertRecord, AlertStatus, IncidentRecord, Severity } from "../types/ueba";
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
  const [search, setSearch] = useState("");
  const [alertPage, setAlertPage] = useState(1);
  const [incidentPage, setIncidentPage] = useState(1);
  const [selectedAlert, setSelectedAlert] = useState<AlertRecord | null>(null);
  const [commentText, setCommentText] = useState("");
  const [nextStatus, setNextStatus] = useState<AlertStatus>("investigating");
  const [confirmStatusChange, setConfirmStatusChange] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadQueue() {
    setLoading(true);
    try {
      const [alRes, incRes] = await Promise.all([
        uebaApi.alerts({
          status: statusFilter || undefined,
          severity: severityFilter || undefined,
          limit: 200,
        }),
        uebaApi.incidents(),
      ]);
      setAlerts(alRes.alerts);
      setIncidents(incRes.incidents);
      setAlertPage(1);
      setIncidentPage(1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load alerts & incidents.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadQueue();
  }, [statusFilter, severityFilter]);

  async function openAlertDetail(alertId: string) {
    setConfirmStatusChange(false);
    try {
      const detail = await uebaApi.alertDetail(alertId);
      const listMatch = alerts.find((a) => a.alert_id === alertId);
      setSelectedAlert({
        ...detail,
        display_label: detail.display_label ?? listMatch?.display_label,
      });
      setNextStatus(detail.status);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load alert detail.");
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
      setSelectedAlert(updated);
      setCommentText("");
      setConfirmStatusChange(false);
      await loadQueue();
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Status update failed.");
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

  async function handleAddComment() {
    if (!selectedAlert || !commentText.trim() || submitting) return;
    setSubmitting(true);
    setError(null);
    try {
      await uebaApi.addAlertComment(selectedAlert.alert_id, commentText.trim());
      setCommentText("");
      await openAlertDetail(selectedAlert.alert_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add comment.");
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

  const pagedAlerts = useMemo(() => {
    const start = (alertPage - 1) * ALERTS_PAGE_SIZE;
    return filteredAlerts.slice(start, start + ALERTS_PAGE_SIZE);
  }, [filteredAlerts, alertPage]);

  const pagedIncidents = useMemo(() => {
    const start = (incidentPage - 1) * INCIDENTS_PAGE_SIZE;
    return incidents.slice(start, start + INCIDENTS_PAGE_SIZE);
  }, [incidents, incidentPage]);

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
                              onClick={() => openAlertDetail(al.alert_id)}
                              className={`cursor-pointer transition-colors ${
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
              title={`Correlated Security Incidents (${incidents.length})`}
              icon={<ShieldAlert className="w-4 h-4" />}
            />
            <div className="max-h-72 overflow-y-auto divide-y divide-[#28313D]/60">
              {pagedIncidents.length === 0 ? (
                <EmptyState title="No correlated incidents yet." />
              ) : (
                pagedIncidents.map((inc) => (
                  <div key={inc.incident_id} className="px-4 py-3 text-xs space-y-1.5">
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
                      onClick={() => onSelectEntity(inc.entity_key_hash)}
                      className="text-[#5B9E9A] hover:underline font-mono text-[11px]"
                    >
                      Inspect entity {entityDisplay(inc.entity_key_hash, inc.display_label)}
                    </button>
                  </div>
                ))
              )}
            </div>
            <PaginationBar
              page={incidentPage}
              totalItems={incidents.length}
              pageSize={INCIDENTS_PAGE_SIZE}
              onPageChange={setIncidentPage}
            />
          </Card>
        </div>

        {/* Right Column: Alert Investigation Panel */}
        <div className="xl:col-span-6">
          {!selectedAlert ? (
            <Card>
              <EmptyState
                title="No Alert Selected"
                description="Select an alert to inspect detection reasons, recommended steps, analyst comments, and audit history."
                icon={<AlertOctagon className="w-6 h-6" />}
              />
            </Card>
          ) : (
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
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
