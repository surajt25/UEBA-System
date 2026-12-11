import { Fragment, useEffect, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Database, FileSearch, Info } from "lucide-react";
import { getErrorMessage, isAbortError, uebaApi } from "../api/client";
import type {
  AnalysisJob,
  AnomalyEvidenceResponse,
  AnomalyRecord,
  Severity,
} from "../types/ueba";
import { entityDisplay, formatUtcTimestamp, SeverityBadge } from "./Badges";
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

interface AnomaliesPanelProps {
  onSelectEntity: (hash: string) => void;
}

const ANOMALY_PAGE_SIZE = 20;

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

function summarizeObservedAndExpected(a: AnomalyRecord): {
  observed: string;
  expected: string;
} {
  const devs = a.feature_deviations ?? {};
  const entries = Object.entries(devs);
  if (entries.length === 0) {
    return {
      observed: `Score ${(a.score * 100).toFixed(0)}`,
      expected: "No prior baseline available",
    };
  }
  const [fname, metrics] = entries[0];
  const obs =
    metrics.observed !== undefined ? `${fname}: ${String(metrics.observed)}` : `${fname}`;
  const parts: string[] = [];
  if (metrics.baseline_p95 !== undefined) parts.push(`p95=${metrics.baseline_p95}`);
  if (metrics.baseline_median !== undefined) parts.push(`median=${metrics.baseline_median}`);
  if (metrics.training_mean !== undefined) parts.push(`mean=${metrics.training_mean}`);
  if (metrics.threshold !== undefined) parts.push(`threshold=${metrics.threshold}`);
  if (metrics.hour_probability !== undefined) parts.push(`hour_share=${metrics.hour_probability}`);

  const learning = String((a.baseline_comparison ?? {}).learning_status ?? "");
  const expected =
    parts.length > 0
      ? parts.join(", ")
      : learning === "none" || learning === "cold_start"
      ? "Insufficient history (rule evaluation only)"
      : "Rule / multivariate threshold";

  return { observed: obs, expected };
}

export function AnomaliesPanel({ onSelectEntity }: AnomaliesPanelProps) {
  const [anomalies, setAnomalies] = useState<AnomalyRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [latestRun, setLatestRun] = useState<AnalysisJob | null>(null);
  const [severity, setSeverity] = useState<Severity | "">("");
  const [detector, setDetector] = useState("");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<"recent" | "score" | "severity">("recent");
  const [page, setPage] = useState(1);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [evidenceById, setEvidenceById] = useState<Record<string, AnomalyEvidenceResponse>>({});
  const [loadingEvidenceId, setLoadingEvidenceId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    uebaApi
      .listAnalysis()
      .then((runRes) => {
        if (active && runRes.runs.length > 0) {
          setLatestRun(runRes.runs[0]);
        }
      })
      .catch(() => {
        // Run metadata banner is informational.
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    uebaApi
      .anomalies(
        {
          severity: severity || undefined,
          detector_type: detector || undefined,
          limit: 500,
        },
        { signal: controller.signal }
      )
      .then((anomRes) => {
        if (!controller.signal.aborted) {
          setAnomalies(anomRes.anomalies);
          setPage(1);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load anomalies."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [severity, detector]);

  async function loadEvidence(anomalyId: string, searchAfter?: string) {
    setLoadingEvidenceId(anomalyId);
    setError(null);
    try {
      const res = await uebaApi.anomalyEvidence(anomalyId, {
        page_size: 25,
        search_after: searchAfter,
      });
      setEvidenceById((prev) => {
        const existing = prev[anomalyId];
        if (searchAfter && existing) {
          return {
            ...prev,
            [anomalyId]: {
              ...res,
              events: [...existing.events, ...res.events],
            },
          };
        }
        return { ...prev, [anomalyId]: res };
      });
    } catch (err) {
      setError(getErrorMessage(err, "Failed to query evidence from Elasticsearch."));
    } finally {
      setLoadingEvidenceId(null);
    }
  }

  const filteredAnomalies = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? anomalies.filter(
          (a) =>
            (a.display_label ?? "").toLowerCase().includes(q) ||
            a.entity_key_hash.toLowerCase().includes(q) ||
            a.anomaly_type.toLowerCase().includes(q) ||
            a.source_id.toLowerCase().includes(q) ||
            a.reason.toLowerCase().includes(q)
        )
      : [...anomalies];

    if (sortBy === "score") {
      list.sort((a, b) => b.score - a.score || b.window_start.localeCompare(a.window_start));
    } else if (sortBy === "severity") {
      list.sort(
        (a, b) =>
          (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
          b.score - a.score
      );
    } else {
      list.sort((a, b) => b.window_start.localeCompare(a.window_start));
    }
    return list;
  }, [anomalies, search, sortBy]);

  const pagedAnomalies = useMemo(() => {
    const start = (page - 1) * ANOMALY_PAGE_SIZE;
    return filteredAnomalies.slice(start, start + ANOMALY_PAGE_SIZE);
  }, [filteredAnomalies, page]);

  const runSummaries = Object.values(latestRun?.source_summaries ?? {});
  const hasPartial = Boolean(
    latestRun?.progress &&
      (latestRun.progress.partial_slices > 0 || latestRun.progress.incomplete_slices > 0)
  );
  const hasInsufficientHistory = runSummaries.some((s) =>
    Object.values(s.check_statuses ?? {}).includes("insufficient_history")
  );
  const hasUnsupported = runSummaries.some(
    (s) =>
      s.status === "unsupported_by_source" ||
      Object.values(s.check_statuses ?? {}).includes("unsupported_by_source")
  );

  return (
    <div className="space-y-4">
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {/* Coverage Context Strip */}
      {latestRun && (
        <Card className="px-4 py-3 text-xs space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[#E2E8F0]">
              <Database className="w-4 h-4 text-[#5B9E9A]" />
              <span className="font-semibold">
                Latest Run Coverage ({latestRun.mode ?? "recent"})
              </span>
              <span className="font-mono text-[11px] text-[#929EAD]">
                [{latestRun.score_range_start ?? latestRun.data_range_start ?? "—"},{" "}
                {latestRun.score_range_end ?? latestRun.data_range_end ?? "—"}) UTC
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[11px]">
              {hasPartial && (
                <span className="px-2 py-0.5 rounded bg-[#262014] border border-[#574724] text-[#D8B56C]">
                  Partial coverage
                </span>
              )}
              {hasInsufficientHistory && (
                <span className="px-2 py-0.5 rounded bg-[#262014] border border-[#574724] text-[#D8B56C]">
                  Insufficient history
                </span>
              )}
              {hasUnsupported && (
                <span className="px-2 py-0.5 rounded bg-[#1A222C] border border-[#28313D] text-[#929EAD]">
                  Unsupported by source
                </span>
              )}
            </div>
          </div>

          {runSummaries.length > 0 && (
            <div className="flex flex-wrap gap-1.5 text-[11px] text-[#929EAD]">
              {runSummaries.map((s) => (
                <span
                  key={s.source_id}
                  className="px-2 py-0.5 rounded bg-[#0D1117] border border-[#28313D]"
                >
                  {s.source_id}: <strong className="text-[#E2E8F0]">{s.status}</strong>
                  {s.empty_verified_slices > 0 && ` (${s.empty_verified_slices} empty verified)`}
                </span>
              ))}
            </div>
          )}
        </Card>
      )}

      {/* Filter Toolbar */}
      <Card className="px-4 py-3 flex flex-wrap gap-3 items-center justify-between">
        <div className="flex flex-wrap gap-2.5">
          <input
            type="text"
            aria-label="Search anomaly findings"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search entity, anomaly type, source, or reason..."
            className={`w-64 ${INPUT_CLS}`}
          />
          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity | "")}
            className={SELECT_CLS}
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
          <select
            aria-label="Filter by detector"
            value={detector}
            onChange={(e) => setDetector(e.target.value)}
            className={SELECT_CLS}
          >
            <option value="">All Detectors</option>
            <option value="rule">Rule Engine</option>
            <option value="statistical">Statistical Detector</option>
            <option value="ml">ML Isolation Forest</option>
          </select>
          <select
            aria-label="Sort anomalies"
            value={sortBy}
            onChange={(e) => {
              setSortBy(e.target.value as typeof sortBy);
              setPage(1);
            }}
            className={SELECT_CLS}
          >
            <option value="recent">Sort: Most Recent</option>
            <option value="score">Sort: Highest Score</option>
            <option value="severity">Sort: Highest Severity</option>
          </select>
        </div>
        <p className="text-[11px] text-[#687586]">
          Behavioral signals indicate investigation priority, not confirmed compromise.
        </p>
      </Card>

      {/* Anomalies Table */}
      <Card className="overflow-hidden">
        <CardHeader
          title={`Behavioral Anomaly Signals (${filteredAnomalies.length})`}
          subtitle="Click a row to inspect deviations, baseline comparison, and raw Elasticsearch evidence"
        />
        {loading ? (
          <LoadingBlock label="Loading anomaly signals..." />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left table-fixed">
                <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider border-b border-[#28313D]">
                  <tr>
                    <th className="w-[155px] px-3 py-2.5">Window (UTC)</th>
                    <th className="w-[130px] px-2.5 py-2.5">Entity</th>
                    <th className="w-[175px] px-2.5 py-2.5">Detector</th>
                    <th className="w-[165px] px-2.5 py-2.5">Observed / Expected</th>
                    <th className="px-2.5 py-2.5">Reason</th>
                    <th className="w-[125px] px-3 py-2.5 text-right">Score / Sev</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#28313D]/60">
                  {pagedAnomalies.length === 0 ? (
                    <tr>
                      <td colSpan={6}>
                        <EmptyState
                          title="No matching anomaly findings recorded."
                          description={
                            hasPartial
                              ? "Partial coverage: some ES slices did not complete — re-run Analyze to retry incomplete slices."
                              : hasUnsupported
                              ? "Unsupported by this source: selected detection check(s) lacked required fields on the chosen source."
                              : hasInsufficientHistory
                              ? "Insufficient history: statistical/ML baselines need more prior windows before triggering."
                              : "Selected intervals were evaluated cleanly with zero anomaly threshold breaches."
                          }
                          icon={<Info className="w-6 h-6" />}
                        />
                      </td>
                    </tr>
                  ) : (
                    pagedAnomalies.map((a) => {
                      const isExpanded = expandedId === a.anomaly_id;
                      const summary = summarizeObservedAndExpected(a);
                      const evState = evidenceById[a.anomaly_id];
                      const entityText = entityDisplay(a.entity_key_hash, a.display_label);
                      return (
                        <Fragment key={a.anomaly_id}>
                          <tr
                            tabIndex={0}
                            aria-expanded={isExpanded}
                            onClick={() => setExpandedId(isExpanded ? null : a.anomaly_id)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                setExpandedId(isExpanded ? null : a.anomaly_id);
                              }
                            }}
                            className={`cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C] ${
                              isExpanded ? "bg-[#1A222C]" : "hover:bg-[#1A222C]/60"
                            }`}
                          >
                            <td className="px-3 py-2 font-mono text-[11px] text-[#929EAD] whitespace-nowrap">
                              <span className="inline-flex items-center gap-1.5">
                                {isExpanded ? (
                                  <ChevronDown className="w-3.5 h-3.5 text-[#5B9E9A] shrink-0" />
                                ) : (
                                  <ChevronRight className="w-3.5 h-3.5 text-[#687586] shrink-0" />
                                )}
                                <span>{formatUtcTimestamp(a.window_start)}</span>
                              </span>
                            </td>
                            <td className="px-2.5 py-2">
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onSelectEntity(a.entity_key_hash);
                                }}
                                title={entityText}
                                className="font-mono text-[#5B9E9A] hover:underline text-left w-full truncate block"
                              >
                                {entityText}
                              </button>
                            </td>
                            <td className="px-2.5 py-2">
                              <div className="uppercase text-[10px] text-[#687586] truncate">
                                {a.detector_type} · {a.source_id}
                              </div>
                              <div
                                className="text-[#E2E8F0] font-medium truncate"
                                title={a.anomaly_type}
                              >
                                {a.anomaly_type}
                              </div>
                            </td>
                            <td className="px-2.5 py-2">
                              <div
                                className="font-mono text-[11px] text-[#E2E8F0] truncate"
                                title={summary.observed}
                              >
                                {summary.observed}
                              </div>
                              <div
                                className="text-[10px] text-[#687586] truncate"
                                title={summary.expected}
                              >
                                {summary.expected}
                              </div>
                            </td>
                            <td
                              className="px-2.5 py-2 text-[#929EAD] truncate"
                              title={a.reason}
                            >
                              {a.reason}
                            </td>
                            <td className="px-3 py-2">
                              <div className="flex items-center justify-end gap-1.5">
                                <span className="font-semibold text-[#E2E8F0] tabular-nums">
                                  {(a.score * 100).toFixed(0)}
                                </span>
                                <SeverityBadge severity={a.severity} />
                              </div>
                            </td>
                          </tr>

                          {isExpanded && (
                            <tr className="bg-[#0D1117]">
                              <td colSpan={6} className="px-4 py-4 text-xs space-y-3 border-t border-[#28313D]">
                                <div className="flex flex-wrap items-start justify-between gap-3">
                                  <div className="space-y-1 max-w-2xl">
                                    <p className="text-[#E2E8F0]">
                                      <strong className="text-[#929EAD]">Reason: </strong>
                                      {a.reason}
                                    </p>
                                    <p className="text-[11px] font-mono text-[#687586]">
                                      Window (UTC): [{a.window_start}, {a.window_end})
                                    </p>
                                    {a.mitre_attack && (
                                      <p className="text-[11px] text-[#C89A4B] font-mono">
                                        MITRE: {a.mitre_attack.technique_id} —{" "}
                                        {a.mitre_attack.technique_name} ({a.mitre_attack.tactic})
                                      </p>
                                    )}
                                  </div>
                                  <Button
                                    type="button"
                                    variant="primary"
                                    size="sm"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      loadEvidence(a.anomaly_id);
                                    }}
                                    disabled={loadingEvidenceId === a.anomaly_id}
                                  >
                                    <FileSearch className="w-3.5 h-3.5" />
                                    {loadingEvidenceId === a.anomaly_id
                                      ? "Fetching Evidence..."
                                      : "Load Matching Evidence"}
                                  </Button>
                                </div>

                                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                  <div>
                                    <p className="text-[11px] text-[#929EAD] font-medium mb-1">
                                      Feature Deviations
                                    </p>
                                    <pre className="p-2.5 rounded bg-[#151B23] border border-[#28313D] overflow-x-auto text-[11px] text-[#E2E8F0]">
                                      {JSON.stringify(a.feature_deviations ?? {}, null, 2)}
                                    </pre>
                                  </div>
                                  <div>
                                    <p className="text-[11px] text-[#929EAD] font-medium mb-1">
                                      Baseline Comparison
                                    </p>
                                    <pre className="p-2.5 rounded bg-[#151B23] border border-[#28313D] overflow-x-auto text-[11px] text-[#E2E8F0]">
                                      {JSON.stringify(a.baseline_comparison ?? {}, null, 2)}
                                    </pre>
                                  </div>
                                </div>

                                {evState && (
                                  <div className="rounded border border-[#28313D] bg-[#151B23] p-3 space-y-2">
                                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                                      <span className="font-semibold text-[#5B9E9A]">
                                        On-Demand Evidence ({evState.source_id}) — status:{" "}
                                        {evState.evidence_status} | total hits:{" "}
                                        {evState.total_hits}
                                      </span>
                                      {evState.next_search_after && (
                                        <Button
                                          type="button"
                                          variant="secondary"
                                          size="xs"
                                          onClick={() =>
                                            loadEvidence(
                                              a.anomaly_id,
                                              evState.next_search_after ?? undefined
                                            )
                                          }
                                        >
                                          Load Next Page
                                        </Button>
                                      )}
                                    </div>
                                    {evState.events.length === 0 ? (
                                      <p className="text-[11px] text-[#929EAD]">
                                        No raw evidence events returned ({evState.evidence_status}).
                                      </p>
                                    ) : (
                                      <div className="max-h-56 overflow-auto border border-[#28313D] rounded">
                                        <table className="w-full text-[11px] text-left">
                                          <thead className="bg-[#10151C] text-[#687586] uppercase sticky top-0 border-b border-[#28313D]">
                                            <tr>
                                              <th className="px-2.5 py-1.5">Timestamp (UTC)</th>
                                              <th className="px-2.5 py-1.5">Code / Outcome</th>
                                              <th className="px-2.5 py-1.5">User</th>
                                              <th className="px-2.5 py-1.5">Host</th>
                                              <th className="px-2.5 py-1.5">Source → Dest</th>
                                              <th className="px-2.5 py-1.5">Details</th>
                                            </tr>
                                          </thead>
                                          <tbody className="divide-y divide-[#28313D]/60">
                                            {evState.events.map((ev, idx) => (
                                              <tr key={idx} className="hover:bg-[#1A222C]/50">
                                                <td className="px-2.5 py-1 font-mono text-[#929EAD] whitespace-nowrap">
                                                  {ev.timestamp ?? "—"}
                                                </td>
                                                <td className="px-2.5 py-1 text-[#929EAD]">
                                                  {ev.event_code ?? ev.http_method ?? "—"} (
                                                  {ev.event_outcome ?? ev.http_status ?? "—"})
                                                </td>
                                                <td className="px-2.5 py-1 font-mono text-[#E2E8F0]">
                                                  {ev.user ?? "—"}
                                                </td>
                                                <td className="px-2.5 py-1 font-mono text-[#E2E8F0]">
                                                  {ev.host ?? "—"}
                                                </td>
                                                <td className="px-2.5 py-1 font-mono text-[#929EAD]">
                                                  {ev.source_ip ?? "—"} →{" "}
                                                  {ev.destination_ip ?? "—"}
                                                  {ev.destination_port !== null
                                                    ? `:${ev.destination_port}`
                                                    : ""}
                                                </td>
                                                <td
                                                  className="px-2.5 py-1 text-[#929EAD] max-w-[200px] truncate"
                                                  title={
                                                    ev.url_path ??
                                                    ev.process_name ??
                                                    ev.event_action ??
                                                    ""
                                                  }
                                                >
                                                  {ev.url_path ??
                                                    ev.process_name ??
                                                    ev.event_action ??
                                                    "—"}
                                                </td>
                                              </tr>
                                            ))}
                                          </tbody>
                                        </table>
                                      </div>
                                    )}
                                  </div>
                                )}
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
            <PaginationBar
              page={page}
              totalItems={filteredAnomalies.length}
              pageSize={ANOMALY_PAGE_SIZE}
              onPageChange={setPage}
            />
          </>
        )}
      </Card>
    </div>
  );
}
