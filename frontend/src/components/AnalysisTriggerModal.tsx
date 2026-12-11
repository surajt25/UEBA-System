import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Calendar,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Play,
  RefreshCw,
  Square,
  X,
} from "lucide-react";
import { ApiError, getErrorMessage, isAbortError, uebaApi } from "../api/client";
import type {
  AnalysisJob,
  DetectionCheckSpec,
  SourceItem,
  StoredHistoryRange,
} from "../types/ueba";
import { Button, ErrorBanner, INPUT_CLS } from "./ui/Primitives";

interface AnalysisTriggerModalProps {
  open: boolean;
  onClose: () => void;
  onCompleted: () => void;
}

function formatUtcIso(d: Date): string {
  return d.toISOString().replace(".000", "");
}

function JobStatusBadge({ status }: { status: AnalysisJob["status"] }) {
  const styles: Record<AnalysisJob["status"], string> = {
    completed: "bg-[#14241E] text-[#79C29F] border-[#2A4D3E]",
    running: "bg-[#142525] text-[#7EC1BD] border-[#2C5351]",
    queued: "bg-[#1A222C] text-[#929EAD] border-[#28313D]",
    cancelled: "bg-[#262014] text-[#D8B56C] border-[#574724]",
    failed: "bg-[#2A181B] text-[#E59898] border-[#613135]",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded border text-[10px] font-semibold uppercase tracking-wider ${styles[status]}`}
    >
      {status}
    </span>
  );
}

export function AnalysisTriggerModal({
  open,
  onClose,
  onCompleted,
}: AnalysisTriggerModalProps) {
  const [sources, setSources] = useState<SourceItem[]>([]);
  const [checksCatalog, setChecksCatalog] = useState<DetectionCheckSpec[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>(["authentication"]);
  const [selectedChecks, setSelectedChecks] = useState<string[]>([]);
  const [mode, setMode] = useState<"recent" | "historical_hunt">("recent");
  const [lookbackDays, setLookbackDays] = useState(1);
  const [baselineDays, setBaselineDays] = useState(14);
  const [useCustomDates, setUseCustomDates] = useState(false);
  const [customStartUtc, setCustomStartUtc] = useState("");
  const [customEndUtc, setCustomEndUtc] = useState("");
  const [incremental, setIncremental] = useState(true);
  const [rescoreOnly, setRescoreOnly] = useState(false);
  const [storedRange, setStoredRange] = useState<StoredHistoryRange | null>(null);
  const [activeJob, setActiveJob] = useState<AnalysisJob | null>(null);
  const [recentJobs, setRecentJobs] = useState<AnalysisJob[]>([]);
  const [expandedSources, setExpandedSources] = useState<Record<string, boolean>>({});
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [refreshingJob, setRefreshingJob] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    let active = true;
    setConfirmCancel(false);
    Promise.all([uebaApi.sources(), uebaApi.analysisChecks(), uebaApi.listAnalysis()])
      .then(([srcRes, chkRes, runsRes]) => {
        if (!active) return;
        setSources(srcRes.sources.filter((s) => s.enabled));
        setChecksCatalog(chkRes.checks);
        setSelectedChecks((prev) =>
          prev.length > 0 ? prev : chkRes.checks.map((c) => c.check_id)
        );
        setRecentJobs(runsRes.runs);
        const running = runsRes.runs.find(
          (r) => r.status === "running" || r.status === "queued"
        );
        if (running) {
          setActiveJob(running);
        } else if (runsRes.runs.length > 0 && !activeJob) {
          setActiveJob(runsRes.runs[0]);
        }
      })
      .catch((err) => {
        if (active && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load analysis options."));
        }
      });
    return () => {
      active = false;
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    let active = true;
    uebaApi
      .storedHistoryRange(selectedIds)
      .then((range) => {
        if (active) setStoredRange(range);
      })
      .catch(() => {
        if (active) setStoredRange(null);
      });
    return () => {
      active = false;
    };
  }, [open, selectedIds, rescoreOnly]);

  useEffect(() => {
    if (
      !open ||
      !activeJob ||
      activeJob.status === "completed" ||
      activeJob.status === "failed" ||
      activeJob.status === "cancelled"
    ) {
      return;
    }
    let active = true;
    let consecutiveFailures = 0;
    const timer = setInterval(() => {
      uebaApi
        .getAnalysis(activeJob.analysis_id)
        .then((job) => {
          if (!active) return;
          consecutiveFailures = 0;
          setActiveJob(job);
          if (job.status === "completed" || job.status === "cancelled") {
            onCompleted();
          }
        })
        .catch((err) => {
          if (!active || isAbortError(err)) return;
          consecutiveFailures += 1;
          if (
            (err instanceof ApiError && (err.isForbidden || err.status === 404)) ||
            consecutiveFailures >= 3
          ) {
            setError(getErrorMessage(err, "Unable to poll analysis job status."));
          }
        });
    }, 1500);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [open, activeJob, onCompleted]);

  const resolvedPreview = useMemo(() => {
    if (useCustomDates && customStartUtc && customEndUtc) {
      return {
        start: `${customStartUtc}:00Z`,
        end: `${customEndUtc}:00Z`,
      };
    }
    const now = new Date();
    const end = new Date(Math.floor(now.getTime() / 60000) * 60000);
    const start = new Date(end.getTime() - Math.max(1, lookbackDays) * 86400 * 1000);
    const baseStart =
      mode === "recent" && baselineDays > 0
        ? new Date(start.getTime() - baselineDays * 86400 * 1000)
        : null;
    return {
      start: formatUtcIso(start),
      end: formatUtcIso(end),
      baselineStart: baseStart ? formatUtcIso(baseStart) : null,
    };
  }, [useCustomDates, customStartUtc, customEndUtc, lookbackDays, baselineDays, mode]);

  const compatibilityDetails = useMemo(() => {
    const compatible: DetectionCheckSpec[] = [];
    const incompatibleWarnings: string[] = [];
    for (const cid of selectedChecks) {
      const spec = checksCatalog.find((c) => c.check_id === cid);
      if (!spec || selectedIds.length === 0) continue;
      const matched = selectedIds.filter((sid) => spec.compatible_sources.includes(sid));
      if (matched.length === 0) {
        incompatibleWarnings.push(
          `"${spec.name}" is unsupported by the currently selected source(s).`
        );
      } else {
        compatible.push(spec);
      }
    }
    return { compatible, incompatibleWarnings };
  }, [selectedChecks, checksCatalog, selectedIds]);

  if (!open) return null;

  function toggleSource(sid: string) {
    setSelectedIds((prev) =>
      prev.includes(sid) ? prev.filter((item) => item !== sid) : [...prev, sid]
    );
  }

  function toggleCheck(cid: string) {
    setSelectedChecks((prev) =>
      prev.includes(cid) ? prev.filter((item) => item !== cid) : [...prev, cid]
    );
  }

  function applyPreset(nextMode: "recent" | "historical_hunt", days: number) {
    setUseCustomDates(false);
    setMode(nextMode);
    setLookbackDays(days);
    if (nextMode === "recent") {
      setBaselineDays(14);
    }
  }

  async function handleRefreshStatus() {
    setRefreshingJob(true);
    setError(null);
    try {
      const runsRes = await uebaApi.listAnalysis();
      setRecentJobs(runsRes.runs);
      if (activeJob) {
        const latest = await uebaApi.getAnalysis(activeJob.analysis_id);
        setActiveJob(latest);
      } else if (runsRes.runs.length > 0) {
        setActiveJob(runsRes.runs[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to refresh job status.");
    } finally {
      setRefreshingJob(false);
    }
  }

  async function handleRun(e: React.FormEvent) {
    e.preventDefault();
    if (submitting) return;
    setError(null);
    setSubmitting(true);
    setConfirmCancel(false);
    try {
      const payload: Parameters<typeof uebaApi.runAnalysis>[0] = {
        source_ids: selectedIds.length > 0 ? selectedIds : undefined,
        mode,
        checks: selectedChecks.length > 0 ? selectedChecks : undefined,
        incremental,
        window_minutes: 15,
        rescore_only: rescoreOnly,
        query_strategy: "auto",
      };
      if (useCustomDates) {
        if (!customStartUtc || !customEndUtc) {
          setError("Please select both a custom UTC start and end timestamp.");
          setSubmitting(false);
          return;
        }
        const startMs = Date.parse(`${customStartUtc}:00Z`);
        const endMs = Date.parse(`${customEndUtc}:00Z`);
        if (Number.isNaN(startMs) || Number.isNaN(endMs) || startMs >= endMs) {
          setError("Custom UTC 'From' time must be earlier than 'To' time.");
          setSubmitting(false);
          return;
        }
        payload.start_time = new Date(startMs).toISOString();
        payload.end_time = new Date(endMs).toISOString();
      } else {
        payload.lookback_days = lookbackDays;
        if (mode === "recent") {
          payload.baseline_days = baselineDays;
        }
      }
      const job = await uebaApi.runAnalysis(payload);
      setActiveJob(job);
      setRecentJobs((prev) => [job, ...prev.filter((j) => j.analysis_id !== job.analysis_id)]);
    } catch (err) {
      setError(getErrorMessage(err, "Failed to start analysis."));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCancel() {
    if (!activeJob) return;
    try {
      const updated = await uebaApi.cancelAnalysis(activeJob.analysis_id);
      setActiveJob(updated);
      setConfirmCancel(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cancel job.");
    }
  }

  const prog = activeJob?.progress;
  const pct =
    prog && prog.total_slices > 0
      ? Math.min(
          100,
          Math.round(((prog.completed_slices + prog.reused_slices) / prog.total_slices) * 100)
        )
      : activeJob?.status === "completed"
      ? 100
      : 0;

  const isRunning = activeJob?.status === "running" || activeJob?.status === "queued";
  const sourceSummaries = Object.values(activeJob?.source_summaries ?? {});

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="analysis-workspace-title"
    >
      <div className="w-full max-w-5xl max-h-[90vh] bg-[#151B23] border border-[#28313D] rounded-md flex flex-col overflow-hidden">
        {/* Workspace Header */}
        <div className="px-5 py-3.5 border-b border-[#28313D] bg-[#10151C] flex items-center justify-between gap-4 shrink-0">
          <div>
            <h2
              id="analysis-workspace-title"
              className="text-sm font-semibold text-[#E2E8F0] tracking-tight"
            >
              UEBA Analysis & Historical Hunt Workspace
            </h2>
            <p className="text-[11px] text-[#929EAD]">
              Half-open intervals <span className="font-mono text-[#E2E8F0]">[start, end)</span>{" "}
              evaluated strictly in <span className="text-[#5B9E9A] font-semibold">UTC</span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              size="xs"
              onClick={handleRefreshStatus}
              disabled={refreshingJob}
            >
              <RefreshCw className={`w-3 h-3 ${refreshingJob ? "animate-spin" : ""}`} />
              Refresh Status
            </Button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close analysis workspace"
              className="p-1.5 rounded text-[#929EAD] hover:text-[#E2E8F0] hover:bg-[#1A222C]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Two-Column Workspace */}
        <form
          id="analysis-run-form"
          onSubmit={handleRun}
          className="flex-1 overflow-y-auto p-5 grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs"
        >
          {/* LEFT COLUMN: Section 1 (Configuration) + Section 2 (Compatibility) */}
          <div className="lg:col-span-6 space-y-4">
            <section className="rounded-md bg-[#10151C] border border-[#28313D] p-4 space-y-3.5">
              <div className="flex items-center justify-between border-b border-[#28313D] pb-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#E2E8F0]">
                  1. Analysis Configuration
                </h3>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => applyPreset("recent", 1)}
                    className="px-2 py-0.5 rounded text-[10px] bg-[#151B23] hover:bg-[#1A222C] text-[#929EAD] hover:text-[#E2E8F0] border border-[#28313D]"
                  >
                    24h
                  </button>
                  <button
                    type="button"
                    onClick={() => applyPreset("recent", 7)}
                    className="px-2 py-0.5 rounded text-[10px] bg-[#151B23] hover:bg-[#1A222C] text-[#929EAD] hover:text-[#E2E8F0] border border-[#28313D]"
                  >
                    7d
                  </button>
                  <button
                    type="button"
                    onClick={() => applyPreset("historical_hunt", 30)}
                    className="px-2 py-0.5 rounded text-[10px] bg-[#151B23] hover:bg-[#1A222C] text-[#929EAD] hover:text-[#E2E8F0] border border-[#28313D]"
                  >
                    30d Hunt
                  </button>
                  <button
                    type="button"
                    onClick={() => applyPreset("historical_hunt", 60)}
                    className="px-2 py-0.5 rounded text-[10px] bg-[#262014] hover:bg-[#312919] text-[#D8B56C] border border-[#574724] font-medium"
                  >
                    60d Hunt
                  </button>
                </div>
              </div>

              {/* Mode Selector */}
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setMode("recent");
                    setLookbackDays(1);
                  }}
                  className={`p-2.5 rounded border text-left transition-colors ${
                    mode === "recent"
                      ? "bg-[#1A222C] border-[#5B9E9A] text-[#E2E8F0]"
                      : "bg-[#0D1117] border-[#28313D] text-[#929EAD] hover:border-[#3A4656]"
                  }`}
                >
                  <div className="font-semibold flex items-center gap-1.5 text-xs">
                    <Clock className="w-3.5 h-3.5 text-[#5B9E9A]" />
                    Recent Analysis
                  </div>
                  <p className="text-[11px] text-[#687586] mt-0.5">
                    Scores recent window against prior baseline.
                  </p>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode("historical_hunt");
                    setLookbackDays(60);
                  }}
                  className={`p-2.5 rounded border text-left transition-colors ${
                    mode === "historical_hunt"
                      ? "bg-[#1A222C] border-[#5B9E9A] text-[#E2E8F0]"
                      : "bg-[#0D1117] border-[#28313D] text-[#929EAD] hover:border-[#3A4656]"
                  }`}
                >
                  <div className="font-semibold flex items-center gap-1.5 text-xs">
                    <Calendar className="w-3.5 h-3.5 text-[#C89A4B]" />
                    Historical Hunt
                  </div>
                  <p className="text-[11px] text-[#687586] mt-0.5">
                    Backfills & scores all windows up to 60–90d.
                  </p>
                </button>
              </div>

              {/* Date / Lookback Inputs */}
              {!useCustomDates ? (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-medium text-[#929EAD] mb-1">
                      {mode === "recent" ? "Scored Recent Days (1–90)" : "Hunt Lookback Days (1–90)"}
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={90}
                      value={lookbackDays}
                      onChange={(e) => setLookbackDays(Number(e.target.value))}
                      className={`w-full ${INPUT_CLS}`}
                    />
                  </div>
                  {mode === "recent" ? (
                    <div>
                      <label className="block text-[11px] font-medium text-[#929EAD] mb-1">
                        Earlier Baseline Days (0–90)
                      </label>
                      <input
                        type="number"
                        min={0}
                        max={90}
                        value={baselineDays}
                        onChange={(e) => setBaselineDays(Number(e.target.value))}
                        className={`w-full ${INPUT_CLS}`}
                      />
                    </div>
                  ) : (
                    <div className="flex items-end pb-1.5">
                      <button
                        type="button"
                        onClick={() => setUseCustomDates(true)}
                        className="text-[11px] text-[#5B9E9A] hover:underline"
                      >
                        Use exact UTC start/end timestamps
                      </button>
                    </div>
                  )}
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] font-medium text-[#929EAD] mb-1">
                        Start (UTC)
                      </label>
                      <input
                        type="datetime-local"
                        value={customStartUtc}
                        onChange={(e) => setCustomStartUtc(e.target.value)}
                        className={`w-full ${INPUT_CLS}`}
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] font-medium text-[#929EAD] mb-1">
                        End Exclusive (UTC)
                      </label>
                      <input
                        type="datetime-local"
                        value={customEndUtc}
                        onChange={(e) => setCustomEndUtc(e.target.value)}
                        className={`w-full ${INPUT_CLS}`}
                      />
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setUseCustomDates(false)}
                    className="text-[11px] text-[#5B9E9A] hover:underline"
                  >
                    Switch back to lookback days
                  </button>
                </div>
              )}

              <div className="px-2.5 py-2 rounded bg-[#0D1117] border border-[#28313D] text-[11px] font-mono text-[#929EAD] space-y-0.5 tabular-nums">
                <div>
                  <span className="text-[#687586]">Scored: </span>
                  <span className="text-[#E2E8F0]">
                    [{resolvedPreview.start}, {resolvedPreview.end})
                  </span>
                </div>
                {resolvedPreview.baselineStart && (
                  <div>
                    <span className="text-[#687586]">Baseline: </span>
                    [{resolvedPreview.baselineStart}, {resolvedPreview.start})
                  </div>
                )}
              </div>

              {/* Log Sources */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium text-[#929EAD]">
                    Log Sources ({selectedIds.length} selected)
                  </label>
                  <div className="flex items-center gap-2 text-[10px]">
                    <button
                      type="button"
                      onClick={() => setSelectedIds(sources.map((s) => s.source_id))}
                      className="text-[#5B9E9A] hover:underline"
                    >
                      Select all
                    </button>
                    <button
                      type="button"
                      onClick={() => setSelectedIds([])}
                      className="text-[#929EAD] hover:text-[#E2E8F0]"
                    >
                      Clear
                    </button>
                  </div>
                </div>
                <div className="grid grid-cols-2 gap-1.5 max-h-36 overflow-y-auto p-2 rounded bg-[#0D1117] border border-[#28313D]">
                  {sources.map((src) => (
                    <label
                      key={src.source_id}
                      className="flex items-center gap-2 px-1.5 py-1 rounded hover:bg-[#151B23] text-[11px] text-[#E2E8F0] cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={selectedIds.includes(src.source_id)}
                        onChange={() => toggleSource(src.source_id)}
                      />
                      <span className="truncate" title={src.name}>
                        {src.name}
                      </span>
                    </label>
                  ))}
                </div>
              </div>

              {/* Detection Checks */}
              <div className="space-y-1.5">
                <label className="block text-[11px] font-medium text-[#929EAD]">
                  Detection Modules ({selectedChecks.length} enabled)
                </label>
                <div className="space-y-1 max-h-40 overflow-y-auto p-2 rounded bg-[#0D1117] border border-[#28313D]">
                  {checksCatalog.map((chk) => (
                    <label
                      key={chk.check_id}
                      className="flex items-start gap-2 p-1.5 rounded hover:bg-[#151B23] cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        checked={selectedChecks.includes(chk.check_id)}
                        onChange={() => toggleCheck(chk.check_id)}
                      />
                      <div className="flex-1 min-w-0">
                        <div className="text-[11px] font-medium text-[#E2E8F0]">{chk.name}</div>
                        <div className="text-[10px] text-[#687586] leading-snug">
                          {chk.description}
                        </div>
                        <div className="text-[10px] text-[#5B9E9A] mt-0.5 truncate">
                          Sources: {chk.compatible_sources.join(", ")}
                        </div>
                      </div>
                    </label>
                  ))}
                </div>
              </div>

              {/* Execution Flags */}
              <div className="pt-1 space-y-2 border-t border-[#28313D]">
                <label className="flex items-center gap-2 text-[11px] text-[#E2E8F0] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={incremental}
                    disabled={rescoreOnly}
                    onChange={(e) => setIncremental(e.target.checked)}
                  />
                  <span>Reuse Covered Intervals &amp; Reprocess Overlap</span>
                </label>
                <label className="flex items-center gap-2 text-[11px] text-[#5B9E9A] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rescoreOnly}
                    onChange={(e) => setRescoreOnly(e.target.checked)}
                  />
                  <span>Rescore Stored History Only (Skip Elasticsearch)</span>
                </label>

                {rescoreOnly && storedRange && (
                  <div className="px-2.5 py-2 rounded bg-[#0D1117] border border-[#28313D] text-[11px]">
                    <span className="text-[#929EAD] block font-medium">
                      Stored SQLite Range Available (UTC)
                    </span>
                    {storedRange.earliest_window_start ? (
                      <span className="font-mono text-[#E2E8F0] text-[10px]">
                        [{storedRange.earliest_window_start}, {storedRange.latest_window_end}) —{" "}
                        {storedRange.window_count} windows
                      </span>
                    ) : (
                      <span className="text-[#C89A4B] text-[10px]">
                        No stored windows available for selected source(s).
                      </span>
                    )}
                  </div>
                )}
              </div>
            </section>

            {/* Section 2 — Compatibility Information */}
            <section className="rounded-md bg-[#10151C] border border-[#28313D] p-3.5 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#E2E8F0]">
                  2. Compatibility Check
                </h3>
                <span className="text-[11px] text-[#687586] tabular-nums">
                  {compatibilityDetails.compatible.length} active check(s)
                </span>
              </div>

              {selectedIds.length === 0 ? (
                <p className="text-[11px] text-[#C89A4B]">
                  Select at least one log source to validate detection module compatibility.
                </p>
              ) : compatibilityDetails.incompatibleWarnings.length === 0 ? (
                <p className="text-[11px] text-[#4EA87E] flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  All selected detection modules are compatible with the chosen source(s).
                </p>
              ) : (
                <div className="space-y-1">
                  {compatibilityDetails.incompatibleWarnings.map((w) => (
                    <p
                      key={w}
                      className="text-[11px] text-[#D8B56C] flex items-start gap-1.5 bg-[#262014]/60 border border-[#574724]/60 px-2.5 py-1.5 rounded"
                    >
                      <AlertTriangle className="w-3.5 h-3.5 text-[#C89A4B] shrink-0 mt-0.5" />
                      <span>{w}</span>
                    </p>
                  ))}
                </div>
              )}
            </section>
          </div>

          {/* RIGHT COLUMN: Section 3 (Job Execution) + Section 4 (Per-Source Details) */}
          <div className="lg:col-span-6 space-y-4">
            {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

            {/* Section 3 — Job Execution */}
            <section className="rounded-md bg-[#10151C] border border-[#28313D] p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#28313D] pb-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#E2E8F0]">
                  3. Job Execution
                </h3>
                {recentJobs.length > 1 && (
                  <select
                    aria-label="Select analysis run"
                    value={activeJob?.analysis_id ?? ""}
                    onChange={(e) => {
                      const found = recentJobs.find((j) => j.analysis_id === e.target.value);
                      if (found) setActiveJob(found);
                    }}
                    className="px-2 py-1 rounded bg-[#0D1117] border border-[#28313D] text-[11px] text-[#E2E8F0]"
                  >
                    {recentJobs.slice(0, 8).map((j) => (
                      <option key={j.analysis_id} value={j.analysis_id}>
                        {j.analysis_id.slice(0, 8)} • {j.status} ({j.mode ?? "recent"})
                      </option>
                    ))}
                  </select>
                )}
              </div>

              {!activeJob ? (
                <p className="text-[11px] text-[#687586] py-6 text-center">
                  No job selected. Configure options on the left and click Run Analysis.
                </p>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs text-[#5B9E9A]" title={activeJob.analysis_id}>
                        {activeJob.analysis_id.slice(0, 12)}
                      </span>
                      <JobStatusBadge status={activeJob.status} />
                      {activeJob.mode && (
                        <span className="px-1.5 py-0.5 rounded bg-[#151B23] border border-[#28313D] text-[10px] text-[#929EAD]">
                          {activeJob.mode}
                        </span>
                      )}
                    </div>
                    <span className="text-[11px] font-mono text-[#687586] tabular-nums">
                      {pct}% complete
                    </span>
                  </div>

                  {/* Progress Bar */}
                  {prog && (
                    <div className="space-y-2">
                      <div className="h-1.5 rounded bg-[#0D1117] border border-[#28313D] overflow-hidden">
                        <div
                          className="h-full bg-[#5B9E9A] transition-all duration-300"
                          style={{ width: `${pct}%` }}
                        />
                      </div>

                      <div className="grid grid-cols-3 gap-2 text-[11px] tabular-nums">
                        <div className="p-2 rounded bg-[#0D1117] border border-[#28313D]">
                          <span className="text-[#687586] block text-[10px]">Slices Done</span>
                          <span className="text-[#E2E8F0] font-semibold">
                            {prog.completed_slices} / {prog.total_slices}
                          </span>
                        </div>
                        <div className="p-2 rounded bg-[#0D1117] border border-[#28313D]">
                          <span className="text-[#687586] block text-[10px]">Reused / Empty</span>
                          <span className="text-[#E2E8F0] font-semibold">
                            {prog.reused_slices} / {prog.empty_verified_slices}
                          </span>
                        </div>
                        <div className="p-2 rounded bg-[#0D1117] border border-[#28313D]">
                          <span className="text-[#687586] block text-[10px]">ES Queries</span>
                          <span className="text-[#E2E8F0] font-semibold">{prog.es_queries}</span>
                        </div>
                      </div>

                      {(prog.partial_slices > 0 || prog.incomplete_slices > 0) && (
                        <div className="flex flex-wrap gap-3 text-[11px] tabular-nums">
                          {prog.partial_slices > 0 && (
                            <span className="text-[#C89A4B]">
                              Partial slices: {prog.partial_slices}
                            </span>
                          )}
                          {prog.incomplete_slices > 0 && (
                            <span className="text-[#C95D5D]">
                              Incomplete slices: {prog.incomplete_slices}
                            </span>
                          )}
                        </div>
                      )}

                      {prog.current_slice && (
                        <div className="text-[10px] font-mono text-[#5B9E9A] truncate">
                          Executing: {prog.current_source} ({prog.current_slice})
                        </div>
                      )}
                    </div>
                  )}

                  {/* Outcome Metrics */}
                  <div className="grid grid-cols-4 gap-2 pt-2 border-t border-[#28313D] text-[11px] tabular-nums">
                    <div>
                      <span className="text-[#687586] block text-[10px]">Events</span>
                      <span className="text-[#E2E8F0] font-semibold">
                        {activeJob.events_processed.toLocaleString()}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#687586] block text-[10px]">Entities</span>
                      <span className="text-[#E2E8F0] font-semibold">
                        {activeJob.entities_processed.toLocaleString()}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#687586] block text-[10px]">Anomalies</span>
                      <span className="text-[#E2E8F0] font-semibold">
                        {activeJob.anomalies_detected.toLocaleString()}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#687586] block text-[10px]">Alerts</span>
                      <span className="text-[#E2E8F0] font-semibold">
                        {activeJob.alerts_created.toLocaleString()}
                      </span>
                    </div>
                  </div>

                  {activeJob.error_summary && (
                    <div className="p-2.5 rounded bg-[#262014] border border-[#574724] text-[11px] text-[#D8B56C] break-words">
                      {activeJob.error_summary}
                    </div>
                  )}

                  {activeJob.status === "completed" && !activeJob.error_summary && (
                    <p className="text-[#4EA87E] text-[11px] flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Analysis completed cleanly.
                    </p>
                  )}
                </div>
              )}
            </section>

            {/* Section 4 — Per-Source Execution Details */}
            {sourceSummaries.length > 0 && (
              <section className="rounded-md bg-[#10151C] border border-[#28313D] p-4 space-y-2.5">
                <div className="flex items-center justify-between border-b border-[#28313D] pb-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-[#E2E8F0]">
                    4. Per-Source Execution Details
                  </h3>
                  <span className="text-[11px] text-[#687586]">
                    {sourceSummaries.length} source(s)
                  </span>
                </div>

                <div className="space-y-1.5 max-h-72 overflow-y-auto pr-0.5">
                  {sourceSummaries.map((ss) => {
                    const isOpen = Boolean(
                      expandedSources[ss.source_id] ??
                        (ss.status === "partial" || ss.unavailable_fields.length > 0)
                    );
                    const checkEntries = Object.entries(ss.check_statuses ?? {});
                    const pendingCount = checkEntries.filter(([, s]) => s === "pending").length;
                    const unsupportedCount = checkEntries.filter(
                      ([, s]) => s === "unsupported_by_source"
                    ).length;

                    return (
                      <div
                        key={ss.source_id}
                        className="rounded border border-[#28313D] bg-[#0D1117] overflow-hidden"
                      >
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedSources((prev) => ({
                              ...prev,
                              [ss.source_id]: !isOpen,
                            }))
                          }
                          className="w-full px-3 py-2 flex items-center justify-between gap-2 hover:bg-[#151B23] text-left transition-colors"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            {isOpen ? (
                              <ChevronDown className="w-3.5 h-3.5 text-[#687586] shrink-0" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5 text-[#687586] shrink-0" />
                            )}
                            <span className="font-medium text-[#E2E8F0] truncate">
                              {ss.source_id}
                            </span>
                            <span className="text-[10px] font-mono text-[#687586]">
                              {ss.mode_used}
                            </span>
                          </div>
                          <div className="flex items-center gap-2 shrink-0 text-[10px]">
                            {pendingCount > 0 && (
                              <span className="text-[#929EAD]">{pendingCount} pending</span>
                            )}
                            {unsupportedCount > 0 && (
                              <span className="text-[#687586]">{unsupportedCount} skipped</span>
                            )}
                            <span
                              className={`px-1.5 py-0.5 rounded border uppercase font-semibold ${
                                ss.status === "completed"
                                  ? "bg-[#14241E] text-[#79C29F] border-[#2A4D3E]"
                                  : ss.status === "partial"
                                  ? "bg-[#262014] text-[#D8B56C] border-[#574724]"
                                  : "bg-[#1A222C] text-[#929EAD] border-[#28313D]"
                              }`}
                            >
                              {ss.status}
                            </span>
                          </div>
                        </button>

                        {isOpen && (
                          <div className="px-3 py-2.5 border-t border-[#28313D] bg-[#151B23]/60 space-y-2 text-[11px]">
                            <div className="flex flex-wrap gap-3 text-[#929EAD] tabular-nums">
                              <span>Completed: {ss.completed_slices}</span>
                              <span>Reused: {ss.reused_intervals.length}</span>
                              <span>Empty verified: {ss.empty_verified_slices}</span>
                              {ss.partial_slices > 0 && (
                                <span className="text-[#C89A4B]">Partial: {ss.partial_slices}</span>
                              )}
                              {ss.incomplete_slices > 0 && (
                                <span className="text-[#C95D5D]">
                                  Incomplete: {ss.incomplete_slices}
                                </span>
                              )}
                            </div>

                            {ss.unavailable_fields.length > 0 && (
                              <p className="text-[#D8B56C] text-[10px]">
                                Unavailable fields: {ss.unavailable_fields.join(", ")}
                              </p>
                            )}

                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1">
                              {checkEntries.map(([ck, st]) => (
                                <div
                                  key={ck}
                                  className="flex items-center justify-between px-2 py-1 rounded bg-[#0D1117] border border-[#28313D] text-[10px]"
                                >
                                  <span className="font-mono text-[#929EAD] truncate">{ck}</span>
                                  <span
                                    className={
                                      st === "evaluated"
                                        ? "text-[#4EA87E] font-medium"
                                        : st === "insufficient_history"
                                        ? "text-[#C89A4B]"
                                        : st === "unsupported_by_source"
                                        ? "text-[#687586]"
                                        : "text-[#929EAD]"
                                    }
                                  >
                                    {st.replace(/_/g, " ")}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </div>
        </form>

        {/* Section 5 — Job Controls Footer */}
        <div className="px-5 py-3 border-t border-[#28313D] bg-[#10151C] flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2">
            {isRunning && !confirmCancel && (
              <Button
                type="button"
                variant="danger"
                size="sm"
                onClick={() => setConfirmCancel(true)}
              >
                <Square className="w-3 h-3" />
                Cancel Job
              </Button>
            )}
            {isRunning && confirmCancel && (
              <div className="flex items-center gap-2">
                <span className="text-[11px] text-[#E59898]">Stop running job?</span>
                <Button type="button" variant="danger" size="xs" onClick={handleCancel}>
                  Confirm Cancel
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="xs"
                  onClick={() => setConfirmCancel(false)}
                >
                  Keep Running
                </Button>
              </div>
            )}
          </div>

          <div className="flex items-center gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={onClose}>
              Close
            </Button>
            <Button
              type="submit"
              form="analysis-run-form"
              variant="primary"
              size="sm"
              disabled={submitting || selectedIds.length === 0}
            >
              <Play className="w-3.5 h-3.5" />
              {submitting ? "Starting..." : "Run Analysis"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
