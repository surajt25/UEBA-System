import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Clock,
  ExternalLink,
  Eye,
  Pause,
  Play,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { getErrorMessage, isAbortError, uebaApi } from "../api/client";
import type {
  BehavioralActivityCategory,
  BehavioralActivityDetail,
  BehavioralActivityItem,
  BehavioralActivityListResponse,
  BehavioralDataQualityStatus,
  Severity,
} from "../types/ueba";
import {
  DataQualityBadge,
  entityDisplay,
  formatUtcTimestamp,
  SeverityBadge,
  shortHash,
  StatusBadge,
} from "./Badges";
import {
  defaultTimeRange,
  formatResolutionLabel,
  TimeRangeSelector,
  type TimeRangeState,
} from "./TimeRangeSelector";
import {
  buildQualityDistributionItems,
  CANONICAL_QUALITY_STATUSES,
  clampPageForTotal,
  createBehavioralPoller,
  resolveCoverageReasonPresentation,
  resolveDataQualityPresentation,
  resolveDynamicTimeRange,
  resolveQualityStatusPresentation,
  resolveRemediationPresentation,
} from "./behavioralActivityState";
import {
  Button,
  Card,
  CardHeader,
  CHART_BAR_CURSOR,
  CHART_COLORS,
  CHART_TOOLTIP_STYLE,
  EmptyState,
  ErrorBanner,
  INPUT_CLS,
  LoadingBlock,
  PaginationBar,
  SELECT_CLS,
} from "./ui/Primitives";

interface BehavioralActivityPanelProps {
  onSelectEntity: (hash: string) => void;
  onSelectIp: (hash: string) => void;
}

const PAGE_SIZE = 25;

type AutoRefreshInterval = "off" | "15" | "30";

const CATEGORY_CARDS: Array<{
  id: BehavioralActivityCategory;
  label: string;
  description: string;
  icon: typeof Terminal;
}> = [
  {
    id: "new_process_execution",
    label: "New Process Execution",
    description: "First-seen and suspicious process executions",
    icon: Terminal,
  },
  {
    id: "new_host_access",
    label: "New Host Access",
    description: "First-time host access, RDP, and host fan-out",
    icon: Server,
  },
  {
    id: "off_shift_activity",
    label: "Off-Shift Activity",
    description: "Activity outside working schedules or habits",
    icon: Clock,
  },
  {
    id: "failed_authentication",
    label: "Failed Authentication",
    description: "Brute force, spraying, and fail-to-success auth",
    icon: ShieldAlert,
  },
  {
    id: "reconnaissance_discovery",
    label: "Reconnaissance / Discovery",
    description: "Discovery commands, port scans, destination fan-out",
    icon: Radar,
  },
];

const SEVERITY_ITEMS: Array<{
  id: Exclude<Severity, "informational">;
  label: string;
  barClass: string;
  textClass: string;
}> = [
  { id: "critical", label: "Critical", barClass: "bg-[#C95D5D]", textClass: "text-[#E59898]" },
  { id: "high", label: "High", barClass: "bg-[#DFAA7B]", textClass: "text-[#DFAA7B]" },
  { id: "medium", label: "Medium", barClass: "bg-[#C89A4B]", textClass: "text-[#D8B56C]" },
  { id: "low", label: "Low", barClass: "bg-[#6D8FA8]", textClass: "text-[#8BB4CE]" },
];

const NETWORK_ENTITY_TYPES = new Set(["network", "network_endpoint"]);
const HOST_ENTITY_TYPES = new Set(["host", "workstation", "server"]);

function formatScorePercent(val: number): string {
  return `${Math.round(Math.max(0, Math.min(1, val)) * 100)}%`;
}

function formatBucketAxisLabel(iso: string, bucketMinutes: number): string {
  if (!iso) return "";
  if (bucketMinutes >= 1440) {
    return iso.slice(5, 10); // MM-DD
  }
  return `${iso.slice(5, 10)} ${iso.slice(11, 16)}`; // MM-DD HH:mm
}

function formatWindowSpan(startIso: string, endIso: string): string {
  if (!startIso || !endIso) return "—";
  return `${startIso.slice(5, 10)} ${startIso.slice(11, 16)}–${endIso.slice(11, 16)}`;
}

function renderStructuredValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

export function BehavioralActivityPanel({
  onSelectEntity,
  onSelectIp,
}: BehavioralActivityPanelProps) {
  const [timeRange, setTimeRange] = useState<TimeRangeState>(() => defaultTimeRange("24h"));
  const [sources, setSources] = useState<string[]>([]);
  const [selectedSource, setSelectedSource] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<BehavioralActivityCategory | "">("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [qualityStatus, setQualityStatus] = useState<BehavioralDataQualityStatus | "">("");
  const [entityType, setEntityType] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [page, setPage] = useState(1);

  const [autoRefresh, setAutoRefresh] = useState<AutoRefreshInterval>("off");
  const [refreshPaused, setRefreshPaused] = useState(false);

  const [data, setData] = useState<BehavioralActivityListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshWarning, setRefreshWarning] = useState<string | null>(null);

  const [selectedActivityId, setSelectedActivityId] = useState<string | null>(null);
  const [detail, setDetail] = useState<BehavioralActivityDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const pollerRef = useRef<ReturnType<typeof createBehavioralPoller<BehavioralActivityListResponse>> | null>(null);

  // Load telemetry sources once for filter selector
  useEffect(() => {
    let active = true;
    uebaApi
      .sources()
      .then((res) => {
        if (active) {
          setSources(res.sources.map((s) => s.source_id));
        }
      })
      .catch(() => {
        // Source selector falls back to hidden if unavailable.
      });
    return () => {
      active = false;
    };
  }, []);

  // Debounce search input to avoid redundant queries while typing
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  // Compute UTC range bounds and validate custom ranges before querying
  const resolvedRange = useMemo(() => resolveDynamicTimeRange(timeRange), [timeRange]);

  const fetchActivity = useCallback(
    async ({ background = false }: { background?: boolean } = {}) => {
      // Recompute rolling preset bounds on each refresh/poll so new findings are included
      const freshRange = resolveDynamicTimeRange(timeRange);
      if (!freshRange.valid) {
        if (!background) {
          setLoading(false);
          setError(freshRange.error);
        }
        return;
      }

      if (background && pollerRef.current?.isInFlight()) {
        return;
      }

      if (!background) {
        pollerRef.current?.abort();
      }

      const poller = createBehavioralPoller<BehavioralActivityListResponse>(({ signal }) =>
        uebaApi.behavioralActivity(
          {
            category: selectedCategory || undefined,
            severity: severity || undefined,
            quality_status: qualityStatus || undefined,
            source_id: selectedSource || undefined,
            entity_type: entityType || undefined,
            search: debouncedSearch || undefined,
            start_time: freshRange.start_time,
            end_time: freshRange.end_time,
            limit: PAGE_SIZE,
            offset: (page - 1) * PAGE_SIZE,
          },
          { signal }
        )
      );
      pollerRef.current = poller;

      if (!background) {
        setLoading(true);
        setError(null);
      }

      const result = await poller.run({ background });
      if (result.status === "success") {
        setData(result.data);
        setRefreshWarning(null);
        setError(null);
        const nextPage = clampPageForTotal(page, result.data.total, PAGE_SIZE);
        if (nextPage !== page) {
          setPage(nextPage);
        }
      } else if (result.status === "error") {
        if (result.background) {
          setRefreshWarning(`Auto-refresh failed: ${result.message}`);
        } else {
          setError(result.message);
        }
      }
      if (!background && result.status !== "aborted") {
        setLoading(false);
      }
    },
    [
      timeRange,
      selectedCategory,
      severity,
      qualityStatus,
      selectedSource,
      entityType,
      debouncedSearch,
      page,
    ]
  );

  // Initial and filter-driven fetch
  useEffect(() => {
    fetchActivity({ background: false });
    return () => {
      pollerRef.current?.abort();
    };
  }, [fetchActivity]);

  // Optional automatic refresh polling (disabled by default)
  useEffect(() => {
    if (autoRefresh === "off" || refreshPaused || !resolvedRange.valid) {
      return;
    }
    const intervalMs = Number(autoRefresh) * 1000;
    const timer = window.setInterval(() => {
      fetchActivity({ background: true });
    }, intervalMs);
    return () => {
      window.clearInterval(timer);
    };
  }, [autoRefresh, refreshPaused, resolvedRange.valid, fetchActivity]);

  // Fetch activity investigation detail on selection
  useEffect(() => {
    if (!selectedActivityId) {
      setDetail(null);
      setDetailError(null);
      return;
    }

    const controller = new AbortController();
    setDetailLoading(true);
    setDetailError(null);

    uebaApi
      .behavioralActivityDetail(selectedActivityId, { signal: controller.signal })
      .then((res) => {
        if (!controller.signal.aborted) {
          setDetail(res);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setDetailError(getErrorMessage(err, "Failed to load behavioral activity detail."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setDetailLoading(false);
      });

    return () => controller.abort();
  }, [selectedActivityId]);

  // Close detail drawer on Escape key
  useEffect(() => {
    if (!selectedActivityId) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setSelectedActivityId(null);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedActivityId]);

  function handleCategoryToggle(catId: BehavioralActivityCategory) {
    setSelectedCategory((prev) => (prev === catId ? "" : catId));
    setPage(1);
  }

  function handleSeverityToggle(sevId: Severity) {
    setSeverity((prev) => (prev === sevId ? "" : sevId));
    setPage(1);
  }

  function handleQualityToggle(status: BehavioralDataQualityStatus) {
    setQualityStatus((prev) => (prev === status ? "" : status));
    setPage(1);
  }

  function handleTimeRangeChange(next: TimeRangeState) {
    setTimeRange(next);
    setPage(1);
  }

  function handleClearFilters() {
    setSelectedCategory("");
    setSeverity("");
    setQualityStatus("");
    setSelectedSource("");
    setEntityType("");
    setSearchInput("");
    setDebouncedSearch("");
    setPage(1);
  }

  const hasActiveFilters = Boolean(
    selectedCategory || severity || qualityStatus || selectedSource || entityType || debouncedSearch
  );
  const activities = data?.activities ?? [];
  const total = data?.total ?? 0;
  const byCategory = data?.summaries?.by_category;
  const bySeverity = data?.summaries?.by_severity;
  const qualityItems = useMemo(
    () => buildQualityDistributionItems(data?.summaries?.by_quality),
    [data?.summaries?.by_quality]
  );
  const bucketMinutes = data?.timeline_bucket_minutes ?? 60;

  const chartData = useMemo(() => {
    return (data?.timeline ?? []).map((pt) => ({
      ...pt,
      label: formatBucketAxisLabel(pt.bucket_start, bucketMinutes),
    }));
  }, [data?.timeline, bucketMinutes]);

  return (
    <div className="space-y-4">
      {/* Time-Range & Auto-Refresh Controls */}
      <div className="space-y-2">
        <TimeRangeSelector
          value={timeRange}
          onChange={handleTimeRangeChange}
          sources={sources}
          selectedSource={selectedSource}
          onSourceChange={(src) => {
            setSelectedSource(src);
            setPage(1);
          }}
          summaryText={
            resolvedRange.valid
              ? `Window: ${resolvedRange.label} • Matching findings: ${total.toLocaleString()}`
              : undefined
          }
        />

        <div className="px-3.5 py-2 rounded-md bg-[#151B23] border border-[#28313D] flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex items-center gap-2 text-[#929EAD]">
            <RefreshCw
              className={`w-3.5 h-3.5 ${
                autoRefresh !== "off" && !refreshPaused ? "text-[#5B9E9A]" : "text-[#687586]"
              }`}
            />
            <span>Auto-Refresh</span>
            <select
              aria-label="Auto-refresh interval"
              value={autoRefresh}
              onChange={(e) => {
                setAutoRefresh(e.target.value as AutoRefreshInterval);
                setRefreshPaused(false);
              }}
              className={SELECT_CLS}
            >
              <option value="off">Off (Manual)</option>
              <option value="15">Every 15s</option>
              <option value="30">Every 30s</option>
            </select>
            {autoRefresh !== "off" && (
              <Button
                type="button"
                variant="secondary"
                size="xs"
                onClick={() => setRefreshPaused((p) => !p)}
              >
                {refreshPaused ? (
                  <>
                    <Play className="w-3 h-3" />
                    <span>Resume</span>
                  </>
                ) : (
                  <>
                    <Pause className="w-3 h-3" />
                    <span>Pause</span>
                  </>
                )}
              </Button>
            )}
          </div>

          <div className="flex items-center gap-2">
            {autoRefresh !== "off" && (
              <span className="text-[10px] font-mono text-[#687586]">
                {refreshPaused ? "PAUSED" : `POLLING ${autoRefresh}S`}
              </span>
            )}
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => fetchActivity({ background: false })}
              disabled={loading}
            >
              <RefreshCw className={`w-3 h-3 ${loading ? "animate-spin" : ""}`} />
              <span>Refresh Now</span>
            </Button>
          </div>
        </div>
      </div>

      {refreshWarning && (
        <ErrorBanner message={refreshWarning} onDismiss={() => setRefreshWarning(null)} />
      )}

      {/* Five Behavioral Activity Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {CATEGORY_CARDS.map((card) => {
          const Icon = card.icon;
          const count = byCategory?.[card.id]?.count ?? 0;
          const isSelected = selectedCategory === card.id;
          return (
            <button
              key={card.id}
              type="button"
              onClick={() => handleCategoryToggle(card.id)}
              aria-pressed={isSelected}
              className={`text-left px-3.5 py-3 rounded-md border transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-[#5B9E9A] ${
                isSelected
                  ? "bg-[#1A252C] border-[#5B9E9A]"
                  : "bg-[#151B23] border-[#28313D] hover:border-[#3A4656]"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <span className="text-[11px] font-medium text-[#E2E8F0] leading-snug">
                  {card.label}
                </span>
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    isSelected ? "text-[#5B9E9A]" : count > 0 ? "text-[#DFAA7B]" : "text-[#687586]"
                  }`}
                />
              </div>
              <div className="mt-2 flex items-baseline justify-between gap-2">
                <span
                  className={`text-xl font-semibold tabular-nums ${
                    count > 0 ? "text-[#E2E8F0]" : "text-[#687586]"
                  }`}
                >
                  {count.toLocaleString()}
                </span>
                <span className="text-[10px] text-[#687586]">
                  {isSelected ? "Filtered" : "Click to filter"}
                </span>
              </div>
              <p className="mt-1 text-[10px] text-[#687586] line-clamp-1">{card.description}</p>
            </button>
          );
        })}
      </div>

      {/* Data Quality Summary Strip */}
      <section aria-label="Data Quality Summary" className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Data Quality Summary
          </h3>
          {!data?.summaries?.by_quality && (
            <span className="text-[11px] text-slate-500">
              Quality distribution unavailable
            </span>
          )}
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2">
          {qualityItems.map((item) => {
            const active = qualityStatus === item.status;
            return (
              <button
                key={item.status}
                type="button"
                onClick={() => handleQualityToggle(item.status as BehavioralDataQualityStatus)}
                aria-pressed={active}
                aria-label={`${item.label}: ${item.count} (${item.percentage}%)`}
                title={item.description}
                className={`text-left rounded-lg border px-2.5 py-2 transition-colors focus:outline-none focus:ring-2 focus:ring-indigo-500 ${
                  active
                    ? "bg-indigo-500/10 border-indigo-500/60 ring-1 ring-indigo-500/40"
                    : "bg-slate-900/60 border-slate-800 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-1.5">
                  <span
                    className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium border truncate ${item.badgeClass}`}
                  >
                    {item.label}
                  </span>
                </div>
                <div className="mt-1.5 flex items-baseline justify-between gap-1">
                  <span className="text-base font-semibold text-slate-100 tabular-nums">
                    {item.count}
                  </span>
                  <span className="text-[11px] text-slate-400 tabular-nums">
                    {item.percentage}%
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Visualizations: Activity Trend + Category & Severity Distributions */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <Card className="lg:col-span-6">
          <CardHeader
            title="Behavioral Activity Trend (UTC)"
            subtitle={`Observation window volume • ${formatResolutionLabel(bucketMinutes)} buckets`}
          />
          <div className="p-4">
            {chartData.length === 0 || chartData.every((d) => d.total === 0) ? (
              <EmptyState
                title="No activity trend in this period"
                description="Behavioral findings matching your current filters will appear here."
              />
            ) : (
              <div
                className="h-48"
                role="img"
                aria-label={`Behavioral activity trend chart showing ${total.toLocaleString()} findings across ${chartData.length} UTC intervals`}
              >
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                    <XAxis
                      dataKey="label"
                      stroke={CHART_COLORS.axis}
                      fontSize={10}
                      minTickGap={18}
                    />
                    <YAxis stroke={CHART_COLORS.axis} fontSize={10} allowDecimals={false} />
                    <Tooltip cursor={CHART_BAR_CURSOR} contentStyle={CHART_TOOLTIP_STYLE} />
                    <Bar dataKey="critical" stackId="sev" fill={CHART_COLORS.critical} name="Critical" />
                    <Bar dataKey="high" stackId="sev" fill="#DFAA7B" name="High" />
                    <Bar dataKey="medium" stackId="sev" fill={CHART_COLORS.warning} name="Medium" />
                    <Bar dataKey="low" stackId="sev" fill={CHART_COLORS.info} name="Low" />
                    <Bar
                      dataKey="informational"
                      stackId="sev"
                      fill={CHART_COLORS.muted}
                      name="Info"
                      radius={[2, 2, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader
            title="Category Distribution"
            subtitle="Click a category to filter"
          />
          <div className="p-4 space-y-2.5">
            {CATEGORY_CARDS.map((card) => {
              const count = byCategory?.[card.id]?.count ?? 0;
              const pct = total > 0 ? Math.round((count / total) * 100) : 0;
              const isSelected = selectedCategory === card.id;
              return (
                <button
                  key={card.id}
                  type="button"
                  onClick={() => handleCategoryToggle(card.id)}
                  aria-pressed={isSelected}
                  className={`w-full text-left rounded p-1.5 transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-[#5B9E9A] ${
                    isSelected ? "bg-[#1A252C]" : "hover:bg-[#192029]"
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px] mb-1">
                    <span className="text-[#E2E8F0] truncate pr-2">{card.label}</span>
                    <span className="font-mono text-[#929EAD] tabular-nums shrink-0">
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded bg-[#0D1117] overflow-hidden">
                    <div
                      className={`h-full rounded ${isSelected ? "bg-[#5B9E9A]" : "bg-[#475569]"}`}
                      style={{ width: `${total > 0 ? Math.max(count > 0 ? 4 : 0, pct) : 0}%` }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader
            title="Severity Distribution"
            subtitle="Click a severity to filter"
          />
          <div className="p-4 space-y-2.5">
            {SEVERITY_ITEMS.map((sevItem) => {
              const count = bySeverity?.[sevItem.id] ?? 0;
              const pct = total > 0 ? Math.round((count / total) * 100) : 0;
              const isSelected = severity === sevItem.id;
              return (
                <button
                  key={sevItem.id}
                  type="button"
                  onClick={() => handleSeverityToggle(sevItem.id)}
                  aria-pressed={isSelected}
                  className={`w-full text-left rounded p-1.5 transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-[#5B9E9A] ${
                    isSelected ? "bg-[#1A252C]" : "hover:bg-[#192029]"
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px] mb-1">
                    <span className={`font-medium ${sevItem.textClass}`}>{sevItem.label}</span>
                    <span className="font-mono text-[#929EAD] tabular-nums">
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded bg-[#0D1117] overflow-hidden">
                    <div
                      className={`h-full rounded ${sevItem.barClass}`}
                      style={{ width: `${total > 0 ? Math.max(count > 0 ? 4 : 0, pct) : 0}%` }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </Card>
      </div>

      {/* Filter & Search Controls */}
      <Card>
        <div className="p-3.5 flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-[#687586] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search user, IP, host, hash, or activity type..."
              aria-label="Search behavioral activity"
              className={`${INPUT_CLS} w-full pl-8`}
            />
          </div>

          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value as Severity | "");
              setPage(1);
            }}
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
            aria-label="Filter by entity type"
            value={entityType}
            onChange={(e) => {
              setEntityType(e.target.value);
              setPage(1);
            }}
            className={SELECT_CLS}
          >
            <option value="">All Entity Types</option>
            <option value="user">User</option>
            <option value="host">Host</option>
            <option value="network">Network / IP</option>
            <option value="process">Process</option>
            <option value="file">File</option>
            <option value="application">Application</option>
          </select>

          <select
            aria-label="Filter by data quality"
            value={qualityStatus}
            onChange={(e) => {
              setQualityStatus(e.target.value as BehavioralDataQualityStatus | "");
              setPage(1);
            }}
            className="px-3 py-2 text-sm bg-slate-900 border border-slate-700 rounded-lg text-slate-200 focus:outline-none focus:ring-2 focus:ring-indigo-500"
          >
            <option value="">All quality statuses</option>
            {CANONICAL_QUALITY_STATUSES.map((status) => {
              const pres = resolveQualityStatusPresentation(status);
              return (
                <option key={status} value={status}>
                  {pres.label}
                </option>
              );
            })}
          </select>

          {hasActiveFilters && (
            <Button type="button" variant="ghost" size="xs" onClick={handleClearFilters}>
              <X className="w-3 h-3" />
              Clear Filters
            </Button>
          )}
        </div>
      </Card>

      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {/* Responsive Behavioral Activity Table */}
      <Card>
        <CardHeader
          title="Behavioral Activity Feed"
          subtitle={
            selectedCategory
              ? `Category: ${CATEGORY_CARDS.find((c) => c.id === selectedCategory)?.label ?? selectedCategory}`
              : "All five behavioral detection categories"
          }
          action={
            <span className="text-[11px] text-[#687586] tabular-nums">
              {total.toLocaleString()} matching
            </span>
          }
        />

        {loading ? (
          <LoadingBlock label="Loading behavioral activity..." />
        ) : activities.length === 0 ? (
          <EmptyState
            title="No behavioral activity found"
            description={
              hasActiveFilters
                ? "Try widening the time window or clearing active filters."
                : "No behavioral detections were recorded in the selected time period."
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#28313D] bg-[#10151C] text-[10px] font-semibold text-[#687586] uppercase tracking-wider">
                  <th className="py-2.5 px-2.5">Detection / Window (UTC)</th>
                  <th className="py-2.5 px-2.5">Category / Type</th>
                  <th className="py-2.5 px-2.5">User / Entity</th>
                  <th className="py-2.5 px-2.5 hidden lg:table-cell">IP / Host</th>
                  <th className="py-2.5 px-2.5">Severity / Quality</th>
                  <th className="py-2.5 px-2.5 hidden md:table-cell">Source</th>
                  <th className="py-2.5 px-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#28313D]/60 text-xs">
                {activities.map((item: BehavioralActivityItem) => {
                  const entLabel = entityDisplay(item.entity_key_hash, item.display_label);
                  const isNetwork = NETWORK_ENTITY_TYPES.has(item.entity_type);
                  const isHost = HOST_ENTITY_TYPES.has(item.entity_type);
                  const isRowSelected = selectedActivityId === item.anomaly_id;

                  return (
                    <tr
                      key={item.anomaly_id}
                      className={`transition-colors ${
                        isRowSelected ? "bg-[#1A252C]" : "hover:bg-[#192029]"
                      }`}
                    >
                      <td className="py-2 px-2.5 font-mono text-[11px] whitespace-nowrap">
                        <div className="text-[#E2E8F0]">
                          <span className="text-[10px] text-[#687586] mr-1">Det:</span>
                          {formatUtcTimestamp(item.detected_at)}
                        </div>
                        <div className="text-[10px] text-[#929EAD]">
                          <span className="text-[#687586] mr-1">Win:</span>
                          {formatWindowSpan(item.window_start, item.window_end)}
                        </div>
                      </td>
                      <td className="py-2 px-2.5">
                        <div className="text-[#E2E8F0] font-medium whitespace-nowrap">
                          {item.category_label}
                        </div>
                        <div className="font-mono text-[10px] text-[#929EAD] truncate max-w-[200px]" title={item.anomaly_type}>
                          {item.anomaly_type}
                        </div>
                      </td>
                      <td className="py-2 px-2.5">
                        <div className="font-medium text-[#E2E8F0] truncate max-w-[150px]" title={entLabel}>
                          {entLabel}
                        </div>
                        <div className="text-[10px] text-[#687586]">{item.entity_type}</div>
                      </td>
                      <td className="py-2 px-2.5 font-mono text-[11px] text-[#929EAD] hidden lg:table-cell whitespace-nowrap">
                        {isNetwork ? `IP: ${entLabel}` : isHost ? `Host: ${entLabel}` : "—"}
                      </td>
                      <td className="py-2 px-2.5 whitespace-nowrap">
                        <div className="flex flex-col items-start gap-1">
                          <SeverityBadge severity={item.severity} />
                          <DataQualityBadge dataQuality={item.data_quality} compact />
                        </div>
                      </td>
                      <td className="py-2 px-2.5 font-mono text-[11px] text-[#929EAD] hidden md:table-cell whitespace-nowrap">
                        {item.source_id}
                      </td>
                      <td className="py-2 px-2.5 text-right whitespace-nowrap">
                        <Button
                          type="button"
                          variant="secondary"
                          size="xs"
                          onClick={() => setSelectedActivityId(item.anomaly_id)}
                          aria-label={`Investigate ${item.anomaly_type}`}
                        >
                          <Eye className="w-3 h-3" />
                          <span>Investigate</span>
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <PaginationBar
          page={page}
          totalItems={total}
          pageSize={PAGE_SIZE}
          onPageChange={setPage}
        />
      </Card>

      {/* Activity Investigation Detail Drawer */}
      {selectedActivityId && (
        <div
          className="fixed inset-0 z-50 bg-black/60 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label="Behavioral Activity Investigation"
          onClick={(e) => {
            if (e.target === e.currentTarget) setSelectedActivityId(null);
          }}
        >
          <div className="w-full max-w-2xl bg-[#10151C] border-l border-[#28313D] h-full flex flex-col overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#28313D] flex items-center justify-between gap-3 bg-[#151B23]">
              <div className="min-w-0">
                <p className="text-[10px] font-semibold uppercase tracking-wider text-[#5B9E9A]">
                  Behavioral Activity Investigation
                </p>
                <h3 className="text-sm font-semibold text-[#E2E8F0] truncate">
                  {detail?.category_label ?? "Loading activity..."}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedActivityId(null)}
                className="p-1.5 rounded text-[#929EAD] hover:text-[#E2E8F0] hover:bg-[#1A222C]"
                aria-label="Close investigation panel"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5 space-y-4">
              {detailLoading ? (
                <LoadingBlock label="Loading activity details..." />
              ) : detailError ? (
                <ErrorBanner message={detailError} />
              ) : detail ? (
                <>
                  {/* Header Summary */}
                  <Card className="p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={detail.severity} />
                        <span className="font-mono text-xs text-[#E2E8F0]">
                          {detail.anomaly_type}
                        </span>
                      </div>
                      <span className="text-[11px] font-mono text-[#687586]">
                        {detail.source_id}
                      </span>
                    </div>

                    <p className="text-xs text-[#E2E8F0] leading-relaxed">{detail.reason}</p>

                    <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 pt-2 border-t border-[#28313D] text-[11px]">
                      <div>
                        <span className="text-[#687586] block">Score</span>
                        <span className="font-semibold text-[#E2E8F0] tabular-nums">
                          {formatScorePercent(detail.score)}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#687586] block">Confidence</span>
                        <span className="font-semibold text-[#E2E8F0] tabular-nums">
                          {formatScorePercent(detail.confidence)}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#687586] block">Detected At (UTC)</span>
                        <span className="font-mono text-[#E2E8F0]">
                          {formatUtcTimestamp(detail.detected_at)}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#687586] block">Window Start (UTC)</span>
                        <span className="font-mono text-[#929EAD]">
                          {formatUtcTimestamp(detail.window_start)}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#687586] block">Window End (UTC)</span>
                        <span className="font-mono text-[#929EAD]">
                          {formatUtcTimestamp(detail.window_end)}
                        </span>
                      </div>
                    </div>
                  </Card>

                  {/* Data Quality & Provenance */}
                  <Card className="p-4 space-y-2.5" aria-label="Data Quality and Provenance">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-xs font-semibold text-[#E2E8F0]">
                        Data Quality & Provenance
                      </h4>
                      <DataQualityBadge dataQuality={detail.data_quality} />
                    </div>
                    {!detail.data_quality ? (
                      <p className="text-[11px] text-[#687586]">
                        Provenance metadata was not supplied by this API response.
                      </p>
                    ) : (
                      <>
                        <p className="text-[11px] text-[#929EAD]">
                          {resolveDataQualityPresentation(detail.data_quality).description}
                        </p>
                        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-[11px]">
                          <div>
                            <span className="text-[#687586] block">Overall Status</span>
                            <span className="font-mono text-[#E2E8F0]">
                              {detail.data_quality.status}
                            </span>
                          </div>
                          <div>
                            <span className="text-[#687586] block">Aggregation Origin</span>
                            <span className="font-mono text-[#E2E8F0]">
                              {detail.data_quality.origin ?? "—"}
                            </span>
                          </div>
                          <div>
                            <span className="text-[#687586] block">Verified</span>
                            <span className="text-[#E2E8F0]">
                              {detail.data_quality.verified === true
                                ? "Yes"
                                : detail.data_quality.verified === false
                                ? "No"
                                : "—"}
                            </span>
                          </div>
                          <div>
                            <span className="text-[#687586] block">Legacy Unverified</span>
                            <span className="text-[#E2E8F0]">
                              {detail.data_quality.legacy_unverified === true
                                ? "Yes"
                                : detail.data_quality.legacy_unverified === false
                                ? "No"
                                : "—"}
                            </span>
                          </div>
                          <div>
                            <span className="text-[#687586] block">Coverage Status</span>
                            <span className="font-mono text-[#E2E8F0]">
                              {detail.data_quality.coverage_status ?? "—"}
                            </span>
                          </div>
                          <div>
                            <span className="text-[#687586] block">Metadata / Window Valid</span>
                            <span className="text-[#E2E8F0]">
                              {detail.data_quality.metadata_valid === true
                                ? "Valid"
                                : detail.data_quality.metadata_valid === false
                                ? "Invalid"
                                : "—"}{" "}
                              /{" "}
                              {detail.data_quality.window_valid === true
                                ? "Valid"
                                : detail.data_quality.window_valid === false
                                ? "Invalid"
                                : "—"}
                            </span>
                          </div>
                        </div>
                        <div className="pt-2 border-t border-[#28313D] text-[11px]">
                          <span className="text-[#687586] block mb-1">Sanitized Issues</span>
                          {!detail.data_quality.issues || detail.data_quality.issues.length === 0 ? (
                            <span className="text-[#929EAD]">None</span>
                          ) : (
                            <div className="flex flex-wrap gap-1.5">
                              {detail.data_quality.issues.map((issue) => (
                                <span
                                  key={issue}
                                  className="px-1.5 py-0.5 rounded bg-[#0D1117] border border-[#28313D] font-mono text-[10px] text-[#E2E8F0]"
                                >
                                  {issue}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>

                        {/* Coverage Diagnostics */}
                        <div className="pt-2 border-t border-slate-800/80 space-y-2">
                          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                            Coverage Diagnostics
                          </div>
                          {detail.data_quality.coverage_diagnostics ? (() => {
                            const diag = detail.data_quality.coverage_diagnostics;
                            const missingDims = diag.missing_dimensions ?? [];
                            const reasonCodes = diag.reason_codes ?? [];
                            return (
                              <div className="space-y-2">
                                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
                                  <div>
                                    <div className="text-[11px] text-slate-500">Coverage Status</div>
                                    <div className="text-slate-200 font-mono text-[11px]">
                                      {diag.coverage_status ?? "—"}
                                    </div>
                                  </div>
                                  <div>
                                    <div className="text-[11px] text-slate-500">Events Matched</div>
                                    <div className="text-slate-200 tabular-nums">
                                      {diag.events_matched ?? "—"}
                                    </div>
                                  </div>
                                  <div>
                                    <div className="text-[11px] text-slate-500">Buckets Written</div>
                                    <div className="text-slate-200 tabular-nums">
                                      {diag.buckets_written ?? "—"}
                                    </div>
                                  </div>
                                </div>
                                <div>
                                  <div className="text-[11px] text-slate-500 mb-1">Missing Dimensions</div>
                                  {missingDims.length > 0 ? (
                                    <div className="flex flex-wrap gap-1.5">
                                      {missingDims.map((dim) => (
                                        <span
                                          key={dim}
                                          className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-[#0D1117] text-[#E2E8F0] border border-[#28313D]"
                                        >
                                          {dim}
                                        </span>
                                      ))}
                                    </div>
                                  ) : (
                                    <div className="text-xs text-slate-400">None</div>
                                  )}
                                </div>
                                <div>
                                  <div className="text-[11px] text-slate-500 mb-1">Diagnostic Reasons</div>
                                  {reasonCodes.length > 0 ? (
                                    <ul className="space-y-1">
                                      {reasonCodes.map((code) => {
                                        const pres = resolveCoverageReasonPresentation(code);
                                        return (
                                          <li key={code} className="text-xs text-slate-300">
                                            {pres.description ? (
                                              <span>
                                                {pres.description}{" "}
                                                <span className="font-mono text-[11px] text-slate-500">
                                                  ({pres.code})
                                                </span>
                                              </span>
                                            ) : (
                                              <span className="font-mono text-[11px] text-slate-400">
                                                {pres.code}
                                              </span>
                                            )}
                                          </li>
                                        );
                                      })}
                                    </ul>
                                  ) : (
                                    <div className="text-xs text-slate-400">
                                      No additional diagnostic reasons
                                    </div>
                                  )}
                                </div>
                              </div>
                            );
                          })() : (
                            <div className="text-xs text-slate-500">
                              Coverage diagnostics not supplied by this API response.
                            </div>
                          )}
                        </div>

                        {/* Remediation Eligibility */}
                        <div className="pt-2 border-t border-slate-800/80 space-y-2">
                          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                            Remediation Eligibility
                          </div>
                          {(() => {
                            const rem = resolveRemediationPresentation(
                              detail.data_quality.remediation_eligibility
                            );
                            if (!rem) {
                              return (
                                <div className="text-xs text-slate-500">
                                  Remediation eligibility not supplied by this API response.
                                </div>
                              );
                            }
                            return (
                              <div className="space-y-1.5">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span
                                    className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${rem.badgeClass}`}
                                  >
                                    {rem.label}
                                  </span>
                                  {rem.reasonCode && (
                                    <span className="text-[11px] font-mono text-slate-500">
                                      {rem.reasonCode}
                                    </span>
                                  )}
                                </div>
                                {rem.reasonText && (
                                  <p className="text-xs text-slate-300">{rem.reasonText}</p>
                                )}
                                {!rem.automatedActionAvailable && (
                                  <p className="text-[11px] text-slate-400">
                                    No automated action is available.
                                  </p>
                                )}
                              </div>
                            );
                          })()}
                        </div>
                      </>
                    )}
                  </Card>

                  {/* Entity Context */}
                  <Card className="p-4 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-xs font-semibold text-[#E2E8F0]">Entity Context</h4>
                      <div className="flex items-center gap-2">
                        {NETWORK_ENTITY_TYPES.has(detail.entity_type) && (
                          <Button
                            type="button"
                            variant="secondary"
                            size="xs"
                            onClick={() => {
                              setSelectedActivityId(null);
                              onSelectIp(detail.entity_key_hash);
                            }}
                          >
                            <ExternalLink className="w-3 h-3" />
                            <span>Open in IP Intelligence</span>
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="secondary"
                          size="xs"
                          onClick={() => {
                            setSelectedActivityId(null);
                            onSelectEntity(detail.entity_key_hash);
                          }}
                        >
                          <ExternalLink className="w-3 h-3" />
                          <span>Open Entity</span>
                        </Button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-[11px]">
                      <div>
                        <span className="text-[#687586] block">Identity</span>
                        <span className="font-medium text-[#E2E8F0]">
                          {entityDisplay(detail.entity_key_hash, detail.display_label)}
                        </span>
                        <span className="block font-mono text-[10px] text-[#687586]">
                          Hash: {shortHash(detail.entity_key_hash)}
                        </span>
                      </div>
                      <div>
                        <span className="text-[#687586] block">Type & Classifications</span>
                        <span className="text-[#E2E8F0]">{detail.entity_type}</span>
                        {detail.entity_context.classifications.length > 0 && (
                          <span className="block text-[10px] text-[#687586]">
                            {detail.entity_context.classifications.join(", ")}
                          </span>
                        )}
                      </div>
                      <div>
                        <span className="text-[#687586] block">Entity Risk Score</span>
                        <span className="font-semibold text-[#E2E8F0] tabular-nums">
                          {detail.entity_context.risk_score !== null
                            ? `${detail.entity_context.risk_score.toFixed(1)} (${detail.entity_context.risk_level ?? "unknown"})`
                            : "—"}
                        </span>
                      </div>
                    </div>
                  </Card>

                  {/* MITRE ATT&CK */}
                  {detail.mitre_attack && (
                    <Card className="p-4 space-y-2">
                      <h4 className="text-xs font-semibold text-[#E2E8F0]">MITRE ATT&CK Mapping</h4>
                      <div className="flex flex-wrap gap-4 text-[11px]">
                        {detail.mitre_attack.technique_id && (
                          <div>
                            <span className="text-[#687586] block">Technique ID</span>
                            <span className="font-mono text-[#5B9E9A]">
                              {String(detail.mitre_attack.technique_id)}
                            </span>
                          </div>
                        )}
                        {detail.mitre_attack.technique_name && (
                          <div>
                            <span className="text-[#687586] block">Technique</span>
                            <span className="text-[#E2E8F0]">
                              {String(detail.mitre_attack.technique_name)}
                            </span>
                          </div>
                        )}
                        {detail.mitre_attack.tactic && (
                          <div>
                            <span className="text-[#687586] block">Tactic</span>
                            <span className="text-[#E2E8F0]">
                              {String(detail.mitre_attack.tactic)}
                            </span>
                          </div>
                        )}
                      </div>
                    </Card>
                  )}

                  {/* Feature Deviations & Baseline Comparison */}
                  <Card className="p-4 space-y-3">
                    <h4 className="text-xs font-semibold text-[#E2E8F0]">
                      Feature Deviations & Baseline Comparison
                    </h4>
                    {Object.keys(detail.feature_deviations ?? {}).length === 0 ? (
                      <p className="text-[11px] text-[#687586]">No feature deviations recorded.</p>
                    ) : (
                      <div className="space-y-1.5">
                        {Object.entries(detail.feature_deviations).map(([k, v]) => (
                          <div
                            key={k}
                            className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-[#0D1117] border border-[#28313D] text-[11px]"
                          >
                            <span className="font-mono text-[#929EAD]">{k}</span>
                            <span className="font-mono text-[#E2E8F0] break-all">
                              {renderStructuredValue(v)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}

                    {Object.keys(detail.baseline_comparison ?? {}).length > 0 && (
                      <div className="pt-2 border-t border-[#28313D] space-y-1.5">
                        <span className="text-[11px] font-medium text-[#929EAD] block">
                          Baseline Context
                        </span>
                        {Object.entries(detail.baseline_comparison)
                          .filter(([k]) => k !== "mitre_attack" && k !== "aggregation_completeness")
                          .map(([k, v]) => (
                            <div
                              key={k}
                              className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded bg-[#0D1117] border border-[#28313D] text-[11px]"
                            >
                              <span className="font-mono text-[#929EAD]">{k}</span>
                              <span className="font-mono text-[#E2E8F0] break-all">
                                {renderStructuredValue(v)}
                              </span>
                            </div>
                          ))}
                      </div>
                    )}
                  </Card>

                  {/* Window Summary */}
                  {detail.window_summary && (
                    <Card className="p-4 space-y-2.5">
                      <div className="flex items-center justify-between">
                        <h4 className="text-xs font-semibold text-[#E2E8F0]">
                          Behavioral Window Summary ({detail.window_summary.window_minutes}m)
                        </h4>
                        <span className="text-[10px] font-mono text-[#687586]">
                          Origin: {detail.window_summary.aggregation_origin} • Events:{" "}
                          {detail.window_summary.event_count}
                        </span>
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
                        {Object.entries(detail.window_summary.counters ?? {}).map(([k, v]) => (
                          <div
                            key={k}
                            className="flex items-center justify-between px-2.5 py-1 rounded bg-[#0D1117] border border-[#28313D]"
                          >
                            <span className="font-mono text-[#929EAD] truncate">{k}</span>
                            <span className="font-mono text-[#E2E8F0] tabular-nums">{v}</span>
                          </div>
                        ))}
                        {Object.entries(detail.window_summary.distinct_counts ?? {}).map(([k, v]) => (
                          <div
                            key={`dist-${k}`}
                            className="flex items-center justify-between px-2.5 py-1 rounded bg-[#0D1117] border border-[#28313D]"
                          >
                            <span className="font-mono text-[#929EAD] truncate">
                              distinct:{k}
                            </span>
                            <span className="font-mono text-[#E2E8F0] tabular-nums">{v}</span>
                          </div>
                        ))}
                      </div>
                    </Card>
                  )}

                  {/* Aggregation Completeness */}
                  {detail.aggregation_completeness && (
                    <Card className="p-4 space-y-2">
                      <div className="flex items-center gap-2">
                        <AlertTriangle className="w-3.5 h-3.5 text-[#C89A4B]" />
                        <h4 className="text-xs font-semibold text-[#E2E8F0]">
                          Aggregation Completeness
                        </h4>
                      </div>
                      <div className="space-y-1 text-[11px]">
                        {Object.entries(detail.aggregation_completeness).map(([k, v]) => (
                          <div
                            key={k}
                            className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1 rounded bg-[#0D1117] border border-[#28313D]"
                          >
                            <span className="font-mono text-[#929EAD]">{k}</span>
                            <span className="font-mono text-[#E2E8F0] break-all">
                              {renderStructuredValue(v)}
                            </span>
                          </div>
                        ))}
                      </div>
                    </Card>
                  )}

                  {/* Related Alerts */}
                  <Card className="p-4 space-y-2.5">
                    <h4 className="text-xs font-semibold text-[#E2E8F0]">
                      Related Alerts ({detail.related_alerts.length})
                    </h4>
                    {detail.related_alerts.length === 0 ? (
                      <p className="text-[11px] text-[#687586]">
                        No correlated alerts linked to this activity.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {detail.related_alerts.map((al) => (
                          <div
                            key={al.alert_id}
                            className="px-3 py-2 rounded bg-[#0D1117] border border-[#28313D] flex flex-wrap items-center justify-between gap-2 text-xs"
                          >
                            <div className="min-w-0">
                              <p className="font-medium text-[#E2E8F0] truncate">{al.title}</p>
                              <p className="text-[10px] font-mono text-[#687586]">
                                Updated {formatUtcTimestamp(al.updated_at)}
                              </p>
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <SeverityBadge severity={al.severity} />
                              <StatusBadge status={al.status} />
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </Card>
                </>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
