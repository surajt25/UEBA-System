import { useEffect, useMemo, useState } from "react";
import { Users } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { getErrorMessage, isAbortError, uebaApi } from "../api/client";
import type { BaselineRecord, EntityDetail, EntityRow, FeatureWindow } from "../types/ueba";
import { entityDisplay, formatUtcTimestamp, SeverityBadge } from "./Badges";
import {
  aggregateFeatureTrend,
  defaultTimeRange,
  formatResolutionLabel,
  resolveBucketMinutes,
  resolveTimeRangeQuery,
  TimeRangeSelector,
  type TimeRangeState,
} from "./TimeRangeSelector";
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

interface EntityAnalyticsPanelProps {
  selectedEntityHash: string | null;
  onSelectEntity: (hash: string | null) => void;
}

const ENTITY_PAGE_SIZE = 20;
const REL_PAGE_SIZE = 15;
const TIMELINE_PAGE_SIZE = 20;

export function EntityAnalyticsPanel({
  selectedEntityHash,
  onSelectEntity,
}: EntityAnalyticsPanelProps) {
  const [entities, setEntities] = useState<EntityRow[]>([]);
  const [listLoading, setListLoading] = useState(true);
  const [entityPage, setEntityPage] = useState(1);
  const [relPage, setRelPage] = useState(1);
  const [timelinePage, setTimelinePage] = useState(1);
  const [coarseFilter, setCoarseFilter] = useState("");
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [sortBy, setSortBy] = useState<"risk_score" | "event_count" | "last_seen_at">("risk_score");
  const [detail, setDetail] = useState<EntityDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [features, setFeatures] = useState<FeatureWindow[]>([]);
  const [baselines, setBaselines] = useState<BaselineRecord[]>([]);
  const [peerBaselines, setPeerBaselines] = useState<BaselineRecord[]>([]);
  const [selectedBaselineSource, setSelectedBaselineSource] = useState<string>("");
  const [selectedTrendSource, setSelectedTrendSource] = useState<string>("");
  const [timeRange, setTimeRange] = useState<TimeRangeState>(() => defaultTimeRange("30d"));
  const [chartLoading, setChartLoading] = useState(false);
  const [timeline, setTimeline] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(search.trim());
    }, 350);
    return () => window.clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    const controller = new AbortController();
    setListLoading(true);
    setError(null);
    uebaApi
      .entities(
        {
          coarse_type: coarseFilter || undefined,
          search: debouncedSearch || undefined,
          sort_by: sortBy,
          limit: 200,
        },
        { signal: controller.signal }
      )
      .then((res) => {
        if (!controller.signal.aborted) {
          setEntities(res.entities);
          setEntityPage(1);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load entities."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setListLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [coarseFilter, debouncedSearch, sortBy]);

  useEffect(() => {
    setDetail(null);
    setFeatures([]);
    setBaselines([]);
    setPeerBaselines([]);
    setTimeline([]);
    setSelectedTrendSource("");
    if (!selectedEntityHash) {
      setDetailLoading(false);
      return;
    }
    const controller = new AbortController();
    setDetailLoading(true);
    setError(null);
    setRelPage(1);
    setTimelinePage(1);
    Promise.all([
      uebaApi.entityDetail(selectedEntityHash, { signal: controller.signal }),
      uebaApi.entityBaseline(selectedEntityHash, 15, { signal: controller.signal }),
    ])
      .then(([d, b]) => {
        if (controller.signal.aborted) return;
        setDetail(d);
        setBaselines(b.baselines);
        setSelectedBaselineSource(b.baselines[0]?.source_id ?? "");
        setPeerBaselines(b.peer_baselines ?? []);
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load entity detail."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setDetailLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [selectedEntityHash]);

  const rangeQuery = useMemo(() => resolveTimeRangeQuery(timeRange), [timeRange]);

  useEffect(() => {
    if (!selectedEntityHash) return;
    if (
      timeRange.preset === "custom" &&
      rangeQuery.start_time &&
      rangeQuery.end_time &&
      Date.parse(rangeQuery.start_time) >= Date.parse(rangeQuery.end_time)
    ) {
      setError("Custom 'From' time must be earlier than 'To' time.");
      return;
    }
    const controller = new AbortController();
    setChartLoading(true);
    setError(null);
    setTimelinePage(1);
    Promise.all([
      uebaApi.entityFeatures(
        selectedEntityHash,
        15,
        {
          source_id: selectedTrendSource || undefined,
          start_time: rangeQuery.start_time,
          end_time: rangeQuery.end_time,
          limit: rangeQuery.limit,
        },
        { signal: controller.signal }
      ),
      uebaApi.entityTimeline(
        selectedEntityHash,
        {
          start_time: rangeQuery.start_time,
          end_time: rangeQuery.end_time,
          limit: 150,
        },
        { signal: controller.signal }
      ),
    ])
      .then(([f, t]) => {
        if (controller.signal.aborted) return;
        setFeatures(f.windows);
        setTimeline(t.timeline);
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load time-range charts."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setChartLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [
    selectedEntityHash,
    selectedTrendSource,
    timeRange.preset,
    rangeQuery.start_time,
    rangeQuery.end_time,
    rangeQuery.limit,
  ]);

  const pagedEntities = useMemo(() => {
    const start = (entityPage - 1) * ENTITY_PAGE_SIZE;
    return entities.slice(start, start + ENTITY_PAGE_SIZE);
  }, [entities, entityPage]);

  const bucketMinutes = useMemo(
    () => resolveBucketMinutes(timeRange, features),
    [timeRange, features]
  );
  const featureSeries = useMemo(
    () => aggregateFeatureTrend(features, bucketMinutes),
    [features, bucketMinutes]
  );

  const availableBaselines = baselines.length > 0 ? baselines : peerBaselines;
  const primaryBaseline =
    availableBaselines.find((b) => b.source_id === selectedBaselineSource) ?? availableBaselines[0];

  const periodSourceWindows = useMemo(() => {
    if (!primaryBaseline) return features;
    const matching = features.filter((w) => w.source_id === primaryBaseline.source_id);
    return matching.length > 0 ? matching : features;
  }, [features, primaryBaseline]);

  const hourlyDistribution = useMemo(() => {
    const selectedHours = Array.from({ length: 24 }, () => 0);
    const activeForHours = selectedTrendSource ? features : periodSourceWindows;
    for (const w of activeForHours) {
      const hr = Number(w.window_start.slice(11, 13));
      if (Number.isInteger(hr) && hr >= 0 && hr < 24) {
        selectedHours[hr] += w.event_count ?? 0;
      }
    }
    const baselineHours = primaryBaseline?.temporal_distribution?.hour_counts ?? [];
    const hasAnyData = selectedHours.some((v) => v > 0) || baselineHours.some((v) => v > 0);
    if (!hasAnyData) return [];
    return Array.from({ length: 24 }, (_, hour) => ({
      hour: `${String(hour).padStart(2, "0")}:00`,
      selectedEvents: selectedHours[hour],
      baselineWindows: baselineHours[hour] ?? 0,
    }));
  }, [features, periodSourceWindows, primaryBaseline, selectedTrendSource]);

  const baselineComparisonData = useMemo(() => {
    if (!primaryBaseline) return [];
    const matching = features.filter((w) => w.source_id === primaryBaseline.source_id);
    return Object.entries(primaryBaseline.feature_stats)
      .map(([name, st]) => {
        let sum = 0;
        let peak = 0;
        for (const w of matching) {
          const val = Number(w.feature_vector[name] ?? 0);
          sum += val;
          if (val > peak) peak = val;
        }
        const periodAvg = matching.length > 0 ? Number((sum / matching.length).toFixed(2)) : 0;
        const periodPeak = Number(peak.toFixed(2));
        return {
          feature: name,
          median: Number(st.median.toFixed(2)),
          p95: Number(st.p95.toFixed(2)),
          periodAvg,
          periodPeak,
          weight: Math.max(st.p95, st.median, periodPeak, st.mean),
        };
      })
      .sort((a, b) => b.weight - a.weight)
      .slice(0, 8);
  }, [features, primaryBaseline]);

  const allRelationships = useMemo(() => {
    if (!detail) return [];
    return [
      ...detail.relationships.map((r) => ({
        hash: r.target_entity_hash ?? "",
        label: entityDisplay(r.target_entity_hash ?? "", r.display_label),
        type: r.target_entity_type ?? "",
        relation: r.relation_type,
        hits: r.occurrence_count,
      })),
      ...(detail.inbound_relationships ?? []).map((r) => ({
        hash: r.source_entity_hash ?? "",
        label: entityDisplay(r.source_entity_hash ?? "", r.display_label),
        type: r.source_entity_type ?? "",
        relation: `← ${r.relation_type}`,
        hits: r.occurrence_count,
      })),
    ];
  }, [detail]);

  const pagedRelationships = useMemo(() => {
    const start = (relPage - 1) * REL_PAGE_SIZE;
    return allRelationships.slice(start, start + REL_PAGE_SIZE);
  }, [allRelationships, relPage]);

  const pagedTimeline = useMemo(() => {
    const start = (timelinePage - 1) * TIMELINE_PAGE_SIZE;
    return timeline.slice(start, start + TIMELINE_PAGE_SIZE);
  }, [timeline, timelinePage]);

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {/* Filter Toolbar */}
      <Card className="px-4 py-3 flex flex-wrap gap-3 items-center justify-between">
        <div className="flex flex-wrap gap-2.5">
          <input
            type="text"
            aria-label="Search entities"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, username, host, or hash..."
            className={`w-64 ${INPUT_CLS}`}
          />
          <select
            aria-label="Entity category filter"
            value={coarseFilter}
            onChange={(e) => setCoarseFilter(e.target.value)}
            className={SELECT_CLS}
          >
            <option value="">All Entity Categories</option>
            <option value="user">Users &amp; Service Accounts</option>
            <option value="host">Hosts &amp; Servers</option>
            <option value="process">Processes</option>
            <option value="network">Network Endpoints</option>
            <option value="file">File Resources</option>
          </select>
          <select
            aria-label="Sort entities"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
            className={SELECT_CLS}
          >
            <option value="risk_score">Sort: Highest Risk</option>
            <option value="event_count">Sort: Event Volume</option>
            <option value="last_seen_at">Sort: Most Recent</option>
          </select>
        </div>
        {selectedEntityHash && (
          <Button type="button" variant="ghost" size="xs" onClick={() => onSelectEntity(null)}>
            Clear selection
          </Button>
        )}
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Monitored Entities List */}
        <Card className="xl:col-span-6 overflow-hidden flex flex-col">
          <CardHeader
            title={`Monitored Entities (${entities.length})`}
            icon={<Users className="w-4 h-4" />}
          />
          {listLoading ? (
            <LoadingBlock label="Loading entities..." />
          ) : (
            <>
              <div className="max-h-[600px] overflow-y-auto overflow-x-auto flex-1">
                <table className="w-full text-xs text-left">
                  <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider sticky top-0 border-b border-[#28313D]">
                    <tr>
                      <th className="px-3 py-2">Entity</th>
                      <th className="px-2 py-2">Class</th>
                      <th className="px-2 py-2 text-right">Events</th>
                      <th className="px-3 py-2 text-right">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#28313D]/60">
                    {pagedEntities.length === 0 ? (
                      <tr>
                        <td colSpan={4}>
                          <EmptyState title="No entities found." />
                        </td>
                      </tr>
                    ) : (
                      pagedEntities.map((ent) => {
                        const selected = ent.entity_key_hash === selectedEntityHash;
                        const label = entityDisplay(ent.entity_key_hash, ent.display_label);
                        return (
                          <tr
                            key={`${ent.entity_type}-${ent.entity_key_hash}`}
                            tabIndex={0}
                            aria-selected={selected}
                            onClick={() => onSelectEntity(ent.entity_key_hash)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                onSelectEntity(ent.entity_key_hash);
                              }
                            }}
                            className={`cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C] ${
                              selected ? "bg-[#1A222C]" : "hover:bg-[#1A222C]/60"
                            }`}
                          >
                            <td
                              className="px-3 py-2 font-mono text-[#5B9E9A] max-w-[140px] truncate"
                              title={label}
                            >
                              {label}
                            </td>
                            <td className="px-2 py-2 text-[#929EAD]">{ent.entity_type}</td>
                            <td className="px-2 py-2 text-right tabular-nums text-[#929EAD]">
                              {ent.event_count.toLocaleString()}
                            </td>
                            <td className="px-3 py-2">
                              <div className="flex items-center justify-end gap-1.5">
                                <span className="font-semibold text-[#E2E8F0] tabular-nums">
                                  {ent.risk_score}
                                </span>
                                <SeverityBadge severity={ent.risk_level} />
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
              <PaginationBar
                page={entityPage}
                totalItems={entities.length}
                pageSize={ENTITY_PAGE_SIZE}
                onPageChange={setEntityPage}
              />
            </>
          )}
        </Card>

        {/* Entity Detail Workspace */}
        <div className="xl:col-span-6 space-y-5">
          {detailLoading && !detail ? (
            <Card>
              <LoadingBlock label="Loading entity profile and baselines..." />
            </Card>
          ) : !detail ? (
            <Card>
              <EmptyState
                title="No Entity Selected"
                description="Select an entity from the table to inspect behavioral baselines, time-filtered feature windows, peer relationships, and activity timeline."
                icon={<Users className="w-6 h-6" />}
              />
            </Card>
          ) : (
            <>
              {/* Entity Identity Card */}
              <Card className="p-4 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-[10px] text-[#687586] uppercase tracking-wider">
                      Entity Identity
                    </p>
                    <p className="text-base font-mono font-semibold text-[#5B9E9A] truncate">
                      {entityDisplay(detail.entity_key_hash, detail.display_label)}
                    </p>
                    <p
                      className="text-[11px] font-mono text-[#687586] truncate"
                      title={detail.entity_key_hash}
                    >
                      Hash: {detail.entity_key_hash}
                    </p>
                  </div>
                  {detail.risk_assessment && (
                    <div className="flex flex-col items-end">
                      <p className="text-[10px] text-[#687586] uppercase tracking-wider">
                        Risk Score
                      </p>
                      <div className="flex items-center gap-2 mt-0.5">
                        <span className="text-xl font-semibold text-[#E2E8F0] tabular-nums">
                          {detail.risk_assessment.risk_score}
                        </span>
                        <SeverityBadge severity={detail.risk_assessment.risk_level} />
                      </div>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs pt-2.5 border-t border-[#28313D]">
                  <div>
                    <span className="text-[11px] text-[#687586] block">Classification</span>
                    <span className="text-[#E2E8F0]">{detail.classifications.join(", ")}</span>
                  </div>
                  <div>
                    <span className="text-[11px] text-[#687586] block">Events Observed</span>
                    <span className="text-[#E2E8F0] tabular-nums">
                      {detail.event_count.toLocaleString()}
                    </span>
                  </div>
                  <div>
                    <span className="text-[11px] text-[#687586] block">Sources</span>
                    <span className="text-[#E2E8F0] truncate block" title={detail.sources.join(", ")}>
                      {detail.sources.join(", ")}
                    </span>
                  </div>
                  <div>
                    <span className="text-[11px] text-[#687586] block">Relationships</span>
                    <span className="text-[#E2E8F0] tabular-nums">{allRelationships.length}</span>
                  </div>
                </div>

                {detail.risk_assessment && (
                  <div className="pt-2 border-t border-[#28313D] text-[11px] flex flex-wrap gap-4 text-[#929EAD] tabular-nums">
                    <span>
                      Base Score:{" "}
                      <strong className="text-[#E2E8F0]">
                        {String(detail.risk_assessment.score_breakdown?.base_saturating_score ?? "-")}
                      </strong>
                    </span>
                    <span>
                      Cross-Source Bonus:{" "}
                      <strong className="text-[#E2E8F0]">
                        +{String(detail.risk_assessment.score_breakdown?.cross_source_bonus ?? 0)}
                      </strong>
                    </span>
                    <span>
                      Criticality Mult:{" "}
                      <strong className="text-[#E2E8F0]">
                        {String(detail.risk_assessment.score_breakdown?.criticality_multiplier ?? 1)}x
                      </strong>
                    </span>
                    <span>
                      Confidence:{" "}
                      <strong className="text-[#E2E8F0]">
                        {(detail.risk_assessment.confidence * 100).toFixed(0)}%
                      </strong>
                    </span>
                  </div>
                )}
              </Card>

              <TimeRangeSelector
                value={timeRange}
                onChange={setTimeRange}
                showResolution
                sources={detail.sources}
                selectedSource={selectedTrendSource}
                onSourceChange={setSelectedTrendSource}
                summaryText={`${rangeQuery.label} • Bucket: ${formatResolutionLabel(bucketMinutes)} • ${features.length} stored 15m windows${chartLoading ? " (Loading...)" : ""}`}
              />

              {/* Behavioral Feature Trend */}
              <Card>
                <CardHeader
                  title={`Behavioral Feature Trend (${formatResolutionLabel(bucketMinutes)} • ${rangeQuery.label})`}
                  subtitle={`${featureSeries.length} aggregated chart points`}
                />
                <div className="p-4">
                  {featureSeries.length === 0 ? (
                    <EmptyState
                      title="No behavioral windows in selected range"
                      description={`No windows recorded in ${rangeQuery.label.toLowerCase()}. Try Last 30d or All Stored.`}
                    />
                  ) : (
                    <div className="h-52">
                      <ResponsiveContainer width="100%" height="100%">
                        <LineChart data={featureSeries}>
                          <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} />
                          <XAxis dataKey="window" stroke={CHART_COLORS.axis} fontSize={10} />
                          <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: CHART_COLORS.tooltipBg,
                              borderColor: CHART_COLORS.tooltipBorder,
                              fontSize: "11px",
                            }}
                          />
                          <Legend wrapperStyle={{ fontSize: "11px" }} />
                          <Line
                            type="monotone"
                            dataKey="events"
                            stroke={CHART_COLORS.accent}
                            name="Total Events"
                            strokeWidth={2}
                            dot={featureSeries.length <= 60}
                          />
                          <Line
                            type="monotone"
                            dataKey="failedLogons"
                            stroke={CHART_COLORS.warning}
                            name="Failed Logons"
                            strokeWidth={2}
                            dot={featureSeries.length <= 60}
                          />
                          <Line
                            type="monotone"
                            dataKey="networkAndFw"
                            stroke={CHART_COLORS.success}
                            name="Network / FW / DNS"
                            strokeWidth={2}
                            dot={featureSeries.length <= 60}
                          />
                          <Line
                            type="monotone"
                            dataKey="processAndFile"
                            stroke={CHART_COLORS.info}
                            name="Process / Script / File"
                            strokeWidth={2}
                            dot={featureSeries.length <= 60}
                          />
                        </LineChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </Card>

              {/* Baseline Comparison */}
              <Card>
                <CardHeader
                  title={`Behavioral Baseline Comparison (Normal vs ${rangeQuery.label})`}
                  subtitle={
                    primaryBaseline
                      ? `Source: ${primaryBaseline.source_id} • ${primaryBaseline.learning_status} • Confidence ${(primaryBaseline.confidence_score * 100).toFixed(0)}% • v${primaryBaseline.version} (${primaryBaseline.sample_count} baseline / ${features.filter((w) => w.source_id === primaryBaseline.source_id).length} selected)`
                      : undefined
                  }
                  action={
                    availableBaselines.length > 1 ? (
                      <div className="flex flex-wrap gap-1">
                        {availableBaselines.map((b) => (
                          <button
                            key={`${b.baseline_level}-${b.source_id}`}
                            type="button"
                            onClick={() => setSelectedBaselineSource(b.source_id)}
                            className={`px-2 py-0.5 rounded text-[11px] border transition-colors ${
                              primaryBaseline?.source_id === b.source_id
                                ? "bg-[#1A222C] text-[#5B9E9A] border-[#5B9E9A]"
                                : "bg-[#0D1117] text-[#929EAD] border-[#28313D] hover:text-[#E2E8F0]"
                            }`}
                          >
                            {b.source_id}
                          </button>
                        ))}
                      </div>
                    ) : undefined
                  }
                />
                <div className="p-4">
                  {baselineComparisonData.length === 0 ? (
                    <EmptyState
                      title={
                        primaryBaseline
                          ? "No baseline metrics matched the selected source"
                          : "No computed baseline stored for this entity yet."
                      }
                      description={
                        primaryBaseline
                          ? "Try selecting another source tab or broadening the analysis period."
                          : "Run analysis with prior baseline days to establish individual or peer behavioral baselines."
                      }
                    />
                  ) : (
                    <div className="h-56">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={baselineComparisonData} margin={{ left: 26, right: 8, bottom: 14 }}>
                          <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                          <XAxis
                            dataKey="feature"
                            stroke={CHART_COLORS.axis}
                            fontSize={10}
                            interval={0}
                            angle={-15}
                            textAnchor="end"
                            height={44}
                          />
                          <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                          <Tooltip
                            cursor={CHART_BAR_CURSOR}
                            contentStyle={CHART_TOOLTIP_STYLE}
                          />
                          <Legend wrapperStyle={{ fontSize: "11px" }} />
                          <Bar dataKey="median" fill={CHART_COLORS.slateBar} name="Baseline Median" />
                          <Bar dataKey="p95" fill={CHART_COLORS.info} name="Baseline p95" />
                          <Bar dataKey="periodAvg" fill={CHART_COLORS.success} name="Selected Period Avg" />
                          <Bar dataKey="periodPeak" fill={CHART_COLORS.warning} name="Selected Period Peak" />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </Card>

              {/* Hourly Activity Pattern */}
              {hourlyDistribution.length > 0 && (
                <Card>
                  <CardHeader
                    title={`Hourly Activity Pattern (UTC Hours 00–23 • ${rangeQuery.label})`}
                    subtitle="Selected period event counts vs historical baseline profile"
                  />
                  <div className="p-4">
                    <div className="h-44">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={hourlyDistribution}>
                          <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                          <XAxis dataKey="hour" stroke={CHART_COLORS.axis} fontSize={9} interval={2} />
                          <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                          <Tooltip
                            cursor={CHART_BAR_CURSOR}
                            contentStyle={CHART_TOOLTIP_STYLE}
                          />
                          <Legend wrapperStyle={{ fontSize: "11px" }} />
                          <Bar
                            dataKey="selectedEvents"
                            fill={CHART_COLORS.accent}
                            name={`Events (${rangeQuery.label})`}
                          />
                          <Bar
                            dataKey="baselineWindows"
                            fill={CHART_COLORS.slateBar}
                            name="Baseline Historical Windows"
                          />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </Card>
              )}

              {/* Connected Entities */}
              {allRelationships.length > 0 && (
                <Card className="overflow-hidden">
                  <CardHeader title={`Connected Entities (${allRelationships.length})`} />
                  <div className="overflow-x-auto max-h-52 overflow-y-auto">
                    <table className="w-full text-xs text-left">
                      <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider sticky top-0 border-b border-[#28313D]">
                        <tr>
                          <th className="px-3.5 py-2">Peer</th>
                          <th className="px-3 py-2">Type</th>
                          <th className="px-3 py-2">Relation</th>
                          <th className="px-3.5 py-2 text-right">Hits</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#28313D]/60">
                        {pagedRelationships.map((r, i) => (
                          <tr
                            key={`${r.hash}-${r.relation}-${i}`}
                            tabIndex={r.hash ? 0 : undefined}
                            onClick={() => r.hash && onSelectEntity(r.hash)}
                            onKeyDown={(e) => {
                              if (r.hash && (e.key === "Enter" || e.key === " ")) {
                                e.preventDefault();
                                onSelectEntity(r.hash);
                              }
                            }}
                            className="hover:bg-[#1A222C] cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C]"
                          >
                            <td className="px-3.5 py-2 font-mono text-[#5B9E9A]" title={r.label}>
                              {r.label}
                            </td>
                            <td className="px-3 py-2 text-[#929EAD]">{r.type}</td>
                            <td className="px-3 py-2 text-[#929EAD]">{r.relation}</td>
                            <td className="px-3.5 py-2 text-right text-[#E2E8F0] tabular-nums">
                              {r.hits}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <PaginationBar
                    page={relPage}
                    totalItems={allRelationships.length}
                    pageSize={REL_PAGE_SIZE}
                    onPageChange={setRelPage}
                  />
                </Card>
              )}

              {/* Activity Timeline */}
              <Card className="overflow-hidden">
                <CardHeader
                  title={`Entity Activity Timeline (${timeline.length})`}
                  subtitle={`Entries within ${rangeQuery.label}`}
                />
                <div className="max-h-64 overflow-y-auto divide-y divide-[#28313D]/60">
                  {pagedTimeline.length === 0 ? (
                    <EmptyState title="No timeline entries in selected range." />
                  ) : (
                    pagedTimeline.map((item, idx) => {
                      const countersObj =
                        item.counters && typeof item.counters === "object"
                          ? (item.counters as Record<string, number>)
                          : null;
                      const topCounters = countersObj
                        ? Object.entries(countersObj)
                            .filter(([, v]) => typeof v === "number" && v > 0)
                            .sort((a, b) => b[1] - a[1])
                            .slice(0, 4)
                        : [];
                      return (
                        <div
                          key={idx}
                          className="px-4 py-2 text-xs flex items-start justify-between gap-4"
                        >
                          <div className="min-w-0 space-y-1">
                            <div>
                              <span className="font-mono text-[#687586] mr-2 whitespace-nowrap">
                                {formatUtcTimestamp(String(item.timestamp ?? ""))}
                              </span>
                              <span className="uppercase text-[11px] text-[#5B9E9A] font-medium mr-2">
                                {String(item.event_kind ?? "")}
                              </span>
                              <span className="text-[#E2E8F0] break-words">
                                {String(
                                  item.reason ?? `source=${item.source_id} events=${item.event_count ?? ""}`
                                )}
                              </span>
                            </div>
                            {topCounters.length > 0 && (
                              <div className="flex flex-wrap gap-1.5">
                                {topCounters.map(([k, v]) => (
                                  <span
                                    key={k}
                                    className="px-1.5 py-0.5 rounded bg-[#0D1117] border border-[#28313D] font-mono text-[10px] text-[#929EAD]"
                                  >
                                    {k}: <strong className="text-[#E2E8F0]">{v}</strong>
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                          {typeof item.severity === "string" && (
                            <SeverityBadge severity={item.severity as EntityRow["risk_level"]} />
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
                <PaginationBar
                  page={timelinePage}
                  totalItems={timeline.length}
                  pageSize={TIMELINE_PAGE_SIZE}
                  onPageChange={setTimelinePage}
                />
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
