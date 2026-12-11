import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ChevronRight, Globe, ShieldAlert } from "lucide-react";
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
import type {
  AnomalyEvidenceResponse,
  IpAnalyticsDetail,
  IpAnalyticsRow,
} from "../types/ueba";
import { entityDisplay, formatUtcTimestamp, IpScopeBadge, SeverityBadge } from "./Badges";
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
  KpiCard,
  LoadingBlock,
  PaginationBar,
  SELECT_CLS,
} from "./ui/Primitives";

interface IpAnalyticsPanelProps {
  selectedIpHash: string | null;
  onSelectIp: (hash: string | null) => void;
  onInspectEntity: (hash: string) => void;
}

const IP_PAGE_SIZE = 20;
const PEER_PAGE_SIZE = 15;

export function IpAnalyticsPanel({
  selectedIpHash,
  onSelectIp,
  onInspectEntity,
}: IpAnalyticsPanelProps) {
  const [ips, setIps] = useState<IpAnalyticsRow[]>([]);
  const [listLoading, setListLoading] = useState(true);
  const [listPage, setListPage] = useState(1);
  const [peerPage, setPeerPage] = useState(1);
  const [scope, setScope] = useState<"all" | "internal" | "external" | "risky">("all");
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [sortBy, setSortBy] = useState<
    "risk_score" | "failed_auth" | "firewall_blocked" | "event_count"
  >("risk_score");
  const [detail, setDetail] = useState<IpAnalyticsDetail | null>(null);
  const [selectedBaselineKey, setSelectedBaselineKey] = useState<string>("");
  const [expandedAnomalyId, setExpandedAnomalyId] = useState<string | null>(null);
  const [evidenceByAnomaly, setEvidenceByAnomaly] = useState<
    Record<string, AnomalyEvidenceResponse>
  >({});
  const [evidenceLoadingId, setEvidenceLoadingId] = useState<string | null>(null);
  const [timeRange, setTimeRange] = useState<TimeRangeState>(() => defaultTimeRange("30d"));
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const prevIpHashRef = useRef<string | null>(null);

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
      .ips(
        {
          scope,
          search: debouncedSearch || undefined,
          sort_by: sortBy,
          limit: 200,
        },
        { signal: controller.signal }
      )
      .then((res) => {
        if (!controller.signal.aborted) {
          setIps(res.ips);
          setListPage(1);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load IP analytics."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setListLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [scope, debouncedSearch, sortBy]);

  const rangeQuery = useMemo(() => resolveTimeRangeQuery(timeRange), [timeRange]);

  useEffect(() => {
    const ipChanged = prevIpHashRef.current !== selectedIpHash;
    prevIpHashRef.current = selectedIpHash;
    if (ipChanged) {
      setDetail(null);
      setSelectedBaselineKey("");
      setExpandedAnomalyId(null);
      setEvidenceByAnomaly({});
      setEvidenceLoadingId(null);
    }
    if (!selectedIpHash) {
      setLoadingDetail(false);
      return;
    }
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
    setLoadingDetail(true);
    setError(null);
    setPeerPage(1);
    uebaApi
      .ipDetail(
        selectedIpHash,
        {
          start_time: rangeQuery.start_time,
          end_time: rangeQuery.end_time,
          limit: rangeQuery.limit,
        },
        { signal: controller.signal }
      )
      .then((d) => {
        if (!controller.signal.aborted) {
          setDetail(d);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load IP details."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoadingDetail(false);
      });
    return () => {
      controller.abort();
    };
  }, [selectedIpHash, timeRange.preset, rangeQuery.start_time, rangeQuery.end_time, rangeQuery.limit]);

  async function loadAnomalyEvidence(anomalyId: string, searchAfter?: string) {
    setEvidenceLoadingId(anomalyId);
    setError(null);
    try {
      const res = await uebaApi.anomalyEvidence(anomalyId, {
        page_size: 15,
        search_after: searchAfter,
      });
      setEvidenceByAnomaly((prev) => {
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
        return {
          ...prev,
          [anomalyId]: res,
        };
      });
    } catch (err) {
      if (!isAbortError(err)) {
        setError(getErrorMessage(err, "Failed to load anomaly evidence."));
      }
    } finally {
      setEvidenceLoadingId(null);
    }
  }

  const selectedRow = ips.find((ip) => ip.entity_key_hash === selectedIpHash);
  const totalAuthFailures = ips.reduce((acc, ip) => acc + (ip.behavior.ip_auth_failures ?? 0), 0);
  const totalFwBlocked = ips.reduce((acc, ip) => acc + (ip.behavior.ip_firewall_blocked ?? 0), 0);
  const externalCount = ips.filter((ip) => ip.ip_scope === "external").length;
  const riskyCount = ips.filter((ip) => ip.risk_score > 0).length;

  const pagedIps = useMemo(() => {
    const start = (listPage - 1) * IP_PAGE_SIZE;
    return ips.slice(start, start + IP_PAGE_SIZE);
  }, [ips, listPage]);

  const ipBehaviorChart =
    detail && detail.features.length > 0
      ? (() => {
          const totals: Record<string, number> = {
            "Auth OK": 0,
            "Auth Fail": 0,
            "FW Allow": 0,
            "FW Block": 0,
            Outbound: 0,
            Inbound: 0,
            "Unusual Ports": 0,
            "DNS NXDOMAIN": 0,
          };
          for (const w of detail.features) {
            totals["Auth OK"] += w.counters.ip_auth_success ?? 0;
            totals["Auth Fail"] += w.counters.ip_auth_failures ?? 0;
            totals["FW Allow"] += w.counters.ip_firewall_allowed ?? 0;
            totals["FW Block"] += w.counters.ip_firewall_blocked ?? 0;
            totals["Outbound"] += w.counters.ip_outbound_connections ?? 0;
            totals["Inbound"] += w.counters.ip_inbound_connections ?? 0;
            totals["Unusual Ports"] += w.counters.ip_unusual_port_connections ?? 0;
            totals["DNS NXDOMAIN"] += w.counters.ip_dns_nxdomain ?? 0;
          }
          return Object.entries(totals).map(([metric, count]) => ({ metric, count }));
        })()
      : [];

  const bucketMinutes = useMemo(
    () => resolveBucketMinutes(timeRange, detail?.features ?? []),
    [timeRange, detail?.features]
  );
  const ipTrendSeries = useMemo(
    () => aggregateFeatureTrend(detail?.features ?? [], bucketMinutes),
    [detail?.features, bucketMinutes]
  );

  const connectedPeers = detail
    ? [
        ...(detail.inbound_relationships ?? []).map((r) => ({
          direction: "Inbound",
          relation: r.relation_type,
          peerHash: r.source_entity_hash ?? "",
          peerType: r.source_entity_type ?? "",
          display: entityDisplay(r.source_entity_hash ?? "", r.display_label),
          sourceId: r.source_id,
          count: r.occurrence_count,
          lastSeen: r.last_seen_at,
        })),
        ...detail.relationships.map((r) => ({
          direction: "Outbound",
          relation: r.relation_type,
          peerHash: r.target_entity_hash ?? "",
          peerType: r.target_entity_type ?? "",
          display: entityDisplay(r.target_entity_hash ?? "", r.display_label),
          sourceId: r.source_id,
          count: r.occurrence_count,
          lastSeen: r.last_seen_at,
        })),
      ]
    : [];

  const availableBaselines = useMemo(() => {
    if (!detail) return [];
    return [...(detail.baselines ?? []), ...(detail.peer_baselines ?? [])];
  }, [detail]);

  const primaryBaseline = useMemo(() => {
    if (availableBaselines.length === 0) return undefined;
    return (
      availableBaselines.find(
        (b) => `${b.baseline_level}:${b.source_id}` === selectedBaselineKey
      ) ?? availableBaselines[0]
    );
  }, [availableBaselines, selectedBaselineKey]);

  const baselineComparisonData = useMemo(() => {
    if (!primaryBaseline || !detail) return [];
    const matching = detail.features.filter((w) => w.source_id === primaryBaseline.source_id);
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
  }, [detail, primaryBaseline]);

  const hasIpBehaviorData = ipBehaviorChart.some((d) => d.count > 0);

  const pagedPeers = useMemo(() => {
    const start = (peerPage - 1) * PEER_PAGE_SIZE;
    return connectedPeers.slice(start, start + PEER_PAGE_SIZE);
  }, [connectedPeers, peerPage]);

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard label="Tracked IPs" value={ips.length.toLocaleString()} subtext="Filtered endpoint view" />
        <KpiCard
          label="Risky / Flagged IPs"
          value={riskyCount.toLocaleString()}
          tone={riskyCount > 0 ? "warning" : "default"}
        />
        <KpiCard
          label="External Peers"
          value={externalCount.toLocaleString()}
          tone={externalCount > 0 ? "critical" : "default"}
        />
        <KpiCard
          label="Auth Fails / FW Denies"
          value={`${totalAuthFailures.toLocaleString()} / ${totalFwBlocked.toLocaleString()}`}
          tone="accent"
        />
      </div>

      {/* Filter Bar */}
      <Card className="px-4 py-3 flex flex-wrap gap-3 items-center justify-between">
        <div className="flex flex-wrap gap-2.5 items-center">
          <input
            type="text"
            aria-label="Search IP address or hash"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP address (e.g. 192.168) or hash..."
            className={`w-64 ${INPUT_CLS}`}
          />
          <select
            aria-label="Filter IP scope"
            value={scope}
            onChange={(e) => setScope(e.target.value as typeof scope)}
            className={SELECT_CLS}
          >
            <option value="all">All Network IPs</option>
            <option value="risky">Risky / Suspicious IPs</option>
            <option value="external">External Public IPs</option>
            <option value="internal">Internal LAN / Private IPs</option>
          </select>
          <select
            aria-label="Sort IPs"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as typeof sortBy)}
            className={SELECT_CLS}
          >
            <option value="risk_score">Sort: Highest Risk</option>
            <option value="failed_auth">Sort: Most Auth Failures</option>
            <option value="firewall_blocked">Sort: Most FW Denies</option>
            <option value="event_count">Sort: Event Volume</option>
          </select>
        </div>
        {selectedIpHash && (
          <Button type="button" variant="ghost" size="xs" onClick={() => onSelectIp(null)}>
            Clear IP selection
          </Button>
        )}
      </Card>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Leaderboard */}
        <Card className="xl:col-span-6 overflow-hidden flex flex-col">
          <CardHeader
            title={`IP Behavioral Leaderboard (${ips.length})`}
            icon={<Globe className="w-4 h-4" />}
          />
          {listLoading ? (
            <LoadingBlock label="Loading IP profiles..." />
          ) : (
            <>
              <div className="overflow-x-auto max-h-[580px] overflow-y-auto flex-1">
                <table className="w-full text-xs text-left">
                  <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider sticky top-0 border-b border-[#28313D]">
                    <tr>
                      <th className="px-2.5 py-2">IP / Endpoint</th>
                      <th className="px-2 py-2">Scope</th>
                      <th className="px-2 py-2 text-right">Auth</th>
                      <th className="px-2 py-2 text-right">FW</th>
                      <th className="px-2 py-2 text-right">Events</th>
                      <th className="px-2.5 py-2 text-right">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#28313D]/60">
                    {pagedIps.length === 0 ? (
                      <tr>
                        <td colSpan={6}>
                          <EmptyState
                            title="No IP profiles found"
                            description="Run analysis on Authentication, Firewall, or Sysmon logs."
                          />
                        </td>
                      </tr>
                    ) : (
                      pagedIps.map((ip) => {
                        const selected = ip.entity_key_hash === selectedIpHash;
                        const label = entityDisplay(ip.entity_key_hash, ip.display_label);
                        return (
                          <tr
                            key={ip.entity_key_hash}
                            tabIndex={0}
                            aria-selected={selected}
                            onClick={() => onSelectIp(ip.entity_key_hash)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                onSelectIp(ip.entity_key_hash);
                              }
                            }}
                            className={`cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C] ${
                              selected ? "bg-[#1A222C]" : "hover:bg-[#1A222C]/60"
                            }`}
                          >
                            <td
                              className="px-2.5 py-2 font-mono text-[#5B9E9A] max-w-[130px] truncate"
                              title={label}
                            >
                              {label}
                            </td>
                            <td className="px-2 py-2">
                              <IpScopeBadge scope={ip.ip_scope} />
                            </td>
                            <td className="px-2 py-2 text-right tabular-nums text-[#C89A4B]">
                              {ip.behavior.ip_auth_failures ?? 0}
                            </td>
                            <td className="px-2 py-2 text-right tabular-nums text-[#C95D5D]">
                              {ip.behavior.ip_firewall_blocked ?? 0}
                            </td>
                            <td className="px-2 py-2 text-right tabular-nums text-[#929EAD]">
                              {ip.event_count.toLocaleString()}
                            </td>
                            <td className="px-2.5 py-2">
                              <div className="flex items-center justify-end gap-1.5">
                                <span className="font-semibold text-[#E2E8F0] tabular-nums">
                                  {ip.risk_score}
                                </span>
                                <SeverityBadge severity={ip.risk_level} />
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
                page={listPage}
                totalItems={ips.length}
                pageSize={IP_PAGE_SIZE}
                onPageChange={setListPage}
              />
            </>
          )}
        </Card>

        {/* IP Detail Workspace */}
        <div className="xl:col-span-6 space-y-5">
          {loadingDetail && !detail ? (
            <Card>
              <LoadingBlock label="Loading IP profile, baselines, and detections..." />
            </Card>
          ) : !detail ? (
            <Card>
              <EmptyState
                title="No IP Selected"
                description="Select an IP row from the leaderboard to inspect time-scoped behavioral trends, linked users/hosts, and detections."
                icon={<Globe className="w-6 h-6" />}
              />
            </Card>
          ) : (
            <>
              <Card className="p-4 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-base font-mono font-semibold text-[#5B9E9A]">
                        {entityDisplay(detail.entity_key_hash, detail.display_label)}
                      </span>
                      {selectedRow && <IpScopeBadge scope={selectedRow.ip_scope} />}
                    </div>
                    <p
                      className="text-[11px] font-mono text-[#687586] mt-0.5 truncate"
                      title={detail.entity_key_hash}
                    >
                      Hash: {detail.entity_key_hash}
                    </p>
                  </div>
                  {detail.risk_assessment && (
                    <div className="flex flex-col items-end">
                      <p className="text-[10px] uppercase tracking-wider text-[#687586]">
                        IP Risk Score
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

                <div className="grid grid-cols-3 gap-3 text-xs pt-2.5 border-t border-[#28313D]">
                  <div>
                    <span className="text-[11px] text-[#687586] block">Total Events</span>
                    <span className="text-[#E2E8F0] font-medium tabular-nums">
                      {detail.event_count.toLocaleString()}
                    </span>
                  </div>
                  <div>
                    <span className="text-[11px] text-[#687586] block">Log Sources</span>
                    <span className="text-[#E2E8F0] truncate block" title={detail.sources.join(", ")}>
                      {detail.sources.join(", ")}
                    </span>
                  </div>
                  <div>
                    <span className="text-[11px] text-[#687586] block">Linked Peers</span>
                    <span className="text-[#E2E8F0] font-medium tabular-nums">
                      {connectedPeers.length}
                    </span>
                  </div>
                </div>
              </Card>

              <TimeRangeSelector
                value={timeRange}
                onChange={setTimeRange}
                showResolution
                summaryText={`${rangeQuery.label} • Bucket: ${formatResolutionLabel(bucketMinutes)} • ${detail.features.length} windows${loadingDetail ? " (Loading...)" : ""}`}
              />

              {/* Trend Chart */}
              <Card>
                <CardHeader
                  title={`IP Activity Trend (${formatResolutionLabel(bucketMinutes)} • ${rangeQuery.label})`}
                />
                <div className="p-4">
                  {ipTrendSeries.length === 0 ? (
                    <EmptyState
                      title="No activity in selected range"
                      description={`No IP telemetry recorded for ${rangeQuery.label.toLowerCase()}.`}
                    />
                  ) : (
                    <div className="h-48">
                      <ResponsiveContainer width="100%" height="100%">
                        <LineChart data={ipTrendSeries}>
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
                            dot={ipTrendSeries.length <= 60}
                          />
                          <Line
                            type="monotone"
                            dataKey="failedLogons"
                            stroke={CHART_COLORS.warning}
                            name="Auth Fails"
                            strokeWidth={2}
                            dot={ipTrendSeries.length <= 60}
                          />
                          <Line
                            type="monotone"
                            dataKey="fwBlocked"
                            stroke={CHART_COLORS.critical}
                            name="FW Blocked"
                            strokeWidth={2}
                            dot={ipTrendSeries.length <= 60}
                          />
                          <Line
                            type="monotone"
                            dataKey="dnsNxdomain"
                            stroke={CHART_COLORS.info}
                            name="DNS NXDOMAIN"
                            strokeWidth={2}
                            dot={ipTrendSeries.length <= 60}
                          />
                        </LineChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </Card>

              {/* Behavioral Breakdown Chart */}
              <Card>
                <CardHeader title={`IP Behavioral Activity Breakdown (${rangeQuery.label})`} />
                <div className="p-4">
                  {!hasIpBehaviorData ? (
                    <EmptyState
                      title="No behavioral counters"
                      description={`No non-zero IP behavioral counters were recorded in ${rangeQuery.label.toLowerCase()}.`}
                    />
                  ) : (
                    <div className="h-52">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={ipBehaviorChart} margin={{ bottom: 12 }}>
                          <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                          <XAxis
                            dataKey="metric"
                            stroke={CHART_COLORS.axis}
                            fontSize={10}
                            interval={0}
                            angle={-18}
                            textAnchor="end"
                            height={42}
                          />
                          <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                          <Tooltip
                            cursor={CHART_BAR_CURSOR}
                            contentStyle={CHART_TOOLTIP_STYLE}
                          />
                          <Bar dataKey="count" fill={CHART_COLORS.accent} name="Events" radius={[2, 2, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </Card>

              {/* IP & Peer Behavioral Baseline Comparison */}
              <Card>
                <CardHeader
                  title={`IP Behavioral Baseline Comparison (${rangeQuery.label})`}
                  subtitle={
                    primaryBaseline
                      ? `${primaryBaseline.baseline_level === "peer" ? "Peer Baseline" : "Individual Baseline"} • Source: ${primaryBaseline.source_id} • ${primaryBaseline.learning_status} • Confidence ${(primaryBaseline.confidence_score * 100).toFixed(0)}% • v${primaryBaseline.version} (${primaryBaseline.sample_count} windows)`
                      : "Individual & peer-group baseline distributions"
                  }
                  action={
                    availableBaselines.length > 1 ? (
                      <div className="flex flex-wrap gap-1">
                        {availableBaselines.map((b) => {
                          const key = `${b.baseline_level}:${b.source_id}`;
                          const active =
                            primaryBaseline &&
                            `${primaryBaseline.baseline_level}:${primaryBaseline.source_id}` === key;
                          return (
                            <button
                              key={key}
                              type="button"
                              onClick={() => setSelectedBaselineKey(key)}
                              className={`px-2 py-0.5 rounded text-[11px] border transition-colors ${
                                active
                                  ? "bg-[#1A222C] text-[#5B9E9A] border-[#5B9E9A]"
                                  : "bg-[#0D1117] text-[#929EAD] border-[#28313D] hover:text-[#E2E8F0]"
                              }`}
                            >
                              {b.baseline_level === "peer" ? `peer:${b.source_id}` : b.source_id}
                            </button>
                          );
                        })}
                      </div>
                    ) : undefined
                  }
                />
                <div className="p-4">
                  {baselineComparisonData.length === 0 ? (
                    <EmptyState
                      title="No computed baseline stored for this IP yet"
                      description="Run historical or multi-day analysis to compute IP and peer-group behavioral baselines."
                    />
                  ) : (
                    <div className="h-56">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart
                          data={baselineComparisonData}
                          margin={{ left: 26, right: 8, bottom: 14 }}
                        >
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

              {/* Suspicious IP Activities */}
              <Card className="overflow-hidden">
                <CardHeader
                  title={`Suspicious IP Activities (${detail.anomalies.length})`}
                  subtitle="Expand any detection to inspect feature deviations and load matching Elasticsearch evidence"
                  icon={<ShieldAlert className="w-4 h-4" />}
                />
                <div className="max-h-96 overflow-y-auto divide-y divide-[#28313D]/60">
                  {detail.anomalies.length === 0 ? (
                    <EmptyState title="No suspicious detections recorded for this IP." />
                  ) : (
                    detail.anomalies.map((a) => {
                      const isExpanded = expandedAnomalyId === a.anomaly_id;
                      const evState = evidenceByAnomaly[a.anomaly_id];
                      const deviations = Object.entries(a.feature_deviations ?? {});
                      return (
                        <div key={a.anomaly_id} className="px-4 py-2.5 text-xs space-y-2">
                          <div className="flex items-start justify-between gap-3">
                            <button
                              type="button"
                              aria-expanded={isExpanded}
                              onClick={() =>
                                setExpandedAnomalyId(isExpanded ? null : a.anomaly_id)
                              }
                              className="min-w-0 text-left flex items-start gap-1.5 group focus:outline-none"
                            >
                              {isExpanded ? (
                                <ChevronDown className="w-3.5 h-3.5 mt-0.5 text-[#5B9E9A] shrink-0" />
                              ) : (
                                <ChevronRight className="w-3.5 h-3.5 mt-0.5 text-[#687586] group-hover:text-[#5B9E9A] shrink-0" />
                              )}
                              <div className="min-w-0">
                                <p className="text-[#E2E8F0] font-medium">
                                  {a.anomaly_type}{" "}
                                  <span className="text-[#687586] font-mono text-[11px]">
                                    ({formatUtcTimestamp(a.window_start)})
                                  </span>
                                </p>
                                <p className="text-[#929EAD] text-[11px] mt-0.5">{a.reason}</p>
                              </div>
                            </button>
                            <div className="flex items-center gap-2 shrink-0">
                              <span className="font-mono text-[11px] text-[#929EAD] tabular-nums">
                                Score {(a.score * 100).toFixed(0)}
                              </span>
                              <SeverityBadge severity={a.severity} />
                            </div>
                          </div>

                          {isExpanded && (
                            <div className="ml-5 p-2.5 rounded bg-[#0D1117] border border-[#28313D] space-y-2">
                              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#929EAD]">
                                <span>
                                  Source: <strong className="text-[#E2E8F0]">{a.source_id}</strong>{" "}
                                  · Detector:{" "}
                                  <strong className="text-[#E2E8F0]">{a.detector_type}</strong> ·
                                  Confidence:{" "}
                                  <strong className="text-[#E2E8F0]">
                                    {(a.confidence * 100).toFixed(0)}%
                                  </strong>
                                </span>
                                <Button
                                  type="button"
                                  variant="secondary"
                                  size="xs"
                                  onClick={() => loadAnomalyEvidence(a.anomaly_id)}
                                  disabled={evidenceLoadingId === a.anomaly_id}
                                >
                                  {evidenceLoadingId === a.anomaly_id
                                    ? "Loading Evidence..."
                                    : evState
                                    ? "Refresh Matching Evidence"
                                    : "Load Matching Evidence"}
                                </Button>
                              </div>

                              {deviations.length > 0 && (
                                <div className="flex flex-wrap gap-1.5">
                                  {deviations.slice(0, 6).map(([feat, metrics]) => (
                                    <span
                                      key={feat}
                                      className="px-2 py-0.5 rounded bg-[#151B23] border border-[#28313D] font-mono text-[10px] text-[#929EAD]"
                                    >
                                      {feat}: obs={String(metrics.observed ?? "—")}
                                      {metrics.baseline_p95 !== undefined
                                        ? ` | p95=${metrics.baseline_p95}`
                                        : ""}
                                      {metrics.z_score !== undefined
                                        ? ` | z=${metrics.z_score}`
                                        : ""}
                                    </span>
                                  ))}
                                </div>
                              )}

                              {evState && (
                                <div className="space-y-1.5 pt-1 border-t border-[#28313D]">
                                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                                    <span className="text-[#5B9E9A] font-medium">
                                      Evidence ({evState.source_id}) — {evState.evidence_status} ·{" "}
                                      {evState.total_hits} hits
                                    </span>
                                    {evState.next_search_after && (
                                      <Button
                                        type="button"
                                        variant="secondary"
                                        size="xs"
                                        onClick={() =>
                                          loadAnomalyEvidence(
                                            a.anomaly_id,
                                            evState.next_search_after ?? undefined
                                          )
                                        }
                                        disabled={evidenceLoadingId === a.anomaly_id}
                                      >
                                        Load Next Page
                                      </Button>
                                    )}
                                  </div>
                                  {evState.events.length === 0 ? (
                                    <p className="text-[11px] text-[#687586]">
                                      No raw Elasticsearch hits returned ({evState.evidence_status}).
                                    </p>
                                  ) : (
                                    <div className="max-h-44 overflow-auto border border-[#28313D] rounded">
                                      <table className="w-full text-[11px] text-left">
                                        <thead className="bg-[#10151C] text-[#687586] uppercase sticky top-0 border-b border-[#28313D]">
                                          <tr>
                                            <th className="px-2 py-1">Timestamp</th>
                                            <th className="px-2 py-1">User</th>
                                            <th className="px-2 py-1">Host</th>
                                            <th className="px-2 py-1">Source → Dest</th>
                                            <th className="px-2 py-1">Details</th>
                                          </tr>
                                        </thead>
                                        <tbody className="divide-y divide-[#28313D]/60">
                                          {evState.events.map((ev, idx) => (
                                            <tr key={idx}>
                                              <td className="px-2 py-1 font-mono text-[#929EAD] whitespace-nowrap">
                                                {ev.timestamp ?? "—"}
                                              </td>
                                              <td className="px-2 py-1 font-mono text-[#E2E8F0]">
                                                {ev.user ?? "—"}
                                              </td>
                                              <td className="px-2 py-1 font-mono text-[#E2E8F0]">
                                                {ev.host ?? "—"}
                                              </td>
                                              <td className="px-2 py-1 font-mono text-[#929EAD]">
                                                {ev.source_ip ?? "—"} → {ev.destination_ip ?? "—"}
                                                {ev.destination_port !== null
                                                  ? `:${ev.destination_port}`
                                                  : ""}
                                              </td>
                                              <td className="px-2 py-1 text-[#929EAD] max-w-[160px] truncate">
                                                {ev.url_path ??
                                                  ev.process_name ??
                                                  ev.event_action ??
                                                  ev.event_code ??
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
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              </Card>

              {/* Associated Peers */}
              <Card className="overflow-hidden">
                <CardHeader title={`Associated Users & Hosts (${connectedPeers.length})`} />
                <div className="overflow-x-auto max-h-60 overflow-y-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider sticky top-0 border-b border-[#28313D]">
                      <tr>
                        <th className="px-3.5 py-2">Peer</th>
                        <th className="px-3 py-2">Type</th>
                        <th className="px-3 py-2">Direction / Relation</th>
                        <th className="px-3.5 py-2 text-right">Hits</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#28313D]/60">
                      {pagedPeers.length === 0 ? (
                        <tr>
                          <td colSpan={4}>
                            <EmptyState title="No relationships recorded for this IP yet." />
                          </td>
                        </tr>
                      ) : (
                        pagedPeers.map((p, idx) => (
                          <tr
                            key={`${p.peerHash}-${p.relation}-${idx}`}
                            tabIndex={p.peerHash ? 0 : undefined}
                            onClick={() => p.peerHash && onInspectEntity(p.peerHash)}
                            onKeyDown={(e) => {
                              if (p.peerHash && (e.key === "Enter" || e.key === " ")) {
                                e.preventDefault();
                                onInspectEntity(p.peerHash);
                              }
                            }}
                            className="hover:bg-[#1A222C] cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C]"
                          >
                            <td className="px-3.5 py-2 font-mono text-[#5B9E9A]" title={p.display}>
                              {p.display}
                            </td>
                            <td className="px-3 py-2 text-[#929EAD]">{p.peerType}</td>
                            <td className="px-3 py-2 text-[#929EAD]">
                              {p.direction} · {p.relation}
                            </td>
                            <td className="px-3.5 py-2 text-right text-[#E2E8F0] tabular-nums">
                              {p.count}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                <PaginationBar
                  page={peerPage}
                  totalItems={connectedPeers.length}
                  pageSize={PEER_PAGE_SIZE}
                  onPageChange={setPeerPage}
                />
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
