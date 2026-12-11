import { useEffect, useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { getErrorMessage, isAbortError, uebaApi } from "../api/client";
import type { StatisticsResponse } from "../types/ueba";
import { formatUtcTimestamp } from "./Badges";
import {
  defaultTimeRange,
  resolveTimeRangeQuery,
  TimeRangeSelector,
  type TimeRangeState,
} from "./TimeRangeSelector";
import {
  Card,
  CardHeader,
  CHART_BAR_CURSOR,
  CHART_COLORS,
  CHART_TOOLTIP_STYLE,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingBlock,
  PaginationBar,
  SELECT_CLS,
} from "./ui/Primitives";

const SESSIONS_PAGE_SIZE = 10;

export function NetworkAndAuthPanel({ stats: initialStats }: { stats: StatisticsResponse | null }) {
  const [timeRange, setTimeRange] = useState<TimeRangeState>(() => defaultTimeRange("all"));
  const [stats, setStats] = useState<StatisticsResponse | null>(initialStats);
  const [sessionFilter, setSessionFilter] = useState("");
  const [sessionPage, setSessionPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const rangeQuery = useMemo(() => resolveTimeRangeQuery(timeRange), [timeRange]);

  useEffect(() => {
    if (timeRange.preset === "all" && initialStats) {
      setStats(initialStats);
      setError(null);
      setLoading(false);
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
    setLoading(true);
    setError(null);
    uebaApi
      .statistics(
        {
          start_time: rangeQuery.start_time,
          end_time: rangeQuery.end_time,
        },
        { signal: controller.signal }
      )
      .then((res) => {
        if (!controller.signal.aborted) {
          setStats(res);
          setSessionPage(1);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(getErrorMessage(err, "Failed to load telemetry statistics."));
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => {
      controller.abort();
    };
  }, [timeRange.preset, rangeQuery.start_time, rangeQuery.end_time, initialStats]);

  const recentSessions = stats?.sessions.recent_sessions ?? [];
  const filteredSessions = useMemo(() => {
    if (!sessionFilter) return recentSessions;
    return recentSessions.filter((s) => s.status === sessionFilter);
  }, [recentSessions, sessionFilter]);

  const pagedSessions = useMemo(() => {
    const start = (sessionPage - 1) * SESSIONS_PAGE_SIZE;
    return filteredSessions.slice(start, start + SESSIONS_PAGE_SIZE);
  }, [filteredSessions, sessionPage]);

  if (!stats) {
    return (
      <div className="space-y-4">
        {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}
        <Card>
          {loading ? (
            <LoadingBlock label="Loading authentication and network telemetry statistics..." />
          ) : (
            <EmptyState
              title="Telemetry statistics unavailable"
              description="Refresh or choose a different time range to load authentication and network statistics."
            />
          )}
        </Card>
      </div>
    );
  }

  const authChartData = [
    { name: "Successful", count: stats.authentication.successful_logons ?? 0 },
    { name: "Failed", count: stats.authentication.failed_logons ?? 0 },
    { name: "Interactive (2)", count: stats.authentication.interactive_logons ?? 0 },
    { name: "Network (3)", count: stats.authentication.network_logons ?? 0 },
    { name: "Remote RDP (10)", count: stats.authentication.remote_interactive_logons ?? 0 },
    { name: "Service (5)", count: stats.authentication.service_logons ?? 0 },
  ];

  const networkChartData = [
    { name: "Outbound", count: stats.network_and_firewall.outbound_connections ?? 0 },
    { name: "Inbound", count: stats.network_and_firewall.inbound_connections ?? 0 },
    { name: "Internal", count: stats.network_and_firewall.internal_connections ?? 0 },
    { name: "External", count: stats.network_and_firewall.external_connections ?? 0 },
    { name: "FW Allowed", count: stats.network_and_firewall.firewall_allowed ?? 0 },
    { name: "FW Blocked", count: stats.network_and_firewall.firewall_blocked ?? 0 },
    { name: "DNS Queries", count: stats.network_and_firewall.dns_queries ?? 0 },
    { name: "NXDOMAIN", count: stats.network_and_firewall.dns_nxdomain_responses ?? 0 },
  ];

  const hourlyActivity = (stats.hourly_activity ?? []).map((h) => ({
    hour: `${String(h.hour).padStart(2, "0")}:00`,
    events: h.events,
  }));
  const hasAuthChartData = authChartData.some((d) => d.count > 0);
  const hasNetworkChartData = networkChartData.some((d) => d.count > 0);
  const hasHourlyActivity = hourlyActivity.some((d) => d.events > 0);

  const authEvents = stats.authentication.authentication_events ?? 0;
  const failedEvents = stats.authentication.failed_logons ?? 0;

  return (
    <div className="space-y-5">
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <TimeRangeSelector
        value={timeRange}
        onChange={setTimeRange}
        summaryText={`Showing telemetry & hourly heatmap for: ${rangeQuery.label}${loading ? " (Loading...)" : ""}`}
      />

      {/* KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Auth Events / Fails"
          value={`${authEvents.toLocaleString()} / ${failedEvents.toLocaleString()}`}
          tone={failedEvents > 0 ? "warning" : "default"}
        />
        <KpiCard
          label="Active Windows Sessions"
          value={stats.sessions.active.toLocaleString()}
          tone="accent"
        />
        <KpiCard
          label="Completed Sessions"
          value={stats.sessions.completed.toLocaleString()}
          tone="success"
        />
        <KpiCard
          label="Avg Session Duration"
          value={
            stats.sessions.avg_duration_seconds !== null
              ? `${stats.sessions.avg_duration_seconds}s`
              : "N/A"
          }
        />
      </div>

      {/* Distribution Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader title="Authentication & Logon Type Distribution" />
          <div className="p-4 h-64">
            {!hasAuthChartData ? (
              <EmptyState
                title="No authentication events in range"
                description="No logon distributions were recorded for the selected time window."
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={authChartData} margin={{ bottom: 14 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                  <XAxis
                    dataKey="name"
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
                  <Bar dataKey="count" fill={CHART_COLORS.accent} name="Events" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader title="Network, Firewall & DNS Telemetry" />
          <div className="p-4 h-64">
            {!hasNetworkChartData ? (
              <EmptyState
                title="No network or firewall events in range"
                description="No network, firewall, or DNS activity matched the selected time window."
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={networkChartData} margin={{ bottom: 14 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                  <XAxis
                    dataKey="name"
                    stroke={CHART_COLORS.axis}
                    fontSize={10}
                    interval={0}
                    angle={-18}
                    textAnchor="end"
                    height={46}
                  />
                  <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                  <Tooltip
                    cursor={CHART_BAR_CURSOR}
                    contentStyle={CHART_TOOLTIP_STYLE}
                  />
                  <Bar dataKey="count" fill={CHART_COLORS.success} name="Events" radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Card>
      </div>

      {/* Hourly Activity */}
      <Card>
        <CardHeader title="Hourly Behavioral Activity Heatmap (UTC Hours 00–23)" />
        <div className="p-4 h-48">
          {!hasHourlyActivity ? (
            <EmptyState
              title="No hourly behavioral activity"
              description="No feature-window events were recorded across UTC hours 00–23 in this period."
            />
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={hourlyActivity}>
                <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                <XAxis dataKey="hour" stroke={CHART_COLORS.axis} fontSize={10} interval={1} />
                <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                <Tooltip
                  cursor={CHART_BAR_CURSOR}
                  contentStyle={CHART_TOOLTIP_STYLE}
                />
                <Bar dataKey="events" fill={CHART_COLORS.info} name="Host Events" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </Card>

      {/* Sessions Table */}
      <Card className="overflow-hidden">
        <CardHeader
          title={`Recent Windows Authentication Sessions (${filteredSessions.length})`}
          subtitle="Pseudonymized logon session lifecycle"
          action={
            <select
              aria-label="Filter session status"
              value={sessionFilter}
              onChange={(e) => {
                setSessionFilter(e.target.value);
                setSessionPage(1);
              }}
              className={SELECT_CLS}
            >
              <option value="">All States</option>
              <option value="active">Active</option>
              <option value="completed">Completed</option>
            </select>
          }
        />
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider border-b border-[#28313D]">
              <tr>
                <th className="px-4 py-2">Source</th>
                <th className="px-3 py-2">Logon Type</th>
                <th className="px-3 py-2">Started At (UTC)</th>
                <th className="px-3 py-2">Ended At (UTC)</th>
                <th className="px-3 py-2 text-right">Duration (s)</th>
                <th className="px-4 py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#28313D]/60">
              {pagedSessions.length === 0 ? (
                <tr>
                  <td colSpan={6}>
                    <EmptyState title="No authentication sessions recorded yet." />
                  </td>
                </tr>
              ) : (
                pagedSessions.map((s, idx) => (
                  <tr key={idx} className="hover:bg-[#1A222C]/60 transition-colors">
                    <td className="px-4 py-2 text-[#E2E8F0]">{s.source_id}</td>
                    <td className="px-3 py-2 text-[#929EAD]">{s.logon_type ?? "—"}</td>
                    <td className="px-3 py-2 font-mono text-[#929EAD] whitespace-nowrap">
                      {formatUtcTimestamp(s.started_at)}
                    </td>
                    <td className="px-3 py-2 font-mono text-[#687586] whitespace-nowrap">
                      {formatUtcTimestamp(s.ended_at)}
                    </td>
                    <td className="px-3 py-2 text-right text-[#E2E8F0] tabular-nums">
                      {s.duration_seconds ?? "—"}
                    </td>
                    <td className="px-4 py-2 uppercase text-[11px] font-medium text-[#5B9E9A]">
                      {s.status}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <PaginationBar
          page={sessionPage}
          totalItems={filteredSessions.length}
          pageSize={SESSIONS_PAGE_SIZE}
          onPageChange={setSessionPage}
        />
      </Card>
    </div>
  );
}
