import { Activity, AlertTriangle, ShieldAlert, ShieldCheck, Users } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { OverviewResponse, StatisticsResponse } from "../types/ueba";
import { entityDisplay, formatUtcTimestamp, SeverityBadge } from "./Badges";
import {
  Card,
  CardHeader,
  CHART_BAR_CURSOR,
  CHART_COLORS,
  CHART_TOOLTIP_STYLE,
  EmptyState,
  KpiCard,
  LoadingBlock,
} from "./ui/Primitives";

interface OverviewPanelProps {
  overview: OverviewResponse | null;
  statistics: StatisticsResponse | null;
  onSelectEntity: (entityHash: string) => void;
  onSelectIp?: (entityHash: string) => void;
}

export function OverviewPanel({
  overview,
  statistics,
  onSelectEntity,
  onSelectIp,
}: OverviewPanelProps) {
  if (!overview) {
    return (
      <Card>
        <LoadingBlock label="Loading behavioral overview..." />
      </Card>
    );
  }

  const hourlyData = (statistics?.hourly_activity ?? []).map((h) => ({
    hour: `${String(h.hour).padStart(2, "0")}:00`,
    events: h.events,
  }));

  const telemetrySummary = statistics
    ? [
        { metric: "Auth Total", count: statistics.authentication.authentication_events ?? 0 },
        { metric: "Auth Failed", count: statistics.authentication.failed_logons ?? 0 },
        { metric: "Network", count: statistics.network_and_firewall.network_connections ?? 0 },
        { metric: "FW Block", count: statistics.network_and_firewall.firewall_blocked ?? 0 },
        { metric: "DNS", count: statistics.network_and_firewall.dns_queries ?? 0 },
      ]
    : [];

  const entityBreakdown = Object.entries(overview.entity_breakdown ?? {}).map(([type, count]) => ({
    type,
    count,
  }));

  const severityBreakdown = Object.entries(statistics?.anomalies_by_severity ?? {}).map(
    ([sev, count]) => ({
      severity: sev.toUpperCase(),
      count,
    })
  );

  const alertStatusEntries = Object.entries(statistics?.alerts_by_status ?? {});

  return (
    <div className="space-y-5">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Monitored Entities"
          value={overview.total_entities.toLocaleString()}
          subtext={`${overview.active_entities_24h.toLocaleString()} active in last 24h`}
          icon={<Users className="w-4 h-4" />}
        />
        <KpiCard
          label="Anomalies Detected"
          value={overview.anomalies_detected.toLocaleString()}
          subtext="Rule, statistical & ML findings"
          tone={overview.anomalies_detected > 0 ? "accent" : "default"}
          icon={<Activity className="w-4 h-4" />}
        />
        <KpiCard
          label="Open Alerts"
          value={overview.open_alerts.toLocaleString()}
          subtext={`${overview.open_incidents.toLocaleString()} open correlated incidents`}
          tone={overview.open_alerts > 0 ? "warning" : "default"}
          icon={<AlertTriangle className="w-4 h-4" />}
        />
        <KpiCard
          label="Critical Alerts"
          value={overview.critical_alerts.toLocaleString()}
          subtext="Immediate analyst triage"
          tone={overview.critical_alerts > 0 ? "critical" : "success"}
          icon={<ShieldCheck className="w-4 h-4" />}
        />
      </div>

      {/* Restrained Analytical Visualizations */}
      {statistics && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <Card className="lg:col-span-5">
            <CardHeader
              title="Security Event Activity (UTC Hours 00–23)"
              subtitle="Derived 15-minute host behavioral activity distribution"
            />
            <div className="p-4">
              {hourlyData.every((d) => d.events === 0) ? (
                <EmptyState
                  title="No hourly telemetry yet"
                  description="Run Analyze to populate host activity distribution."
                />
              ) : (
                <div className="h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={hourlyData}>
                      <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                      <XAxis dataKey="hour" stroke={CHART_COLORS.axis} fontSize={10} interval={3} />
                      <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                      <Tooltip
                        cursor={CHART_BAR_CURSOR}
                        contentStyle={CHART_TOOLTIP_STYLE}
                      />
                      <Bar dataKey="events" fill={CHART_COLORS.accent} name="Host Events" radius={[2, 2, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </Card>

          <Card className="lg:col-span-4">
            <CardHeader
              title="Auth & Network Summary"
              subtitle="Authentication, failure, firewall, and DNS volume"
            />
            <div className="p-4">
              {telemetrySummary.every((d) => d.count === 0) ? (
                <EmptyState
                  title="No auth or network counters"
                  description="Analyze authentication, firewall, or DNS sources."
                />
              ) : (
                <div className="h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={telemetrySummary} margin={{ left: 4, right: 8, bottom: 10 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                      <XAxis
                        dataKey="metric"
                        stroke={CHART_COLORS.axis}
                        fontSize={10}
                        interval={0}
                        angle={-12}
                        textAnchor="end"
                        height={36}
                      />
                      <YAxis stroke={CHART_COLORS.axis} fontSize={10} />
                      <Tooltip
                        cursor={CHART_BAR_CURSOR}
                        contentStyle={CHART_TOOLTIP_STYLE}
                      />
                      <Bar dataKey="count" fill={CHART_COLORS.info} name="Events" radius={[2, 2, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </Card>

          <Card className="lg:col-span-3">
            <CardHeader
              title="Entity & Alert Posture"
              subtitle="Inventory mix & alert state counts"
            />
            <div className="p-4 space-y-3 text-xs">
              <div>
                <p className="text-[10px] uppercase tracking-wider text-[#687586] mb-1.5">
                  Entity Breakdown
                </p>
                {entityBreakdown.length === 0 ? (
                  <p className="text-[11px] text-[#687586]">No entities indexed yet.</p>
                ) : (
                  <div className="space-y-1">
                    {entityBreakdown.slice(0, 5).map((item) => (
                      <div key={item.type} className="flex items-center justify-between text-[11px]">
                        <span className="text-[#929EAD] capitalize truncate">{item.type.replace(/_/g, " ")}</span>
                        <span className="font-mono text-[#E2E8F0] tabular-nums">{item.count.toLocaleString()}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="pt-2 border-t border-[#28313D]">
                <p className="text-[10px] uppercase tracking-wider text-[#687586] mb-1.5">
                  Anomalies by Severity
                </p>
                {severityBreakdown.length === 0 ? (
                  <p className="text-[11px] text-[#687586]">Zero findings recorded.</p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {severityBreakdown.map((s) => (
                      <span
                        key={s.severity}
                        className="px-2 py-0.5 rounded bg-[#0D1117] border border-[#28313D] text-[10px] text-[#E2E8F0] tabular-nums"
                      >
                        {s.severity}: <strong>{s.count}</strong>
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {alertStatusEntries.length > 0 && (
                <div className="pt-2 border-t border-[#28313D]">
                  <p className="text-[10px] uppercase tracking-wider text-[#687586] mb-1.5">
                    Alert Workflow
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {alertStatusEntries.map(([st, cnt]) => (
                      <span
                        key={st}
                        className="px-2 py-0.5 rounded bg-[#0D1117] border border-[#28313D] text-[10px] text-[#929EAD] tabular-nums"
                      >
                        {st.replace("_", " ")}: <strong className="text-[#E2E8F0]">{cnt}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </Card>
        </div>
      )}

      {/* High-Risk Entities Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="overflow-hidden">
          <CardHeader title="Highest-Risk Users" subtitle="Click row to inspect entity" />
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider border-b border-[#28313D]">
                <tr>
                  <th className="px-2.5 py-2">Identity</th>
                  <th className="px-2 py-2 text-right">Risk</th>
                  <th className="px-2 py-2">Level</th>
                  <th className="px-2.5 py-2 text-right">Sig</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#28313D]/60">
                {overview.high_risk_users.length === 0 ? (
                  <tr>
                    <td colSpan={4}>
                      <EmptyState title="No user risk scores recorded yet." />
                    </td>
                  </tr>
                ) : (
                  overview.high_risk_users.map((u) => (
                    <tr
                      key={u.entity_key_hash}
                      tabIndex={0}
                      onClick={() => onSelectEntity(u.entity_key_hash)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          onSelectEntity(u.entity_key_hash);
                        }
                      }}
                      className="hover:bg-[#1A222C] cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C]"
                    >
                      <td
                        className="px-2.5 py-2 font-mono text-[#5B9E9A] max-w-[115px] truncate"
                        title={entityDisplay(u.entity_key_hash, u.display_label)}
                      >
                        {entityDisplay(u.entity_key_hash, u.display_label)}
                      </td>
                      <td className="px-2 py-2 text-right font-semibold text-[#E2E8F0] tabular-nums">
                        {u.risk_score}
                      </td>
                      <td className="px-2 py-2">
                        <SeverityBadge severity={u.risk_level} />
                      </td>
                      <td className="px-2.5 py-2 text-right text-[#929EAD] tabular-nums">
                        {u.deduplicated_signal_count}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>

        <Card className="overflow-hidden">
          <CardHeader title="Highest-Risk IPs" subtitle="Click row to open IP intelligence" />
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider border-b border-[#28313D]">
                <tr>
                  <th className="px-2.5 py-2">IP Endpoint</th>
                  <th className="px-2 py-2 text-right">Risk</th>
                  <th className="px-2 py-2">Level</th>
                  <th className="px-2.5 py-2 text-right">Sig</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#28313D]/60">
                {!overview.high_risk_ips || overview.high_risk_ips.length === 0 ? (
                  <tr>
                    <td colSpan={4}>
                      <EmptyState title="No IP risk scores recorded yet." />
                    </td>
                  </tr>
                ) : (
                  overview.high_risk_ips.map((ip) => {
                    const selectIpRow = () =>
                      onSelectIp ? onSelectIp(ip.entity_key_hash) : onSelectEntity(ip.entity_key_hash);
                    return (
                    <tr
                      key={ip.entity_key_hash}
                      tabIndex={0}
                      onClick={selectIpRow}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          selectIpRow();
                        }
                      }}
                      className="hover:bg-[#1A222C] cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C]"
                    >
                      <td
                        className="px-2.5 py-2 font-mono text-[#5B9E9A] max-w-[115px] truncate"
                        title={entityDisplay(ip.entity_key_hash, ip.display_label)}
                      >
                        {entityDisplay(ip.entity_key_hash, ip.display_label)}
                      </td>
                      <td className="px-2 py-2 text-right font-semibold text-[#E2E8F0] tabular-nums">
                        {ip.risk_score}
                      </td>
                      <td className="px-2 py-2">
                        <SeverityBadge severity={ip.risk_level} />
                      </td>
                      <td className="px-2.5 py-2 text-right text-[#929EAD] tabular-nums">
                        {ip.deduplicated_signal_count}
                      </td>
                    </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </Card>

        <Card className="overflow-hidden">
          <CardHeader title="Highest-Risk Hosts" subtitle="Click row to inspect host baseline" />
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider border-b border-[#28313D]">
                <tr>
                  <th className="px-2.5 py-2">Host / Server</th>
                  <th className="px-2 py-2 text-right">Risk</th>
                  <th className="px-2 py-2">Level</th>
                  <th className="px-2.5 py-2 text-right">Sig</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#28313D]/60">
                {overview.high_risk_hosts.length === 0 ? (
                  <tr>
                    <td colSpan={4}>
                      <EmptyState title="No host risk scores recorded yet." />
                    </td>
                  </tr>
                ) : (
                  overview.high_risk_hosts.map((h) => (
                    <tr
                      key={h.entity_key_hash}
                      tabIndex={0}
                      onClick={() => onSelectEntity(h.entity_key_hash)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          onSelectEntity(h.entity_key_hash);
                        }
                      }}
                      className="hover:bg-[#1A222C] cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C]"
                    >
                      <td
                        className="px-2.5 py-2 font-mono text-[#5B9E9A] max-w-[115px] truncate"
                        title={entityDisplay(h.entity_key_hash, h.display_label)}
                      >
                        {entityDisplay(h.entity_key_hash, h.display_label)}
                      </td>
                      <td className="px-2 py-2 text-right font-semibold text-[#E2E8F0] tabular-nums">
                        {h.risk_score}
                      </td>
                      <td className="px-2 py-2">
                        <SeverityBadge severity={h.risk_level} />
                      </td>
                      <td className="px-2.5 py-2 text-right text-[#929EAD] tabular-nums">
                        {h.deduplicated_signal_count}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      {/* MITRE ATT&CK Coverage */}
      {overview.mitre_tactics && overview.mitre_tactics.length > 0 && (
        <Card>
          <CardHeader
            title="Detected MITRE ATT&CK Tactics & Techniques"
            icon={<ShieldAlert className="w-4 h-4" />}
          />
          <div className="p-4 flex flex-wrap gap-2">
            {overview.mitre_tactics.map((m) => (
              <div
                key={m.technique_id}
                className="px-2.5 py-1.5 rounded bg-[#0D1117] border border-[#28313D] text-xs flex items-center gap-2"
              >
                <span className="font-mono text-[#C89A4B] font-semibold">{m.technique_id}</span>
                <span className="text-[#E2E8F0]">{m.technique_name}</span>
                <span className="text-[#687586] text-[11px]">({m.tactic})</span>
                <span className="px-1.5 py-0.5 rounded bg-[#1A222C] text-[#5B9E9A] text-[11px] font-semibold tabular-nums">
                  {m.count}
                </span>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Recent Anomaly Signals */}
      <Card className="overflow-hidden">
        <CardHeader
          title="Recent Behavioral Anomaly Signals"
          subtitle="Latest findings across active detectors (UTC)"
        />
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[#10151C] text-[10px] text-[#687586] uppercase tracking-wider border-b border-[#28313D]">
              <tr>
                <th className="px-4 py-2">Window Start (UTC)</th>
                <th className="px-3 py-2">Entity</th>
                <th className="px-3 py-2">Detector</th>
                <th className="px-3 py-2">Type</th>
                <th className="px-3 py-2">Severity</th>
                <th className="px-4 py-2">Explanation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#28313D]/60">
              {overview.recent_anomalies.length === 0 ? (
                <tr>
                  <td colSpan={6}>
                    <EmptyState title="No behavioral anomalies detected yet." />
                  </td>
                </tr>
              ) : (
                overview.recent_anomalies.map((a) => (
                  <tr
                    key={a.anomaly_id}
                    tabIndex={0}
                    onClick={() => onSelectEntity(a.entity_key_hash)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onSelectEntity(a.entity_key_hash);
                      }
                    }}
                    className="hover:bg-[#1A222C] cursor-pointer transition-colors focus:outline-none focus:bg-[#1A222C]"
                  >
                    <td className="px-4 py-2 font-mono text-[#929EAD] whitespace-nowrap">
                      {formatUtcTimestamp(a.window_start)}
                    </td>
                    <td
                      className="px-3 py-2 font-mono text-[#5B9E9A] max-w-[160px] truncate"
                      title={entityDisplay(a.entity_key_hash, a.display_label)}
                    >
                      {entityDisplay(a.entity_key_hash, a.display_label)}
                    </td>
                    <td className="px-3 py-2 uppercase text-[11px] text-[#929EAD]">
                      {a.detector_type}
                    </td>
                    <td className="px-3 py-2 text-[#E2E8F0] whitespace-nowrap">
                      {a.anomaly_type}
                    </td>
                    <td className="px-3 py-2">
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td className="px-4 py-2 text-[#929EAD] max-w-md truncate" title={a.reason}>
                      {a.reason}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
