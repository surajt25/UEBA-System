import { Calendar, Clock } from "lucide-react";
import type { FeatureWindow } from "../types/ueba";
import { INPUT_CLS, SELECT_CLS } from "./ui/Primitives";

export type TimePreset = "24h" | "7d" | "30d" | "60d" | "all" | "custom";
export type ChartResolution = "auto" | "15" | "60" | "360" | "1440";

export interface TimeRangeState {
  preset: TimePreset;
  customStart: string; // YYYY-MM-DDTHH:mm (UTC)
  customEnd: string;   // YYYY-MM-DDTHH:mm (UTC)
  resolution: ChartResolution;
}

export function defaultTimeRange(preset: TimePreset = "7d"): TimeRangeState {
  const now = new Date();
  const endStr = now.toISOString().slice(0, 16);
  const startDt = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
  return {
    preset,
    customStart: startDt.toISOString().slice(0, 16),
    customEnd: endStr,
    resolution: "auto",
  };
}

export function resolveTimeRangeQuery(
  range: TimeRangeState,
  referenceNow: Date = new Date()
): {
  start_time?: string;
  end_time?: string;
  label: string;
  spanHours: number | null;
  limit: number;
} {
  if (range.preset === "all") {
    return { label: "All Stored History", spanHours: null, limit: 6000 };
  }
  if (range.preset === "custom") {
    const startIso = range.customStart ? `${range.customStart}:00Z` : undefined;
    const endIso = range.customEnd ? `${range.customEnd}:00Z` : undefined;
    let spanHours: number | null = null;
    if (startIso && endIso) {
      const diffMs = Date.parse(endIso) - Date.parse(startIso);
      if (Number.isFinite(diffMs) && diffMs > 0) {
        spanHours = diffMs / (1000 * 60 * 60);
      }
    }
    return {
      start_time: startIso,
      end_time: endIso,
      label:
        range.customStart && range.customEnd
          ? `${range.customStart.replace("T", " ")} → ${range.customEnd.replace("T", " ")} UTC`
          : "Custom Range (UTC)",
      spanHours,
      limit: 6000,
    };
  }

  const presetDays: Record<Exclude<TimePreset, "all" | "custom">, number> = {
    "24h": 1,
    "7d": 7,
    "30d": 30,
    "60d": 60,
  };
  const days = presetDays[range.preset];
  const endDt = new Date(referenceNow);
  const startDt = new Date(endDt.getTime() - days * 24 * 60 * 60 * 1000);
  const labels: Record<Exclude<TimePreset, "all" | "custom">, string> = {
    "24h": "Last 24 Hours",
    "7d": "Last 7 Days",
    "30d": "Last 30 Days",
    "60d": "Last 60 Days",
  };
  return {
    start_time: startDt.toISOString(),
    end_time: endDt.toISOString(),
    label: labels[range.preset],
    spanHours: days * 24,
    limit: Math.min(6000, Math.max(200, days * 96 + 96)),
  };
}

export function resolveBucketMinutes(
  range: TimeRangeState,
  windows: FeatureWindow[]
): number {
  if (range.resolution !== "auto") {
    return Number(range.resolution);
  }
  const resolved = resolveTimeRangeQuery(range);
  let spanHours = resolved.spanHours;
  if (spanHours === null && windows.length >= 2) {
    const first = Date.parse(windows[0].window_start);
    const last = Date.parse(windows[windows.length - 1].window_start);
    if (Number.isFinite(first) && Number.isFinite(last) && last > first) {
      spanHours = (last - first) / (1000 * 60 * 60);
    }
  }
  if (spanHours === null || spanHours <= 36) return 15;
  if (spanHours <= 24 * 10) return 60;
  if (spanHours <= 24 * 35) return 360;
  return 1440;
}

export function formatResolutionLabel(bucketMinutes: number): string {
  if (bucketMinutes < 60) return `${bucketMinutes}m`;
  if (bucketMinutes < 1440) return `${bucketMinutes / 60}h`;
  return "1d";
}

export interface AggregatedTrendPoint {
  bucketIso: string;
  window: string;
  events: number;
  failedLogons: number;
  networkAndFw: number;
  processAndFile: number;
  authSuccess: number;
  fwBlocked: number;
  dnsNxdomain: number;
}

export function aggregateFeatureTrend(
  windows: FeatureWindow[],
  bucketMinutes: number
): AggregatedTrendPoint[] {
  const bucketMs = bucketMinutes * 60 * 1000;
  const grouped = new Map<number, AggregatedTrendPoint>();

  for (const w of windows) {
    const ms = Date.parse(w.window_start);
    if (!Number.isFinite(ms)) continue;
    const aligned = Math.floor(ms / bucketMs) * bucketMs;
    const iso = new Date(aligned).toISOString();
    const label =
      bucketMinutes >= 1440
        ? iso.slice(5, 10)
        : `${iso.slice(5, 10)} ${iso.slice(11, 16)}`;

    let cur = grouped.get(aligned);
    if (!cur) {
      cur = {
        bucketIso: iso,
        window: label,
        events: 0,
        failedLogons: 0,
        networkAndFw: 0,
        processAndFile: 0,
        authSuccess: 0,
        fwBlocked: 0,
        dnsNxdomain: 0,
      };
      grouped.set(aligned, cur);
    }

    cur.events += w.event_count ?? 0;
    cur.failedLogons += (w.counters.failed_logons ?? 0) + (w.counters.ip_auth_failures ?? 0);
    cur.authSuccess += (w.counters.successful_logons ?? 0) + (w.counters.ip_auth_success ?? 0);
    cur.fwBlocked += (w.counters.firewall_blocked ?? 0) + (w.counters.ip_firewall_blocked ?? 0);
    cur.dnsNxdomain +=
      (w.counters.dns_nxdomain_responses ?? 0) + (w.counters.ip_dns_nxdomain ?? 0);
    cur.networkAndFw +=
      (w.counters.network_connections ?? 0) +
      (w.counters.firewall_events ?? 0) +
      (w.counters.dns_queries ?? 0) +
      (w.counters.ip_outbound_connections ?? 0) +
      (w.counters.ip_inbound_connections ?? 0);
    cur.processAndFile +=
      (w.counters.endpoint_events ?? 0) +
      (w.counters.script_executions ?? 0) +
      (w.counters.file_events ?? 0);
  }

  return Array.from(grouped.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([, v]) => v);
}

interface TimeRangeSelectorProps {
  value: TimeRangeState;
  onChange: (next: TimeRangeState) => void;
  showResolution?: boolean;
  sources?: string[];
  selectedSource?: string;
  onSourceChange?: (sourceId: string) => void;
  summaryText?: string;
}

const PRESETS: Array<{ id: TimePreset; label: string }> = [
  { id: "24h", label: "24h" },
  { id: "7d", label: "7d" },
  { id: "30d", label: "30d" },
  { id: "60d", label: "60d" },
  { id: "all", label: "All Stored" },
  { id: "custom", label: "Custom" },
];

export function TimeRangeSelector({
  value,
  onChange,
  showResolution = false,
  sources,
  selectedSource = "",
  onSourceChange,
  summaryText,
}: TimeRangeSelectorProps) {
  return (
    <div className="px-3.5 py-2.5 rounded-md bg-[#151B23] border border-[#28313D] space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1">
          <span className="inline-flex items-center gap-1.5 text-[11px] text-[#929EAD] mr-1.5 font-medium">
            <Calendar className="w-3.5 h-3.5 text-[#5B9E9A]" />
            Period (UTC)
          </span>
          <div className="inline-flex rounded bg-[#0D1117] border border-[#28313D] p-0.5">
            {PRESETS.map((p) => {
              const active = value.preset === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => onChange({ ...value, preset: p.id })}
                  className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-[#5B9E9A] ${
                    active
                      ? "bg-[#1A222C] text-[#5B9E9A] border border-[#28313D]"
                      : "text-[#929EAD] hover:text-[#E2E8F0] border border-transparent"
                  }`}
                >
                  {p.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {sources && sources.length > 0 && onSourceChange && (
            <select
              aria-label="Filter source"
              value={selectedSource}
              onChange={(e) => onSourceChange(e.target.value)}
              className={SELECT_CLS}
            >
              <option value="">All Sources ({sources.length})</option>
              {sources.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          )}
          {showResolution && (
            <label className="inline-flex items-center gap-1.5 text-[11px] text-[#929EAD]">
              <Clock className="w-3.5 h-3.5 text-[#687586]" />
              <span>Bucket</span>
              <select
                aria-label="Chart bucket resolution"
                value={value.resolution}
                onChange={(e) =>
                  onChange({ ...value, resolution: e.target.value as ChartResolution })
                }
                className={SELECT_CLS}
              >
                <option value="auto">Auto</option>
                <option value="15">15 min</option>
                <option value="60">1 hour</option>
                <option value="360">6 hours</option>
                <option value="1440">1 day</option>
              </select>
            </label>
          )}
        </div>
      </div>

      {value.preset === "custom" && (
        <div className="flex flex-wrap items-center gap-3 pt-2 border-t border-[#28313D] text-xs">
          <label className="flex items-center gap-1.5 text-[#929EAD]">
            <span className="text-[11px]">From (UTC)</span>
            <input
              type="datetime-local"
              value={value.customStart}
              onChange={(e) => onChange({ ...value, customStart: e.target.value })}
              className={INPUT_CLS}
            />
          </label>
          <label className="flex items-center gap-1.5 text-[#929EAD]">
            <span className="text-[11px]">To (UTC)</span>
            <input
              type="datetime-local"
              value={value.customEnd}
              onChange={(e) => onChange({ ...value, customEnd: e.target.value })}
              className={INPUT_CLS}
            />
          </label>
        </div>
      )}

      {summaryText && (
        <p className="text-[11px] text-[#687586] tabular-nums">{summaryText}</p>
      )}
    </div>
  );
}
