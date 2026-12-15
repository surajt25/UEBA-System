import { useEffect, useState, type ReactNode } from "react";
import { Calendar, Clock } from "lucide-react";
import type { FeatureWindow } from "../types/ueba";
import { parseCustomUtcBounds } from "./behavioralActivityState";
import { Button, INPUT_CLS, SELECT_CLS } from "./ui/Primitives";

export type TimePreset = "24h" | "7d" | "30d" | "60d" | "90d" | "all" | "custom";
export type ChartResolution = "auto" | "15" | "60" | "360" | "1440";

export interface TimeRangeState {
  preset: TimePreset;
  customStart: string; // YYYY-MM-DD or YYYY-MM-DDTHH:mm (UTC)
  customEnd: string;   // YYYY-MM-DD or YYYY-MM-DDTHH:mm (UTC)
  resolution: ChartResolution;
}

export function defaultTimeRange(preset: TimePreset = "30d"): TimeRangeState {
  const now = new Date();
  const endStr = now.toISOString().slice(0, 10);
  const days = preset === "24h" ? 1 : preset === "7d" ? 7 : preset === "60d" ? 60 : preset === "90d" ? 90 : 30;
  const startDt = new Date(now.getTime() - days * 24 * 60 * 60 * 1000);
  return {
    preset,
    customStart: startDt.toISOString().slice(0, 10),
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
    const parsed = parseCustomUtcBounds(range.customStart, range.customEnd);
    if (parsed.valid) {
      return {
        start_time: parsed.startIso,
        end_time: parsed.endIso,
        label: parsed.label,
        spanHours: parsed.spanHours,
        limit: 6000,
      };
    }
    return {
      label: "Custom Range (UTC)",
      spanHours: null,
      limit: 6000,
    };
  }

  const presetDays: Record<Exclude<TimePreset, "all" | "custom">, number> = {
    "24h": 1,
    "7d": 7,
    "30d": 30,
    "60d": 60,
    "90d": 90,
  };
  const days = presetDays[range.preset];
  const endDt = new Date(referenceNow);
  const startDt = new Date(endDt.getTime() - days * 24 * 60 * 60 * 1000);
  const labels: Record<Exclude<TimePreset, "all" | "custom">, string> = {
    "24h": "Last 24 Hours",
    "7d": "Last 7 Days",
    "30d": "Last 30 Days",
    "60d": "Last 60 Days",
    "90d": "Last 90 Days",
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
  extraControls?: ReactNode;
  summaryText?: string;
}

export const PERIOD_OPTIONS: Array<{ id: TimePreset; label: string }> = [
  { id: "24h", label: "Last 24 Hours" },
  { id: "7d", label: "Last 7 Days" },
  { id: "30d", label: "Last 30 Days" },
  { id: "60d", label: "Last 60 Days" },
  { id: "90d", label: "Last 90 Days" },
  { id: "all", label: "All Stored History" },
  { id: "custom", label: "Custom Range" },
];

export function TimeRangeSelector({
  value,
  onChange,
  showResolution = false,
  sources,
  selectedSource = "",
  onSourceChange,
  extraControls,
  summaryText,
}: TimeRangeSelectorProps) {
  const [customOpen, setCustomOpen] = useState(false);
  const [draftStart, setDraftStart] = useState(() => value.customStart.slice(0, 10));
  const [draftEnd, setDraftEnd] = useState(() => value.customEnd.slice(0, 10));
  const [draftError, setDraftError] = useState<string | null>(null);

  useEffect(() => {
    setDraftStart(value.customStart.slice(0, 10));
    setDraftEnd(value.customEnd.slice(0, 10));
  }, [value.customStart, value.customEnd]);

  function handlePeriodSelect(nextPreset: TimePreset) {
    if (nextPreset === "custom") {
      setDraftStart(value.customStart.slice(0, 10));
      setDraftEnd(value.customEnd.slice(0, 10));
      setDraftError(null);
      setCustomOpen(true);
      return;
    }
    setCustomOpen(false);
    setDraftError(null);
    onChange({ ...value, preset: nextPreset });
  }

  function handleApplyCustom() {
    const parsed = parseCustomUtcBounds(draftStart, draftEnd);
    if (!parsed.valid) {
      setDraftError(parsed.error);
      return;
    }
    setDraftError(null);
    setCustomOpen(false);
    onChange({
      ...value,
      preset: "custom",
      customStart: draftStart,
      customEnd: draftEnd,
    });
  }

  function handleCancelCustom() {
    setDraftStart(value.customStart.slice(0, 10));
    setDraftEnd(value.customEnd.slice(0, 10));
    setDraftError(null);
    setCustomOpen(false);
  }

  const selectValue: TimePreset = customOpen ? "custom" : value.preset;

  return (
    <div className="px-3.5 py-2.5 rounded-md bg-[#151B23] border border-[#28313D] space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-[11px] text-[#929EAD] font-medium">
            <Calendar className="w-3.5 h-3.5 text-[#5B9E9A]" />
            <span>Period (UTC)</span>
            <select
              aria-label="Period (UTC)"
              value={selectValue}
              onChange={(e) => handlePeriodSelect(e.target.value as TimePreset)}
              className={SELECT_CLS}
            >
              {PERIOD_OPTIONS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>

          {value.preset === "custom" && !customOpen && (
            <Button
              type="button"
              variant="secondary"
              size="xs"
              onClick={() => {
                setDraftStart(value.customStart.slice(0, 10));
                setDraftEnd(value.customEnd.slice(0, 10));
                setDraftError(null);
                setCustomOpen(true);
              }}
            >
              Edit Dates
            </Button>
          )}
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
          {extraControls}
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

      {customOpen && (
        <div
          className="flex flex-wrap items-end gap-3 pt-2 border-t border-[#28313D] text-xs"
          aria-label="Custom UTC Date Range"
        >
          <label className="flex flex-col gap-1 text-[#929EAD]">
            <span className="text-[11px]">Start Date (UTC)</span>
            <input
              type="date"
              aria-label="Start Date (UTC)"
              value={draftStart}
              onChange={(e) => {
                setDraftStart(e.target.value);
                setDraftError(null);
              }}
              className={INPUT_CLS}
            />
          </label>
          <label className="flex flex-col gap-1 text-[#929EAD]">
            <span className="text-[11px]">End Date (UTC)</span>
            <input
              type="date"
              aria-label="End Date (UTC)"
              value={draftEnd}
              onChange={(e) => {
                setDraftEnd(e.target.value);
                setDraftError(null);
              }}
              className={INPUT_CLS}
            />
          </label>
          <div className="flex items-center gap-2">
            <Button type="button" variant="primary" size="xs" onClick={handleApplyCustom}>
              Apply
            </Button>
            <Button type="button" variant="secondary" size="xs" onClick={handleCancelCustom}>
              Cancel
            </Button>
          </div>
          {draftError && (
            <p className="text-[11px] text-[#E59898] w-full" role="alert">
              {draftError}
            </p>
          )}
        </div>
      )}

      {summaryText && (
        <p className="text-[11px] text-[#687586] tabular-nums">{summaryText}</p>
      )}
    </div>
  );
}
