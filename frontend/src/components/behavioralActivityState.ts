import type { TimeRangeState } from "./TimeRangeSelector.tsx";
import type { BehavioralActivityDataQuality } from "../types/ueba.ts";

export type DataQualityTone =
  | "verified"
  | "origin"
  | "partial"
  | "legacy"
  | "missing"
  | "invalid"
  | "unknown"
  | "unavailable";

export interface DataQualityPresentation {
  status: string;
  label: string;
  description: string;
  tone: DataQualityTone;
  badgeClass: string;
  isVerified: boolean;
  ariaLabel: string;
}

const KNOWN_QUALITY_PRESENTATIONS: Record<string, Omit<DataQualityPresentation, "status" | "ariaLabel">> = {
  verified_complete: {
    label: "Verified Complete",
    description: "Matching behavioral window and explicit completeness verification passed.",
    tone: "verified",
    badgeClass: "bg-[#14241E] text-[#79C29F] border-[#2A4D3E]",
    isVerified: true,
  },
  complete_by_origin: {
    label: "Complete by Origin",
    description: "Assumed complete from event-level ingestion origin, not independently verified.",
    tone: "origin",
    badgeClass: "bg-[#16222C] text-[#8BB4CE] border-[#2C4557]",
    isVerified: false,
  },
  partial: {
    label: "Partial Data",
    description: "Underlying aggregation, dimension, or slice coverage is partial or truncated.",
    tone: "partial",
    badgeClass: "bg-[#262014] text-[#D8B56C] border-[#574724]",
    isVerified: false,
  },
  legacy_unverified: {
    label: "Legacy Unverified",
    description: "Historical aggregation record without persisted completeness metadata.",
    tone: "legacy",
    badgeClass: "bg-[#241E14] text-[#C89A4B] border-[#4A3B20]",
    isVerified: false,
  },
  missing_window: {
    label: "Missing Window",
    description: "No matching behavioral window record was found for this finding.",
    tone: "missing",
    badgeClass: "bg-[#1B212E] text-[#9EB2D4] border-[#333F57]",
    isVerified: false,
  },
  invalid_provenance: {
    label: "Invalid Provenance",
    description: "Provenance metadata, time window, interval, or coverage evidence is invalid or conflicting.",
    tone: "invalid",
    badgeClass: "bg-[#2A181B] text-[#E59898] border-[#613135]",
    isVerified: false,
  },
  unknown: {
    label: "Unknown",
    description: "Available provenance evidence is insufficient to verify completeness.",
    tone: "unknown",
    badgeClass: "bg-[#1A222C] text-[#929EAD] border-[#28313D]",
    isVerified: false,
  },
};

export function resolveDataQualityPresentation(
  dataQuality?: BehavioralActivityDataQuality | null
): DataQualityPresentation {
  if (!dataQuality || typeof dataQuality !== "object" || !dataQuality.status) {
    const label = "Unavailable";
    const description = "Data quality and provenance metadata was not supplied.";
    return {
      status: "unavailable",
      label,
      description,
      tone: "unavailable",
      badgeClass: "bg-[#12171E] text-[#687586] border-[#232B36]",
      isVerified: false,
      ariaLabel: `Data quality: ${label}. ${description}`,
    };
  }

  const rawStatus = String(dataQuality.status).trim().toLowerCase();
  const known = KNOWN_QUALITY_PRESENTATIONS[rawStatus];
  if (known) {
    return {
      status: rawStatus,
      ...known,
      ariaLabel: `Data quality: ${known.label}. ${known.description}`,
    };
  }

  const fallbackLabel = "Unknown";
  const fallbackDesc = `Unrecognized data quality status (${rawStatus}).`;
  return {
    status: rawStatus,
    label: fallbackLabel,
    description: fallbackDesc,
    tone: "unknown",
    badgeClass: "bg-[#1A222C] text-[#929EAD] border-[#28313D]",
    isVerified: false,
    ariaLabel: `Data quality: ${fallbackLabel}. ${fallbackDesc}`,
  };
}

export type ResolvedRangeResult =
  | { valid: true; start_time?: string; end_time?: string; label: string }
  | { valid: false; error: string };

export function resolveDynamicTimeRange(
  timeRange: TimeRangeState,
  now: Date = new Date()
): ResolvedRangeResult {
  if (timeRange.preset === "all") {
    return { valid: true, label: "All Stored History" };
  }
  if (timeRange.preset === "custom") {
    if (!timeRange.customStart || !timeRange.customEnd) {
      return { valid: false, error: "Select both From (UTC) and To (UTC) timestamps." };
    }
    const startMs = Date.parse(`${timeRange.customStart}:00Z`);
    const endMs = Date.parse(`${timeRange.customEnd}:00Z`);
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || startMs >= endMs) {
      return {
        valid: false,
        error: "Custom start time must be earlier than end time (UTC).",
      };
    }
    return {
      valid: true,
      start_time: new Date(startMs).toISOString(),
      end_time: new Date(endMs).toISOString(),
      label: `${timeRange.customStart.replace("T", " ")} → ${timeRange.customEnd.replace("T", " ")} UTC`,
    };
  }

  const presetDays: Record<"24h" | "7d" | "30d" | "60d", number> = {
    "24h": 1,
    "7d": 7,
    "30d": 30,
    "60d": 60,
  };
  const labels: Record<"24h" | "7d" | "30d" | "60d", string> = {
    "24h": "Last 24 Hours",
    "7d": "Last 7 Days",
    "30d": "Last 30 Days",
    "60d": "Last 60 Days",
  };
  const days = presetDays[timeRange.preset];
  const endDt = new Date(now);
  const startDt = new Date(endDt.getTime() - days * 24 * 60 * 60 * 1000);
  return {
    valid: true,
    start_time: startDt.toISOString(),
    end_time: endDt.toISOString(),
    label: labels[timeRange.preset],
  };
}

export function clampPageForTotal(page: number, total: number, pageSize: number): number {
  if (total <= 0 || pageSize <= 0) return 1;
  const maxPage = Math.max(1, Math.ceil(total / pageSize));
  return Math.min(Math.max(1, page), maxPage);
}

export type PollerRunResult<T> =
  | { status: "skipped" }
  | { status: "aborted" }
  | { status: "success"; data: T }
  | { status: "error"; background: boolean; message: string };

export function createBehavioralPoller<T>(
  fetcher: (opts: { signal: AbortSignal }) => Promise<T>
) {
  let inFlight = false;
  let activeController: AbortController | null = null;

  return {
    isInFlight: () => inFlight,
    abort: () => {
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
      inFlight = false;
    },
    run: async ({ background = false }: { background?: boolean } = {}): Promise<
      PollerRunResult<T>
    > => {
      if (background && inFlight) {
        return { status: "skipped" };
      }
      if (!background && activeController) {
        activeController.abort();
      }
      const controller = new AbortController();
      activeController = controller;
      inFlight = true;
      try {
        const data = await fetcher({ signal: controller.signal });
        if (controller.signal.aborted) {
          return { status: "aborted" };
        }
        return { status: "success", data };
      } catch (err) {
        if (controller.signal.aborted || (err instanceof DOMException && err.name === "AbortError")) {
          return { status: "aborted" };
        }
        const message = err instanceof Error && err.message ? err.message : "Request failed.";
        return { status: "error", background, message };
      } finally {
        if (activeController === controller) {
          activeController = null;
          inFlight = false;
        }
      }
    },
  };
}
