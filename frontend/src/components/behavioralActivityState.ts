import type { TimeRangeState } from "./TimeRangeSelector.tsx";
import type {
  BehavioralActivityDataQuality,
  BehavioralQualitySummary,
  BehavioralRemediationEligibility,
} from "../types/ueba.ts";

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

export const CANONICAL_QUALITY_STATUSES = [
  "verified_complete",
  "complete_by_origin",
  "partial",
  "legacy_unverified",
  "missing_window",
  "invalid_provenance",
  "unknown",
  "unavailable",
] as const;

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
  unavailable: {
    label: "Unavailable",
    description: "Data quality and provenance metadata was not supplied.",
    tone: "unavailable",
    badgeClass: "bg-[#12171E] text-[#687586] border-[#232B36]",
    isVerified: false,
  },
};

export function resolveQualityStatusPresentation(
  rawStatusInput?: string | null
): DataQualityPresentation {
  if (!rawStatusInput || !String(rawStatusInput).trim()) {
    const u = KNOWN_QUALITY_PRESENTATIONS.unavailable;
    return {
      status: "unavailable",
      ...u,
      ariaLabel: `Data quality: ${u.label}. ${u.description}`,
    };
  }
  const rawStatus = String(rawStatusInput).trim().toLowerCase();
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

export function resolveDataQualityPresentation(
  dataQuality?: BehavioralActivityDataQuality | null
): DataQualityPresentation {
  if (!dataQuality || typeof dataQuality !== "object" || !dataQuality.status) {
    return resolveQualityStatusPresentation("unavailable");
  }
  return resolveQualityStatusPresentation(dataQuality.status);
}

export interface QualityDistributionItem extends DataQualityPresentation {
  count: number;
  percentage: number;
}

export function buildQualityDistributionItems(
  byQuality?: BehavioralQualitySummary | null
): QualityDistributionItem[] {
  const sourceMap = byQuality && typeof byQuality === "object" ? byQuality : {};
  const keys: string[] = [...CANONICAL_QUALITY_STATUSES];
  for (const k of Object.keys(sourceMap)) {
    if (!keys.includes(k)) {
      keys.push(k);
    }
  }
  const totalCount = keys.reduce((acc, k) => {
    const raw = sourceMap[k];
    return acc + (typeof raw === "number" && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 0);
  }, 0);

  return keys.map((k) => {
    const pres = resolveQualityStatusPresentation(k);
    const raw = sourceMap[k];
    const count = typeof raw === "number" && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 0;
    const percentage = totalCount > 0 ? Math.round((count / totalCount) * 100) : 0;
    return {
      ...pres,
      count,
      percentage,
    };
  });
}

const KNOWN_COVERAGE_REASONS: Record<string, string> = {
  incomplete_coverage: "Some expected source coverage was not completed.",
  partial_coverage: "Only part of the expected source interval was processed.",
  cancelled_processing: "Processing was cancelled before completion.",
  missing_dimensions: "One or more expected aggregation dimensions are missing.",
  aggregation_truncated: "Aggregation results were truncated and may not represent the full source dataset.",
  coverage_unavailable: "Coverage metadata could not be retrieved.",
  invalid_coverage_metadata: "Stored coverage metadata could not be validated.",
};

export interface CoverageReasonPresentation {
  code: string;
  description: string | null;
}

export function resolveCoverageReasonPresentation(code: string): CoverageReasonPresentation {
  const clean = String(code || "").trim();
  return {
    code: clean,
    description: KNOWN_COVERAGE_REASONS[clean] ?? null,
  };
}

export interface RemediationPresentation {
  status: string;
  label: string;
  reasonText: string;
  reasonCode: string | null;
  automatedActionAvailable: boolean;
  badgeClass: string;
}

const KNOWN_REMEDIATION_LABELS: Record<
  string,
  { label: string; badgeClass: string; defaultReason: string }
> = {
  eligible_retry: {
    label: "Retry Eligible",
    badgeClass: "bg-[#262014] text-[#D8B56C] border-[#574724]",
    defaultReason: "The analysis planner marks this incomplete slice eligible for retry.",
  },
  requires_full_reaggregation: {
    label: "Full Reaggregation Required",
    badgeClass: "bg-[#291D16] text-[#DFAA7B] border-[#5D3F2A]",
    defaultReason: "Incremental retry would skip this slice; full reaggregation is required.",
  },
  not_needed: {
    label: "No Remediation Needed",
    badgeClass: "bg-[#14241E] text-[#79C29F] border-[#2A4D3E]",
    defaultReason: "No remediation is required for this finding.",
  },
  not_applicable: {
    label: "Not Applicable",
    badgeClass: "bg-[#1A222C] text-[#929EAD] border-[#28313D]",
    defaultReason: "Automated retry assessment is not applicable to invalid provenance.",
  },
  unknown: {
    label: "Eligibility Unknown",
    badgeClass: "bg-[#1B212E] text-[#9EB2D4] border-[#333F57]",
    defaultReason: "Insufficient provenance or coverage evidence to determine remediation eligibility.",
  },
};

export function resolveRemediationPresentation(
  eligibility?: BehavioralRemediationEligibility | null
): RemediationPresentation | null {
  if (!eligibility || typeof eligibility !== "object" || !eligibility.status) {
    return null;
  }
  const st = String(eligibility.status).trim().toLowerCase();
  const known = KNOWN_REMEDIATION_LABELS[st] ?? KNOWN_REMEDIATION_LABELS.unknown;
  return {
    status: st,
    label: known.label,
    reasonText: known.defaultReason,
    reasonCode: eligibility.reason_code ? String(eligibility.reason_code) : null,
    automatedActionAvailable: Boolean(eligibility.automated_action_available),
    badgeClass: known.badgeClass,
  };
}

const DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;

export function parseCustomUtcBounds(
  customStart: string,
  customEnd: string
): { valid: true; startIso: string; endIso: string; spanHours: number; label: string } | { valid: false; error: string } {
  const sRaw = (customStart || "").trim();
  const eRaw = (customEnd || "").trim();
  if (!sRaw || !eRaw) {
    return { valid: false, error: "Select both Start Date and End Date (UTC)." };
  }

  const sIsDateOnly = DATE_ONLY_RE.test(sRaw);
  const eIsDateOnly = DATE_ONLY_RE.test(eRaw);
  const startIso = sIsDateOnly ? `${sRaw}T00:00:00.000Z` : `${sRaw}:00Z`;
  const startMs = Date.parse(startIso);

  let endMs: number;
  if (eIsDateOnly) {
    const endDayMs = Date.parse(`${eRaw}T00:00:00.000Z`);
    endMs = Number.isFinite(endDayMs) ? endDayMs + 24 * 60 * 60 * 1000 : Number.NaN;
  } else {
    endMs = Date.parse(`${eRaw}:00Z`);
  }

  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || startMs >= endMs) {
    return { valid: false, error: "Start date must be earlier than end date (UTC)." };
  }

  const endIso = new Date(endMs).toISOString();
  const spanHours = (endMs - startMs) / (1000 * 60 * 60);
  const label =
    sIsDateOnly && eIsDateOnly
      ? `${sRaw} → ${eRaw} UTC (half-open)`
      : `${sRaw.replace("T", " ")} → ${eRaw.replace("T", " ")} UTC`;
  return {
    valid: true,
    startIso: new Date(startMs).toISOString(),
    endIso,
    spanHours,
    label,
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
    const parsed = parseCustomUtcBounds(timeRange.customStart, timeRange.customEnd);
    if (!parsed.valid) {
      return { valid: false, error: parsed.error };
    }
    return {
      valid: true,
      start_time: parsed.startIso,
      end_time: parsed.endIso,
      label: parsed.label,
    };
  }

  const presetDays: Record<"24h" | "7d" | "30d" | "60d" | "90d", number> = {
    "24h": 1,
    "7d": 7,
    "30d": 30,
    "60d": 60,
    "90d": 90,
  };
  const labels: Record<"24h" | "7d" | "30d" | "60d" | "90d", string> = {
    "24h": "Last 24 Hours",
    "7d": "Last 7 Days",
    "30d": "Last 30 Days",
    "60d": "Last 60 Days",
    "90d": "Last 90 Days",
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
