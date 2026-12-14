import type { TimeRangeState } from "./TimeRangeSelector.tsx";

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
