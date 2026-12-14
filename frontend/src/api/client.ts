import type {
  AlertRecord,
  AlertRelatedEventsResponse,
  AlertStatus,
  AnalysisJob,
  AnomalyEvidenceResponse,
  AnomalyRecord,
  AuthSession,
  BaselineRecord,
  BehavioralActivityDetail,
  BehavioralActivityListResponse,
  BehavioralActivityQueryParams,
  DetectionCheckSpec,
  EntityDetail,
  EntityRow,
  FeatureWindow,
  IncidentRecord,
  IpAnalyticsDetail,
  IpAnalyticsRow,
  OverviewResponse,
  Severity,
  SourceItem,
  StatisticsResponse,
  StoredHistoryRange,
} from "../types/ueba";

const TOKEN_STORAGE_KEY = "ueba_session_token";

export interface ApiRequestOptions {
  signal?: AbortSignal;
}

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

export function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof ApiError) {
    return err.detail || fallback;
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}

type UnauthorizedListener = (err: ApiError) => void;
let unauthorizedListener: UnauthorizedListener | null = null;

export function setUnauthorizedHandler(handler: UnauthorizedListener | null): void {
  unauthorizedListener = handler;
}

export function getStoredToken(): string {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
}

export function setStoredToken(token: string): void {
  if (token.trim()) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token.trim());
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(path, { ...init, headers });
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (errBody.detail) {
        detail = errBody.detail;
      }
    } catch {
      // Ignore parse errors on non-JSON error responses.
    }
    const apiErr = new ApiError(response.status, detail);
    if (response.status === 401 && unauthorizedListener) {
      unauthorizedListener(apiErr);
    }
    throw apiErr;
  }
  return (await response.json()) as T;
}

export const uebaApi = {
  health: () => requestJson<{ status: string; database_initialized: boolean }>("/api/v1/health"),
  authMe: () => requestJson<AuthSession>("/api/v1/auth/me"),
  overview: (opts: ApiRequestOptions = {}) =>
    requestJson<OverviewResponse>("/api/v1/overview", { signal: opts.signal }),
  statistics: (
    params: { start_time?: string; end_time?: string } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.start_time) qs.set("start_time", params.start_time);
    if (params.end_time) qs.set("end_time", params.end_time);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<StatisticsResponse>(`/api/v1/statistics${suffix}`, {
      signal: opts.signal,
    });
  },
  sources: () => requestJson<{ sources: SourceItem[] }>("/api/v1/sources"),

  entities: (
    params: {
      entity_type?: string;
      coarse_type?: string;
      min_risk_score?: number;
      search?: string;
      sort_by?: string;
      limit?: number;
    } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.entity_type) qs.set("entity_type", params.entity_type);
    if (params.coarse_type) qs.set("coarse_type", params.coarse_type);
    if (params.min_risk_score !== undefined) qs.set("min_risk_score", String(params.min_risk_score));
    if (params.search) qs.set("search", params.search);
    if (params.sort_by) qs.set("sort_by", params.sort_by);
    if (params.limit) qs.set("limit", String(params.limit));
    return requestJson<{ entities: EntityRow[]; count: number }>(
      `/api/v1/entities?${qs.toString()}`,
      { signal: opts.signal }
    );
  },

  entityDetail: (entityHash: string, opts: ApiRequestOptions = {}) =>
    requestJson<EntityDetail>(`/api/v1/entities/${entityHash}`, { signal: opts.signal }),
  entityTimeline: (
    entityHash: string,
    params: { start_time?: string; end_time?: string; limit?: number } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.start_time) qs.set("start_time", params.start_time);
    if (params.end_time) qs.set("end_time", params.end_time);
    if (params.limit) qs.set("limit", String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<{ entity_key_hash: string; timeline: Array<Record<string, unknown>> }>(
      `/api/v1/entities/${entityHash}/timeline${suffix}`,
      { signal: opts.signal }
    );
  },
  entityFeatures: (
    entityHash: string,
    windowMinutes = 15,
    params: { source_id?: string; start_time?: string; end_time?: string; limit?: number } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams({ window_minutes: String(windowMinutes) });
    if (params.source_id) qs.set("source_id", params.source_id);
    if (params.start_time) qs.set("start_time", params.start_time);
    if (params.end_time) qs.set("end_time", params.end_time);
    if (params.limit) qs.set("limit", String(params.limit));
    return requestJson<{ entity_key_hash: string; window_minutes: number; windows: FeatureWindow[] }>(
      `/api/v1/entities/${entityHash}/features?${qs.toString()}`,
      { signal: opts.signal }
    );
  },
  entityBaseline: (entityHash: string, windowMinutes = 15, opts: ApiRequestOptions = {}) =>
    requestJson<{
      entity_key_hash: string;
      window_minutes: number;
      baselines: BaselineRecord[];
      peer_baselines?: BaselineRecord[];
    }>(`/api/v1/entities/${entityHash}/baseline?window_minutes=${windowMinutes}`, {
      signal: opts.signal,
    }),

  ips: (
    params: {
      scope?: string;
      search?: string;
      sort_by?: string;
      limit?: number;
    } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.scope) qs.set("scope", params.scope);
    if (params.search) qs.set("search", params.search);
    if (params.sort_by) qs.set("sort_by", params.sort_by);
    if (params.limit) qs.set("limit", String(params.limit));
    return requestJson<{ ips: IpAnalyticsRow[]; count: number }>(
      `/api/v1/ips?${qs.toString()}`,
      { signal: opts.signal }
    );
  },

  ipDetail: (
    entityHash: string,
    params: { start_time?: string; end_time?: string; limit?: number } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.start_time) qs.set("start_time", params.start_time);
    if (params.end_time) qs.set("end_time", params.end_time);
    if (params.limit) qs.set("limit", String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<IpAnalyticsDetail>(`/api/v1/ips/${entityHash}${suffix}`, {
      signal: opts.signal,
    });
  },

  anomalies: (
    params: { severity?: Severity; detector_type?: string; limit?: number } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.severity) qs.set("severity", params.severity);
    if (params.detector_type) qs.set("detector_type", params.detector_type);
    if (params.limit) qs.set("limit", String(params.limit));
    return requestJson<{ anomalies: AnomalyRecord[]; count: number }>(
      `/api/v1/anomalies?${qs.toString()}`,
      { signal: opts.signal }
    );
  },
  anomalyEvidence: (
    anomalyId: string,
    params: { page_size?: number; search_after?: string } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.page_size) qs.set("page_size", String(params.page_size));
    if (params.search_after) qs.set("search_after", params.search_after);
    return requestJson<AnomalyEvidenceResponse>(
      `/api/v1/anomalies/${anomalyId}/evidence?${qs.toString()}`,
      { signal: opts.signal }
    );
  },

  behavioralActivity: (
    params: BehavioralActivityQueryParams = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.category) qs.set("category", params.category);
    if (params.anomaly_type) qs.set("anomaly_type", params.anomaly_type);
    if (params.severity) qs.set("severity", params.severity);
    if (params.source_id) qs.set("source_id", params.source_id);
    if (params.entity_type) qs.set("entity_type", params.entity_type);
    if (params.user) qs.set("user", params.user);
    if (params.ip) qs.set("ip", params.ip);
    if (params.host) qs.set("host", params.host);
    if (params.search) qs.set("search", params.search);
    if (params.start_time) qs.set("start_time", params.start_time);
    if (params.end_time) qs.set("end_time", params.end_time);
    if (params.bucket_minutes !== undefined) qs.set("bucket_minutes", String(params.bucket_minutes));
    if (params.quality_status) qs.set("quality_status", params.quality_status);
    if (params.limit !== undefined) qs.set("limit", String(params.limit));
    if (params.offset !== undefined) qs.set("offset", String(params.offset));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<BehavioralActivityListResponse>(
      `/api/v1/behavioral-activity${suffix}`,
      { signal: opts.signal }
    );
  },
  behavioralActivityDetail: (activityId: string, opts: ApiRequestOptions = {}) =>
    requestJson<BehavioralActivityDetail>(
      `/api/v1/behavioral-activity/${activityId}`,
      { signal: opts.signal }
    ),

  alerts: (
    params: { status?: AlertStatus; severity?: Severity; limit?: number } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.status) qs.set("status", params.status);
    if (params.severity) qs.set("severity", params.severity);
    if (params.limit) qs.set("limit", String(params.limit));
    return requestJson<{ alerts: AlertRecord[]; count: number }>(
      `/api/v1/alerts?${qs.toString()}`,
      { signal: opts.signal }
    );
  },
  alertDetail: (alertId: string, opts: ApiRequestOptions = {}) =>
    requestJson<AlertRecord>(`/api/v1/alerts/${alertId}`, { signal: opts.signal }),
  alertRelatedEvents: (alertId: string, opts: ApiRequestOptions = {}) =>
    requestJson<AlertRelatedEventsResponse>(`/api/v1/alerts/${alertId}/related-events`, {
      signal: opts.signal,
    }),
  updateAlertStatus: (alertId: string, status: AlertStatus, comment?: string) =>
    requestJson<AlertRecord>(`/api/v1/alerts/${alertId}/status`, {
      method: "POST",
      body: JSON.stringify({ status, comment: comment || undefined }),
    }),
  addAlertComment: (alertId: string, comment: string) =>
    requestJson<{ comment_id: string }>(`/api/v1/alerts/${alertId}/comments`, {
      method: "POST",
      body: JSON.stringify({ comment }),
    }),

  incidents: (
    params: { status?: AlertStatus; limit?: number } = {},
    opts: ApiRequestOptions = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.status) qs.set("status", params.status);
    if (params.limit) qs.set("limit", String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return requestJson<{ incidents: IncidentRecord[]; count: number }>(
      `/api/v1/incidents${suffix}`,
      { signal: opts.signal }
    );
  },
  incidentDetail: (incidentId: string, opts: ApiRequestOptions = {}) =>
    requestJson<IncidentRecord>(`/api/v1/incidents/${incidentId}`, { signal: opts.signal }),
  updateIncidentStatus: (incidentId: string, status: AlertStatus, note?: string) =>
    requestJson<IncidentRecord>(`/api/v1/incidents/${incidentId}/status`, {
      method: "POST",
      body: JSON.stringify({ status, note: note || undefined }),
    }),

  analysisChecks: () =>
    requestJson<{ checks: DetectionCheckSpec[] }>("/api/v1/analysis/checks"),
  storedHistoryRange: (sourceIds?: string[]) => {
    const qs = new URLSearchParams();
    if (sourceIds && sourceIds.length > 0) qs.set("source_ids", sourceIds.join(","));
    return requestJson<StoredHistoryRange>(`/api/v1/analysis/stored-range?${qs.toString()}`);
  },
  runAnalysis: (payload: {
    source_ids?: string[];
    mode?: "recent" | "historical_hunt";
    checks?: string[];
    lookback_days?: number;
    baseline_days?: number;
    start_time?: string;
    end_time?: string;
    slice_hours?: number;
    overlap_minutes?: number;
    incremental?: boolean;
    window_minutes?: number;
    rescore_only?: boolean;
    query_strategy?: "auto" | "aggregation_first" | "events_pit";
    enforce_retention?: boolean;
  }) =>
    requestJson<AnalysisJob>("/api/v1/analysis/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listAnalysis: () => requestJson<{ runs: AnalysisJob[] }>("/api/v1/analysis"),
  getAnalysis: (analysisId: string) => requestJson<AnalysisJob>(`/api/v1/analysis/${analysisId}`),
  cancelAnalysis: (analysisId: string) =>
    requestJson<AnalysisJob>(`/api/v1/analysis/${analysisId}/cancel`, { method: "POST" }),
};
