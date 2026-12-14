export type AlertStatus =
  | "new"
  | "open"
  | "investigating"
  | "resolved"
  | "false_positive"
  | "closed";

export type Severity = "informational" | "low" | "medium" | "high" | "critical";

export interface AuthSession {
  actor: string;
  role: "viewer" | "analyst" | "admin";
}

export interface RiskSummaryRow {
  entity_type: string;
  entity_key_hash: string;
  display_label?: string;
  is_internal?: boolean;
  risk_score: number;
  risk_level: Severity;
  confidence: number;
  deduplicated_signal_count: number;
  assessed_at: string;
}

export interface MitreTag {
  tactic: string;
  technique_id: string;
  technique_name: string;
}

export interface AnomalyRecord {
  anomaly_id: string;
  detector_type: "rule" | "statistical" | "ml";
  anomaly_type: string;
  source_id: string;
  entity_type: string;
  entity_key_hash: string;
  display_label?: string;
  window_start: string;
  window_end: string;
  severity: Severity;
  score: number;
  confidence: number;
  reason: string;
  mitre_attack?: MitreTag;
  feature_deviations?: Record<string, Record<string, unknown>>;
  baseline_comparison?: Record<string, unknown>;
  detected_at: string;
  is_confirmed_malicious?: boolean;
}

export interface OverviewResponse {
  total_entities: number;
  active_entities_24h: number;
  anomalies_detected: number;
  open_alerts: number;
  critical_alerts: number;
  open_incidents: number;
  high_risk_users: RiskSummaryRow[];
  high_risk_hosts: RiskSummaryRow[];
  high_risk_ips?: RiskSummaryRow[];
  recent_anomalies: AnomalyRecord[];
  entity_breakdown?: Record<string, number>;
  mitre_tactics?: Array<MitreTag & { count: number }>;
}

export interface EntityRow {
  entity_key_hash: string;
  display_label?: string;
  is_internal?: boolean;
  entity_type: string;
  coarse_type: string;
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  sources: string[];
  risk_score: number;
  risk_level: Severity;
}

export interface EntityRelationshipRow {
  relation_type: string;
  target_entity_type?: string;
  target_entity_hash?: string;
  source_entity_type?: string;
  source_entity_hash?: string;
  display_label?: string;
  is_internal?: boolean;
  source_id: string;
  confidence: string;
  first_seen_at: string;
  last_seen_at: string;
  occurrence_count: number;
}

export interface EntityDetail {
  entity_key_hash: string;
  display_label?: string;
  is_internal?: boolean;
  entity_type: string;
  coarse_type: string;
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  sources: string[];
  classifications: string[];
  risk_assessment: {
    risk_score: number;
    risk_level: Severity;
    confidence: number;
    raw_signal_count: number;
    deduplicated_signal_count: number;
    distinct_sources: string[];
    score_breakdown: Record<string, unknown>;
    assessed_at: string;
  } | null;
  relationships: EntityRelationshipRow[];
  inbound_relationships?: EntityRelationshipRow[];
}

export interface IpAnalyticsRow {
  entity_key_hash: string;
  display_label?: string;
  is_internal?: boolean;
  ip_scope: "internal" | "external" | "unknown";
  entity_type: string;
  coarse_type: string;
  first_seen_at: string;
  last_seen_at: string;
  event_count: number;
  sources: string[];
  risk_score: number;
  risk_level: Severity;
  signal_count: number;
  related_peer_count: number;
  behavior: Record<string, number>;
}

export interface IpAnalyticsDetail extends EntityDetail {
  features: FeatureWindow[];
  baselines: BaselineRecord[];
  peer_baselines?: BaselineRecord[];
  anomalies: AnomalyRecord[];
}

export interface FeatureWindow {
  source_id: string;
  entity_type: string;
  window_minutes: number;
  window_start: string;
  window_end: string;
  event_count: number;
  counters: Record<string, number>;
  distinct_counts: Record<string, number>;
  derived_metrics: Record<string, number>;
  feature_vector: Record<string, number>;
}

export interface BaselineRecord {
  baseline_level: string;
  source_id: string;
  entity_type: string;
  window_minutes: number;
  version: number;
  observation_start: string;
  observation_end: string;
  sample_count: number;
  excluded_window_count: number;
  confidence_score: number;
  learning_status: string;
  feature_stats: Record<
    string,
    {
      sample_count: number;
      mean: number;
      std: number;
      median: number;
      q25: number;
      q75: number;
      iqr: number;
      mad: number;
      p90: number;
      p95: number;
      p99: number;
      min_val: number;
      max_val: number;
      ema: number;
    }
  >;
  temporal_distribution: {
    sample_count: number;
    hour_counts: number[];
    day_counts: number[];
  };
  last_updated_at: string;
}

export interface AlertRecord {
  alert_id: string;
  title: string;
  alert_type: string;
  entity_type: string;
  entity_key_hash: string;
  display_label?: string;
  status: AlertStatus;
  severity: Severity;
  risk_score: number;
  confidence: number;
  occurrence_count: number;
  first_seen_at: string;
  last_seen_at: string;
  reasons: string[];
  related_anomaly_ids: string[];
  recommended_steps: string[];
  comments?: Array<{
    comment_id: string;
    author: string;
    comment: string;
    created_at: string;
  }>;
  audit_trail?: Array<{
    audit_id: string;
    action: string;
    actor: string;
    old_value: string | null;
    new_value: string | null;
    note: string | null;
    created_at: string;
  }>;
}

export interface AlertRelatedEventsResponse {
  alert_id: string;
  entity_key_hash: string;
  display_label?: string;
  related_anomalies: AnomalyRecord[];
  related_event_refs: Array<Record<string, unknown>>;
  entity_timeline: Array<Record<string, unknown>>;
}

export interface IncidentRecord {
  incident_id: string;
  title: string;
  scenario: string;
  entity_type: string;
  entity_key_hash: string;
  display_label?: string;
  status: AlertStatus;
  severity: Severity;
  risk_score: number;
  confidence: number;
  time_range_start: string;
  time_range_end: string;
  alert_ids: string[];
  anomaly_ids: string[];
  sources: string[];
  reasons: string[];
  recommended_steps: string[];
  notes?: Array<{
    note_id: string;
    author: string;
    note: string;
    created_at: string;
  }>;
}

export interface StatisticsResponse {
  authentication: Record<string, number>;
  network_and_firewall: Record<string, number>;
  sessions: {
    active: number;
    completed: number;
    avg_duration_seconds: number | null;
    recent_sessions?: Array<{
      source_id: string;
      logon_type: string | null;
      started_at: string;
      ended_at: string | null;
      status: string;
      duration_seconds: number | null;
    }>;
  };
  anomalies_by_severity: Record<string, number>;
  alerts_by_status: Record<string, number>;
  hourly_activity?: Array<{ hour: number; events: number }>;
}

export interface SourceItem {
  source_id: string;
  name: string;
  data_stream: string;
  category: string;
  priority: string;
  enabled: boolean;
}

export interface DetectionCheckSpec {
  check_id: string;
  name: string;
  description: string;
  compatible_sources: string[];
  detector_kinds: string[];
  required_dimensions: string[];
}

export interface StoredHistoryRange {
  timezone: string;
  earliest_window_start: string | null;
  latest_window_end: string | null;
  window_count: number;
  by_source: Record<
    string,
    {
      earliest_window_start: string | null;
      latest_window_end: string | null;
      window_count: number;
    }
  >;
}

export interface AnalysisSourceSummary {
  source_id: string;
  status: string;
  mode_used: string;
  reused_intervals: Array<{ slice_start: string; slice_end: string }>;
  pending_slices_planned: number;
  completed_slices: number;
  empty_verified_slices: number;
  partial_slices: number;
  incomplete_slices: number;
  unavailable_fields: string[];
  telemetry_profile: string;
  check_statuses: Record<string, string>;
}

export interface AnalysisProgress {
  total_slices: number;
  completed_slices: number;
  reused_slices: number;
  empty_verified_slices: number;
  incomplete_slices: number;
  partial_slices: number;
  es_queries: number;
  verification_queries: number;
  current_source: string | null;
  current_slice: string | null;
}

export interface AnalysisJob {
  analysis_id: string;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  sources: string[];
  started_at: string;
  finished_at: string | null;
  data_range_start?: string | null;
  data_range_end?: string | null;
  events_processed: number;
  entities_processed: number;
  anomalies_detected: number;
  alerts_created: number;
  incidents_created: number;
  error_summary: string | null;
  mode?: "recent" | "historical_hunt";
  timezone?: string;
  checks?: string[];
  query_strategy?: string;
  resolved_start?: string;
  resolved_end?: string;
  score_range_start?: string;
  score_range_end?: string;
  progress?: AnalysisProgress;
  source_summaries?: Record<string, AnalysisSourceSummary>;
  stored_history_range?: StoredHistoryRange | null;
}

export interface AnomalyEvidenceEvent {
  timestamp: string | null;
  event_code: string | null;
  event_action: string | null;
  event_outcome: string | null;
  user: string | null;
  host: string | null;
  source_ip: string | null;
  source_port: number | null;
  destination_ip: string | null;
  destination_port: number | null;
  logon_type: string | null;
  process_name: string | null;
  http_method: string | null;
  url_path: string | null;
  http_status: number | null;
}

export interface AnomalyEvidenceResponse {
  anomaly_id: string;
  evidence_status: string;
  source_id: string;
  window_start: string;
  window_end: string;
  timezone: string;
  page_size: number;
  total_hits: number;
  next_search_after: string | null;
  events: AnomalyEvidenceEvent[];
}

export type BehavioralActivityCategory =
  | "new_process_execution"
  | "new_host_access"
  | "off_shift_activity"
  | "failed_authentication"
  | "reconnaissance_discovery";

export interface MitreAttackInfo {
  tactic?: string;
  technique_id?: string;
  technique_name?: string;
  [key: string]: unknown;
}

export type BehavioralDataQualityStatus =
  | "verified_complete"
  | "complete_by_origin"
  | "partial"
  | "legacy_unverified"
  | "missing_window"
  | "invalid_provenance"
  | "unknown"
  | "unavailable"
  | (string & {});

export type BehavioralRemediationStatus =
  | "eligible_retry"
  | "requires_full_reaggregation"
  | "not_needed"
  | "not_applicable"
  | "unknown"
  | (string & {});

export interface BehavioralCoverageDiagnostics {
  coverage_status?: string | null;
  reason_codes?: string[] | null;
  events_matched?: number | null;
  buckets_written?: number | null;
  missing_dimensions?: string[] | null;
}

export interface BehavioralRemediationEligibility {
  status: BehavioralRemediationStatus;
  reason_code?: string | null;
  automated_action_available?: boolean | null;
}

export interface BehavioralActivityDataQuality {
  status: BehavioralDataQualityStatus;
  origin?: string | null;
  verified?: boolean | null;
  legacy_unverified?: boolean | null;
  issues?: string[] | null;
  coverage_status?: string | null;
  metadata_valid?: boolean | null;
  window_valid?: boolean | null;
  coverage_diagnostics?: BehavioralCoverageDiagnostics | null;
  remediation_eligibility?: BehavioralRemediationEligibility | null;
}

export interface BehavioralActivityItem {
  anomaly_id: string;
  detector_type: string;
  anomaly_type: string;
  category: BehavioralActivityCategory;
  category_label: string;
  source_id: string;
  entity_type: string;
  entity_key_hash: string;
  display_label?: string;
  window_start: string;
  window_end: string;
  severity: Severity;
  score: number;
  confidence: number;
  reason: string;
  feature_deviations: Record<string, Record<string, unknown>>;
  baseline_comparison: Record<string, unknown>;
  mitre_attack?: MitreAttackInfo | null;
  aggregation_completeness?: Record<string, unknown>;
  data_quality?: BehavioralActivityDataQuality | null;
  detected_at: string;
}

export type BehavioralQualitySummary = Partial<
  Record<
    | "verified_complete"
    | "complete_by_origin"
    | "partial"
    | "legacy_unverified"
    | "missing_window"
    | "invalid_provenance"
    | "unknown"
    | "unavailable",
    number
  >
> &
  Record<string, number>;

export interface BehavioralActivitySummary {
  total_matching: number;
  by_category: Record<
    BehavioralActivityCategory,
    {
      label: string;
      count: number;
    }
  >;
  by_severity: Record<Severity, number>;
  by_quality?: BehavioralQualitySummary | null;
}

export interface BehavioralActivityTimelinePoint {
  bucket_start: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  informational: number;
  total: number;
}

export interface BehavioralActivityListResponse {
  activities: BehavioralActivityItem[];
  count: number;
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
  pagination: {
    limit: number;
    offset: number;
    total: number;
    returned: number;
    has_more: boolean;
  };
  summaries: BehavioralActivitySummary;
  timeline?: BehavioralActivityTimelinePoint[];
  timeline_bucket_minutes?: number;
}

export interface BehavioralActivityWindowSummary {
  window_minutes: number;
  event_count: number;
  counters: Record<string, number>;
  distinct_counts: Record<string, number>;
  aggregation_origin: string;
}

export interface BehavioralActivityEntityContext {
  entity_key_hash: string;
  entity_type: string;
  classifications: string[];
  risk_score: number | null;
  risk_level: string | null;
}

export interface BehavioralActivityRelatedAlert {
  alert_id: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  created_at: string;
  updated_at: string;
}

export interface BehavioralActivityDetail extends BehavioralActivityItem {
  finding_key?: string | null;
  first_detected_at?: string | null;
  score_updated_at?: string | null;
  window_summary: BehavioralActivityWindowSummary | null;
  entity_context: BehavioralActivityEntityContext;
  related_alerts: BehavioralActivityRelatedAlert[];
}

export interface BehavioralActivityQueryParams {
  category?: BehavioralActivityCategory;
  anomaly_type?: string;
  severity?: Severity;
  source_id?: string;
  entity_type?: string;
  user?: string;
  ip?: string;
  host?: string;
  search?: string;
  start_time?: string;
  end_time?: string;
  bucket_minutes?: number;
  quality_status?: BehavioralDataQualityStatus;
  limit?: number;
  offset?: number;
}
