# UEBA-VELOX Data Dictionary

## 1. Unified Event Schema (`normalization/ecs_mapper.py` -> `NormalizedEvent`)

| Field | Type | Description |
| :--- | :--- | :--- |
| `source_id` | `str` | Registered UEBA source identifier (e.g., `authentication`, `sysmon_windows`) |
| `data_stream` | `str` | Origin Elasticsearch data stream name |
| `document_id` | `str` | Source Elasticsearch `_id` (HMAC-hashed before persistence) |
| `timestamp` | `datetime` | Normalized timezone-aware UTC timestamp (`@timestamp`) |
| `event_code` | `Optional[str]` | Event ID (e.g., `4624`, `4625`, `4634`, `5156`, `1`, `3`, `22`) |
| `event_category` | `tuple[str, ...]` | Lowercase ECS categories (`authentication`, `network`, `process`, `file`, `dns`) |
| `event_type` | `tuple[str, ...]` | Lowercase ECS types (`start`, `end`, `info`, etc.) |
| `event_action` | `Optional[str]` | Lowercase event action |
| `event_outcome` | `Optional[str]` | `success` or `failure` |
| `user_name`, `user_domain`, `user_id` | `Optional[str]` | Normalized lowercase actor account and domain |
| `logon_id`, `logon_type`, `substatus` | `Optional[str]` | Windows Logon ID (`TargetLogonId`/`SubjectLogonId`), LogonType, SubStatus |
| `host_name`, `host_id`, `host_os_family`, `agent_id` | `Optional[str]` | Normalized lowercase host identity and OS family |
| `source_ip`, `source_port`, `destination_ip`, `destination_port`, `destination_domain` | `Optional[str/int]` | Validated IPv4/IPv6 addresses, ports (`0..65535`), and destination hostname |
| `network_protocol`, `network_direction` | `Optional[str]` | Canonical protocol (`tcp`, `udp`, `icmp`) and direction (`inbound`, `outbound`) |
| `process_name`, `process_pid`, `process_executable`, `process_command_line` | `Optional[str/int]` | Normalized process metadata and basenames |
| `process_parent_name`, `process_parent_pid`, `process_parent_executable` | `Optional[str/int]` | Parent process metadata |
| `file_path`, `file_name`, `file_size` | `Optional[str/int]` | File path, basename, and byte size |
| `dns_question_name`, `dns_question_type`, `dns_response_code` | `Optional[str]` | Lowercase queried domain, record type, and response/status code |

---

## 2. Local SQLite Tables

### Ingestion Checkpoint DB (`storage/checkpoint_manager.py`)
- **`ingestion_checkpoints`:** `source_id` (PK), `last_processed_timestamp`, `updated_at`, `status`.
- **`ingestion_runs`:** `run_id` (PK), `source_id` (FK), `started_at`, `completed_at`, `documents_processed`, `batches_processed`, `status`, `error_message`.

### Feature Store & Analytics DB (`storage/schema.py` & `storage/feature_store.py`)
- **`processed_events`:** `(source_id, document_id_hash)` PK, `event_timestamp`, `processed_at`. Stores HMAC-SHA256 document IDs only for deduplication.
- **`entity_feature_windows`:** Single-window legacy/auth table (`source_id`, `entity_type`, `entity_key_hash`, `window_start`, `window_end`, `event_count`, `features_json`).
- **`entity_behavioral_windows`:** Multi-window behavioral table keyed by `(source_id, entity_type, entity_key_hash, window_minutes, window_start)` storing additive `counters_json` and min/max `extremes_json`.
- **`entity_window_distinct_sets`:** Pseudonymous distinct-item sets keyed by `(source_id, entity_type, entity_key_hash, window_minutes, window_start, metric_name, value_hash)` storing HMAC hashes only.
- **`authentication_sessions`:** Host-scoped Windows logon/logoff lifecycle (`source_id`, `session_key_hash`, `user_key_hash`, `host_key_hash`, `logon_type`, `started_at`, `ended_at`, `status` in `{'active','completed'}`) with a partial unique index preventing duplicate active sessions while allowing Logon ID reuse after completion.

### Entity, Baseline, Detection, Risk, Alert & API Tables
- **`entity_registry`** (`entities/entity_registry.py`): Pseudonymous `(entity_type, entity_key_hash)` PK, `coarse_type`, `first_seen_at`, `last_seen_at`, `event_count`, `sources_json`.
- **`entity_relationships`** (`entities/entity_relationships.py`): Directed edges `(source_entity_type, source_entity_hash, relation_type, target_entity_type, target_entity_hash, source_id)` with `confidence` (`direct`/`contextual`), `first_seen_at`, `last_seen_at`, `occurrence_count`.
- **`behavioral_baselines`** & **`behavioral_baseline_history`** (`baselines/baseline_engine.py`): Versioned `feature_stats_json`, `temporal_json`, `confidence_score`, `learning_status`, `excluded_window_count`.
- **`anomalies`** (`detection/anomaly_explainer.py`): `anomaly_id`, `detector_type`, `anomaly_type`, `entity_key_hash`, `severity`, `score`, `confidence`, `reason`, `feature_deviations_json`, `baseline_comparison_json`.
- **`entity_risk_scores`** (`risk/risk_scorer.py`): `(entity_type, entity_key_hash)` PK, `risk_score` (`0..100`), `risk_level`, `score_breakdown_json`.
- **`alerts`**, **`alert_comments`**, **`alert_audit_log`** (`alerts/alert_manager.py`): Deduplicated analyst alerts with immutable status/severity/comment audit trails.
- **`incidents`**, **`incident_notes`** (`alerts/incident_manager.py`): Correlated multi-signal investigation records.
- **`analysis_runs`** (`api/services/analysis_runner.py`) & **`api_audit_log`** (`api/middleware/security.py`).
