# UEBA-VELOX Security & Privacy Design

## 1. Production SIEM Protection (Read-Only Access)
- All Elasticsearch operations in `extraction/` are strictly read-only (`info`, `indices.get_data_stream`, `cat.indices`, `field_caps`, `count`, `open_point_in_time`, `search`, `close_point_in_time`).
- No document writes, index creation/deletion, template/pipeline edits, or Kibana modifications exist anywhere in the codebase.
- Deep pagination uses bounded time filters (`max_lookback_days=90`), `source_includes` field projection, configurable `batch_size`, `request_timeout`, `max_retries`, and PIT cleanup inside `finally` blocks.
- When `APP_ENV=production`, `validate_elasticsearch_config()` enforces `https://` and `ELASTICSEARCH_VERIFY_CERTS=true`.

## 2. Credential & Secret Hygiene
- All secrets (`ELASTICSEARCH_URL`, `ELASTICSEARCH_USERNAME`, `ELASTICSEARCH_PASSWORD`, `FEATURE_STORE_HMAC_KEY`, `UEBA_ADMIN_TOKEN`, `UEBA_ANALYST_TOKEN`, `UEBA_VIEWER_TOKEN`) are loaded exclusively from environment variables / local `.env` (gitignored).
- `.env.example` contains placeholders only.
- `FEATURE_STORE_HMAC_KEY` is validated to contain at least 32 UTF-8 bytes.
- Frontend TypeScript holds the analyst's entered session token strictly in browser `sessionStorage` with zero hardcoded credentials in source files.
- No company telemetry, identifiers, or secrets are sent to external AI/LLM providers or third-party APIs.

## 3. Data Minimization & HMAC Pseudonymization
- `FeatureStore` (`storage/feature_store.py`), `EntityRegistry` (`entities/entity_registry.py`), and `EntityRelationshipEngine` (`entities/entity_relationships.py`) use keyed HMAC-SHA256 with separate purpose namespaces (`entity`, `document`, `windows_session`, `distinct_value`).
- Complete raw Elasticsearch event payloads are never stored in SQLite.
- `RetentionManager` (`storage/retention.py`) enforces configurable expiration on `processed_events`, feature windows, distinct sets, completed sessions, and entity metadata.
- All SQLite queries use parameterized placeholders (`?`).

## 4. Backend API Security (`api/middleware/security.py`)
- **Fail-Closed Authentication:** Unconfigured API tokens return `503 Service Unavailable`; missing/invalid tokens return `401 Unauthorized`.
- **Constant-Time Verification:** Tokens are compared using `hmac.compare_digest`.
- **3-Tier RBAC:** `viewer` (overview/statistics/sources), `analyst` (entities/anomalies/alerts/incidents/triage), `admin` (analysis job execution).
- **Abuse Controls:** Per-client sliding-window rate limiter (`429 Too Many Requests`), Pydantic input validation, strict regex constraints on entity hashes and IDs, CORS restrictions, sanitized 500 error responses, and `api_audit_log` recording (tokens never logged).
- **No Automated Enforcement:** Alert/incident lifecycle modules provide analyst triage only—no automated account disabling, host isolation, or firewall modification exists.
