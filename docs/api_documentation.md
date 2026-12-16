# UEBA-VELOX FastAPI Documentation

Base prefix: `/api/v1` (OpenAPI interactive docs available locally at `/docs` when running Uvicorn).

## Authentication & Authorization
Pass one of:
- `Authorization: Bearer <token>`
- `X-API-Key: <token>`

Roles (`UEBA_VIEWER_TOKEN`, `UEBA_ANALYST_TOKEN`, `UEBA_ADMIN_TOKEN`):
- **`viewer`**: `auth/me`, `overview`, `statistics`, `sources`
- **`analyst`**: All `viewer` routes plus `entities*`, `anomalies*`, `alerts*`, `incidents*`, `GET /analysis*`
- **`admin`**: All `analyst` routes plus `POST /analysis/run`

---

## Endpoints

| Method | Path | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Public | Database initialization and `PRAGMA integrity_check` status |
| `GET` | `/api/v1/auth/me` | `viewer` | Current authenticated actor and RBAC role |
| `GET` | `/api/v1/overview` | `viewer` | Monitored/active entities, anomaly & alert counts, top risk users/hosts, recent anomalies |
| `GET` | `/api/v1/statistics` | `viewer` | Aggregate authentication, session duration, network, firewall, DNS, and alert/anomaly distributions |
| `GET` | `/api/v1/sources` | `viewer` | Registered log sources and current ingestion checkpoint status |
| `GET` | `/api/v1/entities` | `analyst` | Filterable/sortable entity list (`entity_type`, `coarse_type`, `min_risk_score`, `search`, `sort_by`, `limit`) |
| `GET` | `/api/v1/entities/{entity_id}` | `analyst` | Entity detail, classifications, risk breakdown, and relationships (`entity_id` = 64-hex hash) |
| `GET` | `/api/v1/entities/{entity_id}/timeline` | `analyst` | Chronological anomalies and 15m feature windows |
| `GET` | `/api/v1/entities/{entity_id}/features` | `analyst` | Multi-window feature vectors (`source_id`, `window_minutes`, `limit`) |
| `GET` | `/api/v1/entities/{entity_id}/baseline` | `analyst` | Stored behavioral baselines and statistical distributions |
| `GET` | `/api/v1/anomalies` | `analyst` | Filterable anomaly signals (`entity_id`, `severity`, `detector_type`, `limit`) |
| `GET` | `/api/v1/anomalies/{anomaly_id}` | `analyst` | Full anomaly detail with feature deviations and baseline comparison |
| `GET` | `/api/v1/alerts` | `analyst` | Deduplicated alerts (`status`, `severity`, `entity_id`, `limit`) |
| `GET` | `/api/v1/alerts/{alert_id}` | `analyst` | Alert details including analyst comments and immutable audit trail |
| `GET` | `/api/v1/alerts/{alert_id}/related-events` | `analyst` | Related anomalies, event references, and entity timeline |
| `POST` | `/api/v1/alerts/{alert_id}/status` | `analyst` | Update alert status (`new`, `open`, `investigating`, `resolved`, `false_positive`, `closed`) + optional comment |
| `POST` | `/api/v1/alerts/{alert_id}/comments` | `analyst` | Append analyst investigation note |
| `GET` | `/api/v1/incidents` | `analyst` | Correlated security incidents (`status`, `limit`) |
| `GET` | `/api/v1/incidents/{incident_id}` | `analyst` | Incident details and investigation notes |
| `POST` | `/api/v1/incidents/{incident_id}/status` | `analyst` | Update incident status and add note |
| `POST` | `/api/v1/analysis/run` | `admin` | Start background analysis pipeline (`409 Conflict` if active run overlaps requested sources) |
| `GET` | `/api/v1/analysis` | `analyst` | List recent analysis runs |
| `GET` | `/api/v1/analysis/{analysis_id}` | `analyst` | Poll status and counts for a specific analysis job |
