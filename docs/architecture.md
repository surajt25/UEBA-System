# UEBA-VELOX System Architecture

## 1. Layered Pipeline Overview

```text
ELASTICSEARCH SIEM (Read-Only, TLS + Auth)
        │
        ▼
[extraction/]   es_client, source_registry, query_builder, pagination (PIT + search_after),
                extractor (incremental checkpoints), discovery
        │
        ▼
[normalization/] validators, ecs_mapper (WindowsSecurity/Sysmon/PowerShell/BaseECS),
                 event_normalizer (per-event failure isolation)
        │
        ▼
[entities/]     entity_resolver (9 EntityTypes), entity_registry (HMAC SQLite),
                entity_relationships (direct vs contextual graph)
        │
        ▼
[features/]     authentication, authentication_sessions, network, firewall, dns,
                file_access, endpoint, feature_aggregator (5m/15m/1h/24h/7d)
        │
        ▼
[storage/]      checkpoint_manager, schema, feature_store (HMAC + dedup + atomic SQLite),
                retention
        │
        ▼
[baselines/]    statistical_baseline, confidence, adaptive_updater (anti-poisoning),
                baseline_engine (6-level hierarchy + versioning)
        │
        ▼
[detection/]    rule_engine, statistical_detector (MAD/IQR/temporal),
                ml_detector (IsolationForest + LOF), anomaly_explainer (AnomalyStore)
        │
        ▼
[risk/]         risk_scorer (0-100, no double-counting), correlation_engine (5 scenarios)
        │
        ▼
[alerts/]       alert_manager (6-status lifecycle + audit), incident_manager
        │
        ▼
[api/]          FastAPI (/api/v1/*), RBAC auth, sliding rate limit, audit log,
                analysis_runner (background jobs + concurrency lock)
        │
        ▼
[frontend/]     React + TypeScript + Vite + Tailwind + Recharts SOC Dashboard
```

## 2. Module Responsibilities & Decoupling

- **Configuration (`config/settings.py`):** Loads `.env` once and validates bounds (`FEATURE_STORE_HMAC_KEY >= 32` bytes, `max_lookback_days`, `max_page_size`, production HTTPS + `verify_certs=True`).
- **Lazy External Resources:** `extraction/es_client.py` (`get_es_client`) and `storage/checkpoint_manager.py` (`get_checkpoint_manager`) initialize lazily on first use so offline tests and non-ES tooling never trigger unintended connections or database creation at import time.
- **Storage Separation:** Ingestion checkpoints default to `data/metadata/ingestion.db`, while derived UEBA analytics (`entity_behavioral_windows`, `entity_registry`, `behavioral_baselines`, `anomalies`, `entity_risk_scores`, `alerts`, `incidents`, `analysis_runs`, `api_audit_log`) default to `data/metadata/ueba_analytics.db` (configurable via `UEBA_ANALYTICS_DB`).
- **Concurrency & Job Coordination:** `AnalysisRunner` locks active `source_id` scopes (`409 Conflict` on overlapping runs), processes ES batches sequentially in memory-bounded chunks, and updates checkpoints only after downstream batch processing succeeds.
