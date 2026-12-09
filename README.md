# UEBA-VELOX — Enterprise User and Entity Behavior Analytics Platform

UEBA-VELOX is a modular, privacy-preserving User and Entity Behavior Analytics platform built in Python 3.10, SQLite, FastAPI, and React/TypeScript. It ingests security telemetry from an existing Elasticsearch SIEM using strictly **read-only** Point-in-Time (PIT) + `search_after` queries, learns adaptive per-entity behavioral baselines, detects multi-layered anomalies, correlates cross-source signals into explainable `0–100` risk assessments, and presents findings in an analyst-assisted SOC dashboard.

> **Investigative Principle:** An anomaly or correlated finding is an investigative signal, never proof of a confirmed attack. No automated production response actions (account disabling, host isolation, firewall edits) are performed.

---

## Key Capabilities

- **Strictly Read-Only SIEM Integration (`extraction/`):** Authenticated TLS connections, PIT + `search_after` pagination with `finally` cleanup, `_source` field projection (`source_includes`), and failure-safe incremental checkpoints.
- **Unified ECS Normalization & Entity Correlation (`normalization/`, `entities/`):** Source-specific adapters (`WindowsSecurityAdapter`, `SysmonWindowsAdapter`, `PowerShellAdapter`, `BaseECSAdapter`), timezone-aware UTC normalization, and 9 entity classifications without ever conflating IP addresses with permanent user identities.
- **Behavioral Feature Engineering & Windows Session Lifecycle (`features/`):** Authentication (`4624`–`4776`), host-scoped Windows logon/logoff sessions (`4624`/`4634`), Network, Firewall (`5156`/`5152` + policy events), DNS, File/FIM, and Endpoint/Process extractors aggregated across `5m`, `15m`, `1h`, `24h`, and `7d` windows.
- **Privacy-Preserving SQLite Feature Store (`storage/`):** Keyed HMAC-SHA256 pseudonymization across purpose namespaces (`entity`, `document`, `windows_session`, `distinct_value`), deduplication, atomic `BEGIN IMMEDIATE` batches, and configurable data retention.
- **Adaptive Baselines & Multi-Layer Detection (`baselines/`, `detection/`):** Multi-level baselines (`individual_user`, `individual_host`, `service_account`, `application_process`, `peer_group`, `organization`), cold-start confidence scaling, anti-poisoning safeguards, contextual rules, robust Z-score/IQR statistical detection, and reproducible JSON-persisted Isolation Forest / LOF models.
- **Risk Scoring, Correlation & Alert Lifecycle (`risk/`, `alerts/`):** Non-double-counting `0–100` risk scoring, 5 cross-source correlation scenarios, alert deduplication, full analyst audit trails, and incident grouping.
- **FastAPI Backend & React SOC Dashboard (`api/`, `frontend/`):** Constant-time RBAC token authentication (`viewer`, `analyst`, `admin`), rate limiting, audit logging, concurrency-guarded background analysis jobs, and a dark-theme SOC analyst UI.

---

## Quick Start

### 1. Environment Setup

```powershell
.\venv\Scripts\Activate.ps1
Copy-Item .env.example .env
# Populate .env with read-only Elasticsearch settings, a >=32-byte FEATURE_STORE_HMAC_KEY,
# and strong random UEBA_ADMIN_TOKEN / UEBA_ANALYST_TOKEN / UEBA_VIEWER_TOKEN values.
```

### 2. Run Offline Verification Suite

```powershell
.\venv\Scripts\python.exe -B -m storage.test_checkpoint_manager
.\venv\Scripts\python.exe -B -m unittest storage.test_feature_store features.test_authentication features.test_authentication_sessions -v
.\venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

### 3. Run FastAPI Backend & Frontend Dashboard (Local)

```powershell
# Terminal 1: FastAPI backend
.\venv\Scripts\python.exe -m uvicorn api.main:get_app --factory --host 127.0.0.1 --port 8000

# Terminal 2: React + Vite dashboard
npm --prefix frontend run dev
```

See [docs/deployment_guide.md](docs/deployment_guide.md) and [docs/testing_strategy.md](docs/testing_strategy.md) for full instructions.

---

## Documentation Index

- [Architecture](docs/architecture.md)
- [Project Roadmap & Tracker](docs/project_roadmap.md)
- [Log Source Inventory](docs/log_source_inventory.md)
- [Data Dictionary](docs/data_dictionary.md)
- [Entity Model](docs/entity_model.md)
- [Feature Engineering](docs/feature_engineering.md)
- [Baseline Design](docs/baseline_design.md)
- [Anomaly Detection](docs/anomaly_detection.md)
- [Security Design](docs/security_design.md)
- [API Documentation](docs/api_documentation.md)
- [Testing Strategy](docs/testing_strategy.md)
- [Deployment Guide](docs/deployment_guide.md)
