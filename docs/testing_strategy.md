# UEBA-VELOX Testing & Quality Assurance Strategy

## 1. Test Organization

All automated tests run strictly offline using `unittest`, `unittest.mock`, FastAPI `TestClient`, and temporary SQLite databases (`tempfile.TemporaryDirectory`) with zero network calls to production Elasticsearch:

- **Core Module Suites:**
  - `storage/test_checkpoint_manager.py` (8 checks: checkpoint registration, monotonic updates, backward protection, run lifecycle, failure preservation)
  - `storage/test_feature_store.py` (9 tests: schema init, HMAC pseudonymization, dedup, aggregation, entity separation, persistence, atomic rollback, privacy)
  - `features/test_authentication.py` (20 tests: `4624`/`4625`/`4634` logon/logoff types, identity precedence, outcome validation, dedup)
  - `features/test_authentication_sessions.py` (23 tests: `4624`/`4634` `TargetLogonId` matching, duration, Logon ID reuse, unmatched logoff retries, chronological sorting, atomic rollback, source isolation)
- **Unit Tests (`tests/unit/`):**
  - `test_stage1_config_and_lazy.py` (lazy ES/checkpoint init, production TLS enforcement)
  - `test_query_builder.py` (bounds, timezone validation, `source_includes` projection)
  - `test_pagination_and_extractor.py` (mocked PIT `search_after`, `finally` PIT cleanup on failure, incremental overlap & checkpoint safety)
  - `test_discovery.py` (mocked cluster/stream/field_caps inventory & markdown generation)
  - `test_normalization.py` (validators, Windows Security/Sysmon/FIM adapters, batch error isolation)
  - `test_entities.py` (9 entity types, IP non-attribution, pseudonymous registry & relationship graph)
  - `test_behavioral_extractors.py` (extended auth `4648`–`4776`, network, firewall, DNS, file/FIM, endpoint)
  - `test_feature_store_multiwindow_and_retention.py` (5m–7d windows, distinct sets privacy, retention & integrity check)
  - `test_baselines.py` (stats, confidence cold-start, poisoning safeguards, drift, versioning, fallback)
  - `test_detection.py` (rule engine, statistical detector, Isolation Forest + LOF train/val calibration & JSON round-trip)
  - `test_risk_and_correlation.py` (no double-counting, criticality weights, 5 correlation scenarios)
  - `test_alerts_and_incidents.py` (dedup, 6 statuses, comments, audit log, incidents)
  - `test_api_and_security.py` (fail-closed auth, 3-tier RBAC, SQLi resistance, rate limit, audit privacy)
- **Integration Tests (`tests/integration/`):**
  - `test_extraction_to_entities_pipeline.py`
  - `test_multi_source_behavioral_pipeline.py`
  - `test_baseline_and_detection_pipeline.py`
  - `test_detection_to_alerts_pipeline.py`
  - `test_api_analysis_e2e.py`
- **Security Tests (`tests/security/`):**
  - `test_security_controls.py` (static secret/`verify_certs=False` scan across backend & frontend, weak HMAC rejection, sanitized 500 error & audit privacy)

## 2. Running All Tests

```powershell
# Python compilation check
.\venv\Scripts\python.exe -m py_compile api\main.py config\settings.py

# Core storage & authentication suites
.\venv\Scripts\python.exe -B -m storage.test_checkpoint_manager
.\venv\Scripts\python.exe -B -m unittest storage.test_feature_store features.test_authentication features.test_authentication_sessions -v

# Unit, integration, and security suites
.\venv\Scripts\python.exe -B -m unittest discover -s tests -v

# Frontend TypeScript & Vite production build check
npm --prefix frontend run build
```
