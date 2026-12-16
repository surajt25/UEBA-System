# UEBA-VELOX Project Roadmap & Progress Tracker

## Implementation Progress

| Stage | Phases Covered | Status | Key Deliverables | Verification |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 0** | Auth Sessions Checkpoint | **COMPLETED** | Fixed Event ID `4634` `TargetLogonId`/`TargetUserName`/`TargetDomainName` mapping (verified against live ES schema); added collision logging & regression tests; removed obsolete backup file | `test_checkpoint_manager` (8/8), `test_feature_store` (9/9), `test_authentication` (20/20), `test_authentication_sessions` (23/23) |
| **Stage 1** | Phase 1 & 2 (Discovery & Extraction) | **COMPLETED** | `extraction/discovery.py`, `docs/log_source_inventory.md`, lazy `es_client` & `checkpoint_manager`, `source_includes` projection, `extract_source_incremental`, redacted `inspect_sample_events.py` | 14 unit tests in `tests/unit/` + full regression |
| **Stage 2** | Phase 3 (Normalization & Entities) | **COMPLETED** | `normalization/{validators,ecs_mapper,event_normalizer}.py`, `entities/{entity_resolver,entity_registry,entity_relationships}.py` | 9 unit + 1 integration test |
| **Stage 3** | Phase 4 & 5 (Features & Store) | **COMPLETED** | `storage/{schema,retention,feature_store}.py` (multi-window + pseudonymous distinct sets), expanded `features/authentication.py`, `features/{base,network,firewall,dns,file_access,endpoint,feature_aggregator}.py` | 5 unit + 1 integration test |
| **Stage 4** | Phase 6 & 7 (Baselines & Detection) | **COMPLETED** | `baselines/{statistical_baseline,confidence,adaptive_updater,baseline_engine}.py`, `detection/{anomaly_explainer,rule_engine,statistical_detector,ml_detector}.py` | 7 unit + 1 integration test |
| **Stage 5** | Phase 8 & 9 (Risk & Alerts) | **COMPLETED** | `risk/{risk_scorer,correlation_engine}.py`, `alerts/{alert_manager,incident_manager}.py` | 5 unit + 1 integration test |
| **Stage 6** | Phase 10, 11 & 12 (API, Runner & UI) | **COMPLETED** | `api/{main,routes/v1,schemas/models,middleware/security,services/*}.py`, `frontend/` (React+TS+Vite+Tailwind+Recharts), `tests/security/` | 8 unit/security + 1 E2E API test + `frontend` TS/Vite build |
| **Stage 7** | Phase 14 (Documentation) | **COMPLETED** | `README.md` + 12 documents under `docs/` | Cross-checked against implemented modules & test runs |

## Future Enhancements (Post-V1 Backlog)

- Additional source adapters for unregistered high-volume streams (`logs-sophos.xg-default`, `logs-generic-default`, `logs-windows.powershell-default`).
- Optional enrichment lookups against standalone indices (`device_ip_index`, `vulnerability`) for dynamic asset criticality weighting.
- Scheduled automated incremental runner CLI / Windows Task Scheduler wrapper using `AnalysisRunner`.
- Multi-user SSO / OIDC integration in front of FastAPI RBAC if deployed to shared SOC environments.
