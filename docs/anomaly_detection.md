# UEBA-VELOX Anomaly Detection, Risk Scoring & Correlation

## 1. Layered Detection (`detection/`)

Every detector emits [`AnomalyFinding`](file:///c:/Users/Surajj/VELOX/UEBA/detection/anomaly_explainer.py#L46-L119) records with `is_confirmed_malicious=False` and structured explanations.

### A. Contextual Rule Engine (`detection/rule_engine.py`)
Evaluates configurable behavioral rules with baseline comparison:
- `repeated_failed_authentication` & `kerberos_preauth_failures`
- `unusual_login_hour` (requires `established` baseline with rare UTC hour probability)
- `unusual_remote_logon` (RDP Type 10 above baseline `p95`)
- `unusual_host_fanout` & `unusual_destination_fanout`
- `abnormal_firewall_denies` (block count + deny ratio)
- `suspicious_process_execution` (unusual parent-to-script/shell chains)
- `unusual_bulk_file_activity` & `sensitive_file_path_access`
- `dns_nxdomain_burst`

### B. Statistical Detector (`detection/statistical_detector.py`)
Gated by `BaselineConfidence` (skips `cold_start` baselines and widens thresholds by `sensitivity_multiplier()` during `learning`):
- **Robust Z-Score** (`(x - median) / mad`)
- **Standard Z-Score** (`(x - mean) / std`)
- **IQR Fence** (`x > q75 + k * iqr`)
- **Zero-Variance Spike Check** (detects sudden excursions above historical max/p99 when `mad == 0` and `iqr == 0`)
- **Temporal Rarity** (`hour_probability <= 0.01` on `established` baselines)

### C. Unsupervised Machine Learning (`detection/ml_detector.py`)
- **`FeaturePreprocessor`:** Median imputer + standard scaler fitted strictly on the training split.
- **`IsolationForestDetector` & `LocalOutlierFactorDetector`:** Deterministic (`random_state`) NumPy implementations serialized cleanly via JSON (never `pickle`).
- **Leakage Prevention & Calibration:** `MLAnomalyDetector.train_and_validate()` splits windows chronologically into training and holdout validation slices, calibrates the score threshold at `calibration_quantile` (default `0.99`), combines structural Isolation Forest score with standardized out-of-distribution magnitude, and explains anomalies via top standardized feature deviations.

---

## 2. Risk Scoring & Cross-Source Correlation (`risk/`)

- **`RiskScorer` (`risk/risk_scorer.py`):** Maps signals to `0–100` (`0–24.99` informational, `25–49.99` low, `50–74.99` medium, `75–89.99` high, `90–100` critical). Overlapping detections from rule/statistical/ML detectors in the same `(source_id, window_start)` bucket are collapsed before saturating multi-window combination, preventing double-counting. Applies cross-source bonuses and entity criticality/privilege weights.
- **`CorrelationEngine` (`risk/correlation_engine.py`):** Evaluates 5 time-bounded scenarios (`time_proximity_minutes=60`): `possible_brute_force_activity`, `possible_compromised_account`, `possible_lateral_movement`, `possible_data_exfiltration`, and `possible_privilege_abuse`, each returning recommended analyst investigation steps.
