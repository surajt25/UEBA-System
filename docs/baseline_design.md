# UEBA-VELOX Adaptive Baseline Design

## 1. Multi-Level Baseline Hierarchy (`baselines/baseline_engine.py`)

Baselines are maintained independently rather than using one global threshold for all users or systems:
1. `individual_user`
2. `individual_host`
3. `service_account`
4. `application_process`
5. `peer_group`
6. `organization`

When evaluating an entity via `BaselineEngine.resolve_effective_baseline(...)`, an **established** entity baseline is preferred; if the entity is in `cold_start` or `learning` with lower confidence than a peer-group or organization baseline, the higher-confidence fallback baseline is used.

---

## 2. Statistical & Temporal Modeling (`baselines/statistical_baseline.py`)

For each numeric feature across eligible rolling observation windows (default `rolling_days=30`):
- **Parametric:** `mean`, sample `std`, `ema` (Exponential Moving Average, `alpha=0.2` carried across updates).
- **Non-Parametric / Skew-Robust:** `median`, `q25`, `q75`, `iqr`, scaled `mad` (`1.4826 * median(|x - median|)`), `p90`, `p95`, `p99`, `min_val`, `max_val`.
- **Temporal Profiles (`TemporalDistribution`):** 24-bucket UTC hour-of-day counts and 7-bucket day-of-week counts yielding normalized empirical activity probabilities.

---

## 3. Confidence & Cold-Start Handling (`baselines/confidence.py`)

`evaluate_baseline_confidence(...)` scores maturity in `[0.0, 1.0]` combining logarithmic sample volume and observation span:
- `cold_start`: `sample_count < max(3, min_samples_required // 4)` (`sensitivity_multiplier() = 2.0`).
- `learning`: below `min_samples_required` (default 20) or `min_observation_days` (default 7.0) (`sensitivity_multiplier() = 1.35`).
- `established`: satisfies both sample count and observation span (`sensitivity_multiplier() = 1.0`).

---

## 4. Baseline-Poisoning Safeguards & Versioning (`baselines/adaptive_updater.py`)

- `BaselineExclusionPolicy` blocks windows from entering baseline updates if `is_suspicious=True`, `risk_score >= 50.0`, or `alert_status` is in `{"new", "open", "investigating", "confirmed_malicious"}`, unless `approved_for_baseline=True`.
- `excluded_window_count` is recorded for auditability.
- Every baseline rebuild increments `version`, archives the prior version to `behavioral_baseline_history`, and runs `detect_concept_drift` comparing median shift relative to `max(mad, std, 1.0)`.
