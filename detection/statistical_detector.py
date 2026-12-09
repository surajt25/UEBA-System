"""
UEBA-VELOX: Statistical Anomaly Detector.

Uses Robust Z-score (MAD-based), IQR fences, percentile bounds, Z-score,
and temporal deviations calibrated by BaselineConfidence.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

from baselines.baseline_engine import EntityBaseline
from baselines.statistical_baseline import FeatureStats
from detection.anomaly_explainer import AnomalyFinding, extract_feature_vector


@dataclass(frozen=True)
class StatisticalDetectorConfig:
    """Sensitivity thresholds for statistical deviation detection."""

    robust_z_threshold: float = 3.5
    z_score_threshold: float = 3.0
    iqr_multiplier: float = 2.5
    min_baseline_samples: int = 8
    min_absolute_increase: float = 2.0
    unusual_hour_max_prob: float = 0.01


class StatisticalDetector:
    """Detects feature and temporal deviations relative to an EntityBaseline."""

    def __init__(self, config: Optional[StatisticalDetectorConfig] = None):
        self.config = config if config is not None else StatisticalDetectorConfig()

    def _score_feature(
        self,
        observed: float,
        stats: FeatureStats,
        sensitivity_mult: float,
    ) -> Optional[dict[str, Any]]:
        if stats.sample_count < self.config.min_baseline_samples:
            return None

        # Avoid noisy triggers on tiny absolute shifts (e.g., 0 -> 1 when median=0).
        if observed <= stats.median + self.config.min_absolute_increase and observed <= stats.p99:
            return None

        eff_robust_z = self.config.robust_z_threshold * sensitivity_mult
        eff_z = self.config.z_score_threshold * sensitivity_mult
        eff_iqr_mult = self.config.iqr_multiplier * sensitivity_mult

        triggers: list[str] = []
        severity_signals: list[float] = []

        robust_z: Optional[float] = None
        if stats.mad > 0:
            robust_z = (observed - stats.median) / stats.mad
            if robust_z >= eff_robust_z:
                triggers.append("robust_z")
                severity_signals.append(min(1.0, robust_z / (eff_robust_z * 2.0)))

        z_score: Optional[float] = None
        if stats.std > 0:
            z_score = (observed - stats.mean) / stats.std
            if z_score >= eff_z:
                triggers.append("z_score")
                severity_signals.append(min(1.0, z_score / (eff_z * 2.0)))

        iqr_upper = stats.q75 + (eff_iqr_mult * stats.iqr)
        if stats.iqr > 0 and observed > iqr_upper:
            triggers.append("iqr_fence")
            ratio = (observed - stats.q75) / max(stats.iqr, 1.0)
            severity_signals.append(min(1.0, ratio / (eff_iqr_mult * 2.5)))

        # Handle zero-variance baselines (e.g., normally 0 across all history, sudden spike)
        if stats.mad == 0 and stats.iqr == 0 and observed > max(stats.p99, stats.max_val) + self.config.min_absolute_increase:
            triggers.append("exceeds_historical_max")
            severity_signals.append(0.65)

        if not triggers:
            return None

        return {
            "observed": observed,
            "baseline_median": stats.median,
            "baseline_mean": round(stats.mean, 4),
            "baseline_p95": stats.p95,
            "baseline_p99": stats.p99,
            "baseline_iqr": stats.iqr,
            "robust_z": round(robust_z, 4) if robust_z is not None else None,
            "z_score": round(z_score, 4) if z_score is not None else None,
            "triggers": triggers,
            "feature_score": round(max(severity_signals), 4),
        }

    def evaluate_window(
        self,
        window: dict[str, Any],
        baseline: Optional[EntityBaseline],
    ) -> list[AnomalyFinding]:
        if baseline is None or baseline.confidence.learning_status == "cold_start":
            return []

        features = extract_feature_vector(window)
        mult = baseline.confidence.sensitivity_multiplier()

        deviations: dict[str, dict[str, Any]] = {}
        for name, observed in features.items():
            stats = baseline.feature_stats.get(name)
            if stats is None:
                continue
            dev = self._score_feature(observed, stats, mult)
            if dev is not None:
                deviations[name] = dev

        # Temporal deviation check on established baselines
        if baseline.confidence.learning_status == "established" and baseline.temporal_distribution.sample_count > 0:
            win_dt = datetime.fromisoformat(str(window["window_start"]).replace("Z", "+00:00"))
            hour_prob = baseline.temporal_distribution.hour_probability(win_dt.hour)
            if hour_prob <= self.config.unusual_hour_max_prob and sum(features.values()) > 0:
                deviations["temporal_utc_hour"] = {
                    "observed": float(win_dt.hour),
                    "hour_probability": round(hour_prob, 4),
                    "triggers": ["temporal_rarity"],
                    "feature_score": 0.55,
                }

        if not deviations:
            return []

        top_scores = sorted(
            (d["feature_score"] for d in deviations.values()),
            reverse=True,
        )
        # Combine peak deviation with breadth across independent features
        combined_score = min(
            1.0,
            (0.75 * top_scores[0]) + (0.25 * min(1.0, len(deviations) / 4.0)),
        )

        ranked_names = sorted(
            deviations.keys(),
            key=lambda k: deviations[k]["feature_score"],
            reverse=True,
        )
        reason = (
            f"Statistical deviation on {len(deviations)} feature(s) "
            f"(top: {', '.join(ranked_names[:3])}) under {baseline.confidence.learning_status} baseline."
        )

        return [
            AnomalyFinding.create(
                detector_type="statistical",
                anomaly_type="statistical_behavioral_deviation",
                source_id=str(window["source_id"]),
                entity_type=str(window["entity_type"]),
                entity_key_hash=str(window["entity_key_hash"]),
                window_start=str(window["window_start"]),
                window_end=str(window["window_end"]),
                score=combined_score,
                confidence=baseline.confidence.score,
                reason=reason,
                feature_deviations=deviations,
                baseline_comparison={
                    "baseline_level": baseline.baseline_level.value,
                    "baseline_version": baseline.version,
                    "sample_count": baseline.sample_count,
                    "learning_status": baseline.confidence.learning_status,
                },
            )
        ]
