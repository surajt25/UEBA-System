"""
UEBA-VELOX: Baseline Confidence and Cold-Start Assessment.

Prevents new or sparsely observed entities from being evaluated with the same
statistical confidence as entities with weeks of historical observations.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import math


@dataclass(frozen=True)
class BaselineConfidence:
    """Confidence score and learning lifecycle state for a behavioral baseline."""

    score: float  # [0.0, 1.0]
    learning_status: str  # "cold_start", "learning", "established"
    sample_count: int
    observation_days: float
    min_samples_required: int
    min_observation_days: float

    def sensitivity_multiplier(self) -> float:
        """
        Widen anomaly thresholds when baseline confidence is low so
        low-sample entities do not generate excessive false positives.
        """
        if self.learning_status == "cold_start":
            return 2.0
        if self.learning_status == "learning":
            return 1.35
        return 1.0


def evaluate_baseline_confidence(
    sample_count: int,
    observation_start: datetime,
    observation_end: datetime,
    min_samples_required: int = 20,
    min_observation_days: float = 7.0,
    mature_samples: int = 96,
    mature_days: float = 30.0,
) -> BaselineConfidence:
    """Compute bounded confidence [0.0, 1.0] and learning status."""

    if sample_count < 0:
        raise ValueError("sample_count cannot be negative.")
    if min_samples_required <= 0 or min_observation_days <= 0:
        raise ValueError("Minimum baseline requirements must be positive.")

    start_utc = (
        observation_start.replace(tzinfo=timezone.utc)
        if observation_start.tzinfo is None
        else observation_start.astimezone(timezone.utc)
    )
    end_utc = (
        observation_end.replace(tzinfo=timezone.utc)
        if observation_end.tzinfo is None
        else observation_end.astimezone(timezone.utc)
    )

    obs_days = max(0.0, (end_utc - start_utc).total_seconds() / 86400.0)

    sample_factor = min(1.0, math.log1p(sample_count) / math.log1p(mature_samples))
    time_factor = min(1.0, obs_days / mature_days)
    score = round(0.65 * sample_factor + 0.35 * time_factor, 4)

    if sample_count < max(3, min_samples_required // 4):
        status = "cold_start"
    elif sample_count < min_samples_required or obs_days < min_observation_days:
        status = "learning"
    else:
        status = "established"

    return BaselineConfidence(
        score=score,
        learning_status=status,
        sample_count=sample_count,
        observation_days=round(obs_days, 3),
        min_samples_required=min_samples_required,
        min_observation_days=min_observation_days,
    )
