"""
UEBA-VELOX: Statistical Behavioral Baseline Calculations.

Computes parametric and non-parametric feature statistics (mean, median,
std, IQR, MAD, percentiles, EMA) and temporal activity distributions.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from typing import Any, Iterable, Optional

import numpy as np


@dataclass(frozen=True)
class FeatureStats:
    """Statistical summary of a single numeric behavioral feature."""

    sample_count: int
    mean: float
    std: float
    median: float
    q25: float
    q75: float
    iqr: float
    mad: float  # Scaled Median Absolute Deviation (1.4826 * raw_mad)
    p90: float
    p95: float
    p99: float
    min_val: float
    max_val: float
    ema: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "mean": self.mean,
            "std": self.std,
            "median": self.median,
            "q25": self.q25,
            "q75": self.q75,
            "iqr": self.iqr,
            "mad": self.mad,
            "p90": self.p90,
            "p95": self.p95,
            "p99": self.p99,
            "min_val": self.min_val,
            "max_val": self.max_val,
            "ema": self.ema,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FeatureStats":
        return cls(
            sample_count=int(data["sample_count"]),
            mean=float(data["mean"]),
            std=float(data["std"]),
            median=float(data["median"]),
            q25=float(data["q25"]),
            q75=float(data["q75"]),
            iqr=float(data["iqr"]),
            mad=float(data["mad"]),
            p90=float(data["p90"]),
            p95=float(data["p95"]),
            p99=float(data["p99"]),
            min_val=float(data["min_val"]),
            max_val=float(data["max_val"]),
            ema=float(data["ema"]),
        )


@dataclass(frozen=True)
class TemporalDistribution:
    """Normalized hour-of-day (24h UTC) and day-of-week (Mon=0..Sun=6) profiles."""

    sample_count: int
    hour_counts: tuple[int, ...] = field(default_factory=lambda: (0,) * 24)
    day_counts: tuple[int, ...] = field(default_factory=lambda: (0,) * 7)

    def hour_probability(self, hour: int) -> float:
        if self.sample_count <= 0 or not (0 <= hour <= 23):
            return 0.0
        return self.hour_counts[hour] / self.sample_count

    def day_probability(self, day_of_week: int) -> float:
        if self.sample_count <= 0 or not (0 <= day_of_week <= 6):
            return 0.0
        return self.day_counts[day_of_week] / self.sample_count

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "hour_counts": list(self.hour_counts),
            "day_counts": list(self.day_counts),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TemporalDistribution":
        return cls(
            sample_count=int(data["sample_count"]),
            hour_counts=tuple(int(x) for x in data["hour_counts"]),
            day_counts=tuple(int(x) for x in data["day_counts"]),
        )


def compute_feature_stats(
    values: Iterable[float],
    ema_alpha: float = 0.2,
    previous_ema: Optional[float] = None,
) -> FeatureStats:
    """Compute robust and parametric statistics for a non-empty sequence of finite numbers."""

    if not (0.0 < ema_alpha <= 1.0):
        raise ValueError("ema_alpha must be in (0, 1].")

    clean = [
        float(v)
        for v in values
        if not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(float(v))
    ]
    if not clean:
        raise ValueError("Cannot compute FeatureStats on an empty sequence.")

    arr = np.asarray(clean, dtype=np.float64)
    median = float(np.median(arr))
    q25 = float(np.percentile(arr, 25))
    q75 = float(np.percentile(arr, 75))
    raw_mad = float(np.median(np.abs(arr - median)))
    scaled_mad = 1.4826 * raw_mad

    ema = float(arr[0]) if previous_ema is None else float(previous_ema)
    start_idx = 1 if previous_ema is None else 0
    for val in arr[start_idx:]:
        ema = (ema_alpha * float(val)) + ((1.0 - ema_alpha) * ema)

    std = float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0

    return FeatureStats(
        sample_count=len(clean),
        mean=float(np.mean(arr)),
        std=std,
        median=median,
        q25=q25,
        q75=q75,
        iqr=q75 - q25,
        mad=scaled_mad,
        p90=float(np.percentile(arr, 90)),
        p95=float(np.percentile(arr, 95)),
        p99=float(np.percentile(arr, 99)),
        min_val=float(np.min(arr)),
        max_val=float(np.max(arr)),
        ema=float(ema),
    )


def compute_temporal_distribution(timestamps: Iterable[datetime | str]) -> TemporalDistribution:
    """Build UTC hour-of-day and day-of-week activity counts from window timestamps."""

    hours = [0] * 24
    days = [0] * 7
    count = 0

    for item in timestamps:
        if isinstance(item, str):
            dt = datetime.fromisoformat(item.strip().replace("Z", "+00:00"))
        elif isinstance(item, datetime):
            dt = item
        else:
            continue

        if dt.tzinfo is None:
            continue

        utc_dt = dt.astimezone(timezone.utc)
        hours[utc_dt.hour] += 1
        days[utc_dt.weekday()] += 1
        count += 1

    return TemporalDistribution(
        sample_count=count,
        hour_counts=tuple(hours),
        day_counts=tuple(days),
    )
