"""
UEBA-VELOX: Adaptive Baseline Updater, Concept Drift & Poisoning Safeguards.

Ensures suspicious or unreviewed high-risk activity is never automatically
learned into an entity's normal baseline.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from baselines.statistical_baseline import FeatureStats


@dataclass(frozen=True)
class BaselineExclusionPolicy:
    """Safeguard rules preventing malicious or unreviewed anomalies from poisoning baselines."""

    max_allowed_risk_score: float = 50.0
    blocked_statuses: tuple[str, ...] = ("new", "open", "investigating", "confirmed_malicious")

    def is_eligible(self, window: dict[str, Any]) -> bool:
        """Return True only if the feature window satisfies trust criteria for baseline learning."""

        if window.get("approved_for_baseline") is True:
            return True

        if window.get("is_suspicious") is True:
            return False

        risk_score = window.get("risk_score")
        if risk_score is not None and float(risk_score) >= self.max_allowed_risk_score:
            return False

        alert_status = str(window.get("alert_status", "")).strip().lower()
        if alert_status and alert_status in self.blocked_statuses:
            return False

        return True


@dataclass(frozen=True)
class DriftReport:
    """Concept drift comparison between a previous and newly computed feature baseline."""

    feature_name: str
    previous_median: float
    current_median: float
    previous_mean: float
    current_mean: float
    relative_shift: float
    drift_detected: bool


def filter_eligible_windows(
    windows: Iterable[dict[str, Any]],
    policy: Optional[BaselineExclusionPolicy] = None,
    rolling_days: Optional[int] = 30,
    reference_time: Optional[datetime] = None,
) -> tuple[list[dict[str, Any]], int]:
    """
    Filter windows by trust/anti-poisoning policy and optional rolling observation window.
    Returns `(eligible_windows, excluded_count)`.
    """

    active_policy = policy if policy is not None else BaselineExclusionPolicy()
    cutoff_iso: Optional[str] = None
    if rolling_days is not None:
        if rolling_days <= 0:
            raise ValueError("rolling_days must be positive.")
        now = (
            reference_time.astimezone(timezone.utc)
            if reference_time is not None
            else datetime.now(timezone.utc)
        )
        cutoff_iso = (now - timedelta(days=rolling_days)).isoformat()

    eligible: list[dict[str, Any]] = []
    excluded = 0

    for win in windows:
        win_start = str(win.get("window_start", ""))
        if cutoff_iso is not None and win_start and win_start < cutoff_iso:
            continue

        if not active_policy.is_eligible(win):
            excluded += 1
            continue

        eligible.append(win)

    return eligible, excluded


def detect_concept_drift(
    previous_features: dict[str, FeatureStats],
    current_features: dict[str, FeatureStats],
    shift_z_threshold: float = 2.0,
    min_samples: int = 10,
) -> list[DriftReport]:
    """
    Compare previous vs current baseline feature distributions to detect
    legitimate behavioral drift requiring analyst awareness or baseline versioning.
    """

    reports: list[DriftReport] = []
    for name, curr in current_features.items():
        prev = previous_features.get(name)
        if prev is None or prev.sample_count < min_samples or curr.sample_count < min_samples:
            continue

        scale = max(prev.mad, prev.std, 1.0)
        shift = abs(curr.median - prev.median) / scale
        reports.append(
            DriftReport(
                feature_name=name,
                previous_median=prev.median,
                current_median=curr.median,
                previous_mean=prev.mean,
                current_mean=curr.mean,
                relative_shift=round(shift, 4),
                drift_detected=shift >= shift_z_threshold,
            )
        )

    return reports
