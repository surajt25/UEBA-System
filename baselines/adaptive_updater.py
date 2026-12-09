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

    def config_key(self) -> tuple[Any, ...]:
        """Return deterministic configuration key for cache invalidation."""
        return (float(self.max_allowed_risk_score), tuple(self.blocked_statuses))

    def is_eligible(self, window: dict[str, Any]) -> bool:
        """Return True only if the feature window satisfies trust criteria for baseline learning."""

        if window.get("is_confirmed_malicious") is True:
            return False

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


def parse_utc_datetime(raw: Any) -> Optional[datetime]:
    """Parse an ISO-8601 string or datetime into a timezone-aware UTC datetime."""

    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.replace(tzinfo=timezone.utc) if raw.tzinfo is None else raw.astimezone(timezone.utc)
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def filter_eligible_windows(
    windows: Iterable[dict[str, Any]],
    policy: Optional[BaselineExclusionPolicy] = None,
    rolling_days: Optional[int] = 30,
    reference_time: Optional[datetime] = None,
    allow_missing_window_end: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    """
    Filter windows by trust/anti-poisoning policy and strict UTC half-open bounds.

    Eligibility requires:
      - `window_start >= reference_time - rolling_days` (when `rolling_days` is set)
      - `window_end <= reference_time` (no overlapping or future telemetry)
      - Production records missing/malformed `window_end` raise ValueError unless
        explicitly opted into synthetic fixture mode (`allow_missing_window_end=True`).

    Returns `(eligible_windows, excluded_count)`.
    """

    active_policy = policy if policy is not None else BaselineExclusionPolicy()
    ref_dt: Optional[datetime] = (
        parse_utc_datetime(reference_time)
        if reference_time is not None
        else None
    )
    if reference_time is not None and ref_dt is None:
        raise ValueError("Invalid reference_time.")

    cutoff_lower: Optional[datetime] = None
    if rolling_days is not None:
        if rolling_days <= 0:
            raise ValueError("rolling_days must be positive.")
        if ref_dt is None:
            ref_dt = datetime.now(timezone.utc)
        cutoff_lower = ref_dt - timedelta(days=rolling_days)

    eligible: list[dict[str, Any]] = []
    excluded = 0

    for win in windows:
        ws_dt = parse_utc_datetime(win.get("window_start"))
        if ws_dt is None:
            raise ValueError("Feature window is missing a valid UTC window_start.")

        we_dt = parse_utc_datetime(win.get("window_end"))
        if we_dt is None:
            if not allow_missing_window_end:
                raise ValueError(
                    "Production feature window is missing or has malformed window_end."
                )
            if ref_dt is not None and ws_dt >= ref_dt:
                continue
        else:
            if we_dt <= ws_dt:
                raise ValueError("Feature window window_end must be strictly greater than window_start.")
            if ref_dt is not None and we_dt > ref_dt:
                continue

        if cutoff_lower is not None and ws_dt < cutoff_lower:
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
