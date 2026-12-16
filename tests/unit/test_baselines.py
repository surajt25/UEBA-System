"""
Unit tests for baselines.statistical_baseline, baselines.confidence,
baselines.adaptive_updater, and baselines.baseline_engine.
Runs strictly offline with temporary SQLite databases.
"""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from baselines.adaptive_updater import (
    BaselineExclusionPolicy,
    detect_concept_drift,
    filter_eligible_windows,
    parse_utc_datetime,
)
from baselines.baseline_engine import BaselineEngine, BaselineLevel
from baselines.confidence import evaluate_baseline_confidence
from baselines.statistical_baseline import compute_feature_stats, compute_temporal_distribution


def _make_windows(start_dt: datetime, count: int, logons: int = 3, step_hours: int = 6):
    rows = []
    for i in range(count):
        ws = start_dt + timedelta(hours=i * step_hours)
        we = ws + timedelta(minutes=15)
        rows.append({
            "window_start": ws.isoformat(),
            "window_end": we.isoformat(),
            "counters": {"successful_logons": logons, "failed_logons": 0},
            "distinct_counts": {"unique_hosts": 1},
        })
    return rows


class TestBaselines(unittest.TestCase):

    def test_feature_stats_and_temporal_distribution(self):
        stats = compute_feature_stats([1, 2, 2, 3, 2, 10])
        self.assertEqual(stats.sample_count, 6)
        self.assertEqual(stats.median, 2.0)
        self.assertGreater(stats.iqr, 0.0)
        self.assertGreater(stats.mad, 0.0)
        self.assertGreater(stats.p95, stats.median)

        dist = compute_temporal_distribution([
            "2026-12-01T09:00:00Z",
            "2026-12-01T09:15:00Z",
            "2026-12-01T10:00:00Z",
        ])
        self.assertAlmostEqual(dist.hour_probability(9), 2 / 3, places=4)
        self.assertEqual(dist.hour_probability(3), 0.0)

    def test_confidence_lifecycle(self):
        start = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
        cold = evaluate_baseline_confidence(2, start, start + timedelta(hours=1))
        self.assertEqual(cold.learning_status, "cold_start")
        self.assertGreater(cold.sensitivity_multiplier(), 1.5)

        learning = evaluate_baseline_confidence(15, start, start + timedelta(days=3))
        self.assertEqual(learning.learning_status, "learning")

        est = evaluate_baseline_confidence(40, start, start + timedelta(days=14))
        self.assertEqual(est.learning_status, "established")
        self.assertEqual(est.sensitivity_multiplier(), 1.0)

    def test_baseline_poisoning_safeguard_and_versioning(self):
        start = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
        windows = _make_windows(start, 24, logons=2, step_hours=12)
        # Inject suspicious windows that must NOT be learned into normal baseline
        windows.append({
            "window_start": (start + timedelta(days=13)).isoformat(),
            "window_end": (start + timedelta(days=13, minutes=15)).isoformat(),
            "counters": {"successful_logons": 500, "failed_logons": 200},
            "is_suspicious": True,
        })
        windows.append({
            "window_start": (start + timedelta(days=14)).isoformat(),
            "window_end": (start + timedelta(days=14, minutes=15)).isoformat(),
            "counters": {"successful_logons": 300, "failed_logons": 100},
            "risk_score": 85.0,
            "alert_status": "open",
        })

        with tempfile.TemporaryDirectory() as tmpdir:
            engine = BaselineEngine(
                db_path=Path(tmpdir) / "baselines.db",
                min_samples_required=20,
                min_observation_days=7.0,
                rolling_days=60,
            )
            ref = start + timedelta(days=15)
            baseline_v1, drift1 = engine.build_and_store_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "hash-user-1",
                15,
                windows,
                exclusion_policy=BaselineExclusionPolicy(),
                reference_time=ref,
            )
            self.assertIsNotNone(baseline_v1)
            self.assertEqual(baseline_v1.version, 1)
            self.assertEqual(baseline_v1.excluded_window_count, 2)
            self.assertEqual(baseline_v1.feature_stats["successful_logons"].max_val, 2.0)
            self.assertEqual(drift1, [])

            # Update with shifted legitimate behavior -> version 2 + concept drift detected
            shifted = _make_windows(start, 24, logons=12, step_hours=12)
            baseline_v2, drift2 = engine.build_and_store_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "hash-user-1",
                15,
                shifted,
                reference_time=ref,
            )
            self.assertEqual(baseline_v2.version, 2)
            self.assertTrue(any(d.feature_name == "successful_logons" and d.drift_detected for d in drift2))

            history = engine.get_baseline_history(
                BaselineLevel.INDIVIDUAL_USER, "authentication", "user", "hash-user-1", 15
            )
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["version"], 1)

    def test_peer_group_and_org_fallback(self):
        start = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
        org_windows = _make_windows(start, 30, logons=4, step_hours=8)
        cold_user_windows = _make_windows(start + timedelta(days=10), 2, logons=3, step_hours=1)

        with tempfile.TemporaryDirectory() as tmpdir:
            engine = BaselineEngine(db_path=Path(tmpdir) / "baselines.db", rolling_days=60)
            ref = start + timedelta(days=15)

            engine.build_and_store_baseline(
                BaselineLevel.ORGANIZATION,
                "authentication",
                "user",
                "organization",
                15,
                org_windows,
                reference_time=ref,
            )
            engine.build_and_store_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "new-hire-hash",
                15,
                cold_user_windows,
                reference_time=ref,
            )

            resolved = engine.resolve_effective_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "new-hire-hash",
                window_minutes=15,
            )
            self.assertIsNotNone(resolved)
            self.assertEqual(resolved.baseline_level, BaselineLevel.ORGANIZATION)

    def test_filter_eligible_windows_strict_utc_bounds_and_window_end_safeguards(self):
        ref = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        valid_past = {
            "window_start": "2026-12-01T11:30:00Z",
            "window_end": "2026-12-01T11:45:00Z",
            "counters": {"failed_logons": 1},
        }
        boundary_end = {
            "window_start": "2026-12-01T11:45:00+00:00",
            "window_end": "2026-12-01T12:00:00+00:00",
            "counters": {"failed_logons": 2},
        }
        overlapping = {
            "window_start": "2026-12-01T11:30:00+00:00",
            "window_end": "2026-12-01T12:30:00+00:00",
            "counters": {"failed_logons": 50},
        }
        future_win = {
            "window_start": "2026-12-01T12:00:00Z",
            "window_end": "2026-12-01T12:15:00Z",
            "counters": {"failed_logons": 99},
        }
        eligible, excluded = filter_eligible_windows(
            [valid_past, boundary_end, overlapping, future_win],
            rolling_days=30,
            reference_time=ref,
        )
        self.assertEqual(excluded, 0)
        self.assertEqual(len(eligible), 2)
        self.assertEqual(
            {parse_utc_datetime(w["window_start"]) for w in eligible},
            {
                parse_utc_datetime("2026-12-01T11:30:00Z"),
                parse_utc_datetime("2026-12-01T11:45:00+00:00"),
            },
        )

        # Production default must reject missing or malformed window_end rather than falling back
        missing_end = {"window_start": "2026-12-01T11:00:00Z", "counters": {"failed_logons": 1}}
        with self.assertRaises(ValueError):
            filter_eligible_windows([missing_end], rolling_days=30, reference_time=ref)

        malformed_end = {
            "window_start": "2026-12-01T11:00:00Z",
            "window_end": "invalid-timestamp",
            "counters": {"failed_logons": 1},
        }
        with self.assertRaises(ValueError):
            filter_eligible_windows([malformed_end], rolling_days=30, reference_time=ref)

        # Synthetic fixture compatibility opt-in falls back cleanly to window_start < ref
        synth_elig, _ = filter_eligible_windows(
            [missing_end, future_win],
            rolling_days=30,
            reference_time=ref,
            allow_missing_window_end=True,
        )
        self.assertEqual(len(synth_elig), 1)
        self.assertEqual(synth_elig[0]["window_start"], "2026-12-01T11:00:00Z")

    def test_exclusion_policy_risk_threshold_and_false_positive_approval(self):
        policy = BaselineExclusionPolicy()
        medium_unalerted = {
            "window_start": "2026-11-30T10:00:00Z",
            "window_end": "2026-11-30T10:15:00Z",
            "risk_score": 46.0,  # medium severity in [45, 70) but below threshold 50.0
            "is_suspicious": False,
        }
        at_threshold = {
            "window_start": "2026-11-30T10:15:00Z",
            "window_end": "2026-11-30T10:30:00Z",
            "risk_score": 50.0,
        }
        fp_approved = {
            "window_start": "2026-11-30T10:30:00Z",
            "window_end": "2026-11-30T10:45:00Z",
            "risk_score": 82.0,
            "alert_status": "false_positive",
            "approved_for_baseline": True,
        }
        confirmed_malicious_flag = {
            "window_start": "2026-11-30T10:45:00Z",
            "window_end": "2026-11-30T11:00:00Z",
            "approved_for_baseline": True,
            "is_confirmed_malicious": True,
        }
        eligible, excluded = filter_eligible_windows(
            [medium_unalerted, at_threshold, fp_approved, confirmed_malicious_flag],
            policy=policy,
            rolling_days=30,
            reference_time=datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(len(eligible), 2)
        self.assertEqual(excluded, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
