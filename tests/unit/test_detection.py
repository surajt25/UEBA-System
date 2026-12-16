"""
Unit tests for detection.rule_engine, detection.statistical_detector,
detection.ml_detector, and detection.anomaly_explainer.
Runs strictly offline with temporary SQLite/JSON files.
"""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from baselines.baseline_engine import BaselineEngine, BaselineLevel
from detection.anomaly_explainer import AnomalyStore
from detection.ml_detector import LocalOutlierFactorDetector, MLAnomalyDetector
from detection.rule_engine import RuleEngine
from detection.statistical_detector import StatisticalDetector


def _normal_series(start: datetime, count: int):
    rows = []
    for i in range(count):
        ws = start + timedelta(days=i // 2, hours=9 + (i % 2))
        we = ws + timedelta(minutes=15)
        rows.append({
            "source_id": "authentication",
            "entity_type": "user",
            "entity_key_hash": "hash-u1",
            "window_start": ws.isoformat(),
            "window_end": we.isoformat(),
            "counters": {
                "authentication_events": 2 + (i % 2),
                "successful_logons": 2 + (i % 2),
                "failed_logons": 0,
                "remote_interactive_logons": 0,
            },
            "distinct_counts": {"unique_hosts": 1},
        })
    return rows


class TestAnomalyDetection(unittest.TestCase):

    def test_rule_and_statistical_detectors_with_baseline(self):
        start = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
        history = _normal_series(start, 24)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            b_engine = BaselineEngine(
                db_path=db_path,
                min_samples_required=20,
                min_observation_days=7.0,
                rolling_days=60,
            )
            baseline, _ = b_engine.build_and_store_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "hash-u1",
                15,
                history,
                reference_time=start + timedelta(days=15),
            )
            self.assertEqual(baseline.confidence.learning_status, "established")

            anomalous_window = {
                "source_id": "authentication",
                "entity_type": "user",
                "entity_key_hash": "hash-u1",
                "window_start": "2026-11-20T03:00:00+00:00",  # rare UTC hour 03:00
                "window_end": "2026-11-20T03:15:00+00:00",
                "counters": {
                    "authentication_events": 18,
                    "successful_logons": 1,
                    "failed_logons": 12,
                    "remote_interactive_logons": 3,
                    "suspicious_parent_child_chains": 1,
                },
                "distinct_counts": {"unique_hosts": 6},
                "derived_metrics": {"failed_auth_ratio": 0.92},
            }

            rules = RuleEngine()
            rule_findings = rules.evaluate_window(anomalous_window, baseline=baseline)
            rule_types = {f.anomaly_type for f in rule_findings}
            self.assertIn("repeated_failed_authentication", rule_types)
            self.assertIn("unusual_login_hour", rule_types)
            self.assertIn("unusual_remote_logon", rule_types)
            self.assertIn("unusual_host_fanout", rule_types)
            self.assertIn("suspicious_process_execution", rule_types)

            stat_detector = StatisticalDetector()
            stat_findings = stat_detector.evaluate_window(anomalous_window, baseline=baseline)
            self.assertEqual(len(stat_findings), 1)
            self.assertIn("failed_logons", stat_findings[0].feature_deviations)
            self.assertIn("temporal_utc_hour", stat_findings[0].feature_deviations)
            self.assertFalse(stat_findings[0].is_confirmed_malicious)

            store = AnomalyStore(db_path)
            saved = store.save_findings(rule_findings + stat_findings)
            self.assertEqual(saved, len(rule_findings) + len(stat_findings))
            queried = store.list_anomalies(entity_key_hash="hash-u1", detector_type="statistical")
            self.assertEqual(len(queried), 1)

    def test_statistical_detector_skips_cold_start_baseline(self):
        start = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
        tiny_history = _normal_series(start, 2)
        with tempfile.TemporaryDirectory() as tmpdir:
            b_engine = BaselineEngine(db_path=Path(tmpdir) / "b.db", rolling_days=60)
            baseline, _ = b_engine.build_and_store_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "cold-hash",
                15,
                tiny_history,
                reference_time=start + timedelta(days=5),
            )
            stat = StatisticalDetector()
            findings = stat.evaluate_window(
                {
                    "source_id": "authentication",
                    "entity_type": "user",
                    "entity_key_hash": "cold-hash",
                    "window_start": "2026-11-02T09:00:00+00:00",
                    "window_end": "2026-11-02T09:15:00+00:00",
                    "counters": {"failed_logons": 20},
                },
                baseline=baseline,
            )
            self.assertEqual(findings, [])

    def test_ml_isolation_forest_and_lof_pipeline(self):
        start = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
        normal_windows = _normal_series(start, 40)

        ml = MLAnomalyDetector(model_version="iforest-test-v1", n_estimators=40, max_samples=32, random_state=7)
        report = ml.train_and_validate(normal_windows)
        self.assertEqual(report.train_count + report.validation_count, 40)
        self.assertLessEqual(report.validation_flagged_rate, 0.25)

        outlier_window = {
            "source_id": "authentication",
            "entity_type": "user",
            "entity_key_hash": "hash-u1",
            "window_start": "2026-12-01T02:00:00+00:00",
            "window_end": "2026-12-01T02:15:00+00:00",
            "counters": {
                "authentication_events": 120,
                "successful_logons": 2,
                "failed_logons": 118,
                "remote_interactive_logons": 15,
            },
            "distinct_counts": {"unique_hosts": 18},
        }
        findings = ml.detect([outlier_window])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].detector_type, "ml")
        self.assertFalse(findings[0].is_confirmed_malicious)
        self.assertIn("failed_logons", findings[0].feature_deviations)

        # JSON save/load reproducibility check (no pickle)
        with tempfile.TemporaryDirectory() as tmpdir:
            model_path = Path(tmpdir) / "iforest.json"
            ml.save_json(model_path)
            loaded = MLAnomalyDetector.load_json(model_path)
            reloaded_findings = loaded.detect([outlier_window])
            self.assertEqual(len(reloaded_findings), 1)
            self.assertEqual(
                reloaded_findings[0].baseline_comparison["raw_iforest_score"],
                findings[0].baseline_comparison["raw_iforest_score"],
            )

        # Verify LOF novelty detector scores outlier higher than normal
        X_train = ml.preprocessor.transform(normal_windows[:30])
        X_outlier = ml.preprocessor.transform([outlier_window])
        X_normal = ml.preprocessor.transform([normal_windows[0]])
        lof = LocalOutlierFactorDetector(n_neighbors=5).fit(X_train)
        self.assertGreater(lof.score_samples(X_outlier)[0], lof.score_samples(X_normal)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
