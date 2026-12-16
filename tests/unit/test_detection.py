"""
Unit tests for detection.rule_engine, detection.statistical_detector,
detection.ml_detector, and detection.anomaly_explainer.
Runs strictly offline with temporary SQLite/JSON files.
"""

import time
from contextlib import closing
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from baselines.baseline_engine import BaselineEngine, BaselineLevel
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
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

    def test_anomaly_first_detected_at_migration_insert_upsert_and_no_backfill(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy_anomalies.db"
            legacy_fkey = AnomalyFinding.compute_finding_key(
                "rule",
                "repeated_failed_authentication",
                "authentication",
                "user",
                "hash-legacy-u1",
                "2026-11-05T09:00:00+00:00",
                "2026-11-05T09:15:00+00:00",
            )
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute("""
                    CREATE TABLE anomalies (
                        anomaly_id TEXT PRIMARY KEY,
                        finding_key TEXT,
                        detector_type TEXT NOT NULL,
                        anomaly_type TEXT NOT NULL,
                        source_id TEXT NOT NULL,
                        entity_type TEXT NOT NULL,
                        entity_key_hash TEXT NOT NULL,
                        window_start TEXT NOT NULL,
                        window_end TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        score REAL NOT NULL,
                        confidence REAL NOT NULL,
                        reason TEXT NOT NULL,
                        feature_deviations_json TEXT NOT NULL,
                        baseline_comparison_json TEXT NOT NULL,
                        detected_at TEXT NOT NULL
                    )
                """)
                conn.execute("""
                    INSERT INTO anomalies (
                        anomaly_id, finding_key, detector_type, anomaly_type, source_id,
                        entity_type, entity_key_hash, window_start, window_end,
                        severity, score, confidence, reason,
                        feature_deviations_json, baseline_comparison_json, detected_at
                    )
                    VALUES (?, ?, 'rule', 'repeated_failed_authentication', 'authentication',
                            'user', 'hash-legacy-u1', '2026-11-05T09:00:00+00:00',
                            '2026-11-05T09:15:00+00:00', 'high', 0.8, 0.9, 'Legacy hit',
                            '{}', '{}', '2026-11-05T09:20:00+00:00')
                """, ("legacy-id-1", legacy_fkey))

            store = AnomalyStore(db_path)

            # 1) Migrated historical row must remain NULL for both first_detected_at and score_updated_at
            legacy_loaded = store.get_anomaly("legacy-id-1")
            self.assertIsNotNone(legacy_loaded)
            self.assertEqual(legacy_loaded["detected_at"], "2026-11-05T09:20:00+00:00")
            self.assertIsNone(legacy_loaded["first_detected_at"])
            self.assertIsNone(legacy_loaded["score_updated_at"])

            # 2) Identical score/confidence/severity resave preserves legacy NULL score_updated_at and first_detected_at
            legacy_identical = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="repeated_failed_authentication",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-legacy-u1",
                window_start="2026-11-05T09:00:00+00:00",
                window_end="2026-11-05T09:15:00+00:00",
                severity="high",
                score=0.8,
                confidence=0.9,
                reason="Re-saved identical score",
                detected_at="2026-11-19T00:00:00+00:00",
            )
            store.save_findings([legacy_identical])
            legacy_mid = store.get_anomaly("legacy-id-1")
            self.assertEqual(legacy_mid["detected_at"], "2026-11-19T00:00:00+00:00")
            self.assertIsNone(legacy_mid["first_detected_at"])
            self.assertIsNone(legacy_mid["score_updated_at"])

            # 2b) Upsert changing score advances score_updated_at while keeping legacy first_detected_at NULL
            legacy_changed = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="repeated_failed_authentication",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-legacy-u1",
                window_start="2026-11-05T09:00:00+00:00",
                window_end="2026-11-05T09:15:00+00:00",
                severity="high",
                score=0.85,
                confidence=0.92,
                reason="Re-scored operationally",
                detected_at="2026-11-20T00:00:00+00:00",
            )
            store.save_findings([legacy_changed])
            legacy_after = store.get_anomaly("legacy-id-1")
            self.assertEqual(legacy_after["detected_at"], "2026-11-20T00:00:00+00:00")
            self.assertIsNone(legacy_after["first_detected_at"])
            self.assertIsNotNone(legacy_after["score_updated_at"])

            # 3) Finding construction without persistence leaves first_detected_at as None
            fresh_first = AnomalyFinding.create(
                detector_type="statistical",
                anomaly_type="statistical_behavioral_deviation",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-new-u2",
                window_start="2026-11-10T01:00:00+00:00",
                window_end="2026-11-10T01:15:00+00:00",
                score=0.72,
                confidence=0.85,
                reason="Initial discovery",
                detected_at="2026-11-10T01:16:00+00:00",
            )
            self.assertIsNone(fresh_first.first_detected_at)

            # 4) Failed SQLite transaction must not persist a partial row or set availability
            bad_finding = AnomalyFinding(
                anomaly_id="bad-finding-id",
                detector_type="rule",
                anomaly_type="bad",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-new-u2",
                window_start=None,  # type: ignore[arg-type]  # triggers NOT NULL constraint failure
                window_end="2026-11-10T02:15:00+00:00",
                severity="low",
                score=0.2,
                confidence=0.5,
                reason="Invalid null window_start",
            )
            with self.assertRaises(sqlite3.IntegrityError):
                store.save_findings([fresh_first, bad_finding])
            self.assertIsNone(fresh_first.first_detected_at)
            self.assertIsNone(store.get_anomaly(fresh_first.anomaly_id))

            # 5) Successful initial insert assigns DB persistence timestamps inside transaction
            store.save_findings([fresh_first])
            inserted = store.get_anomaly(fresh_first.anomaly_id)
            self.assertEqual(inserted["detected_at"], "2026-11-10T01:16:00+00:00")
            self.assertIsNotNone(inserted["first_detected_at"])
            self.assertEqual(inserted["first_detected_at"], inserted["score_updated_at"])
            initial_avail = inserted["first_detected_at"]

            # 5b) Re-saving identical score/confidence/severity does NOT advance score_updated_at
            time.sleep(0.01)
            identical_resave = AnomalyFinding.create(
                detector_type="statistical",
                anomaly_type="statistical_behavioral_deviation",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-new-u2",
                window_start="2026-11-10T01:00:00+00:00",
                window_end="2026-11-10T01:15:00+00:00",
                score=0.72,
                confidence=0.85,
                reason="Same score version",
                detected_at="2026-11-11T00:00:00+00:00",
            )
            store.save_findings([identical_resave])
            after_identical = store.get_anomaly(fresh_first.anomaly_id)
            self.assertEqual(after_identical["detected_at"], "2026-11-11T00:00:00+00:00")
            self.assertEqual(after_identical["score_updated_at"], initial_avail)

            # 6) Changing score, confidence, or severity independently advances score_updated_at while preserving immutable first_detected_at
            time.sleep(0.01)
            for next_score, next_conf, next_sev in (
                (0.79, 0.85, "high"),
                (0.79, 0.91, "high"),
                (0.79, 0.91, "critical"),
            ):
                prev_su = store.get_anomaly(fresh_first.anomaly_id)["score_updated_at"]
                time.sleep(0.01)
                upd = AnomalyFinding.create(
                    detector_type="statistical",
                    anomaly_type="statistical_behavioral_deviation",
                    source_id="authentication",
                    entity_type="user",
                    entity_key_hash="hash-new-u2",
                    window_start="2026-11-10T01:00:00+00:00",
                    window_end="2026-11-10T01:15:00+00:00",
                    score=next_score,
                    confidence=next_conf,
                    severity=next_sev,
                    reason="Score version bump",
                    detected_at="2026-11-18T12:00:00+00:00",
                    first_detected_at="2026-11-18T12:00:00+00:00",
                )
                store.save_findings([upd])
                after_upd = store.get_anomaly(fresh_first.anomaly_id)
                self.assertEqual(after_upd["first_detected_at"], initial_avail)
                self.assertGreater(after_upd["score_updated_at"], prev_su)

            # 7) Explicit first_detected_at override preserved on brand-new insert, while score_updated_at remains DB-controlled
            explicit_finding = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="explicit_override",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-new-u3",
                window_start="2026-11-12T00:00:00+00:00",
                window_end="2026-11-12T00:15:00+00:00",
                score=0.88,
                confidence=0.90,
                reason="Explicit availability test",
                detected_at="2026-11-12T00:20:00+00:00",
                first_detected_at="2026-11-12T00:18:00+00:00",
            )
            store.save_findings([explicit_finding])
            loaded_explicit = store.get_anomaly(explicit_finding.anomaly_id)
            self.assertEqual(loaded_explicit["first_detected_at"], "2026-11-12T00:18:00+00:00")
            self.assertNotEqual(loaded_explicit["score_updated_at"], "2026-11-12T00:18:00+00:00")

            # 8) Fresh DB initialization includes score_updated_at cleanly
            fresh_db = Path(tmpdir) / "fresh_anomalies.db"
            AnomalyStore(fresh_db)
            with closing(sqlite3.connect(str(fresh_db))) as fconn:
                fcols = {r[1] for r in fconn.execute("PRAGMA table_info(anomalies)").fetchall()}
            self.assertIn("score_updated_at", fcols)
            self.assertIn("first_detected_at", fcols)


if __name__ == "__main__":
    unittest.main(verbosity=2)
