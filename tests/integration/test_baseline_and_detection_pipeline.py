"""
Integration test for Stage 3 -> Stage 4 pipeline:
FeatureAggregator -> FeatureStore -> BaselineEngine -> Rule/Statistical/ML
Detectors -> AnomalyStore.
Runs strictly offline with temporary SQLite databases.
"""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from baselines.baseline_engine import BaselineEngine, BaselineLevel
from detection.anomaly_explainer import AnomalyStore
from detection.ml_detector import MLAnomalyDetector
from detection.rule_engine import RuleEngine
from detection.statistical_detector import StatisticalDetector
from features.feature_aggregator import FeatureAggregator
from normalization.ecs_mapper import NormalizedEvent
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-velox-stage4-integ-hmac-key-32b!"


class TestBaselineAndDetectionPipeline(unittest.TestCase):

    def test_feature_store_to_baseline_and_detectors(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY, window_configs_minutes=(15,))
            agg = FeatureAggregator(feature_store=fs, window_configs_minutes=(15,))

            base_start = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            benign_events = []
            for day in range(25):
                ts = base_start + timedelta(days=day)
                benign_events.append(
                    NormalizedEvent(
                        source_id="authentication",
                        data_stream="logs-system.security-default",
                        document_id=f"benign-{day}-1",
                        timestamp=ts,
                        event_code="4624",
                        event_outcome="success",
                        event_category=("authentication",),
                        user_name="alice",
                        user_domain="velox",
                        host_name="ws-01",
                        logon_type="2",
                    )
                )

            agg.process_normalized_events(benign_events)
            hist_vectors = agg.get_entity_feature_vectors(
                "authentication", "user", entity_id="velox\\alice", window_minutes=15
            )
            self.assertEqual(len(hist_vectors), 25)

            user_hash = fs.hash_identifier("velox\\alice", "entity")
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
                user_hash,
                15,
                hist_vectors,
                reference_time=base_start + timedelta(days=26),
            )
            self.assertEqual(baseline.confidence.learning_status, "established")

            ml = MLAnomalyDetector(n_estimators=30, max_samples=16, random_state=42)
            ml.train_and_validate(hist_vectors)

            # Now ingest an anomalous burst at 02:00 UTC with 8 failed logons
            burst_ts = datetime(2026, 11, 27, 2, 0, tzinfo=timezone.utc)
            burst_events = [
                NormalizedEvent(
                    source_id="authentication",
                    data_stream="logs-system.security-default",
                    document_id=f"fail-{i}",
                    timestamp=burst_ts + timedelta(seconds=i * 10),
                    event_code="4625",
                    event_outcome="failure",
                    event_category=("authentication",),
                    user_name="alice",
                    user_domain="velox",
                    host_name=f"srv-0{i % 5}",
                    logon_type="3",
                )
                for i in range(8)
            ]
            agg.process_normalized_events(burst_events)
            latest_vectors = agg.get_entity_feature_vectors(
                "authentication", "user", entity_id="velox\\alice", window_minutes=15
            )
            burst_win = latest_vectors[-1]

            rule_findings = RuleEngine().evaluate_window(burst_win, baseline=baseline)
            stat_findings = StatisticalDetector().evaluate_window(burst_win, baseline=baseline)
            ml_findings = ml.detect([burst_win])

            all_findings = rule_findings + stat_findings + ml_findings
            self.assertGreaterEqual(len(rule_findings), 2)
            self.assertEqual(len(stat_findings), 1)
            self.assertEqual(len(ml_findings), 1)

            store = AnomalyStore(db_path)
            store.save_findings(all_findings)
            stored = store.list_anomalies(entity_key_hash=user_hash)
            self.assertEqual(len(stored), len(all_findings))


if __name__ == "__main__":
    unittest.main(verbosity=2)
