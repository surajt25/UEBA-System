"""
Unit tests for risk.risk_scorer and risk.correlation_engine.
Runs strictly offline with temporary SQLite databases.
"""

import tempfile
import unittest
from pathlib import Path

from detection.anomaly_explainer import AnomalyFinding
from risk.correlation_engine import CorrelationEngine
from risk.risk_scorer import RiskScorer, risk_level_from_score


def _anom(
    detector_type="rule",
    anomaly_type="repeated_failed_authentication",
    source_id="authentication",
    entity_hash="hash-u1",
    window_start="2026-12-01T10:00:00+00:00",
    window_end="2026-12-01T10:15:00+00:00",
    score=0.7,
    confidence=0.8,
):
    return AnomalyFinding.create(
        detector_type=detector_type,
        anomaly_type=anomaly_type,
        source_id=source_id,
        entity_type="user",
        entity_key_hash=entity_hash,
        window_start=window_start,
        window_end=window_end,
        score=score,
        confidence=confidence,
        reason=f"Detected {anomaly_type}",
    )


class TestRiskAndCorrelation(unittest.TestCase):

    def test_no_double_counting_same_window_and_cross_source_escalation(self):
        scorer = RiskScorer()
        single = _anom(detector_type="rule", score=0.65, confidence=0.8)
        overlapping_same_window = [
            single,
            _anom(detector_type="statistical", anomaly_type="statistical_behavioral_deviation", score=0.65, confidence=0.8),
            _anom(detector_type="ml", anomaly_type="ml_isolation_forest_outlier", score=0.65, confidence=0.8),
        ]

        res_single = scorer.score_entity("user", "hash-u1", [single], persist=False)
        res_overlap = scorer.score_entity("user", "hash-u1", overlapping_same_window, persist=False)

        # Overlapping detectors on the same bucket collapse to 1 deduplicated bucket
        self.assertEqual(res_overlap.deduplicated_signal_count, 1)
        # Should give only a small corroboration bump, NOT 3x multiplication
        self.assertLess(res_overlap.risk_score - res_single.risk_score, 15.0)

        # Distinct sources across separate windows should elevate risk more noticeably
        multi_source = [
            _anom(source_id="authentication", window_start="2026-12-01T10:00:00+00:00", score=0.7),
            _anom(source_id="sysmon_windows", anomaly_type="suspicious_process_execution", window_start="2026-12-01T10:15:00+00:00", score=0.75),
            _anom(source_id="file_integrity", anomaly_type="sensitive_file_path_access", window_start="2026-12-01T10:30:00+00:00", score=0.75),
        ]
        res_multi = scorer.score_entity(
            "user",
            "hash-u1",
            multi_source,
            entity_subtype="privileged_account",
            persist=False,
        )
        self.assertEqual(res_multi.deduplicated_signal_count, 3)
        self.assertGreater(res_multi.risk_score, res_overlap.risk_score)
        self.assertGreaterEqual(res_multi.risk_score, 75.0)
        self.assertEqual(risk_level_from_score(res_multi.risk_score), res_multi.risk_level)

    def test_persistence_and_top_risk_entities(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            scorer = RiskScorer(db_path=Path(tmpdir) / "risk.db")
            scorer.score_entity("user", "low-u", [_anom(entity_hash="low-u", score=0.3)])
            scorer.score_entity("user", "high-u", [
                _anom(entity_hash="high-u", source_id="authentication", score=0.85),
                _anom(entity_hash="high-u", source_id="sysmon_windows", window_start="2026-12-01T10:15:00+00:00", score=0.85),
            ])
            top = scorer.get_top_risk_entities(entity_type="user", limit=5)
            self.assertEqual(len(top), 2)
            self.assertEqual(top[0]["entity_key_hash"], "high-u")

    def test_correlation_scenarios_and_proximity(self):
        corr = CorrelationEngine(time_proximity_minutes=60)
        anomalies = [
            _anom(anomaly_type="repeated_failed_authentication", source_id="authentication", window_start="2026-12-01T02:00:00+00:00"),
            _anom(anomaly_type="unusual_login_hour", source_id="authentication", window_start="2026-12-01T02:00:00+00:00"),
            _anom(anomaly_type="unusual_remote_logon", source_id="authentication", window_start="2026-12-01T02:15:00+00:00"),
            _anom(anomaly_type="suspicious_process_execution", source_id="sysmon_windows", window_start="2026-12-01T02:20:00+00:00"),
            _anom(anomaly_type="sensitive_file_path_access", source_id="file_integrity", window_start="2026-12-01T02:25:00+00:00"),
            _anom(anomaly_type="unusual_destination_fanout", source_id="sysmon_windows", window_start="2026-12-01T02:30:00+00:00"),
        ]
        windows = [
            {
                "entity_key_hash": "hash-u1",
                "counters": {"successful_logons": 1, "privileged_logons": 1},
            }
        ]

        findings = corr.correlate_entity(
            "user", "hash-u1", anomalies, windows=windows, entity_subtype="privileged_account"
        )
        scenarios = {f.scenario for f in findings}
        self.assertIn("possible_brute_force_activity", scenarios)
        self.assertIn("possible_compromised_account", scenarios)
        self.assertIn("possible_lateral_movement", scenarios)
        self.assertIn("possible_data_exfiltration", scenarios)
        self.assertIn("possible_privilege_abuse", scenarios)
        for f in findings:
            self.assertFalse(f.is_confirmed_malicious)
            self.assertGreater(len(f.recommended_investigation_steps), 0)

        # Far-apart events outside time_proximity_minutes should not correlate
        far_apart = [
            _anom(anomaly_type="sensitive_file_path_access", source_id="file_integrity", window_start="2026-12-01T01:00:00+00:00"),
            _anom(anomaly_type="unusual_destination_fanout", source_id="sysmon_windows", window_start="2026-12-01T10:00:00+00:00"),
        ]
        far_findings = corr.correlate_entity("user", "hash-u1", far_apart)
        self.assertEqual(far_findings, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
