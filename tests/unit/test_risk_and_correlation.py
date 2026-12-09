"""
Unit tests for risk.risk_scorer and risk.correlation_engine.
Runs strictly offline with temporary SQLite databases.
"""

from datetime import datetime, timedelta, timezone
import math
import tempfile
import unittest
from pathlib import Path

from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from alerts.alert_manager import AlertManager
from risk.correlation_engine import CorrelationEngine
from risk.risk_scorer import RiskScorer, RiskScoringConfig, risk_level_from_score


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

    def test_exponential_decay_saturation_determinism_and_backward_compatibility(self):
        with self.assertRaises(ValueError):
            RiskScoringConfig(risk_lookback_days=0)
        with self.assertRaises(ValueError):
            RiskScoringConfig(risk_half_life_days=0.0)
        with self.assertRaises(ValueError):
            RiskScoringConfig(risk_half_life_days=float("nan"))

        scorer = RiskScorer(RiskScoringConfig(risk_lookback_days=30, risk_half_life_days=7.0))
        base_end = datetime(2026, 11, 1, 10, 15, tzinfo=timezone.utc)
        finding = _anom(
            window_start="2026-11-01T10:00:00+00:00",
            window_end="2026-11-01T10:15:00+00:00",
            score=0.80,
            confidence=0.90,
        )

        # Backward compatibility: without reference_time == 0-day decay
        un_decayed = scorer.score_entity("user", "hash-u1", [finding], persist=False)
        day0 = scorer.score_entity("user", "hash-u1", [finding], persist=False, reference_time=base_end)
        self.assertEqual(day0.risk_score, un_decayed.risk_score)

        day7 = scorer.score_entity(
            "user", "hash-u1", [finding], persist=False, reference_time=base_end + timedelta(days=7)
        )
        day14 = scorer.score_entity(
            "user", "hash-u1", [finding], persist=False, reference_time=base_end + timedelta(days=14)
        )
        day30 = scorer.score_entity(
            "user", "hash-u1", [finding], persist=False, reference_time=base_end + timedelta(days=30)
        )
        day31_expired = scorer.score_entity(
            "user", "hash-u1", [finding], persist=False, reference_time=base_end + timedelta(days=31)
        )

        # Verify exact exponential decay progression (half-life = 7d => 0.5x at 7d, 0.25x at 14d) & 30d horizon expiry
        self.assertAlmostEqual(day7.risk_score, day0.risk_score * 0.5, places=1)
        self.assertAlmostEqual(day14.risk_score, day0.risk_score * 0.25, places=1)
        self.assertGreater(day0.risk_score, day7.risk_score)
        self.assertGreater(day7.risk_score, day14.risk_score)
        self.assertGreater(day14.risk_score, day30.risk_score)
        self.assertGreater(day30.risk_score, 0.0)
        self.assertEqual(day31_expired.risk_score, 0.0)

        # Deterministic & no double decay on repeated scoring
        repeat = scorer.score_entity(
            "user", "hash-u1", [finding, finding], persist=False, reference_time=base_end + timedelta(days=7)
        )
        self.assertEqual(repeat.risk_score, day7.risk_score)
        self.assertEqual(repeat.deduplicated_signal_count, 1)

        # Saturation in [0, 100] under heavy signals across multiple sources
        many = [
            _anom(
                source_id=f"src_{i % 6}",
                anomaly_type=f"anom_{i}",
                window_start=(base_end - timedelta(hours=i, minutes=15)).isoformat(),
                window_end=(base_end - timedelta(hours=i)).isoformat(),
                score=1.0,
                confidence=1.0,
            )
            for i in range(40)
        ]
        sat = scorer.score_entity(
            "user", "hash-u1", many, entity_subtype="privileged_account", persist=False, reference_time=base_end
        )
        self.assertEqual(sat.risk_score, 100.0)

    def test_load_eligible_historical_anomalies_fp_resolved_and_backtest(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "risk_hist.db"
            anom_store = AnomalyStore(db_path)
            alert_mgr = AlertManager(db_path)
            scorer = RiskScorer(db_path=db_path)

            t0 = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
            a_fp = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="anom_fp",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-u1",
                window_start=t0.isoformat(),
                window_end=(t0 + timedelta(minutes=15)).isoformat(),
                score=0.90,
                confidence=0.9,
                reason="False positive alert finding",
                first_detected_at=(t0 + timedelta(minutes=16)).isoformat(),
            )
            a_res = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="anom_resolved",
                source_id="sysmon_windows",
                entity_type="user",
                entity_key_hash="hash-u1",
                window_start=(t0 + timedelta(hours=1)).isoformat(),
                window_end=(t0 + timedelta(hours=1, minutes=15)).isoformat(),
                score=0.80,
                confidence=0.9,
                reason="Resolved true positive",
                first_detected_at=(t0 + timedelta(hours=1, minutes=16)).isoformat(),
            )
            a_closed = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="anom_closed",
                source_id="firewall",
                entity_type="user",
                entity_key_hash="hash-u1",
                window_start=(t0 + timedelta(hours=2)).isoformat(),
                window_end=(t0 + timedelta(hours=2, minutes=15)).isoformat(),
                score=0.75,
                confidence=0.9,
                reason="Closed true positive",
                first_detected_at=(t0 + timedelta(hours=2, minutes=16)).isoformat(),
            )
            anom_store.save_findings([a_fp, a_res, a_closed])

            al_fp, _ = alert_mgr.create_or_update_alert(
                title="FP", alert_type="anom_fp", entity_type="user", entity_key_hash="hash-u1",
                severity="high", risk_score=90.0, confidence=0.9,
                first_seen_at=a_fp.window_start, last_seen_at=a_fp.window_end,
                reasons=["r"], related_anomaly_ids=[a_fp.anomaly_id], dedup_key="fp",
            )
            alert_mgr.update_status(al_fp["alert_id"], "false_positive", actor="analyst")

            al_res, _ = alert_mgr.create_or_update_alert(
                title="Resolved", alert_type="anom_resolved", entity_type="user", entity_key_hash="hash-u1",
                severity="high", risk_score=80.0, confidence=0.9,
                first_seen_at=a_res.window_start, last_seen_at=a_res.window_end,
                reasons=["r"], related_anomaly_ids=[a_res.anomaly_id], dedup_key="res",
            )
            alert_mgr.update_status(al_res["alert_id"], "resolved", actor="analyst")

            al_closed, _ = alert_mgr.create_or_update_alert(
                title="Closed", alert_type="anom_closed", entity_type="user", entity_key_hash="hash-u1",
                severity="high", risk_score=75.0, confidence=0.9,
                first_seen_at=a_closed.window_start, last_seen_at=a_closed.window_end,
                reasons=["r"], related_anomaly_ids=[a_closed.anomaly_id], dedup_key="cls",
            )
            alert_mgr.update_status(al_closed["alert_id"], "closed", actor="analyst")

            ref_dt = t0 + timedelta(days=5)
            loaded, stats = scorer.load_eligible_historical_anomalies(
                "hash-u1",
                entity_type="user",
                reference_time=ref_dt,
                replay_mode="operational_rescore",
            )
            self.assertEqual(stats["excluded_false_positives"], 1)
            self.assertEqual({f.anomaly_id for f in loaded}, {a_res.anomaly_id, a_closed.anomaly_id})
            decayed_res_closed = scorer.score_entity(
                "user", "hash-u1", loaded, persist=False, reference_time=ref_dt
            )
            self.assertGreater(decayed_res_closed.risk_score, 0.0)
            later_res_closed = scorer.score_entity(
                "user", "hash-u1", loaded, persist=False, reference_time=ref_dt + timedelta(days=7)
            )
            self.assertLess(later_res_closed.risk_score, decayed_res_closed.risk_score)


if __name__ == "__main__":
    unittest.main(verbosity=2)
