"""
Unit tests for risk.risk_scorer and risk.correlation_engine.
Runs strictly offline with temporary SQLite databases.
"""

from datetime import datetime, timedelta, timezone
import math
import random
import tempfile
import unittest
import uuid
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

    def test_sliding_window_boundaries_clusters_subset_suppression_and_dedup(self):
        corr = CorrelationEngine(time_proximity_minutes=60)
        base = datetime(2026, 12, 2, 1, 0, tzinfo=timezone.utc)

        # 1 & 2. Basic valid correlation + exact inclusive 60-minute boundary (01:00 -> 02:00)
        a_u0 = _anom(
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            window_start=base.isoformat(),
            window_end=(base + timedelta(minutes=15)).isoformat(),
        )
        a_r60 = _anom(
            anomaly_type="unusual_remote_logon",
            source_id="authentication",
            window_start=(base + timedelta(minutes=60)).isoformat(),
            window_end=(base + timedelta(minutes=75)).isoformat(),
        )
        exact_60 = corr.correlate_entity("user", "hash-u1", [a_u0, a_r60])
        comp_60 = [f for f in exact_60 if f.scenario == "possible_compromised_account"]
        self.assertEqual(len(comp_60), 1)
        self.assertEqual(set(comp_60[0].related_anomaly_ids), {a_u0.anomaly_id, a_r60.anomaly_id})
        self.assertEqual(uuid.UUID(comp_60[0].finding_id).version, 5)

        # 3. 61-minute separation fails to correlate, and outlier never suppresses valid cluster
        a_r61 = _anom(
            anomaly_type="unusual_remote_logon",
            source_id="authentication",
            window_start=(base + timedelta(minutes=61)).isoformat(),
            window_end=(base + timedelta(minutes=76)).isoformat(),
        )
        separated = corr.correlate_entity("user", "hash-u1", [a_u0, a_r61])
        self.assertEqual([f for f in separated if f.scenario == "possible_compromised_account"], [])

        a_r10 = _anom(
            anomaly_type="unusual_remote_logon",
            source_id="authentication",
            window_start=(base + timedelta(minutes=10)).isoformat(),
            window_end=(base + timedelta(minutes=25)).isoformat(),
        )
        a_far_outlier = _anom(
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            window_start=(base + timedelta(hours=10)).isoformat(),
            window_end=(base + timedelta(hours=10, minutes=15)).isoformat(),
        )
        with_outlier = corr.correlate_entity("user", "hash-u1", [a_u0, a_r10, a_far_outlier])
        comp_outlier = [f for f in with_outlier if f.scenario == "possible_compromised_account"]
        self.assertEqual(len(comp_outlier), 1)
        self.assertEqual(set(comp_outlier[0].related_anomaly_ids), {a_u0.anomaly_id, a_r10.anomaly_id})

        # 4. Multiple independent clusters & cluster-local supporting counters
        c2_u = _anom(
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            window_start=(base + timedelta(hours=8)).isoformat(),
            window_end=(base + timedelta(hours=8, minutes=15)).isoformat(),
        )
        c2_r = _anom(
            anomaly_type="unusual_host_fanout",
            source_id="authentication",
            window_start=(base + timedelta(hours=8, minutes=20)).isoformat(),
            window_end=(base + timedelta(hours=8, minutes=35)).isoformat(),
        )
        bf_c1 = _anom(
            anomaly_type="repeated_failed_authentication",
            source_id="authentication",
            window_start=base.isoformat(),
            window_end=(base + timedelta(minutes=15)).isoformat(),
        )
        bf_c2 = _anom(
            anomaly_type="repeated_failed_authentication",
            source_id="authentication",
            window_start=(base + timedelta(hours=8)).isoformat(),
            window_end=(base + timedelta(hours=8, minutes=15)).isoformat(),
        )
        timed_windows = [
            {
                "entity_key_hash": "hash-u1",
                "window_start": (base + timedelta(minutes=30)).isoformat(),
                "window_end": (base + timedelta(minutes=45)).isoformat(),
                "counters": {"successful_logons": 2},
            },
            {
                "entity_key_hash": "hash-u1",
                "window_start": (base + timedelta(hours=8)).isoformat(),
                "window_end": (base + timedelta(hours=8, minutes=15)).isoformat(),
                "counters": {"successful_logons": 0},
            },
        ]
        multi_clusters = corr.correlate_entity(
            "user", "hash-u1", [a_u0, a_r10, c2_u, c2_r, bf_c1, bf_c2], windows=timed_windows
        )
        comp_clusters = [f for f in multi_clusters if f.scenario == "possible_compromised_account"]
        bf_clusters = [f for f in multi_clusters if f.scenario == "possible_brute_force_activity"]
        self.assertEqual(len(comp_clusters), 2)
        self.assertNotEqual(comp_clusters[0].finding_id, comp_clusters[1].finding_id)
        self.assertEqual(set(comp_clusters[0].related_anomaly_ids), {a_u0.anomaly_id, a_r10.anomaly_id})
        self.assertEqual(set(comp_clusters[1].related_anomaly_ids), {c2_u.anomaly_id, c2_r.anomaly_id})
        # Cluster 2 at 08:00 had no local successful_logons, so only cluster 1 triggers brute-force correlation
        self.assertEqual(len(bf_clusters), 1)
        self.assertEqual(bf_clusters[0].related_anomaly_ids, (bf_c1.anomaly_id,))

        # 5. Overlapping clusters with different membership preserved (no subset relationship)
        ov_u1 = _anom(
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            window_start=base.isoformat(),
            window_end=(base + timedelta(minutes=15)).isoformat(),
        )
        ov_r1 = _anom(
            anomaly_type="unusual_remote_logon",
            source_id="authentication",
            window_start=(base + timedelta(minutes=20)).isoformat(),
            window_end=(base + timedelta(minutes=35)).isoformat(),
        )
        ov_u2 = _anom(
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            window_start=(base + timedelta(minutes=70)).isoformat(),
            window_end=(base + timedelta(minutes=85)).isoformat(),
        )
        ov_d1 = _anom(
            anomaly_type="suspicious_process_execution",
            source_id="sysmon_windows",
            window_start=(base + timedelta(minutes=75)).isoformat(),
            window_end=(base + timedelta(minutes=90)).isoformat(),
        )
        overlapping = corr.correlate_entity("user", "hash-u1", [ov_u1, ov_r1, ov_u2, ov_d1])
        ov_comp = [f for f in overlapping if f.scenario == "possible_compromised_account"]
        self.assertEqual(len(ov_comp), 2)
        self.assertNotEqual(ov_comp[0].finding_id, ov_comp[1].finding_id)
        self.assertEqual(set(ov_comp[0].related_anomaly_ids), {ov_u1.anomaly_id, ov_r1.anomaly_id})
        self.assertEqual(set(ov_comp[1].related_anomaly_ids), {ov_r1.anomaly_id, ov_u2.anomaly_id, ov_d1.anomaly_id})

        # 6. Strict subset suppression ({U2, R1} suppressed inside {U1, U2, R1})
        sub_u1 = _anom(
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            window_start=base.isoformat(),
            window_end=(base + timedelta(minutes=15)).isoformat(),
        )
        sub_u2 = _anom(
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            window_start=(base + timedelta(minutes=10)).isoformat(),
            window_end=(base + timedelta(minutes=25)).isoformat(),
        )
        sub_r1 = _anom(
            anomaly_type="unusual_remote_logon",
            source_id="authentication",
            window_start=(base + timedelta(minutes=20)).isoformat(),
            window_end=(base + timedelta(minutes=35)).isoformat(),
        )
        subset_res = corr.correlate_entity("user", "hash-u1", [sub_u1, sub_u2, sub_r1])
        sub_comp = [f for f in subset_res if f.scenario == "possible_compromised_account"]
        self.assertEqual(len(sub_comp), 1)
        self.assertEqual(set(sub_comp[0].related_anomaly_ids), {sub_u1.anomaly_id, sub_u2.anomaly_id, sub_r1.anomaly_id})

        # 7 & 8 & 9. Duplicate finding keys (including Z vs +00:00) collapse + input-order & UUID5 determinism
        dup_u0_z = AnomalyFinding.create(
            detector_type="rule",
            anomaly_type="unusual_login_hour",
            source_id="authentication",
            entity_type="user",
            entity_key_hash="hash-u1",
            window_start=base.isoformat().replace("+00:00", "Z"),
            window_end=(base + timedelta(minutes=15)).isoformat().replace("+00:00", "Z"),
            score=0.72,
            confidence=0.82,
            reason="Detected Z",
        )
        canon_inputs = [sub_u1, sub_u2, sub_r1, dup_u0_z]
        shuffled = list(canon_inputs)
        random.Random(42).shuffle(shuffled)
        out_a = corr.correlate_entity("user", "hash-u1", canon_inputs)
        out_b = corr.correlate_entity("user", "hash-u1", shuffled)
        self.assertEqual([f.to_dict() for f in out_a], [f.to_dict() for f in out_b])
        self.assertEqual(len(out_a[0].related_anomaly_ids), 3)

    def test_sliding_window_truncation_warning_and_dense_n2000_benchmark(self):
        base = datetime(2026, 12, 3, 0, 0, tzinfo=timezone.utc)

        # 10. Cluster truncation warning & deterministic selection when limit reached
        limited = CorrelationEngine(time_proximity_minutes=60, max_clusters_per_scenario=2)
        four_clusters = []
        for idx in range(4):
            t = base + timedelta(hours=idx * 3)
            four_clusters.append(
                _anom(
                    anomaly_type="unusual_login_hour",
                    source_id="authentication",
                    window_start=t.isoformat(),
                    window_end=(t + timedelta(minutes=15)).isoformat(),
                )
            )
            four_clusters.append(
                _anom(
                    anomaly_type="unusual_remote_logon",
                    source_id="authentication",
                    window_start=(t + timedelta(minutes=10)).isoformat(),
                    window_end=(t + timedelta(minutes=25)).isoformat(),
                )
            )

        with self.assertLogs("risk.correlation_engine", level="WARNING") as cm:
            trunc_out = limited.correlate_entity("user", "hash-u1", four_clusters)

        comp_trunc = [f for f in trunc_out if f.scenario == "possible_compromised_account"]
        self.assertEqual(len(comp_trunc), 2)
        self.assertEqual(limited.last_truncation_warnings.get("possible_compromised_account"), 2)
        self.assertEqual(comp_trunc[0].baseline_comparison["clusters_truncated"], 2)
        self.assertEqual(comp_trunc[0].baseline_comparison["cluster_limit"], 2)
        self.assertTrue(any("truncated 2 additional cluster" in msg for msg in cm.output))
        # Earliest 2 clusters deterministically selected (t=00:00 and t=03:00)
        self.assertEqual(comp_trunc[0].time_range_start, base.isoformat())
        self.assertEqual(comp_trunc[1].time_range_start, (base + timedelta(hours=3)).isoformat())

        # 11a. Dense N=2,000 all within 60 minutes -> single maximal cluster, linear two-pointer ops
        dense_same_hour = [
            _anom(
                anomaly_type="unusual_login_hour" if i % 2 == 0 else "unusual_remote_logon",
                source_id="authentication",
                window_start=(base + timedelta(seconds=i)).isoformat(),
                window_end=(base + timedelta(seconds=i + 15)).isoformat(),
            )
            for i in range(2000)
        ]
        eng_dense = CorrelationEngine(time_proximity_minutes=60, max_clusters_per_scenario=100)
        dense_res = eng_dense.correlate_entity("user", "hash-u1", dense_same_hour)
        self.assertEqual(len(dense_res), 1)
        self.assertEqual(len(dense_res[0].related_anomaly_ids), 2000)
        self.assertEqual(eng_dense.last_run_metrics["deduplicated_anomalies"], 2000)
        # Sum of linear two-pointer passes across scenarios sharing those types (<= 3 * 2000 << 2000^2)
        self.assertEqual(eng_dense.last_run_metrics["two_pointer_steps"], 4000)
        self.assertEqual(eng_dense.last_run_metrics["candidate_windows_evaluated"], 4000)
        self.assertEqual(eng_dense.last_truncation_warnings, {})

        # 11b. Dense N=2,000 sliding stream (1-minute spacing over 33+ hours) -> capped & linear two-pointer scan
        sliding_stream = [
            _anom(
                anomaly_type="unusual_login_hour" if i % 2 == 0 else "unusual_remote_logon",
                source_id="authentication",
                window_start=(base + timedelta(minutes=i)).isoformat(),
                window_end=(base + timedelta(minutes=i + 15)).isoformat(),
            )
            for i in range(2000)
        ]
        eng_stream = CorrelationEngine(time_proximity_minutes=60, max_clusters_per_scenario=50)
        with self.assertLogs("risk.correlation_engine", level="WARNING"):
            stream_res = eng_stream.correlate_entity("user", "hash-u1", sliding_stream)
        self.assertEqual(len(stream_res), 50)
        self.assertEqual(eng_stream.last_run_metrics["two_pointer_steps"], 4000)
        self.assertEqual(eng_stream.last_run_metrics["candidate_windows_evaluated"], 4000)
        # 2000 items spaced 1m apart: windows [0..60] through [1939..1999] => 1940 maximal clusters: 50 emitted + 1890 truncated
        self.assertEqual(eng_stream.last_truncation_warnings["possible_compromised_account"], 1890)
        self.assertEqual(stream_res[0].baseline_comparison["clusters_truncated"], 1890)


if __name__ == "__main__":
    unittest.main(verbosity=2)
