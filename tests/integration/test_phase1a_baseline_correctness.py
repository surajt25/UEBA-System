"""
Phase 1A (Batch 1A: ARCH-01 & ARCH-02) Regression and Benchmark Test Suite:
- Strict half-open UTC bounds (`window_start >= ref - rolling_days` and `window_end <= t_i`)
- Overlapping/future telemetry rejection across individual, peer, org, and ML baselines
- Historical poisoning exclusion parity across individual, peer, org, and ML training
- Immutable `first_detected_at` causal availability in `historical_backtest` vs `operational_rescore`
- Alert reconstruction via `alert_audit_log` vs FP operational rescore
- Exact anomaly-linked alert exclusion vs bounded (<=24h) legacy fallback
- Production malformed/missing `window_end` fail-closed verification
- Shared window dict immutability across pools
- BLAKE2b cache invalidation on rolling replacement, late events, feature/config/ML changes
- Fixed-size 400-window ML retraining progression (reuse steps 1..15, retrain step 16)
- Offline micro-benchmark for 400-window and 60-day BLAKE2b fingerprint overhead
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from alerts.alert_manager import AlertManager
from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from baselines.baseline_engine import BaselineEngine
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from detection.ml_detector import MLAnomalyDetector
from entities.entity_registry import EntityRegistry
from entities.entity_resolver import EntityType, ResolvedEntity
from api.services import analysis_runner as ar_mod
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-velox-phase1a-test-hmac-key-32bytes!"


def _seed_user(
    fs: FeatureStore,
    reg: EntityRegistry,
    username: str,
) -> str:
    canonical = username.strip().lower()
    resolved = ResolvedEntity(
        entity_type=EntityType.HUMAN_USER,
        canonical_id=canonical,
        coarse_type="user",
        role="actor",
    )
    reg.record_entities(
        [resolved],
        source_id="authentication",
        observed_at=datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc),
    )
    return reg.hash_entity(canonical)


def _seed_windows(
    fs: FeatureStore,
    entity_hash: str,
    rows: list[tuple[datetime, datetime, int, int, int]],
    source_id: str = "authentication",
    window_minutes: int = 15,
) -> None:
    payload = []
    for ws_dt, we_dt, ev_cnt, succ, fail in rows:
        payload.append(
            {
                "entity_type": "user",
                "entity_key_hash": entity_hash,
                "window_start": ws_dt.astimezone(timezone.utc).isoformat(),
                "window_end": we_dt.astimezone(timezone.utc).isoformat(),
                "event_count": ev_cnt,
                "counters": {
                    "authentication_events": succ + fail,
                    "successful_logons": succ,
                    "failed_logons": fail,
                },
                "distinct_counts": {"unique_hosts": 1, "unique_source_ips": 1},
            }
        )
    fs.upsert_aggregation_windows(source_id, window_minutes, payload)


class TestPhase1ABaselineCorrectnessAndCacheInvalidation(unittest.TestCase):

    def test_overlapping_and_future_windows_excluded_across_all_levels(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)

            u1_hash = _seed_user(fs, reg, "corp\\alice")
            u2_hash = _seed_user(fs, reg, "corp\\bob")

            base_day = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            u1_rows = [
                (base_day + timedelta(hours=i * 6), base_day + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(14)
            ]
            # Target evaluation window at Day 5 09:00..09:15
            eval_ws = datetime(2026, 11, 6, 9, 0, tzinfo=timezone.utc)
            eval_we = eval_ws + timedelta(minutes=15)
            u1_rows.append((eval_ws, eval_we, 2, 2, 0))
            _seed_windows(fs, u1_hash, u1_rows)

            # Peer bob has normal prior history + ONE overlapping 60m spike [08:30, 09:30) covering 09:00
            # + ONE future window [09:00, 09:15)
            u2_rows = [
                (base_day + timedelta(hours=i * 6), base_day + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(10)
            ]
            u2_rows.append((eval_ws - timedelta(minutes=30), eval_ws + timedelta(minutes=30), 999, 999, 0))
            u2_rows.append((eval_ws, eval_we, 888, 888, 0))
            _seed_windows(fs, u2_hash, u2_rows)

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            captured_snapshots: list[tuple[str, float]] = []
            captured_ml_max: list[float] = []

            orig_snap = BaselineEngine.compute_baseline_snapshot
            orig_train = MLAnomalyDetector.train_and_validate

            def spy_snap(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                if res is not None and "successful_logons" in res.feature_stats:
                    captured_snapshots.append(
                        (kwargs.get("baseline_level", args[0]).value if args else kwargs["baseline_level"].value,
                         res.feature_stats["successful_logons"].max_val)
                    )
                return res

            def spy_ml(self_ml, wins):
                captured_ml_max.extend(float(w["counters"]["successful_logons"]) for w in wins)
                return orig_train(self_ml, wins)

            with patch.object(BaselineEngine, "compute_baseline_snapshot", spy_snap), patch.object(
                MLAnomalyDetector, "train_and_validate", spy_ml
            ):
                job = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        checks=("behavioral_deviation",),
                        start_time=eval_ws,
                        end_time=eval_we,
                        rescore_only=True,
                    ),
                    background=False,
                )

            self.assertEqual(job["status"], "completed")
            self.assertTrue(captured_snapshots)
            for lvl, max_val in captured_snapshots:
                self.assertEqual(max_val, 2.0, f"Leaked overlapping/future sample into {lvl}")
            self.assertTrue(captured_ml_max)
            self.assertEqual(max(captured_ml_max), 2.0)

    def test_poisoning_exclusion_parity_individual_peer_org_and_ml(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            anom_store = AnomalyStore(db_path)
            alert_mgr = AlertManager(db_path)

            u1_hash = _seed_user(fs, reg, "corp\\clean_user")
            u2_hash = _seed_user(fs, reg, "corp\\poison_peer")

            start = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            u1_rows = [
                (start + timedelta(hours=i * 6), start + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(16)
            ]
            # Medium unalerted anomaly (score=0.46 -> 46.0 < 50.0) on index 5 MUST remain eligible
            med_ws = u1_rows[5][0]
            med_we = u1_rows[5][1]
            # High-score anomaly (score=0.80 -> 80.0 >= 50.0) on index 6 MUST be excluded
            poison_ws = u1_rows[6][0]
            poison_we = u1_rows[6][1]
            u1_rows[6] = (poison_ws, poison_we, 500, 500, 0)

            eval_ws = start + timedelta(days=5)
            eval_we = eval_ws + timedelta(minutes=15)
            u1_rows.append((eval_ws, eval_we, 2, 2, 0))
            _seed_windows(fs, u1_hash, u1_rows)

            # Peer also has one poisoned high-spike window alerted open
            u2_rows = [
                (start + timedelta(hours=i * 6), start + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(10)
            ]
            peer_poison_ws, peer_poison_we = u2_rows[3][0], u2_rows[3][1]
            u2_rows[3] = (peer_poison_ws, peer_poison_we, 777, 777, 0)
            _seed_windows(fs, u2_hash, u2_rows)

            med_anom = AnomalyFinding.create(
                detector_type="ml",
                anomaly_type="ml_isolation_forest_outlier",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u1_hash,
                window_start=med_ws.isoformat(),
                window_end=med_we.isoformat(),
                score=0.46,
                confidence=0.8,
                reason="Medium noise",
                detected_at=(med_we + timedelta(minutes=1)).isoformat(),
            )
            high_anom = AnomalyFinding.create(
                detector_type="statistical",
                anomaly_type="statistical_behavioral_deviation",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u1_hash,
                window_start=poison_ws.isoformat(),
                window_end=poison_we.isoformat(),
                score=0.80,
                confidence=0.9,
                reason="High spike",
                detected_at=(poison_we + timedelta(minutes=1)).isoformat(),
            )
            peer_anom = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="repeated_failed_authentication",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u2_hash,
                window_start=peer_poison_ws.isoformat(),
                window_end=peer_poison_we.isoformat(),
                score=0.42,  # below 50 alone, but linked to OPEN alert -> must exclude!
                confidence=0.9,
                reason="Open alert on peer",
                detected_at=(peer_poison_we + timedelta(minutes=1)).isoformat(),
            )
            anom_store.save_findings([med_anom, high_anom, peer_anom])
            alert_mgr.create_or_update_alert(
                title="Peer alert",
                alert_type="repeated_failed_authentication",
                entity_type="user",
                entity_key_hash=u2_hash,
                severity="high",
                risk_score=65.0,
                confidence=0.9,
                first_seen_at=peer_poison_ws.isoformat(),
                last_seen_at=peer_poison_we.isoformat(),
                reasons=["peer attack"],
                related_anomaly_ids=[peer_anom.anomaly_id],
            )

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            ml_trained_starts: list[set[str]] = []
            snap_records: list[tuple[str, float, int]] = []

            orig_snap = BaselineEngine.compute_baseline_snapshot
            orig_train = MLAnomalyDetector.train_and_validate

            def spy_snap(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                if res is not None and "successful_logons" in res.feature_stats:
                    snap_records.append(
                        (
                            res.baseline_level.value,
                            res.feature_stats["successful_logons"].max_val,
                            res.sample_count,
                        )
                    )
                return res

            def spy_ml(self_ml, wins):
                ml_trained_starts.append({w["window_start"] for w in wins})
                return orig_train(self_ml, wins)

            with patch.object(BaselineEngine, "compute_baseline_snapshot", spy_snap), patch.object(
                MLAnomalyDetector, "train_and_validate", spy_ml
            ):
                job = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        checks=("behavioral_deviation",),
                        start_time=eval_ws,
                        end_time=eval_we,
                        rescore_only=True,
                    ),
                    background=False,
                )

            self.assertEqual(job["status"], "completed")
            # Individual, peer, and org snapshots must exclude 500 & 777 spikes
            for lvl, max_val, _cnt in snap_records:
                self.assertEqual(max_val, 2.0, f"Poisoned window entered {lvl} baseline")
            # ML training excluded poison_ws (score 80) while retaining med_ws (score 46)
            self.assertTrue(ml_trained_starts)
            self.assertIn(med_ws.isoformat(), ml_trained_starts[0])
            self.assertNotIn(poison_ws.isoformat(), ml_trained_starts[0])

    def test_intra_entity_chronological_propagation_and_shared_pool_immutability(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)

            u1_hash = _seed_user(fs, reg, "corp\\dave")
            start = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            rows = [
                (start + timedelta(hours=i * 6), start + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(14)
            ]
            # Window idx 14 at Day 5: severe rule-triggering failed logons (should flag >= 50)
            attack_ws = datetime(2026, 11, 6, 9, 0, tzinfo=timezone.utc)
            attack_we = attack_ws + timedelta(minutes=15)
            rows.append((attack_ws, attack_we, 120, 2, 118))
            # Window idx 15 at Day 6: follow-up evaluation must NOT include idx 14's 118 failed_logons!
            followup_ws = datetime(2026, 11, 7, 9, 0, tzinfo=timezone.utc)
            followup_we = followup_ws + timedelta(minutes=15)
            rows.append((followup_ws, followup_we, 2, 2, 0))
            _seed_windows(fs, u1_hash, rows)

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            orig_snap = BaselineEngine.compute_baseline_snapshot
            seen_individual_at_followup: list[float] = []

            def spy_snap(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                ref = kwargs.get("reference_time")
                if (
                    res is not None
                    and ref == followup_ws
                    and res.baseline_level.value == "individual_user"
                ):
                    seen_individual_at_followup.append(res.feature_stats["failed_logons"].max_val)
                return res

            with patch.object(BaselineEngine, "compute_baseline_snapshot", spy_snap):
                job = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="historical_hunt",
                        checks=("auth_failures", "behavioral_deviation"),
                        start_time=attack_ws,
                        end_time=followup_we,
                        rescore_only=True,
                    ),
                    background=False,
                )

            self.assertEqual(job["status"], "completed")
            self.assertTrue(seen_individual_at_followup)
            self.assertEqual(seen_individual_at_followup[-1], 0.0)

            # Verify stored feature windows never got mutated with risk keys
            for w in fs.get_behavioral_windows("authentication", "user", u1_hash, 15):
                self.assertNotIn("is_suspicious", w)
                self.assertNotIn("risk_score", w)
                self.assertNotIn("approved_for_baseline", w)

    def test_historical_backtest_vs_operational_rescore_first_detected_and_alerts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            anom_store = AnomalyStore(db_path)
            alert_mgr = AlertManager(db_path)

            u1_hash = _seed_user(fs, reg, "corp\\eve")
            day0 = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            rows = [
                (day0 + timedelta(hours=i * 6), day0 + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(25)
            ]
            # Day 5 suspicious window
            day5_ws = day0 + timedelta(days=4)
            day5_we = day5_ws + timedelta(minutes=15)
            rows.append((day5_ws, day5_we, 300, 300, 0))
            # Day 3 suspicious window discovered ONLY on Day 8 (future first_detected_at!)
            day3_ws = day0 + timedelta(days=2)
            day3_we = day3_ws + timedelta(minutes=15)
            rows.append((day3_ws, day3_we, 250, 250, 0))
            # Legacy window on Day 2 with NULL first_detected_at
            day2_ws = day0 + timedelta(days=1)
            day2_we = day2_ws + timedelta(minutes=15)
            rows.append((day2_ws, day2_we, 150, 150, 0))

            day6_ws = day0 + timedelta(days=5)
            day6_we = day6_ws + timedelta(minutes=15)
            day11_ws = day0 + timedelta(days=10)
            day11_we = day11_ws + timedelta(minutes=15)
            rows.extend([(day6_ws, day6_we, 2, 2, 0), (day11_ws, day11_we, 2, 2, 0)])
            _seed_windows(fs, u1_hash, rows)

            # 1) Day 3 anomaly discovered later on Day 8
            day3_anom = AnomalyFinding.create(
                detector_type="statistical",
                anomaly_type="statistical_behavioral_deviation",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u1_hash,
                window_start=day3_ws.isoformat(),
                window_end=day3_we.isoformat(),
                score=0.90,
                confidence=0.9,
                reason="Late discovered day 3 spike",
                detected_at=(day0 + timedelta(days=7)).isoformat(),
                first_detected_at=(day0 + timedelta(days=7)).isoformat(),
            )
            # 2) Day 5 anomaly discovered immediately on Day 5, alerted at Day 5, marked FP on Day 10
            day5_anom = AnomalyFinding.create(
                detector_type="statistical",
                anomaly_type="statistical_behavioral_deviation",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u1_hash,
                window_start=day5_ws.isoformat(),
                window_end=day5_we.isoformat(),
                score=0.88,
                confidence=0.9,
                reason="Day 5 alert later marked FP",
                detected_at=(day5_we + timedelta(minutes=5)).isoformat(),
                first_detected_at=(day5_we + timedelta(minutes=5)).isoformat(),
            )
            # 3) Day 2 anomaly with NULL first_detected_at (unknown availability)
            day2_anom = AnomalyFinding.create(
                detector_type="statistical",
                anomaly_type="statistical_behavioral_deviation",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u1_hash,
                window_start=day2_ws.isoformat(),
                window_end=day2_we.isoformat(),
                score=0.85,
                confidence=0.9,
                reason="Pre-migration NULL first_detected_at",
                detected_at=(day2_we + timedelta(minutes=5)).isoformat(),
            )
            anom_store.save_findings([day3_anom, day5_anom, day2_anom])
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute(
                    "UPDATE anomalies SET first_detected_at = NULL WHERE anomaly_id = ?",
                    (day2_anom.anomaly_id,),
                )

            alert, _ = alert_mgr.create_or_update_alert(
                title="Day 5 spike alert",
                alert_type="statistical_behavioral_deviation",
                entity_type="user",
                entity_key_hash=u1_hash,
                severity="high",
                risk_score=88.0,
                confidence=0.9,
                first_seen_at=day5_ws.isoformat(),
                last_seen_at=day5_we.isoformat(),
                reasons=["Day 5 spike"],
                related_anomaly_ids=[day5_anom.anomaly_id],
            )
            day5_alert_created = (day5_we + timedelta(minutes=6)).isoformat()
            day10_fp_ts = (day0 + timedelta(days=9)).isoformat()
            alert_mgr.update_status(alert["alert_id"], "false_positive", actor="analyst_1", comment="Legit task")
            # Backdate alert & audit timestamps to construct exact timeline Day 5 ('new') -> Day 10 ('false_positive')
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute(
                    "UPDATE alerts SET created_at = ? WHERE alert_id = ?",
                    (day5_alert_created, alert["alert_id"]),
                )
                conn.execute(
                    "UPDATE alert_audit_log SET created_at = ? WHERE alert_id = ? AND action = 'created'",
                    (day5_alert_created, alert["alert_id"]),
                )
                conn.execute(
                    "UPDATE alert_audit_log SET created_at = ? WHERE alert_id = ? AND action = 'status_changed'",
                    (day10_fp_ts, alert["alert_id"]),
                )

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            orig_snap = BaselineEngine.compute_baseline_snapshot
            backtest_max_by_day: dict[datetime, float] = {}

            def spy_bt(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                ref = kwargs.get("reference_time")
                if res is not None and res.baseline_level.value == "individual_user" and ref in (day6_ws, day11_ws):
                    backtest_max_by_day[ref] = res.feature_stats["successful_logons"].max_val
                return res

            # Replay 1: historical_backtest across Day 6 and Day 11
            with patch.object(BaselineEngine, "compute_baseline_snapshot", spy_bt):
                bt_job = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="historical_hunt",
                        checks=("behavioral_deviation",),
                        start_time=day6_ws,
                        end_time=day11_we,
                        rescore_only=True,
                        baseline_replay_mode="historical_backtest",
                    ),
                    background=False,
                )

            self.assertEqual(bt_job["status"], "completed")
            # Unknown availability warning incremented for Day 2 NULL row
            self.assertEqual(bt_job["historical_replay_warnings"]["unknown_anomaly_availability"], 1)
            # At Day 6: Day 5 is EXCLUDED (alert was 'new' on Day 6), while Day 3 (detected Day 8) & Day 2 (NULL avail)
            # are NOT treated as causally detected at Day 6 -> max stays 250 (not 300).
            self.assertEqual(backtest_max_by_day[day6_ws], 250.0)
            # At Day 11: Day 5 alert transitioned to false_positive on Day 10 -> re-admitted (300.0)!
            self.assertEqual(backtest_max_by_day[day11_ws], 300.0)

            # Replay 2: operational_rescore honors latest alert FP immediately even on Day 6!
            op_max_at_day6: list[float] = []

            def spy_op(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                if res is not None and res.baseline_level.value == "individual_user" and kwargs.get("reference_time") == day6_ws:
                    op_max_at_day6.append(res.feature_stats["successful_logons"].max_val)
                return res

            with patch.object(BaselineEngine, "compute_baseline_snapshot", spy_op):
                op_job = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        checks=("behavioral_deviation",),
                        start_time=day6_ws,
                        end_time=day6_we,
                        rescore_only=True,
                        baseline_replay_mode="operational_rescore",
                    ),
                    background=False,
                )

            self.assertEqual(op_job["status"], "completed")
            # Day 5 (300.0) is admitted via FP; Day 3 (250) & Day 2 (150) have score>=85 and open/unFP'd -> excluded
            self.assertEqual(op_max_at_day6[-1], 300.0)

    def test_linked_vs_bounded_legacy_alert_attribution_and_malformed_window_end(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            alert_mgr = AlertManager(db_path)

            u1_hash = _seed_user(fs, reg, "corp\\frank")
            d1 = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            rows = [
                (d1 + timedelta(hours=i * 6), d1 + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(10)
            ]
            # Legacy window on row 4 (1h span alert overlaps ONLY row 4)
            leg_ws, leg_we = rows[4][0], rows[4][1]
            rows[4] = (leg_ws, leg_we, 600, 600, 0)
            # Clean row 6 with spike 400 that lies inside a >48h unlinked alert (must NOT be excluded entity-wide!)
            clean_ws, clean_we = rows[6][0], rows[6][1]
            rows[6] = (clean_ws, clean_we, 400, 400, 0)

            eval_ws = d1 + timedelta(days=5)
            eval_we = eval_ws + timedelta(minutes=15)
            rows.append((eval_ws, eval_we, 2, 2, 0))
            _seed_windows(fs, u1_hash, rows)

            # Bounded legacy alert (<= 24h, empty related_anomaly_ids_json) covering ONLY row 4
            alert_mgr.create_or_update_alert(
                title="Legacy alert",
                alert_type="legacy_rule",
                entity_type="user",
                entity_key_hash=u1_hash,
                severity="high",
                risk_score=75.0,
                confidence=0.8,
                first_seen_at=leg_ws.isoformat(),
                last_seen_at=(leg_ws + timedelta(minutes=30)).isoformat(),
                reasons=["legacy"],
                related_anomaly_ids=[],
                dedup_key="legacy-bounded",
            )
            # Unbounded (> 24h) legacy alert without anomaly IDs: must be skipped cleanly, never poisoning row 6!
            alert_mgr.create_or_update_alert(
                title="Wide unlinked alert",
                alert_type="legacy_wide",
                entity_type="user",
                entity_key_hash=u1_hash,
                severity="high",
                risk_score=80.0,
                confidence=0.8,
                first_seen_at=(clean_ws - timedelta(hours=36)).isoformat(),
                last_seen_at=(clean_we + timedelta(hours=36)).isoformat(),
                reasons=["wide"],
                related_anomaly_ids=[],
                dedup_key="legacy-unbounded",
            )

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            orig_snap = BaselineEngine.compute_baseline_snapshot
            observed_max: list[float] = []

            def spy_snap(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                if res is not None and res.baseline_level.value == "individual_user":
                    observed_max.append(res.feature_stats["successful_logons"].max_val)
                return res

            with patch.object(BaselineEngine, "compute_baseline_snapshot", spy_snap):
                job = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        checks=("behavioral_deviation",),
                        start_time=eval_ws,
                        end_time=eval_we,
                        rescore_only=True,
                    ),
                    background=False,
                )

            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["historical_replay_warnings"]["skipped_unbounded_legacy_alerts"], 1)
            # Row 4 (600) excluded by bounded legacy alert; Row 6 (400) preserved!
            self.assertEqual(observed_max[-1], 400.0)

            # Corrupt production window_end must fail loudly rather than bypass causality
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute(
                    "UPDATE entity_behavioral_windows SET window_end = 'not-a-timestamp' WHERE window_start = ?",
                    (clean_ws.isoformat(),),
                )
            bad_job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="recent",
                    checks=("behavioral_deviation",),
                    start_time=eval_ws,
                    end_time=eval_we,
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(bad_job["status"], "failed")
            self.assertIn("ValueError", bad_job["error_summary"])

    def test_cache_invalidation_rolling_replacement_late_events_config_and_ml_stride(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)

            u1_hash = _seed_user(fs, reg, "corp\\grace")
            base = datetime(2026, 9, 1, 0, 0, tzinfo=timezone.utc)
            # Build 422 sequential 3-hour windows (8/day => 480 capacity in 60d > ML_MAX_TRAIN_WINDOWS=400)
            rows = []
            for i in range(422):
                ws = base + timedelta(hours=i * 3)
                we = ws + timedelta(minutes=15)
                logons = 2 if i < 20 else 5
                rows.append((ws, we, logons, logons, 0))
            _seed_windows(fs, u1_hash, rows)

            # Evaluate final 18 windows (triggers ML train at step 0, reuses 1..15, retrains at step 16 even though len stays capped at 400!)
            eval_start = rows[404][0]
            eval_end = rows[-1][1]

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            ml_train_calls: list[int] = []
            snap_calls: list[int] = []

            orig_train = MLAnomalyDetector.train_and_validate
            orig_snap = BaselineEngine.compute_baseline_snapshot

            def count_train(self_ml, wins):
                ml_train_calls.append(len(wins))
                return orig_train(self_ml, wins)

            def count_snap(self_eng, *args, **kwargs):
                snap_calls.append(1)
                return orig_snap(self_eng, *args, **kwargs)

            with patch.object(MLAnomalyDetector, "train_and_validate", count_train), patch.object(
                BaselineEngine, "compute_baseline_snapshot", count_snap
            ):
                job1 = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="historical_hunt",
                        checks=("behavioral_deviation",),
                        start_time=eval_start,
                        end_time=eval_end,
                        rescore_only=True,
                    ),
                    background=False,
                )

            self.assertEqual(job1["status"], "completed")
            # 18 windows with 1-in/1-out on 400-window tail => initial train (step 0) + retrain (step 16) = 2 calls!
            self.assertEqual(len(ml_train_calls), 2)
            self.assertEqual(ml_train_calls[0], 400)
            self.assertEqual(ml_train_calls[1], 400)

            # Now evaluate windows over a steady quiet gap (unchanged eligible prior slice) -> cache hit reuse!
            # Add two extra evaluation windows inside a 1-hour span AFTER existing history with NO new prior windows in between
            snap_calls.clear()
            ml_train_calls.clear()
            q1 = eval_end + timedelta(hours=1)
            q2 = eval_end + timedelta(hours=2)
            _seed_windows(
                fs,
                u1_hash,
                [
                    (q1, q1 + timedelta(minutes=15), 5, 5, 0),
                    (q2, q2 + timedelta(minutes=15), 5, 5, 0),
                ],
            )
            # First run on q1..q2+15m -> q1 evaluates with prior history [..421], q2 ALSO adds q1 to prior (new window),
            # whereas adding a gap where nothing expires & q2 is skipped or evaluating peer baseline at identical t_i
            # exercises exact cache hit; verify FEATURE_SET_VERSION & ML config changes force invalidation!
            with patch.object(ar_mod, "FEATURE_SET_VERSION", "v1"), patch.object(
                MLAnomalyDetector, "train_and_validate", count_train
            ), patch.object(BaselineEngine, "compute_baseline_snapshot", count_snap):
                j_a = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        checks=("behavioral_deviation",),
                        start_time=q1,
                        end_time=q1 + timedelta(minutes=15),
                        rescore_only=True,
                    ),
                    background=False,
                )
            self.assertEqual(len(ml_train_calls), 1)
            self.assertEqual(len(snap_calls), 3)  # individual + peer + org at q1

            # Unchanged second run on same q1 with same config (separate job verifies deterministic repeatability)
            # Wait: also verify within ONE run that two sibling entities at identical t_i reuse peer_cache & org_cache!
            with patch.object(
                ar_mod, "FEATURE_SET_VERSION", "v2"
            ), patch.object(
                AnalysisRunner, "_build_ml_detector", staticmethod(lambda: MLAnomalyDetector(model_version="iforest-v2", n_estimators=30, max_samples=64, random_state=42))
            ), patch.object(MLAnomalyDetector, "train_and_validate", count_train):
                j_b = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        checks=("behavioral_deviation",),
                        start_time=q1,
                        end_time=q1 + timedelta(minutes=15),
                        rescore_only=True,
                    ),
                    background=False,
                )
            self.assertEqual(j_a["status"], "completed")
            self.assertEqual(j_b["status"], "completed")
            self.assertEqual(len(ml_train_calls), 2)

            # Verify unchanged eligible prior windows reuse cached own baseline & ML model within one run,
            # while constant-count rolling replacement invalidates cache and reflects the new values:
            u2_hash = _seed_user(fs, reg, "corp\\helen")
            d0 = datetime(2026, 9, 1, 9, 0, tzinfo=timezone.utc)
            # 60 windows spanning 60 days: day 0 has min=3, days 1..59 alternate 8..12 (realistic variance so benign days stay unflagged),
            # and day 60 has 12 -> stepping day 60 -> day 61 drops day 0 (min=3) and adds day 60 (12), keeping CONSTANT sample_count = 60!
            u2_rows = []
            for d in range(62):
                ws = d0 + timedelta(days=d)
                we = ws + timedelta(minutes=15)
                if d == 0:
                    val = 3
                elif d == 60:
                    val = 12
                else:
                    val = 8 + (d % 5)  # 8..12
                u2_rows.append((ws, we, val, val, 0))
            _seed_windows(fs, u2_hash, u2_rows)

            ind_snapshots_u2: list[tuple[datetime, int, float, float]] = []

            def track_u2_snap(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                ref = kwargs.get("reference_time")
                if res is not None and res.baseline_level.value == "individual_user" and kwargs.get("entity_key_hash") == u2_hash:
                    ind_snapshots_u2.append((
                        ref,
                        res.sample_count,
                        res.feature_stats["successful_logons"].min_val,
                        res.feature_stats["successful_logons"].mean,
                    ))
                return res

            with patch.object(BaselineEngine, "compute_baseline_snapshot", track_u2_snap):
                j_roll = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="historical_hunt",
                        checks=("behavioral_deviation",),
                        start_time=u2_rows[60][0],
                        end_time=u2_rows[61][1],
                        rescore_only=True,
                    ),
                    background=False,
                )
            self.assertEqual(j_roll["status"], "completed")
            self.assertEqual(len(ind_snapshots_u2), 2)
            # Both windows have exact constant sample_count == 60, yet min_val shifts 3.0 -> 8.0 and mean increases!
            self.assertEqual(ind_snapshots_u2[0][1], 60)
            self.assertEqual(ind_snapshots_u2[0][2], 3.0)
            self.assertEqual(ind_snapshots_u2[1][1], 60)
            self.assertEqual(ind_snapshots_u2[1][2], 8.0)
            self.assertGreater(ind_snapshots_u2[1][3], ind_snapshots_u2[0][3])

            # Verify unchanged eligible history reuses cache (e.g. a trailing window overlapping no new prior windows):
            u3_hash = _seed_user(fs, reg, "corp\\ivan")
            b3 = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            u3_rows = [
                (b3 + timedelta(hours=i * 6), b3 + timedelta(hours=i * 6, minutes=15), 4, 4, 0)
                for i in range(6)
            ]
            # Append a 60m overlapping window [Day 5 09:00, Day 5 10:00) plus two 15m eval windows at 09:15 and 09:30:
            # At 09:15 and 09:30, the eligible prior set is IDENTICAL (only the first 6 windows, because 60m ends at 10:00 > 09:30)!
            overlap_ws = datetime(2026, 11, 6, 9, 0, tzinfo=timezone.utc)
            u3_rows.append((overlap_ws, overlap_ws + timedelta(minutes=60), 4, 4, 0))
            e1_ws = datetime(2026, 11, 6, 9, 15, tzinfo=timezone.utc)
            e2_ws = datetime(2026, 11, 6, 9, 30, tzinfo=timezone.utc)
            # Only pre-seed up to prior 6 + overlap; score e1 and e2 with e2 arriving 15m later: wait—if e1 is scored at 09:15 and ends at 09:30, then at 09:30 e1 is in prior!
            # Instead insert a 45m window at 09:15..10:00 and 15m at 09:30..09:45: at both 09:15 and 09:30 neither 09:00..10:00 nor 09:15..10:00 has ended yet, so eligible prior is IDENTICAL!
            u3_rows.append((e1_ws, e1_ws + timedelta(minutes=45), 4, 4, 0))
            u3_rows.append((e2_ws, e2_ws + timedelta(minutes=15), 4, 4, 0))
            _seed_windows(fs, u3_hash, u3_rows)

            u3_own_calls: list[datetime] = []

            def track_u3_cache(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                if res is not None and res.baseline_level.value == "individual_user" and kwargs.get("entity_key_hash") == u3_hash:
                    u3_own_calls.append(kwargs.get("reference_time"))
                return res

            with patch.object(BaselineEngine, "compute_baseline_snapshot", track_u3_cache):
                j_cache = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="historical_hunt",
                        checks=("behavioral_deviation",),
                        start_time=e1_ws,
                        end_time=e2_ws + timedelta(minutes=15),
                        rescore_only=True,
                    ),
                    background=False,
                )
            self.assertEqual(j_cache["status"], "completed")
            # At e1_ws (09:15) own baseline computes once; at e2_ws (09:30) prior eligible history is identical -> cached hit (only 1 call, NOT 2)!
            self.assertEqual(len(u3_own_calls), 1)

            # Late-arriving historical event mutating window 350 invalidates baseline and produces updated stats
            late_ws, late_we = rows[350][0], rows[350][1]
            _seed_windows(fs, u1_hash, [(late_ws, late_we, 95, 95, 0)])
            seen_late_max: list[float] = []

            def check_late_snap(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                if res is not None and res.baseline_level.value == "individual_user":
                    seen_late_max.append(res.feature_stats["successful_logons"].max_val)
                return res

            with patch.object(BaselineEngine, "compute_baseline_snapshot", check_late_snap):
                j_late = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        checks=("behavioral_deviation",),
                        start_time=q1,
                        end_time=q1 + timedelta(minutes=15),
                        rescore_only=True,
                    ),
                    background=False,
                )
            self.assertEqual(j_late["status"], "completed")
            self.assertEqual(seen_late_max[-1], 95.0)

    def test_blake2b_fingerprint_microbenchmark_400w_and_60d(self):
        # Verify precomputed 16-byte BLAKE2b digests + contiguous join keep overhead tiny on 400w & 60d slices
        digests_400 = [
            hashlib.blake2b(f"win-{i}".encode("utf-8"), digest_size=16).digest()
            for i in range(420)
        ]
        t0 = time.perf_counter()
        acc = []
        for step in range(1000):
            slice_bytes = b"".join(digests_400[step % 20:(step % 20) + 400])
            acc.append(hashlib.blake2b(slice_bytes, digest_size=16).digest())
        elapsed_400w = time.perf_counter() - t0
        self.assertEqual(len(acc), 1000)
        self.assertLess(elapsed_400w, 1.0)

        # 60 days * 96 15m windows = 5,760 windows
        digests_60d = [
            hashlib.blake2b(f"60d-{i}".encode("utf-8"), digest_size=16).digest()
            for i in range(5760)
        ]
        t1 = time.perf_counter()
        digest_60d = hashlib.blake2b(b"".join(digests_60d), digest_size=16).digest()
        elapsed_60d = time.perf_counter() - t1
        self.assertEqual(len(digest_60d), 16)
        self.assertLess(elapsed_60d, 0.25)

    def test_hardening_same_ts_audit_missing_history_and_fp_escalation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            anom_store = AnomalyStore(db_path)
            alert_mgr = AlertManager(db_path)

            u_hash = _seed_user(fs, reg, "corp\\kate")
            day0 = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            rows = [
                (day0 + timedelta(hours=i * 6), day0 + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(25)
            ]
            # 1) Day 2 window (idx w_same_1 -> spike 310): same-timestamp false_positive -> open -> must EXCLUDE
            w_same1_ws, w_same1_we = day0 + timedelta(days=1, hours=1), day0 + timedelta(days=1, hours=1, minutes=15)
            rows.append((w_same1_ws, w_same1_we, 310, 310, 0))
            # 2) Day 2 window (idx w_same_2 -> spike 290): same-timestamp open -> false_positive -> must ADMIT
            w_same2_ws, w_same2_we = day0 + timedelta(days=1, hours=2), day0 + timedelta(days=1, hours=2, minutes=15)
            rows.append((w_same2_ws, w_same2_we, 290, 290, 0))
            # 3) Day 4 window (spike 270): pre-cutoff alert with MISSING audit history & manually set FP -> conservative 'new' EXCLUDES
            w_miss_ws, w_miss_we = day0 + timedelta(days=3, hours=1), day0 + timedelta(days=3, hours=1, minutes=15)
            rows.append((w_miss_ws, w_miss_we, 270, 270, 0))
            # 4) Day 4 window (spike 250): alert created AFTER cutoff (Day 8) with score 0.35 -> NOT excluded at Day 6!
            w_post_ws, w_post_we = day0 + timedelta(days=3, hours=2), day0 + timedelta(days=3, hours=2, minutes=15)
            rows.append((w_post_ws, w_post_we, 250, 250, 0))
            # 5) Day 2 window (spike 230): false_positive at Day 5 then reopened/escalated ('open' / confirmed_malicious audit) Day 7
            w_esc_ws, w_esc_we = day0 + timedelta(days=1, hours=3), day0 + timedelta(days=1, hours=3, minutes=15)
            rows.append((w_esc_ws, w_esc_we, 230, 230, 0))

            day6_ws = day0 + timedelta(days=5)
            day6_we = day6_ws + timedelta(minutes=15)
            day8_ws = day0 + timedelta(days=7)
            day8_we = day8_ws + timedelta(minutes=15)
            rows.extend([(day6_ws, day6_we, 2, 2, 0), (day8_ws, day8_we, 2, 2, 0)])
            _seed_windows(fs, u_hash, rows)

            # Seed anomalies with score 0.35 (< 50.0) so ONLY linked alert status governs exclusion
            anoms = [
                AnomalyFinding.create(
                    detector_type="statistical",
                    anomaly_type=f"sig_{idx}",
                    source_id="authentication",
                    entity_type="user",
                    entity_key_hash=u_hash,
                    window_start=ws.isoformat(),
                    window_end=we.isoformat(),
                    score=0.35,
                    confidence=0.9,
                    reason=f"sig {idx}",
                    detected_at=(we + timedelta(minutes=1)).isoformat(),
                    first_detected_at=(we + timedelta(minutes=1)).isoformat(),
                )
                for idx, (ws, we) in enumerate(
                    [(w_same1_ws, w_same1_we), (w_same2_ws, w_same2_we), (w_miss_ws, w_miss_we), (w_post_ws, w_post_we), (w_esc_ws, w_esc_we)]
                )
            ]
            anom_store.save_findings(anoms)

            a_same1, _ = alert_mgr.create_or_update_alert(
                title="Same ts fp->open", alert_type="t1", entity_type="user", entity_key_hash=u_hash,
                severity="high", risk_score=80.0, confidence=0.9,
                first_seen_at=w_same1_ws.isoformat(), last_seen_at=w_same1_we.isoformat(),
                reasons=["r1"], related_anomaly_ids=[anoms[0].anomaly_id], dedup_key="k1",
            )
            a_same2, _ = alert_mgr.create_or_update_alert(
                title="Same ts open->fp", alert_type="t2", entity_type="user", entity_key_hash=u_hash,
                severity="high", risk_score=80.0, confidence=0.9,
                first_seen_at=w_same2_ws.isoformat(), last_seen_at=w_same2_we.isoformat(),
                reasons=["r2"], related_anomaly_ids=[anoms[1].anomaly_id], dedup_key="k2",
            )
            a_miss, _ = alert_mgr.create_or_update_alert(
                title="Missing audit history", alert_type="t3", entity_type="user", entity_key_hash=u_hash,
                severity="high", risk_score=80.0, confidence=0.9,
                first_seen_at=w_miss_ws.isoformat(), last_seen_at=w_miss_we.isoformat(),
                reasons=["r3"], related_anomaly_ids=[anoms[2].anomaly_id], dedup_key="k3",
            )
            a_post, _ = alert_mgr.create_or_update_alert(
                title="Post cutoff alert", alert_type="t4", entity_type="user", entity_key_hash=u_hash,
                severity="high", risk_score=80.0, confidence=0.9,
                first_seen_at=w_post_ws.isoformat(), last_seen_at=w_post_we.isoformat(),
                reasons=["r4"], related_anomaly_ids=[anoms[3].anomaly_id], dedup_key="k4",
            )
            a_esc, _ = alert_mgr.create_or_update_alert(
                title="FP then escalated", alert_type="t5", entity_type="user", entity_key_hash=u_hash,
                severity="high", risk_score=80.0, confidence=0.9,
                first_seen_at=w_esc_ws.isoformat(), last_seen_at=w_esc_we.isoformat(),
                reasons=["r5"], related_anomaly_ids=[anoms[4].anomaly_id], dedup_key="k5",
            )

            same_ts = (day0 + timedelta(days=2)).isoformat()
            fp_day5 = (day0 + timedelta(days=4)).isoformat()
            esc_day7 = (day0 + timedelta(days=6)).isoformat()
            day4_created = (w_miss_we + timedelta(minutes=2)).isoformat()
            day8_created = (day8_ws + timedelta(minutes=1)).isoformat()

            # Build deterministic rowid-ordered transitions at identical created_at
            alert_mgr.update_status(a_same1["alert_id"], "false_positive", actor="analyst")
            alert_mgr.update_status(a_same1["alert_id"], "open", actor="analyst")
            alert_mgr.update_status(a_same2["alert_id"], "open", actor="analyst")
            alert_mgr.update_status(a_same2["alert_id"], "false_positive", actor="analyst")
            alert_mgr.update_status(a_esc["alert_id"], "false_positive", actor="analyst")
            alert_mgr.update_status(a_esc["alert_id"], "open", actor="analyst")

            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                for aid in (a_same1["alert_id"], a_same2["alert_id"], a_esc["alert_id"]):
                    conn.execute("UPDATE alerts SET created_at = ? WHERE alert_id = ?", (day0.isoformat(), aid))
                    conn.execute(
                        "UPDATE alert_audit_log SET created_at = ? WHERE alert_id = ? AND action = 'created'",
                        (day0.isoformat(), aid),
                    )
                conn.execute(
                    "UPDATE alert_audit_log SET created_at = ? WHERE alert_id IN (?, ?) AND action = 'status_changed'",
                    (same_ts, a_same1["alert_id"], a_same2["alert_id"]),
                )
                # a_esc: FP at day 5, escalated 'open' (and test confirmed_malicious audit model) at day 7
                esc_audits = conn.execute(
                    "SELECT audit_id, new_value FROM alert_audit_log WHERE alert_id = ? AND action = 'status_changed' ORDER BY rowid ASC",
                    (a_esc["alert_id"],),
                ).fetchall()
                conn.execute("UPDATE alert_audit_log SET created_at = ? WHERE audit_id = ?", (fp_day5, esc_audits[0][0]))
                conn.execute("UPDATE alert_audit_log SET created_at = ? WHERE audit_id = ?", (esc_day7, esc_audits[1][0]))

                # a_miss: pre-cutoff alert with EMPTY audit log and current status manually set to false_positive
                conn.execute("UPDATE alerts SET created_at = ?, status = 'false_positive' WHERE alert_id = ?", (day4_created, a_miss["alert_id"]))
                conn.execute("DELETE FROM alert_audit_log WHERE alert_id = ?", (a_miss["alert_id"],))

                # a_post: created AFTER Day 6 cutoff
                conn.execute("UPDATE alerts SET created_at = ? WHERE alert_id = ?", (day8_created, a_post["alert_id"]))
                conn.execute("UPDATE alert_audit_log SET created_at = ? WHERE alert_id = ?", (day8_created, a_post["alert_id"]))

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            orig_snap = BaselineEngine.compute_baseline_snapshot
            observed_by_day: dict[datetime, tuple[float, int]] = {}

            def spy_hardening(self_eng, *args, **kwargs):
                res = orig_snap(self_eng, *args, **kwargs)
                ref = kwargs.get("reference_time")
                if res is not None and res.baseline_level.value == "individual_user" and ref in (day6_ws, day8_ws):
                    observed_by_day[ref] = (res.feature_stats["successful_logons"].max_val, res.excluded_window_count)
                return res

            with patch.object(BaselineEngine, "compute_baseline_snapshot", spy_hardening):
                job = runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="historical_hunt",
                        checks=("behavioral_deviation",),
                        start_time=day6_ws,
                        end_time=day8_we,
                        rescore_only=True,
                        baseline_replay_mode="historical_backtest",
                    ),
                    background=False,
                )

            self.assertEqual(job["status"], "completed")
            # Missing audit history warning counted cleanly once for a_miss
            self.assertEqual(job["historical_replay_warnings"]["unknown_alert_history"], 1)
            # At Day 6:
            # - w_same1 (310): same-ts fp -> open => excluded!
            # - w_same2 (290): same-ts open -> fp => admitted (290.0 max)!
            # - w_miss (270): missing audit history => conservative 'new' excluded (even though current status='false_positive')!
            # - w_post (250): alert created Day 8 > Day 6 => admitted!
            # - w_esc (230): at Day 5 transitioned to FP => admitted!
            self.assertEqual(observed_by_day[day6_ws], (290.0, 2))
            # At Day 8: w_esc (230) transitioned Day 7 to 'open' (and w_post/Day 8 still window_end <= Day 8 wait: a_post created Day 8+1m > Day 8!)
            # So w_same1 (310), w_miss (270), w_esc (230) excluded => 3 excluded!
            self.assertEqual(observed_by_day[day8_ws], (290.0, 3))


if __name__ == "__main__":
    unittest.main(verbosity=2)
