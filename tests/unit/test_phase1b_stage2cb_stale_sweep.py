"""
Phase 1B (ARCH-06) Stage 2C-B Focused Unit & Integration Regression Tests:
- CheckpointManager.verify_horizon_coverage() contiguous single-pipeline & unresolved gates
- RiskScorer.list_non_zero_risk_entities()
- AnalysisRunner strict 10-gate completeness check for stale-entity risk sweeps
- Exponential 7-day decay & 30-day expiration on swept silent entities
- Strict blocking on rescore_only, source-filtered, missing behavioral_deviation,
  partial/failed/cancelled runs, mixed pipelines, gaps, and unresolved coverage rows
- Historical backtest causal gates (`first_detected_at` / `score_updated_at`) & warnings
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import MagicMock

from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from entities.entity_registry import EntityRegistry
from entities.entity_resolver import EntityType, ResolvedEntity
from extraction.source_registry import get_enabled_sources
from risk.risk_scorer import RiskScorer
from storage.checkpoint_manager import CheckpointManager

TEST_HMAC_KEY = "ueba-velox-phase1b-stage2cb-hmac-key-32!"


def _seed_empty_mock_es():
    es = MagicMock()
    es.open_point_in_time.return_value = {"id": "pit-empty"}
    es.search.return_value = {"pit_id": "pit-empty", "hits": {"hits": []}}
    es.indices = MagicMock()
    es.indices.get_field_mapping.side_effect = RuntimeError("No aggregation field map in fixture")
    return es


def _fill_full_horizon_coverage(
    cm: CheckpointManager,
    sources: tuple[str, ...],
    start_dt: datetime,
    end_dt: datetime,
    *,
    feature_version: str = "events:v2",
    detector_id: str = "events",
    status: str = "empty_verified",
) -> None:
    for sid in sources:
        cm.record_coverage(
            source_id=sid,
            feature_version=feature_version,
            detector_id=detector_id,
            slice_start=start_dt,
            slice_end=end_dt,
            status=status,
            events_matched=0,
        )


def _seed_stale_entity(
    db_path: Path,
    canonical_id: str,
    window_start: datetime,
    score: float = 0.80,
    confidence: float = 0.90,
) -> tuple[str, AnomalyFinding]:
    reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
    reg.record_entities(
        [ResolvedEntity(EntityType.HUMAN_USER, canonical_id, "user", "actor")],
        source_id="authentication",
        observed_at=window_start,
    )
    e_hash = reg.hash_entity(canonical_id)
    anom = AnomalyFinding.create(
        detector_type="rule",
        anomaly_type="repeated_failed_authentication",
        source_id="authentication",
        entity_type="user",
        entity_key_hash=e_hash,
        window_start=window_start.isoformat(),
        window_end=(window_start + timedelta(minutes=15)).isoformat(),
        score=score,
        confidence=confidence,
        reason="Historical auth failure burst",
        detected_at=(window_start + timedelta(minutes=16)).isoformat(),
        first_detected_at=(window_start + timedelta(minutes=16)).isoformat(),
    )
    AnomalyStore(db_path).save_findings([anom])
    with closing(sqlite3.connect(str(db_path))) as conn, conn:
        conn.execute(
            "UPDATE anomalies SET score_updated_at = ? WHERE anomaly_id = ?",
            ((window_start + timedelta(minutes=16)).isoformat(), anom.anomaly_id),
        )
    scorer = RiskScorer(db_path=db_path)
    # Seed initial un-decayed risk score at finding window_end
    scorer.score_entity(
        "user",
        e_hash,
        [anom],
        reference_time=window_start + timedelta(minutes=15),
    )
    return e_hash, anom


class TestStage2CBStaleEntitySweep(unittest.TestCase):

    def test_checkpoint_manager_verify_horizon_coverage_and_risk_scorer_list(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cov.db"
            cm = CheckpointManager(db_path=db_path)
            t0 = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
            t15 = t0 + timedelta(days=15)
            t30 = t0 + timedelta(days=30)

            # 1. Missing coverage
            res_missing = cm.verify_horizon_coverage("authentication", t0, t30)
            self.assertFalse(res_missing["complete"])
            self.assertEqual(res_missing["reason"], "missing_coverage")

            # 2. Mixed pipelines covering half each MUST NOT merge into complete
            cm.record_coverage("authentication", "events:v2", "events", t0, t15, status="completed", events_matched=5)
            cm.record_coverage("authentication", "agg:v1", "aggregation", t15, t30, status="empty_verified", events_matched=0)
            res_split = cm.verify_horizon_coverage("authentication", t0, t30)
            self.assertFalse(res_split["complete"])
            self.assertEqual(res_split["reason"], "coverage_gaps_or_split_pipelines")

            res_mismatch = cm.verify_horizon_coverage(
                "authentication", t0, t30, expected_pipeline=("agg:v1", "aggregation")
            )
            self.assertFalse(res_mismatch["complete"])
            self.assertEqual(res_mismatch["reason"], "coverage_gaps")

            # 3. Completing agg:v1 [t0, t15) gives coherent single-pipeline coverage across [t0, t30)
            cm.record_coverage("authentication", "agg:v1", "aggregation", t0, t15, status="completed", events_matched=3)
            res_ok = cm.verify_horizon_coverage(
                "authentication", t0, t30, expected_pipeline=("agg:v1", "aggregation")
            )
            self.assertTrue(res_ok["complete"])
            self.assertEqual(res_ok["reason"], "ok")
            self.assertEqual(res_ok["verified_pipeline"], ["agg:v1", "aggregation"])

            # 4. Unresolved overlapping record on ANY pipeline (e.g., partial/incomplete/cancelled on events:v2) blocks!
            for bad_status in ("partial", "incomplete", "cancelled"):
                cm.record_coverage("authentication", "events:v2", "events", t15, t30, status=bad_status)
                res_bad = cm.verify_horizon_coverage(
                    "authentication", t0, t30, expected_pipeline=("agg:v1", "aggregation")
                )
                self.assertFalse(res_bad["complete"])
                self.assertEqual(res_bad["reason"], "unresolved_overlapping_coverage")
                self.assertGreaterEqual(res_bad["unresolved_count"], 1)

            # RiskScorer.list_non_zero_risk_entities returns strictly > 0.0 sorted deterministically
            scorer = RiskScorer(db_path=db_path)
            self.assertEqual(scorer.list_non_zero_risk_entities(), [])
            a0 = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="repeated_failed_authentication",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-b",
                window_start=t0.isoformat(),
                window_end=(t0 + timedelta(minutes=15)).isoformat(),
                score=0.80,
                confidence=0.90,
                reason="r",
            )
            scorer.score_entity("user", "hash-b", [a0])
            scorer.score_entity("user", "hash-a-zero", [])
            self.assertEqual(scorer.list_non_zero_risk_entities(), [("user", "hash-b")])

    def test_stale_sweep_eligibility_gates_decay_expiration_and_causality(self):
        all_sources = tuple(sorted(get_enabled_sources().keys()))
        self.assertEqual(len(all_sources), 14)

        score_end = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        horizon_start = score_end - timedelta(days=30)
        recent_start = score_end - timedelta(days=1)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "sweep.db"
            cm = CheckpointManager(db_path=db_path)
            scorer = RiskScorer(db_path=db_path)

            # Entity 1: finding 7 days before score_end -> should decay to exact 0.5x when sweep runs
            day7_ws = score_end - timedelta(days=7, minutes=15)
            h_7d, _ = _seed_stale_entity(db_path, "velox\\stale7d", day7_ws)
            # Entity 2: finding 35 days before score_end -> expired beyond 30d horizon, should decay to 0.0
            day35_ws = score_end - timedelta(days=35, minutes=15)
            h_35d, _ = _seed_stale_entity(db_path, "velox\\stale35d", day35_ws)
            # Entity 3: legacy NULL score_updated_at + NULL first_detected_at for causal backtest verification
            day5_ws = score_end - timedelta(days=5, minutes=15)
            h_legacy, anom_legacy = _seed_stale_entity(db_path, "velox\\stale_legacy", day5_ws)

            with closing(sqlite3.connect(str(db_path))) as conn:
                r7_init = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0])
                r35_init = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_35d,)).fetchone()[0])
                rl_init = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_legacy,)).fetchone()[0])
            self.assertGreater(r7_init, 50.0)
            self.assertGreater(r35_init, 50.0)
            self.assertGreater(rl_init, 50.0)

            es_mock = _seed_empty_mock_es()
            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY, es_client=es_mock)

            # A. Incomplete coverage gaps block sweep and preserve all untouched scores
            _fill_full_horizon_coverage(cm, all_sources[:-1], horizon_start, recent_start)
            # Last source missing [horizon_start, recent_start)
            job_gap = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertFalse(job_gap["stale_entity_sweep"]["executed"])
            self.assertIn("incomplete_horizon_coverage", job_gap["stale_entity_sweep"]["reason"])
            with closing(sqlite3.connect(str(db_path))) as conn:
                self.assertEqual(float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0]), r7_init)
                self.assertEqual(float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_35d,)).fetchone()[0]), r35_init)

            # Now fill full 30-day contiguous coverage on remaining source too
            _fill_full_horizon_coverage(cm, (all_sources[-1],), horizon_start, recent_start)

            # B. rescore_only=True MUST ALWAYS BLOCK even when historical analysis_coverage is 100% complete!
            _fill_full_horizon_coverage(cm, all_sources, recent_start, score_end)
            job_rescore = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertFalse(job_rescore["stale_entity_sweep"]["executed"])
            self.assertEqual(job_rescore["stale_entity_sweep"]["reason"], "rescore_only_prohibited")
            self.assertEqual(job_rescore["stale_entity_sweep"]["swept_entities"], 0)

            # C. Source-filtered job MUST BLOCK
            job_filtered = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "firewall"),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertFalse(job_filtered["stale_entity_sweep"]["executed"])
            self.assertEqual(job_filtered["stale_entity_sweep"]["reason"], "source_filtered_job")

            # D. Missing behavioral_deviation check MUST BLOCK
            job_no_beh = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    checks=("auth_failures",),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertFalse(job_no_beh["stale_entity_sweep"]["executed"])
            self.assertEqual(job_no_beh["stale_entity_sweep"]["reason"], "behavioral_deviation_inactive")

            # Verify scores remain completely untouched across all blocked runs
            with closing(sqlite3.connect(str(db_path))) as conn:
                self.assertEqual(float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0]), r7_init)
                self.assertEqual(float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_35d,)).fetchone()[0]), r35_init)

            # E. Unresolved coverage row on another pipeline blocks sweep
            cm.record_coverage("authentication", "agg:v1", "aggregation", horizon_start, recent_start, status="incomplete")
            job_unres = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertFalse(job_unres["stale_entity_sweep"]["executed"])
            self.assertIn("unresolved_overlapping_coverage", job_unres["stale_entity_sweep"]["reason"])

            # Clear unresolved row for clean completeness tests
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute("DELETE FROM analysis_coverage WHERE feature_version = 'agg:v1'")

            # F. Partial / failed ES run MUST BLOCK sweep
            partial_es = _seed_empty_mock_es()
            def _partial_open_pit(*args, **kwargs):
                idx_name = str(kwargs.get("index", "") or (args[0] if args else ""))
                if idx_name.startswith("logs-system.security"):
                    raise RuntimeError("Simulated ES shard failure")
                return {"id": "pit-empty"}
            partial_es.open_point_in_time.side_effect = _partial_open_pit
            runner_fail = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY, es_client=partial_es)
            job_err = runner_fail.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    incremental=False,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertFalse(job_err["stale_entity_sweep"]["executed"])
            self.assertEqual(job_err["stale_entity_sweep"]["reason"], "source_errors_or_partial_sources")
            with closing(sqlite3.connect(str(db_path))) as conn:
                self.assertEqual(float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0]), r7_init)
                # Repair the incomplete coverage left by simulated failure for step G
                conn.execute("DELETE FROM analysis_coverage WHERE status != 'empty_verified' AND status != 'completed'")

            # G. Qualifying complete all-14-source run EXECUTES stale sweep!
            # Set h_legacy timestamps to NULL for Step H historical_backtest check first? Wait: test operational_rescore here first!
            job_ok = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    incremental=True,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(job_ok["status"], "completed")
            self.assertTrue(job_ok["stale_entity_sweep"]["executed"])
            self.assertEqual(job_ok["stale_entity_sweep"]["swept_entities"], 3)
            self.assertEqual(job_ok["stale_entity_sweep"]["risk_horizon_days"], 30)

            with closing(sqlite3.connect(str(db_path))) as conn:
                r7_after = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0])
                r35_after = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_35d,)).fetchone()[0])
                rl_after = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_legacy,)).fetchone()[0])

            # Exact 7-day half-life decay (0.5x) & >30d expiry to 0.0!
            self.assertAlmostEqual(r7_after, r7_init * 0.5, places=1)
            self.assertEqual(r35_after, 0.0)
            self.assertGreater(rl_after, 20.0)

            # Re-running same horizon is strictly idempotent (never adds stored risk to newly computed score!)
            job_repeat = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    incremental=True,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertTrue(job_repeat["stale_entity_sweep"]["executed"])
            with closing(sqlite3.connect(str(db_path))) as conn:
                r7_repeat = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0])
            self.assertAlmostEqual(r7_repeat, r7_after, places=2)

            # H. Historical backtest enforces causal `first_detected_at` / `score_updated_at` & propagates warnings
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute(
                    "UPDATE anomalies SET first_detected_at = NULL, score_updated_at = NULL WHERE anomaly_id = ?",
                    (anom_legacy.anomaly_id,),
                )
                # Seed a 2nd entity with post-cutoff score_updated_at (Day +2 after score_end)
            h_fut, anom_fut = _seed_stale_entity(db_path, "velox\\stale_future_score", day5_ws)
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute(
                    "UPDATE anomalies SET score_updated_at = ? WHERE anomaly_id = ?",
                    ((score_end + timedelta(days=2)).isoformat(), anom_fut.anomaly_id),
                )

            job_bt = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    incremental=True,
                    query_strategy="events_pit",
                    baseline_replay_mode="historical_backtest",
                ),
                background=False,
            )
            self.assertTrue(job_bt["stale_entity_sweep"]["executed"])
            self.assertEqual(job_bt["stale_entity_sweep"]["warnings"]["unknown_anomaly_availability"], 1)
            self.assertEqual(job_bt["stale_entity_sweep"]["warnings"]["unknown_anomaly_score_version"], 1)
            self.assertEqual(job_bt["historical_replay_warnings"]["unknown_anomaly_availability"], 1)
            self.assertEqual(job_bt["historical_replay_warnings"]["unknown_anomaly_score_version"], 1)
            with closing(sqlite3.connect(str(db_path))) as conn:
                self.assertEqual(float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_legacy,)).fetchone()[0]), 0.0)
                self.assertEqual(float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_fut,)).fetchone()[0]), 0.0)

    def test_cancelled_job_blocks_sweep_and_preserves_risk(self):
        score_end = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        horizon_start = score_end - timedelta(days=30)
        recent_start = score_end - timedelta(days=1)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cancel_sweep.db"
            cm = CheckpointManager(db_path=db_path)
            _fill_full_horizon_coverage(cm, tuple(sorted(get_enabled_sources().keys())), horizon_start, score_end)
            h_stale, _ = _seed_stale_entity(db_path, "velox\\stale_cancel", score_end - timedelta(days=20))
            with closing(sqlite3.connect(str(db_path))) as conn:
                r_before = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_stale,)).fetchone()[0])

            cancelling_es = _seed_empty_mock_es()
            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY, es_client=cancelling_es)
            cancel_ev = threading.Event()
            cancel_ev.set()

            def _pre_cancelled_start():
                # Simulate mid-job cancellation before sweep completes
                with closing(sqlite3.connect(str(db_path))) as conn:
                    return RiskScorer(db_path=db_path).list_non_zero_risk_entities(), conn

            # Cancel running job via _cancel_events hook during search
            def _cancel_on_search(**kwargs):
                for ev in runner._cancel_events.values():
                    ev.set()
                return {
                    "pit_id": "pit-empty",
                    "hits": {
                        "hits": [
                            {
                                "_id": "cancel-doc-1",
                                "sort": [1],
                                "_source": {
                                    "@timestamp": (recent_start + timedelta(minutes=5)).isoformat(),
                                    "event": {"code": "1", "category": ["process"]},
                                    "host": {"name": "ws-cancel"},
                                },
                            }
                        ]
                    },
                }
            cancelling_es.search.side_effect = _cancel_on_search

            job = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    incremental=False,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(job["status"], "cancelled")
            self.assertNotIn("stale_entity_sweep", job)
            with closing(sqlite3.connect(str(db_path))) as conn:
                r_after = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_stale,)).fetchone()[0])
            self.assertEqual(r_after, r_before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
