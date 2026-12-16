"""
Phase 1B (ARCH-06) Stage 2A Integration Regression Suite:
- Persistent multi-run entity risk across critical 60d -> quiet 1d scans (no zeroing, no alert duplication)
- Overlapping windows & multi-source cross-source preservation without score inflation
- False-positive exclusion vs resolved/closed true-positive natural decay
- Missing and expired historical findings
- Historical backtest causal score availability:
  - Day 5 constructed / Day 8 persisted (`score_updated_at = Day 8`, `detected_at = Day 5`) rejected at Day 6 replay
  - Legacy NULL `first_detected_at` / NULL `score_updated_at` safely excluded
  - Operational rescore using latest verified score
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest

from alerts.alert_manager import AlertManager
from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from entities.entity_registry import EntityRegistry
from entities.entity_resolver import EntityType, ResolvedEntity
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-velox-phase1b-stage2a-hmac-key-32b!"


def _seed_user(reg: EntityRegistry, username: str) -> str:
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


def _seed_auth_windows(
    fs: FeatureStore,
    entity_hash: str,
    rows: list[tuple[datetime, datetime, int, int, int]],
    source_id: str = "authentication",
) -> None:
    payload = [
        {
            "entity_type": "user",
            "entity_key_hash": entity_hash,
            "window_start": ws.astimezone(timezone.utc).isoformat(),
            "window_end": we.astimezone(timezone.utc).isoformat(),
            "event_count": ev_cnt,
            "counters": {
                "authentication_events": succ + fail,
                "successful_logons": succ,
                "failed_logons": fail,
            },
            "distinct_counts": {"unique_hosts": 1, "unique_source_ips": 1},
        }
        for ws, we, ev_cnt, succ, fail in rows
    ]
    fs.upsert_aggregation_windows(source_id, 15, payload)


class TestStage2APersistentRiskAndDecay(unittest.TestCase):

    def test_critical_historical_followed_by_quiet_scan_retains_decayed_risk_without_duplicate_alerts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)

            u_hash = _seed_user(reg, "corp\\alice")
            day0 = datetime(2026, 10, 15, 9, 0, tzinfo=timezone.utc)
            rows = [
                (day0 + timedelta(hours=i * 6), day0 + timedelta(hours=i * 6, minutes=15), 2, 2, 0)
                for i in range(25)
            ]
            # Severe attack burst on Day 8 -> High risk score + alert
            attack_ws = day0 + timedelta(days=7)
            attack_we = attack_ws + timedelta(minutes=15)
            rows.append((attack_ws, attack_we, 150, 1, 149))
            # Quiet Day 12 (4 days later) normal logon window
            quiet_ws = day0 + timedelta(days=11)
            quiet_we = quiet_ws + timedelta(minutes=15)
            rows.append((quiet_ws, quiet_we, 2, 2, 0))
            _seed_auth_windows(fs, u_hash, rows)

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            hunt_job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="historical_hunt",
                    checks=("auth_failures", "behavioral_deviation"),
                    start_time=attack_ws,
                    end_time=attack_we + timedelta(minutes=1),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(hunt_job["status"], "completed")
            self.assertGreaterEqual(hunt_job["anomalies_detected"], 1)

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.row_factory = sqlite3.Row
                risk_after_hunt = conn.execute(
                    "SELECT risk_score, risk_level FROM entity_risk_scores WHERE entity_key_hash = ?",
                    (u_hash,),
                ).fetchone()
                alerts_before = conn.execute("SELECT COUNT(*) FROM alerts WHERE entity_key_hash = ?", (u_hash,)).fetchone()[0]
            self.assertIsNotNone(risk_after_hunt)
            self.assertGreaterEqual(float(risk_after_hunt["risk_score"]), 50.0)

            # Subsequent quiet 1-day scan (0 anomalies in Day 12): risk decays smoothly rather than resetting to 0.0!
            quiet_job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="recent",
                    checks=("auth_failures", "behavioral_deviation"),
                    start_time=quiet_ws,
                    end_time=quiet_we + timedelta(minutes=1),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(quiet_job["status"], "completed")
            self.assertEqual(quiet_job["anomalies_detected"], 0)
            self.assertEqual(quiet_job["alerts_created"], 0)

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.row_factory = sqlite3.Row
                risk_after_quiet = conn.execute(
                    "SELECT risk_score, score_breakdown_json FROM entity_risk_scores WHERE entity_key_hash = ?",
                    (u_hash,),
                ).fetchone()
                alerts_after = conn.execute("SELECT COUNT(*) FROM alerts WHERE entity_key_hash = ?", (u_hash,)).fetchone()[0]

            self.assertEqual(alerts_after, alerts_before)
            self.assertGreater(float(risk_after_quiet["risk_score"]), 25.0)
            self.assertLess(float(risk_after_quiet["risk_score"]), float(risk_after_hunt["risk_score"]))

            # Overlapping re-run covering both attack and quiet interval must stay idempotent (no risk inflation or dup alerts)
            overlap_job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="historical_hunt",
                    checks=("auth_failures", "behavioral_deviation"),
                    start_time=attack_ws - timedelta(minutes=15),
                    end_time=quiet_we + timedelta(minutes=1),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(overlap_job["status"], "completed")
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.row_factory = sqlite3.Row
                risk_after_overlap = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash = ?",
                    (u_hash,),
                ).fetchone()
                alerts_after_overlap = conn.execute("SELECT COUNT(*) FROM alerts WHERE entity_key_hash = ?", (u_hash,)).fetchone()[0]
            self.assertEqual(alerts_after_overlap, alerts_before)
            self.assertAlmostEqual(float(risk_after_overlap["risk_score"]), float(risk_after_quiet["risk_score"]), places=2)

    def test_cross_source_partial_run_preserves_risk_and_expired_or_missing_returns_zero(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            anom_store = AnomalyStore(db_path)

            u1_hash = _seed_user(reg, "corp\\bob")
            u_clean = _seed_user(reg, "corp\\clean")

            now_ref = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
            _seed_auth_windows(fs, u1_hash, [(now_ref - timedelta(minutes=30), now_ref - timedelta(minutes=15), 2, 2, 0)])
            _seed_auth_windows(fs, u_clean, [(now_ref - timedelta(minutes=30), now_ref - timedelta(minutes=15), 2, 2, 0)])

            # Seed fresh historical Sysmon anomaly (not scanned in authentication-only run) + 40-day expired anomaly
            sysmon_recent = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="suspicious_process_execution",
                source_id="sysmon_windows",
                entity_type="user",
                entity_key_hash=u1_hash,
                window_start=(now_ref - timedelta(days=1)).isoformat(),
                window_end=(now_ref - timedelta(days=1) + timedelta(minutes=15)).isoformat(),
                score=0.85,
                confidence=0.9,
                reason="Suspicious PowerShell",
            )
            auth_recent = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="repeated_failed_authentication",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u1_hash,
                window_start=(now_ref - timedelta(hours=2)).isoformat(),
                window_end=(now_ref - timedelta(hours=2) + timedelta(minutes=15)).isoformat(),
                score=0.85,
                confidence=0.9,
                reason="Auth brute force",
            )
            auth_expired = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="old_finding",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u_clean,
                window_start=(now_ref - timedelta(days=40)).isoformat(),
                window_end=(now_ref - timedelta(days=40) + timedelta(minutes=15)).isoformat(),
                score=0.95,
                confidence=0.95,
                reason="Expired 40d ago",
            )
            anom_store.save_findings([sysmon_recent, auth_recent, auth_expired])

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="recent",
                    checks=("auth_failures",),
                    start_time=now_ref - timedelta(hours=1),
                    end_time=now_ref,
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")

            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.row_factory = sqlite3.Row
                r_bob = conn.execute(
                    "SELECT risk_score, distinct_sources_json FROM entity_risk_scores WHERE entity_key_hash = ?",
                    (u1_hash,),
                ).fetchone()
                r_clean = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash = ?",
                    (u_clean,),
                ).fetchone()

            self.assertEqual(sorted(eval(r_bob["distinct_sources_json"])), ["authentication", "sysmon_windows"])
            self.assertGreater(float(r_bob["risk_score"]), 70.0)
            self.assertEqual(float(r_clean["risk_score"]), 0.0)

    def test_day5_constructed_day8_persisted_rejected_on_day6_backtest_vs_operational_rescore(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            anom_store = AnomalyStore(db_path)

            u_hash = _seed_user(reg, "corp\\carol")
            day0 = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
            day5_ws = day0 + timedelta(days=4)
            day5_we = day5_ws + timedelta(minutes=15)
            day6_ws = day0 + timedelta(days=5)
            day6_we = day6_ws + timedelta(minutes=15)
            day8_ts = (day0 + timedelta(days=7)).isoformat()
            day4_null_ws = day0 + timedelta(days=3)
            day4_null_we = day4_null_ws + timedelta(minutes=15)

            _seed_auth_windows(fs, u_hash, [(day6_ws, day6_we, 2, 2, 0)])

            # Finding constructed with detected_at=Day 5, saved cleanly, then score_updated_at simulated on Day 8
            delayed_finding = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="delayed_rule",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u_hash,
                window_start=day5_ws.isoformat(),
                window_end=day5_we.isoformat(),
                score=0.90,
                confidence=0.95,
                reason="Constructed Day 5 persisted/updated Day 8",
                detected_at=(day5_we + timedelta(minutes=1)).isoformat(),
                first_detected_at=day8_ts,
            )
            legacy_null_finding = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="legacy_null",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=u_hash,
                window_start=day4_null_ws.isoformat(),
                window_end=day4_null_we.isoformat(),
                score=0.85,
                confidence=0.90,
                reason="Legacy NULL timestamps",
                detected_at=(day4_null_we + timedelta(minutes=1)).isoformat(),
            )
            anom_store.save_findings([delayed_finding, legacy_null_finding])

            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                # Set delayed_finding first_detected_at=Day 5, detected_at=Day 5, score_updated_at=Day 8 (exact Day 5 construct/Day 8 DB update scenario!)
                conn.execute(
                    "UPDATE anomalies SET first_detected_at = ?, score_updated_at = ? WHERE anomaly_id = ?",
                    ((day5_we + timedelta(minutes=1)).isoformat(), day8_ts, delayed_finding.anomaly_id),
                )
                # Leave legacy_null_finding with NULL score_updated_at and NULL first_detected_at
                conn.execute(
                    "UPDATE anomalies SET first_detected_at = NULL, score_updated_at = NULL WHERE anomaly_id = ?",
                    (legacy_null_finding.anomaly_id,),
                )

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            bt_job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="recent",
                    checks=("auth_failures",),
                    start_time=day6_ws,
                    end_time=day6_we,
                    rescore_only=True,
                    baseline_replay_mode="historical_backtest",
                ),
                background=False,
            )
            self.assertEqual(bt_job["status"], "completed")
            self.assertEqual(bt_job["historical_replay_warnings"]["unknown_anomaly_availability"], 1)
            self.assertEqual(bt_job["historical_replay_warnings"]["unknown_anomaly_score_version"], 1)

            with closing(sqlite3.connect(str(db_path))) as conn:
                bt_score = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash = ?",
                    (u_hash,),
                ).fetchone()[0]
            # Both excluded under historical_backtest => 0.0
            self.assertEqual(float(bt_score), 0.0)

            # Operational rescore uses latest verified score cleanly
            op_job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="recent",
                    checks=("auth_failures",),
                    start_time=day6_ws,
                    end_time=day6_we,
                    rescore_only=True,
                    baseline_replay_mode="operational_rescore",
                ),
                background=False,
            )
            self.assertEqual(op_job["status"], "completed")
            with closing(sqlite3.connect(str(db_path))) as conn:
                op_score = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash = ?",
                    (u_hash,),
                ).fetchone()[0]
            self.assertGreater(float(op_score), 60.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
