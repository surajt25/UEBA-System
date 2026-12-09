"""
Unit tests for alerts.alert_manager and alerts.incident_manager.
Runs strictly offline with temporary SQLite databases.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import sqlite3
import tempfile
import unittest
from pathlib import Path

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationship, EntityRelationshipEngine
from entities.entity_resolver import EntityType, ResolvedEntity
from risk.correlation_engine import CorrelatedFinding
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-velox-batch2ca-alert-lifecycle-key!"


class TestAlertsAndIncidents(unittest.TestCase):

    def test_alert_deduplication_lifecycle_comments_and_audit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = AlertManager(Path(tmpdir) / "alerts.db")

            a1, created1 = mgr.create_or_update_alert(
                title="Repeated failed authentication",
                alert_type="repeated_failed_authentication",
                entity_type="user",
                entity_key_hash="hash-u1",
                severity="medium",
                risk_score=55.0,
                confidence=0.75,
                first_seen_at="2026-12-01T10:00:00+00:00",
                last_seen_at="2026-12-01T10:15:00+00:00",
                reasons=["10 failed logons"],
                related_anomaly_ids=["anom-1"],
            )
            self.assertTrue(created1)
            self.assertEqual(a1["status"], "new")
            self.assertEqual(a1["occurrence_count"], 1)

            # Second identical active alert deduplicates and escalates severity/score
            a2, created2 = mgr.create_or_update_alert(
                title="Repeated failed authentication",
                alert_type="repeated_failed_authentication",
                entity_type="user",
                entity_key_hash="hash-u1",
                severity="high",
                risk_score=78.0,
                confidence=0.85,
                first_seen_at="2026-12-01T10:15:00+00:00",
                last_seen_at="2026-12-01T10:30:00+00:00",
                reasons=["25 failed logons"],
                related_anomaly_ids=["anom-2"],
            )
            self.assertFalse(created2)
            self.assertEqual(a2["alert_id"], a1["alert_id"])
            self.assertEqual(a2["occurrence_count"], 2)
            self.assertEqual(a2["severity"], "high")
            self.assertEqual(a2["risk_score"], 78.0)

            mgr.update_status(a1["alert_id"], "investigating", actor="analyst_1", comment="Reviewing logon IPs")
            mgr.update_severity(a1["alert_id"], "critical", actor="analyst_1", reason="Confirmed VIP account")
            mgr.add_comment(a1["alert_id"], author="analyst_1", comment="Escalated to Tier 2")
            closed = mgr.update_status(a1["alert_id"], "false_positive", actor="analyst_1", comment="Password rotation")

            self.assertEqual(closed["status"], "false_positive")
            self.assertEqual(closed["severity"], "critical")
            self.assertEqual(len(closed["comments"]), 3)
            self.assertGreaterEqual(len(closed["audit_trail"]), 5)

            # Once resolved/false_positive/closed, a new occurrence creates a fresh alert
            a3, created3 = mgr.create_or_update_alert(
                title="Repeated failed authentication",
                alert_type="repeated_failed_authentication",
                entity_type="user",
                entity_key_hash="hash-u1",
                severity="low",
                risk_score=30.0,
                confidence=0.6,
                first_seen_at="2026-12-01T12:00:00+00:00",
                last_seen_at="2026-12-01T12:15:00+00:00",
                reasons=["New failure burst"],
            )
            self.assertTrue(created3)
            self.assertNotEqual(a3["alert_id"], a1["alert_id"])

    def test_incident_manager_workflow(self):
        finding = CorrelatedFinding(
            finding_id="f-1",
            scenario="possible_lateral_movement",
            title="Possible lateral movement",
            entity_type="user",
            entity_key_hash="hash-u2",
            time_range_start="2026-12-01T02:00:00+00:00",
            time_range_end="2026-12-01T02:30:00+00:00",
            related_anomaly_ids=("a-1", "a-2"),
            related_sources=("authentication", "sysmon_windows"),
            detection_reasons=("RDP logon", "Suspicious PowerShell"),
            feature_deviations={},
            baseline_comparison={},
            risk_score=82.5,
            severity="high",
            confidence=0.82,
            recommended_investigation_steps=("Verify RDP source host",),
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            inc_mgr = IncidentManager(Path(tmpdir) / "incidents.db")
            inc = inc_mgr.create_from_finding(finding, alert_ids=["alert-1"])
            self.assertEqual(inc["status"], "new")
            self.assertEqual(inc["severity"], "high")

            updated = inc_mgr.update_incident_status(
                inc["incident_id"],
                "investigating",
                actor="soc_lead",
                note="Checking host telemetry",
            )
            self.assertEqual(updated["status"], "investigating")
            self.assertEqual(len(updated["notes"]), 1)
            self.assertEqual(len(inc_mgr.list_incidents(status="investigating")), 1)

    def test_terminal_alert_protection_and_fp_new_evidence_interaction(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = AlertManager(Path(tmpdir) / "alerts_lifecycle.db")
            k = "cross:cross_entity_user_host_compromise:host:h1|user:u1"

            # 1. Closed and resolved alerts never reopen when identical anomaly IDs arrive again
            for term_status in ("closed", "resolved"):
                t_key = f"{k}:{term_status}"
                a1, created1 = mgr.create_or_update_alert(
                    title="Cross-entity compromise",
                    alert_type="cross_entity_user_host_compromise",
                    entity_type="user",
                    entity_key_hash="u1",
                    severity="high",
                    risk_score=75.0,
                    confidence=0.9,
                    first_seen_at="2026-12-01T10:00:00+00:00",
                    last_seen_at="2026-12-01T10:15:00+00:00",
                    reasons=["Suspicious user + host"],
                    related_anomaly_ids=[f"a-{term_status}-1", f"a-{term_status}-2"],
                    dedup_key=t_key,
                )
                self.assertTrue(created1)
                mgr.update_status(a1["alert_id"], term_status, actor="analyst_1")

                # Re-sending identical evidence must NOT reopen or duplicate
                replay, created_replay = mgr.create_or_update_alert(
                    title="Cross-entity compromise",
                    alert_type="cross_entity_user_host_compromise",
                    entity_type="user",
                    entity_key_hash="u1",
                    severity="high",
                    risk_score=75.0,
                    confidence=0.9,
                    first_seen_at="2026-12-01T10:00:00+00:00",
                    last_seen_at="2026-12-01T10:15:00+00:00",
                    reasons=["Suspicious user + host"],
                    related_anomaly_ids=[f"a-{term_status}-1", f"a-{term_status}-2"],
                    dedup_key=t_key,
                )
                self.assertFalse(created_replay)
                self.assertEqual(replay["alert_id"], a1["alert_id"])
                self.assertEqual(replay["status"], term_status)

                # Genuinely unseen anomaly evidence creates a brand-new alert without altering old terminal alert
                fresh, created_fresh = mgr.create_or_update_alert(
                    title="Cross-entity compromise",
                    alert_type="cross_entity_user_host_compromise",
                    entity_type="user",
                    entity_key_hash="u1",
                    severity="high",
                    risk_score=80.0,
                    confidence=0.9,
                    first_seen_at="2026-12-01T12:00:00+00:00",
                    last_seen_at="2026-12-01T12:15:00+00:00",
                    reasons=["New recurrence"],
                    related_anomaly_ids=[f"a-{term_status}-3"],
                    dedup_key=t_key,
                )
                self.assertTrue(created_fresh)
                self.assertNotEqual(fresh["alert_id"], a1["alert_id"])
                self.assertEqual(mgr.get_alert(a1["alert_id"])["status"], term_status)

            # 2. Interaction between prior false_positive evidence and newly arriving unseen evidence
            fp_orig, created_fp = mgr.create_or_update_alert(
                title="User-IP alert",
                alert_type="cross_entity_user_ip_activity",
                entity_type="user",
                entity_key_hash="u1",
                severity="medium",
                risk_score=65.0,
                confidence=0.85,
                first_seen_at="2026-12-01T08:00:00+00:00",
                last_seen_at="2026-12-01T08:15:00+00:00",
                reasons=["Benign scanner"],
                related_anomaly_ids=["anom-fp-1"],
                dedup_key="fp-mix-key",
            )
            self.assertTrue(created_fp)
            mgr.update_status(fp_orig["alert_id"], "false_positive", actor="analyst_1")

            # Re-sending only dismissed FP anomaly stays suppressed
            fp_replay, created_r = mgr.create_or_update_alert(
                title="User-IP alert",
                alert_type="cross_entity_user_ip_activity",
                entity_type="user",
                entity_key_hash="u1",
                severity="medium",
                risk_score=65.0,
                confidence=0.85,
                first_seen_at="2026-12-01T08:00:00+00:00",
                last_seen_at="2026-12-01T08:15:00+00:00",
                reasons=["Benign scanner"],
                related_anomaly_ids=["anom-fp-1"],
                dedup_key="fp-mix-key",
            )
            self.assertFalse(created_r)
            self.assertEqual(fp_replay["status"], "false_positive")

            # Mixed [anom-fp-1, anom-brand-new] creates new alert for ONLY anom-brand-new while keeping fp_orig intact
            mixed_new, created_mix = mgr.create_or_update_alert(
                title="User-IP alert",
                alert_type="cross_entity_user_ip_activity",
                entity_type="user",
                entity_key_hash="u1",
                severity="high",
                risk_score=78.0,
                confidence=0.90,
                first_seen_at="2026-12-01T09:00:00+00:00",
                last_seen_at="2026-12-01T09:15:00+00:00",
                reasons=["New attack from same pair"],
                related_anomaly_ids=["anom-fp-1", "anom-brand-new"],
                dedup_key="fp-mix-key",
            )
            self.assertTrue(created_mix)
            self.assertNotEqual(mixed_new["alert_id"], fp_orig["alert_id"])
            self.assertEqual(mixed_new["related_anomaly_ids"], ["anom-brand-new"])
            self.assertEqual(mgr.get_alert(fp_orig["alert_id"])["status"], "false_positive")

    def test_analysis_runner_cross_entity_alerts_no_incidents_and_no_risk_inflation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "runner_2ca.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            rel_eng = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=db_path)

            u_ent = ResolvedEntity(EntityType.HUMAN_USER, "velox\\alice", "user", "actor")
            h_ent = ResolvedEntity(EntityType.WORKSTATION, "ws-corp-01", "host", "host")
            t0 = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
            reg.record_entities([u_ent, h_ent], source_id="authentication", observed_at=t0)
            u_hash = reg.hash_entity("velox\\alice")
            h_hash = reg.hash_entity("ws-corp-01")

            # Seed direct User<->Host relationship and baseline + current-window burst for BOTH entities
            rel_eng.record_relationships([
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u_hash,
                    relation_type="authenticated_on",
                    target_entity_type="workstation",
                    target_entity_hash=h_hash,
                    source_id="authentication",
                    observed_at=(t0 + timedelta(minutes=20)).isoformat(),
                    confidence="direct",
                )
            ])
            # Seed feature windows so user triggers repeated_failed_authentication and host triggers suspicious_process_execution
            base_rows = [
                {
                    "entity_type": "user",
                    "entity_key_hash": u_hash,
                    "window_start": (t0 + timedelta(minutes=15)).isoformat(),
                    "window_end": (t0 + timedelta(minutes=30)).isoformat(),
                    "event_count": 60,
                    "counters": {"authentication_events": 60, "failed_logons": 60, "successful_logons": 0},
                    "distinct_counts": {"unique_hosts": 1, "unique_source_ips": 1},
                }
            ]
            host_rows = [
                {
                    "entity_type": "host",
                    "entity_key_hash": h_hash,
                    "window_start": (t0 + timedelta(minutes=20)).isoformat(),
                    "window_end": (t0 + timedelta(minutes=35)).isoformat(),
                    "event_count": 25,
                    "counters": {"process_creation_events": 25, "suspicious_parent_child_chains": 8},
                    "distinct_counts": {"unique_processes": 10},
                }
            ]
            fs.upsert_aggregation_windows("authentication", 15, base_rows)
            fs.upsert_aggregation_windows("sysmon_windows", 15, host_rows)

            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY)
            job1 = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    checks=("auth_failures", "lateral_and_endpoint"),
                    start_time=t0,
                    end_time=t0 + timedelta(minutes=45),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(job1["status"], "completed")
            self.assertEqual(job1["cross_entity"]["findings_count"], 1)
            self.assertEqual(job1["cross_entity"]["alerts_created"], 1)
            # No automatic cross-entity incident creation!
            self.assertEqual(job1["incidents_created"], 0)

            alert_mgr = AlertManager(db_path)
            cross_alerts = [
                a for a in alert_mgr.list_alerts(limit=50)
                if a["alert_type"] == "cross_entity_user_host_compromise"
            ]
            self.assertEqual(len(cross_alerts), 1)
            expected_sorted_key = "|".join(sorted([f"user:{u_hash}", f"host:{h_hash}"]))
            self.assertEqual(
                cross_alerts[0]["dedup_key"],
                f"cross:cross_entity_user_host_compromise:{expected_sorted_key}",
            )

            # Verify entity_risk_scores reflect ONLY individual entity risk (cross-entity score NOT added)
            with closing(sqlite3.connect(str(db_path))) as conn:
                u_risk_1 = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_type='user' AND entity_key_hash=?",
                    (u_hash,),
                ).fetchone()[0]
                h_risk_1 = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_type='host' AND entity_key_hash=?",
                    (h_hash,),
                ).fetchone()[0]
                inc_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            self.assertEqual(inc_count, 0)

            # Close cross-entity alert, then rerun same window -> must NOT reopen or duplicate alert!
            alert_mgr.update_status(cross_alerts[0]["alert_id"], "closed", actor="analyst_1")
            job2 = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    checks=("auth_failures", "lateral_and_endpoint"),
                    start_time=t0,
                    end_time=t0 + timedelta(minutes=45),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(job2["cross_entity"]["alerts_created"], 0)
            cross_alerts_after = [
                a for a in alert_mgr.list_alerts(limit=50)
                if a["alert_type"] == "cross_entity_user_host_compromise"
            ]
            self.assertEqual(len(cross_alerts_after), 1)
            self.assertEqual(cross_alerts_after[0]["status"], "closed")

            with closing(sqlite3.connect(str(db_path))) as conn:
                u_risk_2 = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_type='user' AND entity_key_hash=?",
                    (u_hash,),
                ).fetchone()[0]
                h_risk_2 = conn.execute(
                    "SELECT risk_score FROM entity_risk_scores WHERE entity_type='host' AND entity_key_hash=?",
                    (h_hash,),
                ).fetchone()[0]
            self.assertEqual(u_risk_2, u_risk_1)
            self.assertEqual(h_risk_2, h_risk_1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
