"""
Unit tests for alerts.alert_manager and alerts.incident_manager.
Runs strictly offline with temporary SQLite databases.
"""

import tempfile
import unittest
from pathlib import Path

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from risk.correlation_engine import CorrelatedFinding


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
