"""
Integration test for Stage 4 -> Stage 5 pipeline:
AnomalyFindings -> RiskScorer -> CorrelationEngine -> AlertManager & IncidentManager.
Runs strictly offline with temporary SQLite databases.
"""

import tempfile
import unittest
from pathlib import Path

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from risk.correlation_engine import CorrelationEngine
from risk.risk_scorer import RiskScorer


class TestDetectionToAlertsPipeline(unittest.TestCase):

    def test_anomalies_correlate_into_risk_alerts_and_incident(self):
        anomalies = [
            AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="unusual_login_hour",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-target-user",
                window_start="2026-12-01T03:00:00+00:00",
                window_end="2026-12-01T03:15:00+00:00",
                score=0.60,
                confidence=0.85,
                reason="Logon at rare 03:00 UTC hour.",
            ),
            AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="unusual_remote_logon",
                source_id="authentication",
                entity_type="user",
                entity_key_hash="hash-target-user",
                window_start="2026-12-01T03:00:00+00:00",
                window_end="2026-12-01T03:15:00+00:00",
                score=0.70,
                confidence=0.85,
                reason="Unexpected RDP logon.",
            ),
            AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="suspicious_process_execution",
                source_id="sysmon_windows",
                entity_type="user",
                entity_key_hash="hash-target-user",
                window_start="2026-12-01T03:15:00+00:00",
                window_end="2026-12-01T03:30:00+00:00",
                score=0.80,
                confidence=0.85,
                reason="Office spawned PowerShell.",
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ueba.db"
            anom_store = AnomalyStore(db_path)
            anom_store.save_findings(anomalies)

            scorer = RiskScorer(db_path=db_path)
            assessment = scorer.score_entity("user", "hash-target-user", anomalies)
            self.assertGreaterEqual(assessment.risk_score, 50.0)

            corr = CorrelationEngine(risk_scorer=scorer)
            correlated = corr.correlate_entity("user", "hash-target-user", anomalies)
            self.assertTrue(len(correlated) >= 1)

            alert_mgr = AlertManager(db_path)
            inc_mgr = IncidentManager(db_path)

            created_alert_ids = []
            for finding in correlated:
                alert, _ = alert_mgr.create_or_update_alert(
                    title=finding.title,
                    alert_type=finding.scenario,
                    entity_type=finding.entity_type,
                    entity_key_hash=finding.entity_key_hash,
                    severity=finding.severity,
                    risk_score=finding.risk_score,
                    confidence=finding.confidence,
                    first_seen_at=finding.time_range_start,
                    last_seen_at=finding.time_range_end,
                    reasons=list(finding.detection_reasons),
                    related_anomaly_ids=list(finding.related_anomaly_ids),
                    recommended_steps=list(finding.recommended_investigation_steps),
                )
                created_alert_ids.append(alert["alert_id"])
                inc_mgr.create_from_finding(finding, alert_ids=[alert["alert_id"]])

            self.assertGreaterEqual(len(alert_mgr.list_alerts(status="new")), 1)
            self.assertGreaterEqual(len(inc_mgr.list_incidents(status="new")), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
