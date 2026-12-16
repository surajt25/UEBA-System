"""
API, RBAC, input validation, rate limiting, and security tests for FastAPI backend.
Runs strictly offline with FastAPI TestClient and temporary SQLite databases.
"""

from contextlib import closing
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from api.main import create_app
from config import settings as settings_module
from config.settings import AppConfig, FeatureStoreConfig, IdentityVaultConfig
from entities.identity_vault import IdentityVault
from risk.correlation_engine import CorrelatedFinding

TEST_HMAC_KEY = "ueba-velox-api-security-test-hmac-key-32b!"
VIEWER_TOK = "viewer-test-token-value-123456"
ANALYST_TOK = "analyst-test-token-value-123456"
ADMIN_TOK = "admin-test-token-value-123456"


class TestApiSecurityAndRBAC(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "api_test.db"
        self.app = create_app(
            analytics_db_path=self.db_path,
            checkpoint_db_path=self.db_path,
            hmac_key=TEST_HMAC_KEY,
            viewer_token=VIEWER_TOK,
            analyst_token=ANALYST_TOK,
            admin_token=ADMIN_TOK,
            rate_limit_per_minute=100,
        )
        self.client = TestClient(self.app)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_health_public_and_fail_closed_when_unconfigured(self):
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "ok")

        with tempfile.TemporaryDirectory() as tmp2:
            unconfigured = create_app(
                analytics_db_path=Path(tmp2) / "u.db",
                checkpoint_db_path=Path(tmp2) / "u.db",
                hmac_key=TEST_HMAC_KEY,
                viewer_token="",
                analyst_token="",
                admin_token="",
            )
            c2 = TestClient(unconfigured)
            r2 = c2.get("/api/v1/overview")
            self.assertEqual(r2.status_code, 503)

    def test_rbac_enforcement_across_roles(self):
        # Unauthenticated rejected
        self.assertEqual(self.client.get("/api/v1/overview").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/entities").status_code, 401)

        # Viewer allowed overview/stats/sources, denied entities/alerts/analysis
        v_headers = {"Authorization": f"Bearer {VIEWER_TOK}"}
        self.assertEqual(self.client.get("/api/v1/overview", headers=v_headers).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/statistics", headers=v_headers).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/entities", headers=v_headers).status_code, 403)
        self.assertEqual(self.client.get("/api/v1/alerts", headers=v_headers).status_code, 403)
        self.assertEqual(
            self.client.post("/api/v1/analysis/run", json={}, headers=v_headers).status_code,
            403,
        )

        # Analyst allowed entities/alerts, denied analysis/run
        a_headers = {"Authorization": f"Bearer {ANALYST_TOK}"}
        self.assertEqual(self.client.get("/api/v1/entities", headers=a_headers).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/alerts", headers=a_headers).status_code, 200)
        self.assertEqual(
            self.client.post("/api/v1/analysis/run", json={}, headers=a_headers).status_code,
            403,
        )

    def test_input_validation_and_sql_injection_resistance(self):
        headers = {"Authorization": f"Bearer {ANALYST_TOK}"}
        # Invalid entity hash (SQL injection attempt) blocked by regex validation
        r1 = self.client.get("/api/v1/entities/' OR 1=1;--", headers=headers)
        self.assertEqual(r1.status_code, 422)

        # Oversized limit blocked
        r2 = self.client.get("/api/v1/entities?limit=5000", headers=headers)
        self.assertEqual(r2.status_code, 422)

        # Unknown source_id in analysis request rejected by admin
        adm_headers = {"Authorization": f"Bearer {ADMIN_TOK}"}
        r3 = self.client.post(
            "/api/v1/analysis/run",
            json={"source_ids": ["nonexistent_source"]},
            headers=adm_headers,
        )
        self.assertEqual(r3.status_code, 400)

    def test_rate_limiting_and_audit_log_without_token_leakage(self):
        with tempfile.TemporaryDirectory() as tmp3:
            db3 = Path(tmp3) / "rl.db"
            limited_app = create_app(
                analytics_db_path=db3,
                checkpoint_db_path=db3,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
                rate_limit_per_minute=3,
            )
            c3 = TestClient(limited_app)
            headers = {"Authorization": f"Bearer {VIEWER_TOK}"}
            self.assertEqual(c3.get("/api/v1/overview", headers=headers).status_code, 200)
            self.assertEqual(c3.get("/api/v1/overview", headers=headers).status_code, 200)
            self.assertEqual(c3.get("/api/v1/overview", headers=headers).status_code, 200)
            self.assertEqual(c3.get("/api/v1/overview", headers=headers).status_code, 429)

            with closing(sqlite3.connect(db3)) as conn:
                rows = conn.execute("SELECT * FROM api_audit_log").fetchall()
            self.assertGreaterEqual(len(rows), 3)
            self.assertNotIn(VIEWER_TOK, str(rows))

    def test_security_headers_and_api_cache_control(self):
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
        self.assertEqual(resp.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(
            resp.headers.get("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        )
        self.assertEqual(resp.headers.get("cache-control"), "no-store")

    def test_alerts_and_incidents_preserve_display_label_and_enforce_rbac(self):
        enc_key = hashlib.sha256(b"ueba-api-security-vault-enc-key").digest().hex()
        cfg = AppConfig(
            environment="development",
            feature_store=FeatureStoreConfig(hmac_key=TEST_HMAC_KEY),
            identity_vault=IdentityVaultConfig(
                enabled=True,
                encryption_key=enc_key,
                active_key_id="api-sec-k1",
            ),
        )
        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "alerts_labels.db"
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
            )
            vault: IdentityVault = app.state.analysis_runner.identity_vault
            self.assertIsNotNone(vault)
            vault.record_labels_batch([("alice.triage", "human_user", "user", {})])
            entity_hash = vault.hash_entity("alice.triage")

            alert_mgr = AlertManager(db_path)
            alert, _ = alert_mgr.create_or_update_alert(
                title="Repeated failed auth",
                alert_type="repeated_failed_authentication",
                entity_type="human_user",
                entity_key_hash=entity_hash,
                severity="high",
                risk_score=72.0,
                confidence=0.85,
                first_seen_at="2026-12-01T10:00:00+00:00",
                last_seen_at="2026-12-01T10:15:00+00:00",
                reasons=["Failed logon spike"],
                related_anomaly_ids=[],
            )
            inc_mgr = IncidentManager(db_path)
            finding = CorrelatedFinding(
                finding_id="f-api-label-1",
                scenario="credential_abuse",
                title="Coordinated auth incident",
                entity_type="human_user",
                entity_key_hash=entity_hash,
                time_range_start="2026-12-01T10:00:00+00:00",
                time_range_end="2026-12-01T10:15:00+00:00",
                related_anomaly_ids=(),
                related_sources=("authentication",),
                detection_reasons=("Correlated failures",),
                feature_deviations={},
                baseline_comparison={},
                risk_score=78.0,
                severity="high",
                confidence=0.9,
                recommended_investigation_steps=("Inspect user logins",),
            )
            inc = inc_mgr.create_from_finding(finding, alert_ids=[alert["alert_id"]])

            c = TestClient(app)
            ana_h = {"Authorization": f"Bearer {ANALYST_TOK}"}
            view_h = {"Authorization": f"Bearer {VIEWER_TOK}"}

            # Unauth & Viewer blocked
            self.assertEqual(c.get(f"/api/v1/alerts/{alert['alert_id']}").status_code, 401)
            self.assertEqual(c.get(f"/api/v1/alerts/{alert['alert_id']}", headers=view_h).status_code, 403)
            self.assertEqual(c.get(f"/api/v1/alerts/{alert['alert_id']}/related-events", headers=view_h).status_code, 403)
            self.assertEqual(c.get(f"/api/v1/incidents/{inc['incident_id']}", headers=view_h).status_code, 403)
            self.assertEqual(
                c.post(
                    f"/api/v1/incidents/{inc['incident_id']}/status",
                    json={"status": "investigating"},
                    headers=view_h,
                ).status_code,
                403,
            )

            # Analyst sees display_label preserved across alert detail, status update, related events, and incident routes
            a_get = c.get(f"/api/v1/alerts/{alert['alert_id']}", headers=ana_h)
            self.assertEqual(a_get.status_code, 200)
            self.assertEqual(a_get.json().get("display_label"), "alice.triage")

            a_upd = c.post(
                f"/api/v1/alerts/{alert['alert_id']}/status",
                json={"status": "investigating", "comment": "Checking logon origin"},
                headers=ana_h,
            )
            self.assertEqual(a_upd.status_code, 200)
            self.assertEqual(a_upd.json().get("display_label"), "alice.triage")

            a_rel = c.get(f"/api/v1/alerts/{alert['alert_id']}/related-events", headers=ana_h)
            self.assertEqual(a_rel.status_code, 200)
            self.assertEqual(a_rel.json().get("display_label"), "alice.triage")

            i_get = c.get(f"/api/v1/incidents/{inc['incident_id']}", headers=ana_h)
            self.assertEqual(i_get.status_code, 200)
            self.assertEqual(i_get.json().get("display_label"), "alice.triage")

            i_upd = c.post(
                f"/api/v1/incidents/{inc['incident_id']}/status",
                json={"status": "resolved", "note": "Verified password reset"},
                headers=ana_h,
            )
            self.assertEqual(i_upd.status_code, 200)
            self.assertEqual(i_upd.json()["status"], "resolved")
            self.assertEqual(i_upd.json().get("display_label"), "alice.triage")


if __name__ == "__main__":
    unittest.main(verbosity=2)
