"""
API, RBAC, input validation, rate limiting, and security tests for FastAPI backend.
Runs strictly offline with FastAPI TestClient and temporary SQLite databases.
"""

from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from api.main import create_app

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
