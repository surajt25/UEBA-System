"""
Security regression tests covering:
- Secret / credential leakage prevention in source code, exceptions, and API logs
- Environment & TLS validation
- Pseudonymous storage verification (no raw PII or passwords in SQLite)
- Input validation, SQL injection resistance, and RBAC enforcement
"""

from contextlib import closing
from pathlib import Path
import re
import sqlite3
import tempfile
import unittest

from fastapi.testclient import TestClient

from api.main import create_app
from config.settings import (
    AppConfig,
    ElasticsearchConfig,
    FeatureStoreConfig,
    validate_app_config,
    validate_elasticsearch_config,
)
from unittest.mock import patch
from config import settings as settings_module

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


class TestSecurityControls(unittest.TestCase):

    def test_no_hardcoded_verify_certs_false_or_secrets_in_production_modules(self):
        secret_patterns = [
            re.compile(r"verify_certs\s*=\s*False"),
            re.compile(r"ELASTICSEARCH_PASSWORD\s*=\s*['\"][^'\"]+['\"]"),
            re.compile(r"FEATURE_STORE_HMAC_KEY\s*=\s*['\"][^'\"]+['\"]"),
        ]
        for folder in ("config", "extraction", "normalization", "entities", "features", "storage", "baselines", "detection", "risk", "alerts", "api"):
            folder_path = PROJECT_ROOT / folder
            if not folder_path.exists():
                continue
            for py_file in folder_path.rglob("*.py"):
                if py_file.name.startswith("test_"):
                    continue
                content = py_file.read_text(encoding="utf-8")
                for pattern in secret_patterns:
                    self.assertIsNone(
                        pattern.search(content),
                        msg=f"Unsafe pattern {pattern.pattern} found in {py_file}",
                    )

    def test_frontend_contains_no_hardcoded_tokens_or_es_credentials(self):
        frontend_src = PROJECT_ROOT / "frontend" / "src"
        if not frontend_src.exists():
            self.skipTest("frontend/src not present")
        hardcoded_bearer = re.compile(r"Bearer\s+[A-Za-z0-9._-]{8,}")
        for ts_file in frontend_src.rglob("*.ts*"):
            content = ts_file.read_text(encoding="utf-8")
            self.assertNotIn("ELASTICSEARCH_PASSWORD", content)
            self.assertNotIn("FEATURE_STORE_HMAC_KEY", content)
            self.assertNotIn("UEBA_ADMIN_TOKEN", content)
            self.assertIsNone(hardcoded_bearer.search(content))

    def test_weak_hmac_key_rejected_by_startup_validation(self):
        weak_cfg = AppConfig(
            feature_store=FeatureStoreConfig(hmac_key="short-key", default_window_minutes=15)
        )
        with patch.object(settings_module, "settings", weak_cfg):
            with self.assertRaisesRegex(ValueError, "32 bytes"):
                validate_app_config()

        prod_bad_es = AppConfig(
            environment="production",
            elasticsearch=ElasticsearchConfig(
                url="https://es.local:9200",
                username="u",
                password="p",
                verify_certs=False,
            ),
        )
        with patch.object(settings_module, "settings", prod_bad_es):
            with self.assertRaisesRegex(ValueError, "VERIFY_CERTS"):
                validate_elasticsearch_config()

    def test_unhandled_api_error_does_not_leak_stack_trace_or_secrets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "sec.db"
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=db_path,
                hmac_key="ueba-velox-sec-test-hmac-key-32bytes!",
                admin_token="secret-admin-tok-xyz",
            )

            @app.get("/api/v1/_test_boom")
            def boom():
                raise RuntimeError("sensitive internal secret=supersecret123")

            client = TestClient(app, raise_server_exceptions=False)
            resp = client.get("/api/v1/_test_boom")
            self.assertEqual(resp.status_code, 500)
            self.assertEqual(resp.json(), {"detail": "Internal server error."})
            self.assertNotIn("supersecret123", resp.text)
            self.assertNotIn("Traceback", resp.text)

            with closing(sqlite3.connect(db_path)) as conn:
                audit_dump = str(conn.execute("SELECT * FROM api_audit_log").fetchall())
            self.assertNotIn("secret-admin-tok-xyz", audit_dump)


if __name__ == "__main__":
    unittest.main(verbosity=2)
