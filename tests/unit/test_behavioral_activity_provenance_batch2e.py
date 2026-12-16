"""
Unit & API regression tests for Sprint 2 Batch 2E.2:
Behavioral Activity Data Quality, Provenance & Aggregation Completeness Evaluator.
"""

import base64
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from fastapi.testclient import TestClient

from api.main import create_app
from api.services.analytics_queries import _evaluate_activity_data_quality
import config.settings as settings_module
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from entities.entity_registry import EntityRegistry
from entities.identity_vault import IdentityVault
from storage.checkpoint_manager import CheckpointManager
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2e-provenance-hmac-key-material-32b!"
TEST_VAULT_KEY_B64 = base64.b64encode(
    hashlib.sha256(b"ueba-batch2e-vault-key-material-v1").digest()
).decode("ascii")
VIEWER_TOK = "viewer-token-batch2e-001122334455"
ANALYST_TOK = "analyst-token-batch2e-001122334455"


def _auth(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


class TestBatch2EProvenanceEvaluator(unittest.TestCase):
    def _create_client(self, db_path: Path, cp_path: Path) -> TestClient:
        orig_vault = settings_module.settings.identity_vault
        new_vault = type(orig_vault)(
            enabled=True,
            encryption_key=TEST_VAULT_KEY_B64,
            active_key_id="ueba-2e-k1",
            previous_keys="",
            allow_legacy_v1=False,
        )
        object.__setattr__(settings_module.settings, "identity_vault", new_vault)
        try:
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=cp_path,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token="admin-token-batch2e-001122334455",
            )
        finally:
            object.__setattr__(settings_module.settings, "identity_vault", orig_vault)
        return TestClient(app)

    def _seed_finding(
        self,
        anom_store: AnomalyStore,
        ehash: str,
        *,
        anomaly_type: str = "repeated_failed_authentication",
        source_id: str = "authentication",
        entity_type: str = "user",
        window_start: str = "2026-12-10T10:00:00+00:00",
        window_end: str = "2026-12-10T10:15:00+00:00",
        baseline_comparison: dict | None = None,
    ) -> str:
        finding = AnomalyFinding.create(
            detector_type="rule",
            anomaly_type=anomaly_type,
            source_id=source_id,
            entity_type=entity_type,
            entity_key_hash=ehash,
            window_start=window_start,
            window_end=window_end,
            score=0.80,
            confidence=0.85,
            reason="Test behavioral anomaly.",
            feature_deviations={"failed_logons": {"observed": 10}},
            baseline_comparison=baseline_comparison or {},
            detected_at="2026-12-10T10:16:00+00:00",
        )
        anom_store.save_findings([finding])
        return finding.anomaly_id

    def test_01_to_12_pure_evaluator_statuses_and_validation(self):
        ws = "2026-12-10T10:00:00+00:00"
        we = "2026-12-10T10:15:00+00:00"
        cov_ok = [{"slice_start": "2026-12-10T09:00:00+00:00", "slice_end": "2026-12-10T11:00:00+00:00", "status": "completed"}]

        # 1. Explicitly verified complete
        q1 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "es_aggregation",
                "agg_distinct_counts_json": json.dumps({"__completeness__": {"overall": "complete", "slice_partial": False}}),
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q1["status"], "verified_complete")
        self.assertTrue(q1["verified"])
        self.assertFalse(q1["legacy_unverified"])
        self.assertEqual(q1["coverage_status"], "available")
        self.assertEqual(q1["issues"], [])

        # 2. Events origin without explicit completeness metadata
        q2 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "events",
                "agg_distinct_counts_json": "{}",
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q2["status"], "complete_by_origin")
        self.assertEqual(q2["origin"], "events")
        self.assertFalse(q2["verified"])

        # 3. Partial aggregation (slice_partial + incomplete dimension)
        q3 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "es_aggregation",
                "agg_distinct_counts_json": json.dumps({
                    "__completeness__": {
                        "overall": "incomplete",
                        "slice_partial": True,
                        "dimensions": {"unique_hosts": {"status": "truncated"}},
                    }
                }),
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q3["status"], "partial")
        self.assertFalse(q3["verified"])
        self.assertIn("slice_partial", q3["issues"])
        self.assertIn("dimension:unique_hosts:truncated", q3["issues"])

        # 4. Truncated aggregation
        q4 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "es_aggregation",
                "agg_distinct_counts_json": json.dumps({"__completeness__": {"overall": "truncated", "slice_partial": False}}),
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q4["status"], "partial")

        # 5. Legacy es_aggregation without __completeness__
        q5 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "es_aggregation",
                "agg_distinct_counts_json": "{}",
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q5["status"], "legacy_unverified")
        self.assertTrue(q5["legacy_unverified"])
        self.assertFalse(q5["verified"])

        # 6. Missing behavioral window
        q6 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row=None,
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q6["status"], "missing_window")
        self.assertIn("missing_window", q6["issues"])

        # 7. Malformed JSON (must NOT fall back to complete)
        q7 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "events",
                "agg_distinct_counts_json": "{not-valid-json",
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q7["status"], "invalid_provenance")
        self.assertFalse(q7["metadata_valid"])
        self.assertIn("malformed_metadata_json", q7["issues"])

        # 8. Non-dictionary completeness metadata
        q8 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "es_aggregation",
                "agg_distinct_counts_json": json.dumps({"__completeness__": "complete"}),
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q8["status"], "invalid_provenance")
        self.assertIn("non_object_completeness_metadata", q8["issues"])

        # 9. Invalid completeness status
        q9 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "es_aggregation",
                "agg_distinct_counts_json": json.dumps({"__completeness__": {"overall": "bogus_status"}}),
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q9["status"], "invalid_provenance")
        self.assertIn("invalid_completeness_status", q9["issues"])

        # 10 & 11. Invalid and reversed window timestamps
        q10 = _evaluate_activity_data_quality(
            anomaly_window_start="not-a-timestamp",
            anomaly_window_end=we,
            window_row=None,
            baseline_comparison={},
            coverage_available=False,
            coverage_rows=[],
        )
        self.assertEqual(q10["status"], "invalid_provenance")
        self.assertFalse(q10["window_valid"])
        self.assertIn("invalid_time_window", q10["issues"])

        q11 = _evaluate_activity_data_quality(
            anomaly_window_start=we,
            anomaly_window_end=ws,
            window_row=None,
            baseline_comparison={},
            coverage_available=False,
            coverage_rows=[],
        )
        self.assertEqual(q11["status"], "invalid_provenance")
        self.assertFalse(q11["window_valid"])

        # 12. Inconsistent interval duration (30m span vs 15m window_minutes)
        q12 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end="2026-12-10T10:30:00+00:00",
            window_row={
                "window_minutes": 15,
                "window_start": ws,
                "window_end": we,
                "aggregation_origin": "events",
                "agg_distinct_counts_json": "{}",
            },
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=cov_ok,
        )
        self.assertEqual(q12["status"], "invalid_provenance")
        self.assertIn("inconsistent_interval", q12["issues"])

    def test_13_to_21_coverage_and_conflicting_provenance(self):
        ws = "2026-12-10T10:00:00+00:00"
        we = "2026-12-10T10:15:00+00:00"
        verified_win = {
            "window_minutes": 15,
            "window_start": ws,
            "window_end": we,
            "aggregation_origin": "es_aggregation",
            "agg_distinct_counts_json": json.dumps({"__completeness__": {"overall": "complete", "slice_partial": False}}),
        }
        events_win = {
            "window_minutes": 15,
            "window_start": ws,
            "window_end": we,
            "aggregation_origin": "events",
            "agg_distinct_counts_json": "{}",
        }

        # 13 & 14. Complete and empty_verified coverage
        for st in ("completed", "empty_verified"):
            q = _evaluate_activity_data_quality(
                anomaly_window_start=ws,
                anomaly_window_end=we,
                window_row=verified_win,
                baseline_comparison={},
                coverage_available=True,
                coverage_rows=[{"slice_start": ws, "slice_end": we, "status": st}],
            )
            self.assertEqual(q["status"], "verified_complete")
            self.assertEqual(q["coverage_status"], "available")

        # 15 & 16. Partial and incomplete coverage on events_win -> partial
        for st in ("partial", "incomplete"):
            q = _evaluate_activity_data_quality(
                anomaly_window_start=ws,
                anomaly_window_end=we,
                window_row=events_win,
                baseline_comparison={},
                coverage_available=True,
                coverage_rows=[{"slice_start": ws, "slice_end": we, "status": st}],
            )
            self.assertEqual(q["status"], "partial")
            self.assertEqual(q["coverage_status"], st)
            self.assertFalse(q["verified"])

        # 17, 18, 19. Unavailable or unobserved coverage does not fail events_win
        q_unavail = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row=events_win,
            baseline_comparison={},
            coverage_available=False,
            coverage_rows=[],
        )
        self.assertEqual(q_unavail["coverage_status"], "coverage_unavailable")
        self.assertEqual(q_unavail["status"], "complete_by_origin")

        q_unobs = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row=events_win,
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=[],
        )
        self.assertEqual(q_unobs["coverage_status"], "unobserved")
        self.assertEqual(q_unobs["status"], "complete_by_origin")

        # 20. Conflicting window vs detector-level completeness
        q_conf1 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row=verified_win,
            baseline_comparison={"aggregation_completeness": {"status": "truncated"}},
            coverage_available=True,
            coverage_rows=[],
        )
        self.assertEqual(q_conf1["status"], "invalid_provenance")
        self.assertIn("conflicting_provenance", q_conf1["issues"])

        # 21. Conflicting coverage (partial) vs window (explicit complete)
        q_conf2 = _evaluate_activity_data_quality(
            anomaly_window_start=ws,
            anomaly_window_end=we,
            window_row=verified_win,
            baseline_comparison={},
            coverage_available=True,
            coverage_rows=[{"slice_start": ws, "slice_end": we, "status": "partial"}],
        )
        self.assertEqual(q_conf2["status"], "invalid_provenance")
        self.assertIn("conflicting_provenance", q_conf2["issues"])

    def test_22_to_26_api_integration_batch_coverage_rbac_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "analytics.db"
            cp_path = Path(tmp) / "checkpoints.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            anom_store = AnomalyStore(db_path)
            IdentityVault(
                hmac_key=TEST_HMAC_KEY,
                db_path=db_path.with_name("analytics_identity_vault.db"),
                enabled=True,
                encryption_key=TEST_VAULT_KEY_B64,
                active_key_id="ueba-2e-k1",
            )
            cm = CheckpointManager(db_path=cp_path)

            alice_h = fs.hash_identifier("alice", "entity")
            bob_h = fs.hash_identifier("bob", "entity")

            # Seed verified window + incomplete window + legacy window
            fs.upsert_aggregation_windows(
                source_id="authentication",
                window_minutes=15,
                rows=[
                    {
                        "entity_type": "user",
                        "entity_key_hash": alice_h,
                        "window_start": "2026-12-10T10:00:00+00:00",
                        "window_end": "2026-12-10T10:15:00+00:00",
                        "event_count": 12,
                        "counters": {"failed_logons": 10},
                        "completeness": {"overall": "complete", "slice_partial": False},
                    },
                    {
                        "entity_type": "user",
                        "entity_key_hash": bob_h,
                        "window_start": "2026-12-10T11:00:00+00:00",
                        "window_end": "2026-12-10T11:15:00+00:00",
                        "event_count": 8,
                        "counters": {"failed_logons": 6},
                    },
                ],
            )

            # Seed coverage in separate checkpoint DB, including sensitive last_error that must NOT leak
            from datetime import datetime, timezone
            cm.record_coverage(
                source_id="authentication",
                feature_version="v1",
                detector_id="auth_failures",
                slice_start=datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc),
                slice_end=datetime(2026, 12, 10, 10, 15, tzinfo=timezone.utc),
                status="completed",
            )
            cm.record_coverage(
                source_id="authentication",
                feature_version="v1",
                detector_id="auth_failures",
                slice_start=datetime(2026, 12, 10, 11, 0, tzinfo=timezone.utc),
                slice_end=datetime(2026, 12, 10, 11, 15, tzinfo=timezone.utc),
                status="incomplete",
                last_error="SECRET_INTERNAL_PATH /etc/shadow cmd=whoami --secret-token=xyz",
            )

            a1 = self._seed_finding(
                anom_store,
                alice_h,
                window_start="2026-12-10T10:00:00+00:00",
                window_end="2026-12-10T10:15:00+00:00",
            )
            a2 = self._seed_finding(
                anom_store,
                bob_h,
                window_start="2026-12-10T11:00:00+00:00",
                window_end="2026-12-10T11:15:00+00:00",
            )
            # Missing window finding
            a3 = self._seed_finding(
                anom_store,
                alice_h,
                anomaly_type="unusual_login_hour",
                window_start="2026-12-10T12:00:00+00:00",
                window_end="2026-12-10T12:15:00+00:00",
            )

            client = self._create_client(db_path, cp_path)

            # 25. Viewer RBAC denied
            self.assertEqual(client.get("/api/v1/behavioral-activity", headers=_auth(VIEWER_TOK)).status_code, 403)
            self.assertEqual(client.get(f"/api/v1/behavioral-activity/{a1}", headers=_auth(VIEWER_TOK)).status_code, 403)

            # 22 & 24. List vs Detail consistency + compatibility
            r_list = client.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_list.status_code, 200)
            body = r_list.json()
            self.assertEqual(body["total"], 3)
            by_id = {it["anomaly_id"]: it for it in body["activities"]}

            self.assertEqual(by_id[a1]["data_quality"]["status"], "verified_complete")
            self.assertEqual(by_id[a2]["data_quality"]["status"], "partial")
            self.assertEqual(by_id[a2]["data_quality"]["coverage_status"], "incomplete")
            self.assertEqual(by_id[a3]["data_quality"]["status"], "missing_window")

            for aid in (a1, a2, a3):
                det = client.get(f"/api/v1/behavioral-activity/{aid}", headers=_auth(ANALYST_TOK)).json()
                self.assertEqual(det["data_quality"], by_id[aid]["data_quality"])

            # 26. No raw sensitive data leakage
            self.assertNotIn("SECRET_INTERNAL_PATH", r_list.text)
            self.assertNotIn("/etc/shadow", r_list.text)
            self.assertNotIn("whoami", r_list.text)

            # 17 & 18. Missing coverage DB / missing coverage table graceful fallback
            cp_missing = Path(tmp) / "nonexistent_checkpoints.db"
            c_no_cp = self._create_client(db_path, cp_missing)
            r_no_cp = c_no_cp.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_no_cp.status_code, 200)
            for it in r_no_cp.json()["activities"]:
                self.assertEqual(it["data_quality"]["coverage_status"], "coverage_unavailable")

            cp_no_tbl = Path(tmp) / "empty_cp.db"
            sqlite3.connect(str(cp_no_tbl)).close()
            c_no_tbl = self._create_client(db_path, cp_no_tbl)
            r_no_tbl = c_no_tbl.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK))
            self.assertEqual(r_no_tbl.status_code, 200)
            for it in r_no_tbl.json()["activities"]:
                self.assertEqual(it["data_quality"]["coverage_status"], "coverage_unavailable")

            # 23. Verify single-query batch coverage lookup (not N+1)
            from api.services.analytics_queries import AnalyticsQueryService
            svc = AnalyticsQueryService(db_path=db_path, checkpoint_db_path=cp_path, hmac_key=TEST_HMAC_KEY)
            orig_db_session = svc._db_session
            cp_calls = 0

            def _counting_session(path=None):
                nonlocal cp_calls
                if path == cp_path:
                    cp_calls += 1
                return orig_db_session(path)

            svc._db_session = _counting_session  # type: ignore[method-assign]
            res_svc = svc.list_behavioral_activity(limit=25, offset=0)
            self.assertEqual(len(res_svc["activities"]), 3)
            self.assertEqual(cp_calls, 1)


if __name__ == "__main__":
    unittest.main()
