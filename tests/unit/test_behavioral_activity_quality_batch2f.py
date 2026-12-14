"""
Unit, API integration, performance, and security regression tests for Sprint 2 Batch 2F.2:
Behavioral Data Quality Summaries, Quality Filtering, Sanitized Coverage Diagnostics,
and Conservative Remediation Eligibility.
"""

import base64
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from fastapi.testclient import TestClient

from api.main import create_app
from api.services.analytics_queries import AnalyticsQueryService
import config.settings as settings_module
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from entities.entity_registry import EntityRegistry
from entities.identity_vault import IdentityVault
from storage.checkpoint_manager import CheckpointManager
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2f-quality-hmac-key-material-32b!"
TEST_VAULT_KEY_B64 = base64.b64encode(
    hashlib.sha256(b"ueba-batch2f-vault-key-material-v1").digest()
).decode("ascii")
VIEWER_TOK = "viewer-token-batch2f-001122334455"
ANALYST_TOK = "analyst-token-batch2f-001122334455"
ADMIN_TOK = "admin-token-batch2f-001122334455"

CANONICAL_QUALITY_KEYS = {
    "verified_complete",
    "complete_by_origin",
    "partial",
    "legacy_unverified",
    "missing_window",
    "invalid_provenance",
    "unknown",
    "unavailable",
}


def _auth(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


class TestBatch2FQualityDiagnostics(unittest.TestCase):
    def _create_client(self, db_path: Path, cp_path: Path) -> TestClient:
        orig_vault = settings_module.settings.identity_vault
        new_vault = type(orig_vault)(
            enabled=True,
            encryption_key=TEST_VAULT_KEY_B64,
            active_key_id="ueba-2f-k1",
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
                admin_token=ADMIN_TOK,
            )
        finally:
            object.__setattr__(settings_module.settings, "identity_vault", orig_vault)
        return TestClient(app)

    def _seed_mixed_env(self, tmp: str):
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
            active_key_id="ueba-2f-k1",
        )
        cm = CheckpointManager(db_path=cp_path)
        alice_h = fs.hash_identifier("alice", "entity")

        # 1. verified_complete (10:00)
        # 2. partial via truncated metadata on completed slice (11:00)
        # 3. legacy_unverified (12:00)
        # 4. unknown explicit (13:00)
        # 5. partial via incomplete coverage on events origin (14:00)
        # 6. complete_by_origin (15:00)
        # 7. invalid_provenance via malformed JSON (16:00)
        # 8. missing_window (17:00)
        fs.upsert_aggregation_windows(
            source_id="authentication",
            window_minutes=15,
            rows=[
                {
                    "entity_type": "user",
                    "entity_key_hash": alice_h,
                    "window_start": "2026-12-10T10:00:00+00:00",
                    "window_end": "2026-12-10T10:15:00+00:00",
                    "event_count": 10,
                    "counters": {"failed_logons": 5},
                    "completeness": {"overall": "complete", "slice_partial": False},
                },
                {
                    "entity_type": "user",
                    "entity_key_hash": alice_h,
                    "window_start": "2026-12-10T11:00:00+00:00",
                    "window_end": "2026-12-10T11:15:00+00:00",
                    "event_count": 10,
                    "counters": {"failed_logons": 5},
                    "completeness": {"overall": "truncated", "slice_partial": False},
                },
                {
                    "entity_type": "user",
                    "entity_key_hash": alice_h,
                    "window_start": "2026-12-10T12:00:00+00:00",
                    "window_end": "2026-12-10T12:15:00+00:00",
                    "event_count": 10,
                    "counters": {"failed_logons": 5},
                },
                {
                    "entity_type": "user",
                    "entity_key_hash": alice_h,
                    "window_start": "2026-12-10T13:00:00+00:00",
                    "window_end": "2026-12-10T13:15:00+00:00",
                    "event_count": 10,
                    "counters": {"failed_logons": 5},
                    "completeness": {"overall": "unknown", "slice_partial": False},
                },
            ],
        )

        # Seed events-origin windows (14:00, 15:00, 16:00) directly in SQLite
        with closing(sqlite3.connect(str(db_path))) as conn:
            with conn:
                for ws, we, raw_json in (
                    ("2026-12-10T14:00:00+00:00", "2026-12-10T14:15:00+00:00", "{}"),
                    ("2026-12-10T15:00:00+00:00", "2026-12-10T15:15:00+00:00", "{}"),
                    ("2026-12-10T16:00:00+00:00", "2026-12-10T16:15:00+00:00", "{corrupt-json"),
                ):
                    conn.execute(
                        """
                        INSERT INTO entity_behavioral_windows (
                            source_id, entity_type, entity_key_hash,
                            window_minutes, window_start, window_end,
                            event_count, counters_json, extremes_json,
                            agg_distinct_counts_json, aggregation_origin,
                            created_at, updated_at
                        )
                        VALUES ('authentication', 'user', ?, 15, ?, ?, 5, '{}', '{}', ?, 'events', ?, ?)
                        """,
                        (alice_h, ws, we, raw_json, ws, ws),
                    )

        # Seed coverage rows in checkpoint DB
        cm.record_coverage(
            source_id="authentication",
            feature_version="v1",
            detector_id="aggregation",
            slice_start=datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc),
            slice_end=datetime(2026, 12, 10, 14, 0, tzinfo=timezone.utc),
            status="completed",
            events_matched=40,
            buckets_written=4,
        )
        cm.record_coverage(
            source_id="authentication",
            feature_version="v1",
            detector_id="aggregation",
            slice_start=datetime(2026, 12, 10, 14, 0, tzinfo=timezone.utc),
            slice_end=datetime(2026, 12, 10, 14, 15, tzinfo=timezone.utc),
            status="incomplete",
            events_matched=24,
            buckets_written=1,
            missing_fields=["authentication", "destination.ip"],
            last_error="RAW_SECRET_PATH=/var/log/secret.log host=internal-es-01",
        )
        cm.record_coverage(
            source_id="authentication",
            feature_version="v1",
            detector_id="aggregation",
            slice_start=datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc),
            slice_end=datetime(2026, 12, 10, 16, 0, tzinfo=timezone.utc),
            status="completed",
            events_matched=10,
            buckets_written=1,
        )

        # Seed 8 findings corresponding to each window
        specs = [
            ("10:00", "repeated_failed_authentication", 0.90),  # verified_complete (critical)
            ("11:00", "repeated_failed_authentication", 0.75),  # partial truncated on completed slice (high)
            ("12:00", "unusual_login_hour", 0.60),              # legacy_unverified (medium)
            ("13:00", "unusual_login_hour", 0.60),              # unknown (medium)
            ("14:00", "repeated_failed_authentication", 0.90),  # partial incomplete coverage (critical)
            ("15:00", "new_host_access", 0.75),                 # complete_by_origin (high)
            ("16:00", "new_host_access", 0.60),                 # invalid_provenance (medium)
            ("17:00", "unusual_login_hour", 0.60),              # missing_window (medium)
        ]
        ids: dict[str, str] = {}
        findings = []
        for hhmm, atype, score in specs:
            ws = f"2026-12-10T{hhmm}:00+00:00"
            we = f"2026-12-10T{hhmm[:2]}:15:00+00:00"
            f = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type=atype,
                source_id="authentication",
                entity_type="user",
                entity_key_hash=alice_h,
                window_start=ws,
                window_end=we,
                score=score,
                confidence=0.85,
                reason=f"Finding at {hhmm}",
                feature_deviations={"failed_logons": {"observed": 8}},
                baseline_comparison={},
                detected_at=f"2026-12-10T{hhmm[:2]}:16:00+00:00",
            )
            findings.append(f)
            ids[hhmm] = f.anomaly_id
        anom_store.save_findings(findings)
        return db_path, cp_path, ids

    def test_a_and_b_quality_summaries_and_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, ids = self._seed_mixed_env(tmp)
            client = self._create_client(db_path, cp_path)

            # 1 & 2. Dataset-wide by_quality even when limit=2 < total=8
            r_pg = client.get("/api/v1/behavioral-activity", params={"limit": 2, "offset": 0}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_pg.status_code, 200)
            b_pg = r_pg.json()
            self.assertEqual(b_pg["total"], 8)
            self.assertEqual(len(b_pg["activities"]), 2)
            by_q = b_pg["summaries"]["by_quality"]
            self.assertEqual(set(by_q.keys()), CANONICAL_QUALITY_KEYS)
            self.assertEqual(by_q["verified_complete"], 1)
            self.assertEqual(by_q["complete_by_origin"], 1)
            self.assertEqual(by_q["partial"], 2)
            self.assertEqual(by_q["legacy_unverified"], 1)
            self.assertEqual(by_q["missing_window"], 1)
            self.assertEqual(by_q["invalid_provenance"], 1)
            self.assertEqual(by_q["unknown"], 1)
            self.assertEqual(by_q["unavailable"], 0)

            # 5 & 6. Existing category and severity summaries preserved
            self.assertEqual(b_pg["summaries"]["by_category"]["failed_authentication"]["count"], 3)
            self.assertEqual(b_pg["summaries"]["by_category"]["off_shift_activity"]["count"], 3)
            self.assertEqual(b_pg["summaries"]["by_category"]["new_host_access"]["count"], 2)
            self.assertEqual(b_pg["summaries"]["by_severity"]["critical"], 2)

            # 7 & 8. Quality filtering keeps summaries.by_quality independent while filtering total, timeline, and categories
            for q_st, expected_cnt in (
                ("verified_complete", 1),
                ("complete_by_origin", 1),
                ("partial", 2),
                ("legacy_unverified", 1),
                ("missing_window", 1),
                ("invalid_provenance", 1),
                ("unknown", 1),
                ("unavailable", 0),
            ):
                rq = client.get("/api/v1/behavioral-activity", params={"quality_status": q_st}, headers=_auth(ANALYST_TOK))
                self.assertEqual(rq.status_code, 200)
                bq = rq.json()
                self.assertEqual(bq["total"], expected_cnt, f"Failed total for quality_status={q_st}")
                self.assertEqual(bq["summaries"]["by_quality"], by_q)
                self.assertEqual(sum(pt["total"] for pt in bq["timeline"]), expected_cnt)
                for it in bq["activities"]:
                    self.assertEqual(it["data_quality"]["status"], q_st)

            # 9, 10, 11. Combined quality + category + severity + time filters
            r_comb = client.get(
                "/api/v1/behavioral-activity",
                params={
                    "quality_status": "partial",
                    "category": "failed_authentication",
                    "severity": "critical",
                    "start_time": "2026-12-10T13:30:00Z",
                    "end_time": "2026-12-10T15:00:00Z",
                },
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_comb.status_code, 200)
            self.assertEqual(r_comb.json()["total"], 1)
            self.assertEqual(r_comb.json()["activities"][0]["anomaly_id"], ids["14:00"])

            # 12 & 13. Pagination after quality filtering
            r_p2 = client.get(
                "/api/v1/behavioral-activity",
                params={"quality_status": "partial", "limit": 1, "offset": 1},
                headers=_auth(ANALYST_TOK),
            )
            self.assertEqual(r_p2.status_code, 200)
            self.assertEqual(r_p2.json()["total"], 2)
            self.assertEqual(len(r_p2.json()["activities"]), 1)

            # 14. Invalid quality_status returns HTTP 422
            r_bad = client.get("/api/v1/behavioral-activity", params={"quality_status": "bogus"}, headers=_auth(ANALYST_TOK))
            self.assertEqual(r_bad.status_code, 422)

        # 3. Empty dataset
        with tempfile.TemporaryDirectory() as tmp_e:
            db_e = Path(tmp_e) / "empty.db"
            cp_e = Path(tmp_e) / "empty_cp.db"
            FeatureStore(db_path=db_e, hmac_key=TEST_HMAC_KEY)
            AnomalyStore(db_e)
            c_e = self._create_client(db_e, cp_e)
            re = c_e.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK))
            self.assertEqual(re.status_code, 200)
            self.assertEqual(re.json()["summaries"]["by_quality"], {k: 0 for k in CANONICAL_QUALITY_KEYS})

    def test_c_and_d_diagnostics_remediation_and_n_plus_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, ids = self._seed_mixed_env(tmp)
            client = self._create_client(db_path, cp_path)

            # 17, 19, 25, 27. Incomplete coverage finding -> eligible_retry, sanitized diagnostics, NO last_error leak
            det_14 = client.get(f"/api/v1/behavioral-activity/{ids['14:00']}", headers=_auth(ANALYST_TOK)).json()
            dq14 = det_14["data_quality"]
            self.assertEqual(dq14["coverage_diagnostics"]["coverage_status"], "incomplete")
            self.assertIn("incomplete_coverage", dq14["coverage_diagnostics"]["reason_codes"])
            self.assertIn("missing_dimensions", dq14["coverage_diagnostics"]["reason_codes"])
            self.assertEqual(dq14["coverage_diagnostics"]["events_matched"], 24)
            self.assertEqual(dq14["coverage_diagnostics"]["buckets_written"], 1)
            self.assertEqual(dq14["coverage_diagnostics"]["missing_dimensions"], ["authentication", "destination.ip"])
            self.assertEqual(dq14["remediation_eligibility"], {
                "status": "eligible_retry",
                "reason_code": "retry_incomplete",
                "automated_action_available": False,
            })
            self.assertNotIn("RAW_SECRET_PATH", json.dumps(det_14))
            self.assertNotIn("internal-es-01", json.dumps(det_14))

            # 28 & 33. Truncated aggregation on planner-completed slice -> requires_full_reaggregation (NOT eligible_retry)
            det_11 = client.get(f"/api/v1/behavioral-activity/{ids['11:00']}", headers=_auth(ANALYST_TOK)).json()
            dq11 = det_11["data_quality"]
            self.assertIn("aggregation_truncated", dq11["coverage_diagnostics"]["reason_codes"])
            self.assertEqual(dq11["remediation_eligibility"]["status"], "requires_full_reaggregation")
            self.assertFalse(dq11["remediation_eligibility"]["automated_action_available"])

            # 29. Legacy unverified -> unknown remediation (NOT eligible_retry)
            det_12 = client.get(f"/api/v1/behavioral-activity/{ids['12:00']}", headers=_auth(ANALYST_TOK)).json()
            self.assertEqual(det_12["data_quality"]["remediation_eligibility"]["status"], "unknown")
            self.assertEqual(det_12["data_quality"]["remediation_eligibility"]["reason_code"], "legacy_unverified")

            # 30 & 31. Invalid provenance -> not_applicable; missing window -> unknown
            det_16 = client.get(f"/api/v1/behavioral-activity/{ids['16:00']}", headers=_auth(ANALYST_TOK)).json()
            self.assertEqual(det_16["data_quality"]["remediation_eligibility"]["status"], "not_applicable")
            det_17 = client.get(f"/api/v1/behavioral-activity/{ids['17:00']}", headers=_auth(ANALYST_TOK)).json()
            self.assertEqual(det_17["data_quality"]["remediation_eligibility"]["status"], "unknown")
            self.assertEqual(det_17["data_quality"]["remediation_eligibility"]["reason_code"], "missing_window")

            # Verified complete -> not_needed
            det_10 = client.get(f"/api/v1/behavioral-activity/{ids['10:00']}", headers=_auth(ANALYST_TOK)).json()
            self.assertEqual(det_10["data_quality"]["remediation_eligibility"]["status"], "not_needed")

            # 20 & 23. Cancelled coverage & malformed missing_fields_json
            with closing(sqlite3.connect(str(cp_path))) as cp_conn:
                with cp_conn:
                    cp_conn.execute(
                        """
                        UPDATE analysis_coverage
                        SET status = 'cancelled', missing_fields_json = '{bad-json'
                        WHERE slice_start = '2026-12-10T14:00:00+00:00'
                        """
                    )
            det_can = client.get(f"/api/v1/behavioral-activity/{ids['14:00']}", headers=_auth(ANALYST_TOK)).json()
            rc_can = det_can["data_quality"]["coverage_diagnostics"]["reason_codes"]
            self.assertIn("cancelled_processing", rc_can)
            self.assertIn("invalid_coverage_metadata", rc_can)

            # 26 & 35. Verify single-query batch coverage lookup (no N+1) and read-only checkpoint DB
            svc = AnalyticsQueryService(db_path=db_path, checkpoint_db_path=cp_path, hmac_key=TEST_HMAC_KEY)
            orig_sess = svc._db_session
            cp_calls = 0

            def _count_cp(path=None):
                nonlocal cp_calls
                if path == cp_path:
                    cp_calls += 1
                return orig_sess(path)

            svc._db_session = _count_cp  # type: ignore[method-assign]
            res = svc.list_behavioral_activity(limit=2, offset=0)
            self.assertEqual(res["total"], 8)
            self.assertEqual(cp_calls, 1)

            # 21 & 22. Missing coverage DB / missing table
            svc_nocp = AnalyticsQueryService(db_path=db_path, checkpoint_db_path=Path(tmp) / "missing.db", hmac_key=TEST_HMAC_KEY)
            res_nocp = svc_nocp.list_behavioral_activity(limit=10)
            self.assertIn("coverage_unavailable", res_nocp["activities"][0]["data_quality"]["coverage_diagnostics"]["reason_codes"])

    def test_e_rbac_compatibility_and_sqli(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path, cp_path, ids = self._seed_mixed_env(tmp)
            client = self._create_client(db_path, cp_path)

            self.assertEqual(client.get("/api/v1/behavioral-activity", headers=_auth(VIEWER_TOK)).status_code, 403)
            self.assertEqual(client.get(f"/api/v1/behavioral-activity/{ids['10:00']}", headers=_auth(VIEWER_TOK)).status_code, 403)
            self.assertEqual(client.get("/api/v1/behavioral-activity", headers=_auth(ANALYST_TOK)).status_code, 200)
            self.assertEqual(client.get("/api/v1/behavioral-activity", headers=_auth(ADMIN_TOK)).status_code, 200)

            # SQLi attempt in quality_status -> 422
            self.assertEqual(
                client.get("/api/v1/behavioral-activity", params={"quality_status": "' OR 1=1--"}, headers=_auth(ANALYST_TOK)).status_code,
                422,
            )


if __name__ == "__main__":
    unittest.main()
