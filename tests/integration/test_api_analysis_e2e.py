"""
Integration test for FastAPI + AnalysisRunner end-to-end execution with mocked
Elasticsearch PIT extraction and real SQLite analytics persistence.
"""

import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from api.main import create_app
from api.services.analysis_runner import AnalysisAlreadyRunningError, AnalysisScope

TEST_HMAC_KEY = "ueba-velox-api-e2e-test-hmac-key-32bytes!"
ADMIN_TOK = "admin-e2e-token-123456"
ANALYST_TOK = "analyst-e2e-token-123456"


class TestApiAnalysisE2E(unittest.TestCase):

    def test_trigger_analysis_populates_all_api_endpoints_and_guards_concurrency(self):
        # Build 20 historical benign windows + 1 anomalous burst for alice
        base = datetime(2026, 11, 10, 9, 0, tzinfo=timezone.utc)
        hits = []
        for day in range(15):
            ts = (base + timedelta(days=day)).isoformat()
            hits.append({
                "_id": f"ok-{day}",
                "sort": [day, 0],
                "_source": {
                    "@timestamp": ts,
                    "event": {"code": "4624", "outcome": "success", "category": ["authentication"]},
                    "host": {"name": "WS-CORP-01"},
                    "winlog": {
                        "event_data": {
                            "TargetUserName": "alice",
                            "TargetDomainName": "VELOX",
                            "TargetLogonId": f"0x10{day:02x}",
                            "LogonType": "2",
                            "IpAddress": "10.0.0.10",
                        }
                    },
                },
            })

        burst_ts = datetime(2026, 11, 26, 2, 0, tzinfo=timezone.utc)
        for i in range(6):
            hits.append({
                "_id": f"fail-{i}",
                "sort": [100 + i, 0],
                "_source": {
                    "@timestamp": (burst_ts + timedelta(seconds=i * 15)).isoformat(),
                    "event": {"code": "4625", "outcome": "failure", "category": ["authentication"]},
                    "host": {"name": "WS-CORP-01"},
                    "winlog": {
                        "event_data": {
                            "TargetUserName": "alice",
                            "TargetDomainName": "VELOX",
                            "LogonType": "3",
                            "SubStatus": "0xc000006a",
                            "IpAddress": "10.0.0.99",
                        }
                    },
                },
            })

        mock_es = MagicMock()
        mock_es.open_point_in_time.return_value = {"id": "pit-e2e"}
        mock_es.search.side_effect = [
            {"pit_id": "pit-e2e", "hits": {"hits": hits}},
            {"pit_id": "pit-e2e", "hits": {"hits": []}},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "e2e_analytics.db"
            cp_path = Path(tmpdir) / "e2e_checkpoints.db"
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=cp_path,
                hmac_key=TEST_HMAC_KEY,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
                es_client=mock_es,
            )
            client = TestClient(app)
            adm_headers = {"Authorization": f"Bearer {ADMIN_TOK}"}
            ana_headers = {"Authorization": f"Bearer {ANALYST_TOK}"}

            # Concurrency guard check directly on runner
            app.state.analysis_runner._active_sources.add("authentication")
            conflict_resp = client.post(
                "/api/v1/analysis/run",
                json={"source_ids": ["authentication"], "lookback_days": 30},
                headers=adm_headers,
            )
            self.assertEqual(conflict_resp.status_code, 409)
            app.state.analysis_runner._active_sources.remove("authentication")

            # Launch real background analysis run
            run_resp = client.post(
                "/api/v1/analysis/run",
                json={
                    "source_ids": ["authentication"],
                    "start_time": "2026-11-09T00:00:00Z",
                    "end_time": "2026-11-27T00:00:00Z",
                    "incremental": False,
                },
                headers=adm_headers,
            )
            self.assertEqual(run_resp.status_code, 202)
            analysis_id = run_resp.json()["analysis_id"]

            job = None
            for _ in range(40):
                poll = client.get(f"/api/v1/analysis/{analysis_id}", headers=ana_headers)
                self.assertEqual(poll.status_code, 200)
                job = poll.json()
                if job["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)

            self.assertIsNotNone(job)
            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["events_processed"], len(hits))
            self.assertGreaterEqual(job["anomalies_detected"], 1)

            # Verify event.code filtering was sent to ES for authentication
            search_filters = mock_es.search.call_args_list[0].kwargs["query"]["bool"]["filter"]
            self.assertTrue(
                any("terms" in f and "event.code" in f["terms"] for f in search_filters)
            )

            # Cancel endpoint returns 404 for unknown job and handles existing job cleanly
            self.assertEqual(
                client.post("/api/v1/analysis/nonexistent-id/cancel", headers=adm_headers).status_code,
                404,
            )
            cancel_done = client.post(f"/api/v1/analysis/{analysis_id}/cancel", headers=adm_headers)
            self.assertEqual(cancel_done.status_code, 200)

            overview = client.get("/api/v1/overview", headers=ana_headers).json()
            self.assertGreaterEqual(overview["total_entities"], 2)
            self.assertGreaterEqual(overview["anomalies_detected"], 1)

            entities_resp = client.get("/api/v1/entities", headers=ana_headers).json()
            self.assertGreaterEqual(entities_resp["count"], 2)

            user_entities = [e for e in entities_resp["entities"] if e["coarse_type"] == "user"]
            user_hash = user_entities[0]["entity_key_hash"]

            self.assertEqual(client.get(f"/api/v1/entities/{user_hash}", headers=ana_headers).status_code, 200)
            self.assertEqual(client.get(f"/api/v1/entities/{user_hash}/timeline", headers=ana_headers).status_code, 200)
            feat_resp = client.get(f"/api/v1/entities/{user_hash}/features", headers=ana_headers).json()
            self.assertGreaterEqual(len(feat_resp["windows"]), 2)
            base_resp = client.get(f"/api/v1/entities/{user_hash}/baseline", headers=ana_headers).json()
            self.assertEqual(len(base_resp["baselines"]), 1)

            stats = client.get("/api/v1/statistics", headers=ana_headers).json()
            self.assertEqual(stats["authentication"]["successful_logons"], 15)
            self.assertEqual(stats["authentication"]["failed_logons"], 6)
            self.assertEqual(stats["sessions"]["active"], 15)

            # Time-range filtering on features, timeline, statistics, and IP detail
            feat_burst = client.get(
                f"/api/v1/entities/{user_hash}/features",
                params={"start_time": "2026-11-25T00:00:00Z", "end_time": "2026-11-27T00:00:00Z"},
                headers=ana_headers,
            ).json()
            self.assertEqual(len(feat_burst["windows"]), 1)
            self.assertLess(len(feat_burst["windows"]), len(feat_resp["windows"]))

            tl_burst = client.get(
                f"/api/v1/entities/{user_hash}/timeline",
                params={"start_time": "2026-11-25T00:00:00Z", "end_time": "2026-11-27T00:00:00Z"},
                headers=ana_headers,
            ).json()
            self.assertGreaterEqual(len(tl_burst["timeline"]), 1)
            for item in tl_burst["timeline"]:
                self.assertGreaterEqual(item["timestamp"], "2026-11-25T00:00:00")

            stats_burst = client.get(
                "/api/v1/statistics",
                params={"start_time": "2026-11-25T00:00:00Z", "end_time": "2026-11-27T00:00:00Z"},
                headers=ana_headers,
            ).json()
            self.assertEqual(stats_burst["authentication"]["successful_logons"], 0)
            self.assertEqual(stats_burst["authentication"]["failed_logons"], 6)

            ip_entities = [e for e in entities_resp["entities"] if e["coarse_type"] == "network"]
            if ip_entities:
                ip_hash = ip_entities[0]["entity_key_hash"]
                ip_r = client.get(
                    f"/api/v1/ips/{ip_hash}",
                    params={"start_time": "2026-11-25T00:00:00Z", "end_time": "2026-11-27T00:00:00Z"},
                    headers=ana_headers,
                )
                self.assertEqual(ip_r.status_code, 200)

            bad_range = client.get(
                f"/api/v1/entities/{user_hash}/features",
                params={"start_time": "2026-11-27T00:00:00Z", "end_time": "2026-11-25T00:00:00Z"},
                headers=ana_headers,
            )
            self.assertEqual(bad_range.status_code, 400)

            alerts = client.get("/api/v1/alerts", headers=ana_headers).json()["alerts"]
            if alerts:
                aid = alerts[0]["alert_id"]
                rel = client.get(f"/api/v1/alerts/{aid}/related-events", headers=ana_headers)
                self.assertEqual(rel.status_code, 200)
                upd = client.post(
                    f"/api/v1/alerts/{aid}/status",
                    json={"status": "investigating", "comment": "Checking source IP"},
                    headers=ana_headers,
                )
                self.assertEqual(upd.status_code, 200)
                self.assertEqual(upd.json()["status"], "investigating")


if __name__ == "__main__":
    unittest.main(verbosity=2)
