"""
Unit & API tests for encrypted IdentityVault, per-IP behavioral extraction,
IP anomaly detection + MITRE ATT&CK tags, peer/org baselines, rescore_only,
and RBAC label masking on /api/v1/ips & /api/v1/overview.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from api.main import create_app
from api.services.analytics_queries import AnalyticsQueryService
from config import settings as settings_module
from config.settings import AppConfig, FeatureStoreConfig, IdentityVaultConfig
from detection.rule_engine import RuleConfig, RuleEngine
from entities.identity_vault import IdentityVault
from features.network_endpoint import NetworkEndpointFeatureExtractor
from normalization.ecs_mapper import NormalizedEvent

TEST_HMAC_KEY = "ueba-velox-ip-vault-test-hmac-key-32bytes!"
TEST_VAULT_ENC_KEY = hashlib.sha256(b"ueba-ip-analytics-test-vault-enc-key").digest().hex()
ADMIN_TOK = "admin-ip-test-tok-123456"
ANALYST_TOK = "analyst-ip-test-tok-123456"
VIEWER_TOK = "viewer-ip-test-tok-123456"


class TestIPAnalyticsAndVault(unittest.TestCase):

    def test_identity_vault_encrypts_labels_and_supports_search(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            vault_db = Path(tmpdir) / "vault.db"
            cfg = AppConfig(
                environment="development",
                feature_store=FeatureStoreConfig(hmac_key=TEST_HMAC_KEY),
                identity_vault=IdentityVaultConfig(
                    enabled=True,
                    encryption_key=TEST_VAULT_ENC_KEY,
                    active_key_id="ip-test-key-01",
                ),
            )
            with patch.object(settings_module, "settings", cfg):
                vault = IdentityVault(hmac_key=TEST_HMAC_KEY, db_path=vault_db)
                vault.record_labels_batch([
                    ("93.184.216.42", "network_endpoint", "network", {"is_internal": False}),
                    ("velox\\svc_backup", "service_account", "user", {"has_domain": True}),
                ])

                ip_hash = vault.hash_entity("93.184.216.42")
                user_hash = vault.hash_entity("velox\\svc_backup")

                # Raw labels must never appear plaintext in SQLite, and new tokens must use v3:
                with closing(sqlite3.connect(vault_db)) as conn:
                    rows = conn.execute("SELECT encrypted_label FROM entity_identity_vault").fetchall()
                    dump = str(rows)
                self.assertNotIn("93.184.216.42", dump)
                self.assertNotIn("svc_backup", dump)
                for (tok,) in rows:
                    self.assertTrue(tok.startswith("v3:ip-test-key-01:"))

                resolved = vault.resolve_labels([ip_hash, user_hash])
                self.assertEqual(resolved[ip_hash]["label"], "93.184.216.42")
                self.assertFalse(resolved[ip_hash]["metadata"]["is_internal"])
                self.assertEqual(resolved[user_hash]["label"], "velox\\svc_backup")

                matches = vault.search_hashes("184.216.42", coarse_type="network")
                self.assertIn(ip_hash, matches)
                self.assertNotIn(user_hash, matches)

    def test_network_endpoint_extractor_and_ip_rules_with_mitre(self):
        ext = NetworkEndpointFeatureExtractor()
        ev = NormalizedEvent(
            source_id="authentication",
            data_stream="logs-system.security-default",
            document_id="ip-ev-1",
            timestamp=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
            event_code="4625",
            event_category=("authentication",),
            event_outcome="failure",
            user_name="bob",
            user_domain="velox",
            host_name="DC-01",
            source_ip="93.184.216.88",
            logon_type=10,
        )
        self.assertTrue(ext.supports(ev))
        obs = ext.extract_event(ev)
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].entity_type, "network")
        self.assertEqual(obs[0].counters["ip_auth_failures"], 1)
        self.assertEqual(obs[0].counters["ip_rdp_logons"], 1)
        self.assertEqual(obs[0].counters["ip_external_peer"], 1)

        engine = RuleEngine(RuleConfig())
        findings = engine.evaluate_window({
            "source_id": "authentication",
            "entity_type": "network",
            "entity_key_hash": "a" * 64,
            "window_start": "2026-12-01T10:00:00+00:00",
            "window_end": "2026-12-01T10:15:00+00:00",
            "counters": {
                "ip_auth_failures": 8,
                "ip_auth_success": 1,
                "ip_firewall_blocked": 18,
                "ip_firewall_allowed": 2,
                "ip_external_peer": 1,
                "ip_unusual_port_connections": 4,
            },
            "distinct_counts": {
                "unique_failed_users": 4,
                "unique_destination_ports": 12,
                "unique_hosts": 6,
            },
            "derived_metrics": {
                "ip_failed_auth_ratio": 0.89,
                "ip_firewall_deny_ratio": 0.90,
            },
        })
        types = {f.anomaly_type: f for f in findings}
        self.assertIn("ip_brute_force_source", types)
        self.assertIn("ip_password_spraying", types)
        self.assertIn("ip_network_scanning", types)
        self.assertIn("ip_unusual_external_c2", types)
        self.assertEqual(
            types["ip_password_spraying"].baseline_comparison["mitre_attack"]["technique_id"],
            "T1110.003",
        )

    def test_ip_endpoints_rbac_and_rescore_only_pipeline(self):
        base = datetime(2026, 11, 20, 8, 0, tzinfo=timezone.utc)
        hits = []
        # 6 brute-force failures from an external IP across multiple users -> risky IP + user
        for i in range(6):
            hits.append({
                "_id": f"spray-{i}",
                "sort": [i, 0],
                "_source": {
                    "@timestamp": (base + timedelta(seconds=i * 20)).isoformat(),
                    "event": {"code": "4625", "outcome": "failure", "category": ["authentication"]},
                    "host": {"name": "DC-01"},
                    "winlog": {
                        "event_data": {
                            "TargetUserName": f"user{i % 4}",
                            "TargetDomainName": "VELOX",
                            "LogonType": "10",
                            "SubStatus": "0xc000006a",
                            "IpAddress": "93.184.216.77",
                        }
                    },
                },
            })

        mock_es = MagicMock()
        mock_es.open_point_in_time.return_value = {"id": "pit-ip"}
        mock_es.search.side_effect = [
            {"pit_id": "pit-ip", "hits": {"hits": hits}},
            {"pit_id": "pit-ip", "hits": {"hits": []}},
        ]

        cfg = AppConfig(
            environment="development",
            feature_store=FeatureStoreConfig(hmac_key=TEST_HMAC_KEY),
            identity_vault=IdentityVaultConfig(
                enabled=True,
                encryption_key=TEST_VAULT_ENC_KEY,
                active_key_id="ip-test-key-01",
            ),
        )
        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "analytics.db"
            cp_path = Path(tmpdir) / "cp.db"
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=cp_path,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
                es_client=mock_es,
            )
            client = TestClient(app)
            adm_h = {"Authorization": f"Bearer {ADMIN_TOK}"}
            ana_h = {"Authorization": f"Bearer {ANALYST_TOK}"}
            view_h = {"Authorization": f"Bearer {VIEWER_TOK}"}

            run_resp = client.post(
                "/api/v1/analysis/run",
                json={
                    "source_ids": ["authentication"],
                    "start_time": "2026-11-19T00:00:00Z",
                    "end_time": "2026-11-22T00:00:00Z",
                    "incremental": False,
                },
                headers=adm_h,
            )
            self.assertEqual(run_resp.status_code, 202)
            job_id = run_resp.json()["analysis_id"]
            for _ in range(40):
                job = client.get(f"/api/v1/analysis/{job_id}", headers=ana_h).json()
                if job["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)
            self.assertEqual(job["status"], "completed")

            # Analyst sees readable IP labels and high_risk_ips + MITRE tactics
            ips_resp = client.get("/api/v1/ips?search=184.216.77", headers=ana_h)
            self.assertEqual(ips_resp.status_code, 200)
            ips = ips_resp.json()["ips"]
            self.assertEqual(len(ips), 1)
            self.assertEqual(ips[0]["display_label"], "93.184.216.77")
            self.assertEqual(ips[0]["ip_scope"], "external")
            self.assertGreater(ips[0]["risk_score"], 0.0)
            self.assertEqual(ips[0]["behavior"]["ip_auth_failures"], 6)

            ip_hash = ips[0]["entity_key_hash"]
            ip_detail = client.get(f"/api/v1/ips/{ip_hash}", headers=ana_h).json()
            self.assertEqual(ip_detail["display_label"], "93.184.216.77")
            self.assertIn("peer_baselines", ip_detail)
            self.assertIsInstance(ip_detail["peer_baselines"], list)
            self.assertGreaterEqual(len(ip_detail["anomalies"]), 1)
            self.assertIsInstance(ip_detail["anomalies"][0]["feature_deviations"], dict)
            self.assertIsInstance(ip_detail["anomalies"][0]["baseline_comparison"], dict)
            self.assertIsInstance(ip_detail["anomalies"][0]["mitre_attack"], dict)

            # Direct query_service.get_ip_detail() defaults to include_labels=False (defense-in-depth)
            direct_qs = AnalyticsQueryService(
                db_path=db_path,
                checkpoint_db_path=cp_path,
                identity_vault=app.state.analysis_runner.identity_vault,
            )
            unlabeled_ip_detail = direct_qs.get_ip_detail(ip_hash)
            self.assertIsNotNone(unlabeled_ip_detail)
            self.assertNotIn("display_label", unlabeled_ip_detail)

            # Viewer never receives display_label on /overview, while analyst does
            ov_viewer = client.get("/api/v1/overview", headers=view_h).json()
            ov_analyst = client.get("/api/v1/overview", headers=ana_h).json()
            self.assertGreaterEqual(len(ov_analyst["high_risk_ips"]), 1)
            self.assertEqual(ov_analyst["high_risk_ips"][0]["display_label"], "93.184.216.77")
            self.assertNotIn("display_label", ov_viewer["high_risk_ips"][0])
            self.assertGreaterEqual(len(ov_analyst["mitre_tactics"]), 1)

            # Rescore stored windows without touching ES
            mock_es.search.reset_mock()
            rescore_resp = client.post(
                "/api/v1/analysis/run",
                json={"source_ids": ["authentication"], "rescore_only": True},
                headers=adm_h,
            )
            self.assertEqual(rescore_resp.status_code, 202)
            r_id = rescore_resp.json()["analysis_id"]
            for _ in range(40):
                rjob = client.get(f"/api/v1/analysis/{r_id}", headers=ana_h).json()
                if rjob["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)
            self.assertEqual(rjob["status"], "completed")
            mock_es.search.assert_not_called()


class TestDisabledIdentityVaultAPI(unittest.TestCase):
    """End-to-end HTTP API, RBAC, analysis, and error-isolation tests with IDENTITY_VAULT_ENABLED=False."""

    def test_disabled_vault_startup_succeeds_without_encryption_key(self):
        for env_name in ("development", "production"):
            cfg = AppConfig(
                environment=env_name,
                feature_store=FeatureStoreConfig(hmac_key=TEST_HMAC_KEY),
                identity_vault=IdentityVaultConfig(
                    enabled=False,
                    encryption_key="",
                    allow_legacy_v1=False,
                ),
            )
            with self.subTest(environment=env_name):
                with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
                    db_path = Path(tmpdir) / "analytics.db"
                    cp_path = Path(tmpdir) / "cp.db"
                    app = create_app(
                        analytics_db_path=db_path,
                        checkpoint_db_path=cp_path,
                        hmac_key=TEST_HMAC_KEY,
                        viewer_token=VIEWER_TOK,
                        analyst_token=ANALYST_TOK,
                        admin_token=ADMIN_TOK,
                    )
                    self.assertIsNone(app.state.analysis_runner.identity_vault)
                    vault_db = db_path.with_name(f"{db_path.stem}_identity_vault.db")
                    self.assertFalse(vault_db.exists())
                    client = TestClient(app)
                    health = client.get("/api/v1/health")
                    self.assertEqual(health.status_code, 200)
                    self.assertEqual(health.json()["status"], "ok")

    def test_disabled_vault_endpoints_rbac_analysis_leakage_and_db_errors(self):
        secret_user = "alice.secret"
        secret_host = "DC-SENSITIVE"
        secret_ip = "93.184.216.99"
        base = datetime(2026, 11, 20, 8, 0, tzinfo=timezone.utc)
        hits = [
            {
                "_id": f"dis-ev-{i}",
                "sort": [i, 0],
                "_source": {
                    "@timestamp": (base + timedelta(seconds=i * 15)).isoformat(),
                    "event": {"code": "4625", "outcome": "failure", "category": ["authentication"]},
                    "host": {"name": secret_host},
                    "winlog": {
                        "event_data": {
                            "TargetUserName": secret_user,
                            "TargetDomainName": "VELOX",
                            "LogonType": "10",
                            "SubStatus": "0xc000006a",
                            "IpAddress": secret_ip,
                        }
                    },
                },
            }
            for i in range(6)
        ]

        mock_es = MagicMock()
        mock_es.open_point_in_time.return_value = {"id": "pit-disabled"}
        mock_es.search.side_effect = [
            {"pit_id": "pit-disabled", "hits": {"hits": hits}},
            {"pit_id": "pit-disabled", "hits": {"hits": []}},
        ]

        cfg = AppConfig(
            environment="production",
            feature_store=FeatureStoreConfig(hmac_key=TEST_HMAC_KEY),
            identity_vault=IdentityVaultConfig(
                enabled=False,
                encryption_key="",
                allow_legacy_v1=False,
            ),
        )
        adm_h = {"Authorization": f"Bearer {ADMIN_TOK}"}
        ana_h = {"Authorization": f"Bearer {ANALYST_TOK}"}
        view_h = {"Authorization": f"Bearer {VIEWER_TOK}"}

        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db_path = Path(tmpdir) / "analytics.db"
            cp_path = Path(tmpdir) / "cp.db"
            app = create_app(
                analytics_db_path=db_path,
                checkpoint_db_path=cp_path,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
                es_client=mock_es,
            )
            self.assertIsNone(app.state.analysis_runner.identity_vault)
            client = TestClient(app)

            # E. POST /api/v1/analysis/run RBAC + execution without vault
            run_payload = {
                "source_ids": ["authentication"],
                "start_time": "2026-11-19T00:00:00Z",
                "end_time": "2026-11-22T00:00:00Z",
                "incremental": False,
            }
            self.assertEqual(client.post("/api/v1/analysis/run", json=run_payload).status_code, 401)
            self.assertEqual(client.post("/api/v1/analysis/run", json=run_payload, headers=view_h).status_code, 403)
            self.assertEqual(client.post("/api/v1/analysis/run", json=run_payload, headers=ana_h).status_code, 403)

            run_resp = client.post("/api/v1/analysis/run", json=run_payload, headers=adm_h)
            self.assertEqual(run_resp.status_code, 202)
            job_id = run_resp.json()["analysis_id"]

            job = None
            for _ in range(40):
                job = client.get(f"/api/v1/analysis/{job_id}", headers=ana_h).json()
                if job["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)
            self.assertIsNotNone(job)
            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["events_processed"], len(hits))
            self.assertGreaterEqual(job["entities_processed"], 1)
            self.assertGreaterEqual(job["anomalies_detected"], 1)

            # Confirm vault DB was never created and no plaintext labels leaked into analytics SQLite
            vault_db = db_path.with_name(f"{db_path.stem}_identity_vault.db")
            self.assertFalse(vault_db.exists())
            with closing(sqlite3.connect(db_path)) as conn:
                tables = [
                    r[0]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                ]
                db_dump = "\n".join(
                    str(conn.execute(f"SELECT * FROM {t}").fetchall())
                    for t in tables
                )
            for sensitive in (secret_user, secret_host, secret_ip, TEST_HMAC_KEY):
                self.assertNotIn(sensitive, db_dump)
                self.assertNotIn(sensitive.lower(), db_dump.lower())

            # B. GET /api/v1/entities RBAC + pseudonymous contract + no label fallback
            self.assertEqual(client.get("/api/v1/entities").status_code, 401)
            self.assertEqual(client.get("/api/v1/entities", headers=view_h).status_code, 403)
            for hdr in (ana_h, adm_h):
                ent_resp = client.get("/api/v1/entities", headers=hdr)
                self.assertEqual(ent_resp.status_code, 200)
                ent_body = ent_resp.json()
                self.assertGreaterEqual(ent_body["count"], 1)
                self.assertEqual(len(ent_body["entities"]), ent_body["count"])
                for item in ent_body["entities"]:
                    self.assertNotIn("display_label", item)
                    self.assertRegex(item["entity_key_hash"], r"^[a-f0-9]{64}$")
                for sensitive in (secret_user, secret_host, secret_ip):
                    self.assertNotIn(sensitive, ent_resp.text)

            self.assertEqual(
                client.get(f"/api/v1/entities?search={secret_user}", headers=ana_h).json()["count"],
                0,
            )
            first_entity_hash = client.get("/api/v1/entities", headers=ana_h).json()["entities"][0]["entity_key_hash"]
            ent_detail = client.get(f"/api/v1/entities/{first_entity_hash}", headers=ana_h)
            self.assertEqual(ent_detail.status_code, 200)
            self.assertNotIn("display_label", ent_detail.json())

            # C. GET /api/v1/ips RBAC + behavioral metrics + no raw IP leakage
            self.assertEqual(client.get("/api/v1/ips").status_code, 401)
            self.assertEqual(client.get("/api/v1/ips", headers=view_h).status_code, 403)
            for hdr in (ana_h, adm_h):
                ip_resp = client.get("/api/v1/ips", headers=hdr)
                self.assertEqual(ip_resp.status_code, 200)
                ip_body = ip_resp.json()
                self.assertEqual(ip_body["count"], 1)
                ip_item = ip_body["ips"][0]
                self.assertNotIn("display_label", ip_item)
                self.assertEqual(ip_item["behavior"]["ip_auth_failures"], 6)
                self.assertGreater(ip_item["risk_score"], 0.0)
                self.assertNotIn(secret_ip, ip_resp.text)
                self.assertNotIn(secret_user, ip_resp.text)

            self.assertEqual(
                client.get(f"/api/v1/ips?search={secret_ip}", headers=ana_h).json()["count"],
                0,
            )
            ip_hash = client.get("/api/v1/ips", headers=ana_h).json()["ips"][0]["entity_key_hash"]
            ip_detail = client.get(f"/api/v1/ips/{ip_hash}", headers=ana_h)
            self.assertEqual(ip_detail.status_code, 200)
            self.assertNotIn("display_label", ip_detail.json())
            self.assertNotIn(secret_ip, ip_detail.text)

            # D. GET /api/v1/overview RBAC + completeness + no plaintext leakage
            self.assertEqual(client.get("/api/v1/overview").status_code, 401)
            for hdr in (view_h, ana_h, adm_h):
                ov_resp = client.get("/api/v1/overview", headers=hdr)
                self.assertEqual(ov_resp.status_code, 200)
                ov = ov_resp.json()
                self.assertGreaterEqual(ov["total_entities"], 1)
                self.assertGreaterEqual(ov["anomalies_detected"], 1)
                self.assertGreaterEqual(len(ov["high_risk_ips"]), 1)
                for bucket in ("high_risk_users", "high_risk_hosts", "high_risk_ips", "recent_anomalies"):
                    for entry in ov[bucket]:
                        self.assertNotIn("display_label", entry)
                for sensitive in (secret_user, secret_host, secret_ip):
                    self.assertNotIn(sensitive, ov_resp.text)

            # F. Database failure remains distinguishable from intentionally disabled vault
            #    and never exposes stack traces, keys, or exception internals.
            corrupt_db = Path(tmpdir) / "corrupt_analytics.db"
            corrupt_app = create_app(
                analytics_db_path=corrupt_db,
                checkpoint_db_path=cp_path,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
            )
            # Remove WAL/SHM sidecars if present and overwrite DB file with invalid bytes
            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{corrupt_db}{suffix}")
                if sidecar.exists():
                    sidecar.unlink()
            corrupt_db.write_bytes(b"corrupted-not-a-sqlite-file")
            corrupt_client = TestClient(corrupt_app, raise_server_exceptions=False)
            for path, hdr in (
                ("/api/v1/entities", ana_h),
                ("/api/v1/ips", ana_h),
                ("/api/v1/overview", view_h),
            ):
                err_resp = corrupt_client.get(path, headers=hdr)
                self.assertEqual(err_resp.status_code, 500)
                self.assertEqual(err_resp.json(), {"detail": "Internal server error."})
                self.assertNotIn("Traceback", err_resp.text)
                self.assertNotIn("sqlite", err_resp.text.lower())
                self.assertNotIn(TEST_HMAC_KEY, err_resp.text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
