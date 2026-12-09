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

                # Raw labels must never appear plaintext in SQLite, and new tokens must use v2:
                with closing(sqlite3.connect(vault_db)) as conn:
                    rows = conn.execute("SELECT encrypted_label FROM entity_identity_vault").fetchall()
                    dump = str(rows)
                self.assertNotIn("93.184.216.42", dump)
                self.assertNotIn("svc_backup", dump)
                for (tok,) in rows:
                    self.assertTrue(tok.startswith("v2:ip-test-key-01:"))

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

            ip_detail = client.get(f"/api/v1/ips/{ips[0]['entity_key_hash']}", headers=ana_h).json()
            self.assertEqual(ip_detail["display_label"], "93.184.216.77")
            self.assertGreaterEqual(len(ip_detail["anomalies"]), 1)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
