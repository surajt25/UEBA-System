"""
Integration test for multi-source normalization -> FeatureAggregator ->
FeatureStore + EntityRegistry + EntityRelationshipEngine.
Runs strictly offline with temporary SQLite databases.
"""

import tempfile
import unittest
from pathlib import Path

from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from features.feature_aggregator import FeatureAggregator
from normalization.event_normalizer import EventNormalizer
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-velox-stage3-integ-hmac-key-32b!"


class TestMultiSourceBehavioralPipeline(unittest.TestCase):

    def test_multi_source_normalization_to_feature_vectors(self):
        normalizer = EventNormalizer()
        auth_hits = [
            {
                "_id": "a1",
                "_source": {
                    "@timestamp": "2026-12-01T11:00:00Z",
                    "event": {"code": "4624", "outcome": "success"},
                    "host": {"name": "WS-01"},
                    "winlog": {
                        "event_data": {
                            "TargetUserName": "alice",
                            "TargetDomainName": "VELOX",
                            "LogonType": "10",
                            "IpAddress": "10.1.1.50",
                        }
                    },
                },
            },
            {
                "_id": "wfp1",
                "_source": {
                    "@timestamp": "2026-12-01T11:02:00Z",
                    "event": {"code": "5152"},
                    "host": {"name": "WS-01"},
                    "destination": {"ip": "203.0.113.9", "port": 4444},
                    "winlog": {"event_data": {"Direction": "%%14593", "Protocol": "6"}},
                },
            },
        ]
        sysmon_hits = [
            {
                "_id": "s22",
                "_source": {
                    "@timestamp": "2026-12-01T11:03:00Z",
                    "event": {"code": "22"},
                    "host": {"name": "WS-01"},
                    "winlog": {
                        "event_data": {
                            "User": "VELOX\\alice",
                            "Image": r"C:\Windows\System32\cmd.exe",
                            "QueryName": "c2.example.invalid",
                            "QueryStatus": "9003",
                        }
                    },
                },
            }
        ]

        norm_auth = normalizer.normalize_batch("authentication", auth_hits)
        norm_sys = normalizer.normalize_batch("sysmon_windows", sysmon_hits)
        self.assertEqual(len(norm_auth.failures), 0)
        self.assertEqual(len(norm_sys.failures), 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fs = FeatureStore(
                db_path=tmp / "features.db",
                hmac_key=TEST_HMAC_KEY,
                window_configs_minutes=(15, 60),
            )
            resolver = EntityResolver()
            registry = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=tmp / "features.db")
            rel_engine = EntityRelationshipEngine(
                hmac_key=TEST_HMAC_KEY,
                resolver=resolver,
                db_path=tmp / "features.db",
            )
            agg = FeatureAggregator(
                feature_store=fs,
                window_configs_minutes=(15, 60),
                entity_resolver=resolver,
                entity_registry=registry,
                relationship_engine=rel_engine,
            )

            res1 = agg.process_normalized_events(norm_auth.normalized_events)
            res2 = agg.process_normalized_events(norm_sys.normalized_events)
            self.assertEqual(res1.new_events, 2)
            self.assertEqual(res2.new_events, 1)

            host_fw = agg.get_entity_feature_vectors(
                "authentication", "host", entity_id="ws-01", window_minutes=60
            )
            self.assertEqual(host_fw[0]["counters"]["remote_interactive_logons"], 1)
            self.assertEqual(host_fw[0]["counters"]["firewall_blocked"], 1)
            self.assertEqual(host_fw[0]["derived_metrics"]["firewall_deny_ratio"], 1.0)

            user_dns = agg.get_entity_feature_vectors(
                "sysmon_windows", "user", entity_id="velox\\alice", window_minutes=15
            )
            self.assertEqual(user_dns[0]["counters"]["dns_nxdomain_responses"], 1)
            self.assertEqual(user_dns[0]["derived_metrics"]["nxdomain_ratio"], 1.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
