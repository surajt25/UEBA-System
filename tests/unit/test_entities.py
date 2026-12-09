"""
Unit tests for entities.entity_resolver, entities.entity_registry,
and entities.entity_relationships.
Runs strictly offline with temporary SQLite databases.
"""

from contextlib import closing
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver, EntityType
from normalization.ecs_mapper import NormalizedEvent

TEST_HMAC_KEY = "ueba-velox-stage2-test-hmac-key-32bytes!"


class TestEntityResolutionAndCorrelation(unittest.TestCase):

    def setUp(self):
        self.resolver = EntityResolver(
            privileged_accounts=["administrator", "sec_admin"],
            server_hosts=["velox-dc-01"],
        )

    def test_account_and_host_classification(self):
        self.assertEqual(self.resolver.classify_user("alice", "velox"), EntityType.HUMAN_USER)
        self.assertEqual(self.resolver.classify_user("ws-01$", "velox"), EntityType.SERVICE_ACCOUNT)
        self.assertEqual(self.resolver.classify_user("svc_backup", "velox"), EntityType.SERVICE_ACCOUNT)
        self.assertEqual(self.resolver.classify_user("sec_admin", "velox"), EntityType.PRIVILEGED_ACCOUNT)

        self.assertEqual(self.resolver.classify_host("velox-dc-01"), EntityType.SERVER)
        self.assertEqual(self.resolver.classify_host("ws-finance-04"), EntityType.WORKSTATION)

    def test_ip_alone_never_creates_user_entity(self):
        net_only = NormalizedEvent(
            source_id="sysmon_windows",
            data_stream="logs-windows.sysmon_operational-default",
            document_id="evt-ip-only",
            timestamp=datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc),
            event_code="3",
            event_category=("network",),
            host_name="ws-01",
            source_ip="10.0.0.15",
            destination_ip="198.51.100.42",
            destination_port=443,
        )
        resolved = self.resolver.resolve(net_only)
        coarse_types = {entity.coarse_type for entity in resolved}
        self.assertNotIn("user", coarse_types)
        self.assertIn("host", coarse_types)
        self.assertIn("network", coarse_types)

    def test_registry_and_relationships_hide_raw_identifiers(self):
        event = NormalizedEvent(
            source_id="sysmon_windows",
            data_stream="logs-windows.sysmon_operational-default",
            document_id="evt-corr-1",
            timestamp=datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc),
            event_code="3",
            event_category=("network",),
            user_name="sensitive_alice",
            user_domain="velox",
            host_name="sensitive-ws-09",
            process_name="curl.exe",
            process_pid=3312,
            source_ip="10.10.2.9",
            destination_ip="203.0.113.77",
            destination_port=443,
        )
        resolved = self.resolver.resolve(event)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "entities.db"
            registry = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            rel_engine = EntityRelationshipEngine(
                hmac_key=TEST_HMAC_KEY,
                resolver=self.resolver,
                db_path=db_path,
            )

            hashes = registry.record_entities(resolved, source_id="sysmon_windows", observed_at=event.timestamp)
            self.assertEqual(len(hashes), len(resolved))

            rels = rel_engine.extract_relationships(event)
            rel_engine.record_relationships(rels)
            rel_engine.record_relationships(rels)  # increment occurrence_count

            user_summary = registry.get_entity_summary(
                EntityType.HUMAN_USER.value,
                "velox\\sensitive_alice",
            )
            self.assertIsNotNone(user_summary)
            self.assertEqual(user_summary["event_count"], 1)

            user_rels = rel_engine.get_relationships_for_entity(
                EntityType.HUMAN_USER,
                "velox\\sensitive_alice",
            )
            rel_types = {row["relation_type"]: row for row in user_rels}
            self.assertIn("active_on", rel_types)
            self.assertIn("executed_process", rel_types)
            self.assertIn("observed_from_ip", rel_types)
            self.assertEqual(rel_types["observed_from_ip"]["confidence"], "contextual")
            self.assertEqual(rel_types["active_on"]["occurrence_count"], 2)

            # Verify zero raw identifiers persisted in SQLite
            with closing(sqlite3.connect(db_path)) as conn:
                dump = " ".join(
                    str(row)
                    for table in ("entity_registry", "entity_relationships")
                    for row in conn.execute(f"SELECT * FROM {table}").fetchall()
                )
            for sensitive in ("sensitive_alice", "sensitive-ws-09", "curl.exe", "203.0.113.77", "10.10.2.9"):
                self.assertNotIn(sensitive, dump)


if __name__ == "__main__":
    unittest.main(verbosity=2)
