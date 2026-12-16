"""
Unit tests for entities.entity_resolver, entities.entity_registry,
and entities.entity_relationships.
Runs strictly offline with temporary SQLite databases.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationship, EntityRelationshipEngine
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

    def test_buckets_indexes_confidence_upgrade_concurrency_and_time_queries(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "rel_buckets.db"
            eng = EntityRelationshipEngine(
                hmac_key=TEST_HMAC_KEY,
                resolver=self.resolver,
                db_path=db_path,
            )

            # Verify required bucket indexes exist
            with closing(sqlite3.connect(db_path)) as conn:
                idx_names = {
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'index'"
                    ).fetchall()
                }
            self.assertIn("idx_rel_buckets_lookup", idx_names)
            self.assertIn("idx_rel_buckets_target", idx_names)

            u_hash = eng._hash_entity("velox\\alice")
            ip_hash = eng._hash_entity("198.51.100.10")
            host_hash = eng._hash_entity("ws-01")

            # Same 15m bucket [10:00, 10:15) via +05:30 timezone offset and Z, then new bucket [10:15, 10:30)
            rel_ctx = EntityRelationship(
                source_entity_type="human_user",
                source_entity_hash=u_hash,
                relation_type="observed_from_ip",
                target_entity_type="network_endpoint",
                target_entity_hash=ip_hash,
                source_id="authentication",
                observed_at="2026-12-01T15:35:00+05:30",  # == 10:05:00Z -> bucket 10:00Z
                confidence="contextual",
            )
            rel_dir = EntityRelationship(
                source_entity_type="human_user",
                source_entity_hash=u_hash,
                relation_type="observed_from_ip",
                target_entity_type="network_endpoint",
                target_entity_hash=ip_hash,
                source_id="authentication",
                observed_at="2026-12-01T10:12:00Z",  # same 10:00Z bucket -> upgrades contextual -> direct
                confidence="direct",
            )
            rel_ctx_after = EntityRelationship(
                source_entity_type="human_user",
                source_entity_hash=u_hash,
                relation_type="observed_from_ip",
                target_entity_type="network_endpoint",
                target_entity_hash=ip_hash,
                source_id="authentication",
                observed_at="2026-12-01T10:18:00+00:00",  # new 10:15Z bucket
                confidence="contextual",
            )
            eng.record_relationships([rel_ctx])
            eng.record_relationships([rel_dir, rel_ctx_after])

            # Incoming contextual update to 10:00Z bucket via upsert_bucketed_relationships must NOT downgrade direct!
            eng.upsert_bucketed_relationships([
                {
                    "source_entity_type": "human_user",
                    "source_entity_hash": u_hash,
                    "relation_type": "observed_from_ip",
                    "target_entity_type": "network_endpoint",
                    "target_entity_hash": ip_hash,
                    "source_id": "authentication",
                    "bucket_start": "2026-12-01T10:03:00+00:00",  # floors to 10:00Z
                    "confidence": "contextual",
                    "hit_count": 2,
                }
            ])

            b_1000 = eng.query_relationship_buckets(
                datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
                datetime(2026, 12, 1, 10, 15, tzinfo=timezone.utc),
                canonical_id="velox\\alice",
                direction="outgoing",
                relation_types=["observed_from_ip"],
            )
            self.assertEqual(len(b_1000), 1)
            self.assertEqual(b_1000[0]["confidence"], "direct")
            self.assertEqual(b_1000[0]["hit_count"], 2)

            b_1015 = eng.query_relationship_buckets(
                "2026-12-01T10:15:00Z",
                "2026-12-01T10:30:00Z",
                entity_hash=ip_hash,
                direction="incoming",
            )
            self.assertEqual(len(b_1015), 1)
            self.assertEqual(b_1015[0]["confidence"], "contextual")

            # Half-open exclusion at exact boundary [10:30, 10:45)
            self.assertEqual(
                eng.query_relationships("2026-12-01T10:30:00Z", "2026-12-01T10:45:00Z"),
                [],
            )
            # Malformed or inverted query ranges safely return []
            self.assertEqual(eng.query_relationships("not-a-timestamp", "2026-12-01T10:45:00Z"), [])
            self.assertEqual(
                eng.query_relationships("2026-12-01T10:45:00Z", "2026-12-01T10:00:00Z"),
                [],
            )

            # Aggregated time-bounded query sums across both buckets cleanly with cumulative direct confidence
            agg = eng.query_relationships("2026-12-01T10:00:00Z", "2026-12-01T10:30:00Z")
            self.assertEqual(len(agg), 1)
            self.assertEqual(agg[0]["occurrence_count"], 3)
            self.assertEqual(agg[0]["confidence"], "direct")
            self.assertEqual(agg[0]["bucket_count"], 2)

            # Concurrent SQLite event-idempotent writes do not lock or inflate counts
            concurrent_rel = EntityRelationship(
                source_entity_type="human_user",
                source_entity_hash=u_hash,
                relation_type="authenticated_on",
                target_entity_type="workstation",
                target_entity_hash=host_hash,
                source_id="authentication",
                observed_at="2026-12-01T11:05:00+00:00",
                confidence="direct",
            )
            batch_items = [
                ("authentication", f"conc-doc-{i % 4}", datetime(2026, 12, 1, 11, 5, tzinfo=timezone.utc), [concurrent_rel])
                for i in range(8)
            ]

            def _worker(chunk):
                eng.record_event_relationships(chunk)

            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(_worker, [[item] for item in batch_items] * 2))

            conc_agg = eng.query_relationships(
                "2026-12-01T11:00:00Z",
                "2026-12-01T11:15:00Z",
                relation_types=["authenticated_on"],
            )
            self.assertEqual(len(conc_agg), 1)
            self.assertEqual(conc_agg[0]["occurrence_count"], 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
