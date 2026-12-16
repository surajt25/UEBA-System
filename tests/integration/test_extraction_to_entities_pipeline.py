"""
Integration test for Stage 1 -> Stage 2 -> Feature Store pipeline:
Mocked PIT extraction -> EventNormalizer -> EntityResolver / EntityRegistry /
EntityRelationshipEngine + AuthenticationFeatureExtractor -> FeatureStore.
Runs strictly offline with temporary SQLite databases.
"""

from contextlib import closing
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver, EntityType
from extraction.extractor import extract_source_incremental
from features.authentication import AuthenticationFeatureExtractor
from normalization.event_normalizer import EventNormalizer
from storage.checkpoint_manager import CheckpointManager
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-velox-integration-test-hmac-key-32b!"


class TestExtractionToEntitiesPipeline(unittest.TestCase):

    def test_end_to_end_offline_pipeline(self):
        raw_hits = [
            {
                "_id": "int-doc-1",
                "sort": [1, 0],
                "_source": {
                    "@timestamp": "2026-12-01T08:15:00Z",
                    "event": {"code": "4624", "outcome": "success", "category": ["authentication"]},
                    "host": {"name": "WS-INT-01"},
                    "winlog": {
                        "event_data": {
                            "TargetUserName": "int_alice",
                            "TargetDomainName": "VELOX",
                            "TargetLogonId": "0x9991",
                            "LogonType": "2",
                            "IpAddress": "10.20.30.40",
                        }
                    },
                },
            },
            {
                "_id": "int-doc-2",
                "sort": [2, 0],
                "_source": {
                    "@timestamp": "2026-12-01T08:16:00Z",
                    "event": {"code": "4625", "outcome": "failure", "category": ["authentication"]},
                    "host": {"name": "WS-INT-01"},
                    "winlog": {
                        "event_data": {
                            "TargetUserName": "int_alice",
                            "TargetDomainName": "VELOX",
                            "LogonType": "3",
                            "SubStatus": "0xc000006a",
                        }
                    },
                },
            },
        ]

        mock_es = MagicMock()
        mock_es.open_point_in_time.return_value = {"id": "pit-int-1"}
        mock_es.search.side_effect = [
            {"pit_id": "pit-int-1", "hits": {"hits": raw_hits}},
            {"pit_id": "pit-int-1", "hits": {"hits": []}},
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cm = CheckpointManager(db_path=tmp / "checkpoints.db")
            fs = FeatureStore(db_path=tmp / "features.db", hmac_key=TEST_HMAC_KEY)
            auth_extractor = AuthenticationFeatureExtractor("authentication", feature_store=fs)
            normalizer = EventNormalizer()
            resolver = EntityResolver()
            registry = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=tmp / "entities.db")
            rel_engine = EntityRelationshipEngine(
                hmac_key=TEST_HMAC_KEY,
                resolver=resolver,
                db_path=tmp / "entities.db",
            )

            def process_batch(batch):
                norm_res = normalizer.normalize_batch("authentication", batch)
                self.assertEqual(len(norm_res.failures), 0)
                for ev in norm_res.normalized_events:
                    entities = resolver.resolve(ev)
                    registry.record_entities(entities, source_id="authentication", observed_at=ev.timestamp)
                    rels = rel_engine.extract_relationships(ev)
                    rel_engine.record_relationships(rels)
                auth_extractor.process_batch(batch)

            ext_res = extract_source_incremental(
                source_id="authentication",
                end_time=datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc),
                initial_lookback_days=1,
                batch_size=100,
                batch_processor=process_batch,
                checkpoint_mgr=cm,
                es_client=mock_es,
            )

            self.assertEqual(ext_res.total_documents, 2)
            self.assertEqual(
                cm.get_checkpoint("authentication")["last_processed_timestamp"],
                "2026-12-01T08:16:00+00:00",
            )

            windows = fs.get_entity_windows("authentication", "user", "velox\\int_alice")
            self.assertEqual(len(windows), 1)
            self.assertEqual(windows[0]["features"]["successful_logons"], 1)
            self.assertEqual(windows[0]["features"]["failed_logons"], 1)

            user_summary = registry.get_entity_summary(EntityType.HUMAN_USER.value, "velox\\int_alice")
            self.assertEqual(user_summary["event_count"], 2)

            user_rels = rel_engine.get_relationships_for_entity(EntityType.HUMAN_USER, "velox\\int_alice")
            self.assertTrue(any(r["relation_type"] == "authenticated_on" for r in user_rels))

            # Confirm raw identifiers do not appear in entities or features DBs
            for db_file in (tmp / "features.db", tmp / "entities.db"):
                with closing(sqlite3.connect(db_file)) as conn:
                    tables = [
                        r[0]
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    ]
                    content = " ".join(
                        str(row)
                        for tbl in tables
                        for row in conn.execute(f"SELECT * FROM {tbl}").fetchall()
                    )
                    self.assertNotIn("int_alice", content)
                    self.assertNotIn("ws-int-01", content)
                    self.assertNotIn("10.20.30.40", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
