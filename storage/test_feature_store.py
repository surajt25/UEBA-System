
"""
UEBA-VELOX: Feature Store Test Suite.

Tests:
1. Database initialization.
2. HMAC entity pseudonymization.
3. Event insertion.
4. Duplicate event rejection.
5. Numerical feature aggregation.
6. Entity separation.
7. Database persistence.
8. Atomic transaction rollback.

Uses a temporary SQLite database.
Does not modify the production ingestion database.
"""

import json
import sqlite3
import tempfile
import unittest

from datetime import datetime, timezone
from pathlib import Path

from storage.feature_store import FeatureStore


# 1. TEST CONFIGURATION
TEST_HMAC_KEY = (
    "ueba-velox-test-secret-key-"
    "2026-feature-store-testing"
)


# 2. TEST SUITE
class TestFeatureStore(unittest.TestCase):

    def setUp(self):

        self.temp_directory = tempfile.TemporaryDirectory()

        self.db_path = (
            Path(self.temp_directory.name)
            / "test_feature_store.db"
        )

        self.feature_store = FeatureStore(
            db_path=self.db_path,
            hmac_key=TEST_HMAC_KEY
        )

    def tearDown(self):

        self.temp_directory.cleanup()


    # TEST 1: DATABASE INITIALIZATION
    def test_database_initialization(self):

        with sqlite3.connect(self.db_path) as connection:

            tables = {
                row[0]
                for row in connection.execute("""
                    SELECT name
                    FROM sqlite_master
                    WHERE type = 'table'
                """).fetchall()
            }

        self.assertIn("processed_events", tables)

        self.assertIn(
            "entity_feature_windows",
            tables
        )

        print("1. Database initialization: PASSED")


    # TEST 2: ENTITY PSEUDONYMIZATION
    def test_entity_pseudonymization(self):

        entity_one = self.feature_store._hash_identifier(
            "user@example.com",
            "entity"
        )

        entity_two = self.feature_store._hash_identifier(
            "user@example.com",
            "entity"
        )

        different_entity = self.feature_store._hash_identifier(
            "another@example.com",
            "entity"
        )

        self.assertEqual(entity_one, entity_two)

        self.assertNotEqual(
            entity_one,
            different_entity
        )

        self.assertNotIn(
            "user@example.com",
            entity_one
        )

        self.assertEqual(len(entity_one), 64)

        print("2. Entity pseudonymization: PASSED")


    # TEST 3: EVENT INSERTION
    def test_event_insertion(self):

        result = self.feature_store.process_batch([
            self.create_event(
                document_id="event-001",
                entity_id="user-001",
                failed_logons=2
            )
        ])

        self.assertEqual(result.received_events, 1)

        self.assertEqual(result.new_events, 1)

        self.assertEqual(result.duplicate_events, 0)

        self.assertEqual(result.feature_rows_updated, 1)

        windows = self.feature_store.get_entity_windows(
            source_id="authentication",
            entity_type="user",
            entity_id="user-001"
        )

        self.assertEqual(len(windows), 1)

        self.assertEqual(windows[0]["event_count"], 1)

        self.assertEqual(
            windows[0]["features"]["failed_logons"],
            2
        )

        print("3. Event insertion: PASSED")


    # TEST 4: DUPLICATE EVENT REJECTION
    def test_duplicate_event_rejection(self):

        event = self.create_event(
            document_id="event-002",
            entity_id="user-002",
            failed_logons=3
        )

        first_result = self.feature_store.process_batch(
            [event]
        )

        second_result = self.feature_store.process_batch(
            [event]
        )

        self.assertEqual(first_result.new_events, 1)

        self.assertEqual(second_result.new_events, 0)

        self.assertEqual(
            second_result.duplicate_events,
            1
        )

        windows = self.feature_store.get_entity_windows(
            "authentication",
            "user",
            "user-002"
        )

        self.assertEqual(len(windows), 1)

        self.assertEqual(windows[0]["event_count"], 1)

        self.assertEqual(
            windows[0]["features"]["failed_logons"],
            3
        )

        print("4. Duplicate event rejection: PASSED")


    # TEST 5: FEATURE AGGREGATION
    def test_feature_aggregation(self):

        events = [
            self.create_event(
                document_id="event-101",
                entity_id="user-003",
                failed_logons=2
            ),
            self.create_event(
                document_id="event-102",
                entity_id="user-003",
                failed_logons=3
            ),
            self.create_event(
                document_id="event-103",
                entity_id="user-003",
                failed_logons=5
            )
        ]

        result = self.feature_store.process_batch(events)

        self.assertEqual(result.new_events, 3)

        self.assertEqual(result.feature_rows_updated, 3)

        windows = self.feature_store.get_entity_windows(
            "authentication",
            "user",
            "user-003"
        )

        self.assertEqual(len(windows), 1)

        self.assertEqual(windows[0]["event_count"], 3)

        self.assertEqual(
            windows[0]["features"]["failed_logons"],
            10
        )

        print("5. Feature aggregation: PASSED")


    # TEST 6: ENTITY SEPARATION

    def test_entity_separation(self):

        events = [
            self.create_event(
                document_id="event-201",
                entity_id="user-004",
                failed_logons=4
            ),
            self.create_event(
                document_id="event-202",
                entity_id="user-005",
                failed_logons=7
            )
        ]

        result = self.feature_store.process_batch(events)

        self.assertEqual(result.new_events, 2)

        user_one = self.feature_store.get_entity_windows(
            "authentication",
            "user",
            "user-004"
        )

        user_two = self.feature_store.get_entity_windows(
            "authentication",
            "user",
            "user-005"
        )

        self.assertEqual(len(user_one), 1)

        self.assertEqual(len(user_two), 1)

        self.assertEqual(
            user_one[0]["features"]["failed_logons"],
            4
        )

        self.assertEqual(
            user_two[0]["features"]["failed_logons"],
            7
        )

        self.assertNotEqual(
            self.feature_store._hash_identifier(
                "user-004", "entity"
            ),
            self.feature_store._hash_identifier(
                "user-005", "entity"
            )
        )

        print("6. Entity separation: PASSED")


    # TEST 7: DATABASE PERSISTENCE
    def test_database_persistence(self):

        self.feature_store.process_batch([
            self.create_event(
                document_id="event-301",
                entity_id="user-006",
                failed_logons=8
            )
        ])

        # Create another Feature Store instance
        # using the same database and HMAC key.

        reopened_store = FeatureStore(
            db_path=self.db_path,
            hmac_key=TEST_HMAC_KEY
        )

        windows = reopened_store.get_entity_windows(
            "authentication",
            "user",
            "user-006"
        )

        self.assertEqual(len(windows), 1)

        self.assertEqual(
            windows[0]["features"]["failed_logons"],
            8
        )

        self.assertEqual(windows[0]["event_count"], 1)

        print("7. Database persistence: PASSED")


    # TEST 8: ATOMIC TRANSACTION ROLLBACK
    def test_atomic_transaction_rollback(self):

        blocked_entity_hash = (
            self.feature_store._hash_identifier(
                "blocked-user",
                "entity"
            )
        )

        # Simulate a database failure during feature insertion.
        # The first event will be inserted before the second
        # event encounters the trigger.

        with sqlite3.connect(self.db_path) as connection:

            connection.execute(f"""
                CREATE TRIGGER reject_blocked_entity
                BEFORE INSERT ON entity_feature_windows
                WHEN NEW.entity_key_hash = '{blocked_entity_hash}'
                BEGIN
                    SELECT RAISE(ABORT, 'Simulated database failure');
                END;
            """)

        events = [
            self.create_event(
                document_id="event-401",
                entity_id="normal-user",
                failed_logons=2
            ),
            self.create_event(
                document_id="event-402",
                entity_id="blocked-user",
                failed_logons=5
            )
        ]

        with self.assertRaises(sqlite3.IntegrityError):

            self.feature_store.process_batch(events)

        # Verify that the entire transaction was rolled back.

        with sqlite3.connect(self.db_path) as connection:

            processed_count = connection.execute("""
                SELECT COUNT(*)
                FROM processed_events
            """).fetchone()[0]

            feature_count = connection.execute("""
                SELECT COUNT(*)
                FROM entity_feature_windows
            """).fetchone()[0]

        self.assertEqual(processed_count, 0)

        self.assertEqual(feature_count, 0)

        print("8. Atomic transaction rollback: PASSED")



    # TEST 9: RAW IDENTIFIER STORAGE PRIVACY
    def test_raw_identifiers_not_persisted(self):

        raw_document_id = "sensitive-document-001"
        raw_username = "suraj-sensitive-user"
        raw_hostname = "sensitive-workstation-01"

        event = self.create_event(
            document_id=raw_document_id,
            entity_id=raw_username,
            failed_logons=2
        )

        # Add a second entity representing the host.
        event["entity_features"].append({
            "entity_type": "host",
            "entity_id": raw_hostname,
            "features": {
                "failed_logons": 2
            }
        })

        result = self.feature_store.process_batch([event])

        self.assertEqual(result.new_events, 1)
        self.assertEqual(result.feature_rows_updated, 2)

        with sqlite3.connect(self.db_path) as connection:

            # Inspect persisted document identifier.
            document_hash = connection.execute("""
                SELECT document_id_hash
                FROM processed_events
            """).fetchone()[0]

            # Inspect persisted entity identifiers.
            entity_hashes = connection.execute("""
                SELECT entity_key_hash
                FROM entity_feature_windows
            """).fetchall()

            # Inspect all persisted text values in both tables.
            stored_values = []

            for table in (
                "processed_events",
                "entity_feature_windows"
            ):

                rows = connection.execute(
                    f"SELECT * FROM {table}"
                ).fetchall()

                for row in rows:
                    stored_values.extend(
                        str(value) for value in row
                        if value is not None
                    )

        # Document ID must be pseudonymized.
        self.assertNotEqual(document_hash, raw_document_id)
        self.assertEqual(len(document_hash), 64)

        # Both entity identifiers must be pseudonymized.
        self.assertEqual(len(entity_hashes), 2)

        for (entity_hash,) in entity_hashes:
            self.assertEqual(len(entity_hash), 64)

        # Raw identifiers must not appear in persisted values.
        database_content = " ".join(stored_values)

        self.assertNotIn(raw_document_id, database_content)
        self.assertNotIn(raw_username, database_content)
        self.assertNotIn(raw_hostname, database_content)

        print("9. Raw identifier storage privacy: PASSED")


    # 10. TEST EVENT GENERATOR
    @staticmethod
    def create_event(
        document_id,
        entity_id,
        failed_logons
    ):

        return {
            "source_id": "authentication",

            "document_id": document_id,

            "event_timestamp": datetime(
                2026,
                11,
                27,
                10,
                5,
                tzinfo=timezone.utc
            ).isoformat(),

            "entity_features": [
                {
                    "entity_type": "user",

                    "entity_id": entity_id,

                    "features": {
                        "failed_logons": failed_logons
                    }
                }
            ]
        }


# 11. TEST EXECUTION
if __name__ == "__main__":

    print("\nUEBA FEATURE STORE TEST SUITE")
    print("=" * 65)

    unittest.main(verbosity=0)
