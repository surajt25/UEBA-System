
"""
UEBA-VELOX: Authentication Session Tests.

Tests session creation, deduplication, entity separation
and identifier privacy.

Uses a temporary SQLite database.
"""

import sqlite3
import tempfile
import unittest

from pathlib import Path

from storage.feature_store import FeatureStore
from features.authentication_sessions import (
    AuthenticationSessionManager
)


def create_logon_event(
    document_id="event-001",
    logon_id="0xf49a946",
    username="alice",
    domain="VELOX",
    hostname="WORKSTATION-01",
    logon_type="3",
    timestamp="2026-11-30T09:15:00Z"
):

    return {
        "_id": document_id,
        "_source": {
            "@timestamp": timestamp,
            "event": {
                "code": "4624"
            },
            "winlog": {
                "event_data": {
                    "TargetUserName": username,
                    "TargetDomainName": domain,
                    "TargetLogonId": logon_id,
                    "LogonType": logon_type
                }
            },
            "host": {
                "name": hostname
            }
        }
    }




def create_logoff_event(
    document_id="event-002",
    logon_id="0xf49a946",
    username="alice",
    domain="VELOX",
    hostname="WORKSTATION-01",
    logon_type="3",
    timestamp="2026-11-30T10:15:00Z"
):

    return {
        "_id": document_id,
        "_source": {
            "@timestamp": timestamp,

            "event": {
                "code": "4634"
            },

            "winlog": {
                "event_data": {
                    "TargetUserName": username,
                    "TargetDomainName": domain,
                    "TargetLogonId": logon_id,
                    "LogonType": logon_type
                }
            },

            "host": {
                "name": hostname
            }
        }
    }



class TestAuthenticationSessions(unittest.TestCase):

    def setUp(self):

        self.temp_directory = tempfile.TemporaryDirectory()

        db_path = (
            Path(self.temp_directory.name)
            / "test_sessions.db"
        )

        self.feature_store = FeatureStore(
            db_path=db_path,
            hmac_key="test-feature-store-key-1234567890"
        )

        self.manager = AuthenticationSessionManager(
            source_id="windows_authentication",
            feature_store=self.feature_store
        )

    def tearDown(self):
        self.temp_directory.cleanup()

    def test_successful_session_creation(self):

        result = self.manager.create_session(
            create_logon_event()
        )

        self.assertTrue(result)

        with sqlite3.connect(self.feature_store.db_path) as con:

            count = con.execute("""
                SELECT COUNT(*)
                FROM authentication_sessions
            """).fetchone()[0]

        self.assertEqual(count, 1)

    def test_duplicate_event_rejection(self):

        event = create_logon_event()

        first = self.manager.create_session(event)
        second = self.manager.create_session(event)

        self.assertTrue(first)
        self.assertFalse(second)

    def test_different_hosts_same_logon_id(self):

        first = create_logon_event(
            document_id="event-101",
            hostname="HOST-A"
        )

        second = create_logon_event(
            document_id="event-102",
            hostname="HOST-B"
        )

        self.assertTrue(
            self.manager.create_session(first)
        )

        self.assertTrue(
            self.manager.create_session(second)
        )

        with sqlite3.connect(self.feature_store.db_path) as con:

            count = con.execute("""
                SELECT COUNT(*)
                FROM authentication_sessions
            """).fetchone()[0]

        self.assertEqual(count, 2)

    def test_raw_identifiers_not_stored(self):

        event = create_logon_event(
            document_id="sensitive-event-001",
            username="sensitive-user",
            hostname="sensitive-host"
        )

        self.manager.create_session(event)

        with sqlite3.connect(self.feature_store.db_path) as con:

            rows = con.execute("""
                SELECT *
                FROM authentication_sessions
            """).fetchall()

            processed = con.execute("""
                SELECT document_id_hash
                FROM processed_events
                WHERE source_id = ?
            """, (
                "windows_authentication:authentication_sessions",
            )).fetchall()

        database_content = str(rows) + str(processed)

        self.assertNotIn("sensitive-user", database_content)
        self.assertNotIn("sensitive-host", database_content)
        self.assertNotIn("sensitive-event-001", database_content)

    
    # Test 6 – Successful session lifecycle
    def test_successful_session_lifecycle(self):

        logon = create_logon_event(
            timestamp="2026-11-30T09:15:00Z"
        )

        logoff = create_logoff_event(
            timestamp="2026-11-30T10:15:00Z"
        )

        logon_result = self.manager.process_batch([logon])

        self.assertEqual(logon_result.sessions_created, 1)

        logoff_result = self.manager.process_batch([logoff])

        self.assertEqual(logoff_result.sessions_completed, 1)

        active = self.manager.get_active_sessions()

        history = self.manager.get_session_history()

        self.assertEqual(len(active), 0)

        self.assertEqual(len(history), 1)

        self.assertEqual(history[0]["status"], "completed")

        self.assertEqual(
            history[0]["duration_seconds"],
            3600
        )
    
    # Test 7 – Duplicate logoff rejection
    def test_duplicate_logoff_rejection(self):

        self.manager.create_session(
            create_logon_event()
        )

        logoff = create_logoff_event()

        first = self.manager.process_batch([logoff])

        second = self.manager.process_batch([logoff])

        self.assertEqual(first.sessions_completed, 1)

        self.assertEqual(second.sessions_completed, 0)

        self.assertEqual(second.duplicate_logoffs, 1)

        self.assertEqual(
            len(self.manager.get_session_history()),
            1
        )
    
    # Test 8 – Logon ID reuse after session completion
    def test_logon_id_reuse_after_completion(self):

        first_logon = create_logon_event(
            document_id="event-301",
            timestamp="2026-11-30T09:00:00Z"
        )

        first_logoff = create_logoff_event(
            document_id="event-302",
            timestamp="2026-11-30T10:00:00Z"
        )

        second_logon = create_logon_event(
            document_id="event-303",
            timestamp="2026-11-30T11:00:00Z"
        )

        self.manager.process_batch([first_logon])

        result = self.manager.process_batch([first_logoff])

        self.assertEqual(result.sessions_completed, 1)

        second_result = self.manager.process_batch([second_logon])

        self.assertEqual(second_result.sessions_created, 1)

        history = self.manager.get_session_history()

        self.assertEqual(len(history), 2)

        statuses = [item["status"] for item in history]

        self.assertEqual(statuses.count("completed"), 1)

        self.assertEqual(statuses.count("active"), 1)
        
        
     
    # Test 9 – Unmatched logoff retry 
    def test_unmatched_logoff_can_be_retried(self):

        logoff = create_logoff_event(
            document_id="event-401"
        )

        # Logoff arrives before its corresponding logon.

        first = self.manager.process_batch([logoff])

        self.assertEqual(first.unmatched_logoffs, 1)

        # Original logon arrives later.

        logon = create_logon_event(
            document_id="event-402",
            timestamp="2026-11-30T09:15:00Z"
        )

        second = self.manager.process_batch([logon])

        self.assertEqual(second.sessions_created, 1)

        # Retry the previously unmatched logoff.

        third = self.manager.process_batch([logoff])

        self.assertEqual(third.sessions_completed, 1)

        self.assertEqual(
            len(self.manager.get_active_sessions()),
            0
        )
    
    
    # Test 10 – Chronological processing within a batch
    def test_batch_events_processed_chronologically(self):

        logon = create_logon_event(
            document_id="event-501",
            timestamp="2026-11-30T09:15:00Z"
        )

        logoff = create_logoff_event(
            document_id="event-502",
            timestamp="2026-11-30T10:15:00Z"
        )

        # Deliberately provide events in reverse order.

        result = self.manager.process_batch([
            logoff,
            logon
        ])

        self.assertEqual(result.sessions_created, 1)

        self.assertEqual(result.sessions_completed, 1)

        self.assertEqual(
            len(self.manager.get_active_sessions()),
            0
        )
    
    
    
    def test_wrong_event_code_rejected(self):

        event = create_logon_event()
        event["_source"]["event"]["code"] = "4625"

        with self.assertRaises(ValueError):
            self.manager.create_session(event)


    
    # Test 11 – Atomic transaction rollback

    def test_atomic_transaction_rollback(self):

        # Create an existing active session at 11:00 AM.

        existing_logon = create_logon_event(
            document_id="event-601",
            logon_id="0xexisting",
            timestamp="2026-11-30T11:00:00Z"
        )

        self.manager.create_session(existing_logon)

        # This new logon would normally create another session.

        new_logon = create_logon_event(
            document_id="event-602",
            logon_id="0xnew",
            timestamp="2026-11-30T09:00:00Z"
        )

        # This logoff attempts to close the existing
        # session before its actual start time.

        invalid_logoff = create_logoff_event(
            document_id="event-603",
            logon_id="0xexisting",
            timestamp="2026-11-30T10:00:00Z"
        )

        # Record database state before the transaction.

        with sqlite3.connect(self.feature_store.db_path) as con:

            sessions_before = con.execute("""
                SELECT COUNT(*)
                FROM authentication_sessions
            """).fetchone()[0]

            processed_before = con.execute("""
                SELECT COUNT(*)
                FROM processed_events
                WHERE source_id = ?
            """, (
                self.manager.processed_source_id,
            )).fetchone()[0]

        # The second event should raise ValueError.
        # The first event's database changes must roll back.

        with self.assertRaises(ValueError):

            self.manager.process_batch([
                new_logon,
                invalid_logoff
            ])

        # Verify database state after rollback.

        with sqlite3.connect(self.feature_store.db_path) as con:

            sessions_after = con.execute("""
                SELECT COUNT(*)
                FROM authentication_sessions
            """).fetchone()[0]

            processed_after = con.execute("""
                SELECT COUNT(*)
                FROM processed_events
                WHERE source_id = ?
            """, (
                self.manager.processed_source_id,
            )).fetchone()[0]

        self.assertEqual(
            sessions_after,
            sessions_before,
            "Session records changed despite transaction rollback."
        )

        self.assertEqual(
            processed_after,
            processed_before,
            "Processed events changed despite transaction rollback."
        )

        self.assertEqual(
            len(self.manager.get_active_sessions()),
            1
        )



    # Test 12 – Missing TargetLogonId

    def test_missing_target_logon_id_rejected(self):

        event = create_logon_event()

        del event["_source"]["winlog"]["event_data"]["TargetLogonId"]

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 13 – Missing username

    def test_missing_username_rejected(self):

        event = create_logon_event(username="")

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 14 – Missing hostname

    def test_missing_hostname_rejected(self):

        event = create_logon_event()

        del event["_source"]["host"]["name"]

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 15 – Missing timestamp

    def test_missing_timestamp_rejected(self):

        event = create_logon_event()

        del event["_source"]["@timestamp"]

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 16 – Malformed timestamp

    def test_malformed_timestamp_rejected(self):

        event = create_logon_event(
            timestamp="invalid-timestamp"
        )

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 17 – Timestamp without timezone

    def test_timezone_missing_rejected(self):

        event = create_logon_event(
            timestamp="2026-11-30T09:15:00"
        )

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 18 – Missing TargetLogonId in logoff

    def test_missing_target_logon_id_in_logoff_rejected(self):

        event = create_logoff_event()

        del event["_source"]["winlog"]["event_data"]["TargetLogonId"]

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 19 – Logoff with only Subject fields rejected

    def test_logoff_with_only_subject_fields_rejected(self):

        event = {
            "_id": "event-subject-only",
            "_source": {
                "@timestamp": "2026-11-30T10:15:00Z",
                "event": {"code": "4634"},
                "winlog": {
                    "event_data": {
                        "SubjectUserName": "alice",
                        "SubjectDomainName": "VELOX",
                        "SubjectLogonId": "0xf49a946",
                        "LogonType": "3"
                    }
                },
                "host": {"name": "WORKSTATION-01"}
            }
        }

        with self.assertRaises(ValueError):
            self.manager.process_batch([event])


    # Test 20 – Logoff without TargetUserName closes matching session

    def test_logoff_without_target_username_closes_session(self):

        self.manager.create_session(create_logon_event())

        logoff = create_logoff_event()
        del logoff["_source"]["winlog"]["event_data"]["TargetUserName"]
        del logoff["_source"]["winlog"]["event_data"]["TargetDomainName"]

        result = self.manager.process_batch([logoff])

        self.assertEqual(result.sessions_completed, 1)
        self.assertEqual(len(self.manager.get_active_sessions()), 0)


    # Test 21 – Case-insensitive TargetLogonId matching

    def test_logon_id_case_insensitive_matching(self):

        logon = create_logon_event(logon_id="0xf49a946")
        logoff = create_logoff_event(logon_id="0xF49A946")

        result = self.manager.process_batch([logon, logoff])

        self.assertEqual(result.sessions_created, 1)
        self.assertEqual(result.sessions_completed, 1)
        self.assertEqual(len(self.manager.get_active_sessions()), 0)


    # Test 22 – Source isolation for identical host and Logon ID

    def test_source_isolation(self):

        other_manager = AuthenticationSessionManager(
            source_id="other_auth_source",
            feature_store=self.feature_store
        )

        self.assertTrue(
            self.manager.create_session(create_logon_event())
        )
        self.assertTrue(
            other_manager.create_session(create_logon_event())
        )

        self.assertEqual(len(self.manager.get_active_sessions()), 1)
        self.assertEqual(len(other_manager.get_active_sessions()), 1)

        close_result = other_manager.process_batch([
            create_logoff_event(document_id="event-other-logoff")
        ])

        self.assertEqual(close_result.sessions_completed, 1)
        self.assertEqual(len(self.manager.get_active_sessions()), 1)
        self.assertEqual(len(other_manager.get_active_sessions()), 0)


    
    # Test 19 – Invalid event prevents partial batch processing

    def test_invalid_event_prevents_partial_batch_processing(self):

        valid_logon = create_logon_event(
            document_id="event-701",
            logon_id="0x701"
        )

        invalid_logon = create_logon_event(
            document_id="event-702",
            logon_id="0x702"
        )

        del invalid_logon["_source"]["host"]["name"]

        with self.assertRaises(ValueError):

            self.manager.process_batch([
                valid_logon,
                invalid_logon
            ])

        # Neither event should be persisted.

        history = self.manager.get_session_history()

        self.assertEqual(
            len(history),
            0,
            "Partial session processing occurred."
        )

        with sqlite3.connect(self.feature_store.db_path) as con:

            processed_count = con.execute("""
                SELECT COUNT(*)
                FROM processed_events
                WHERE source_id = ?
            """, (
                self.manager.processed_source_id,
            )).fetchone()[0]

        self.assertEqual(
            processed_count,
            0,
            "Events were persisted despite invalid batch."
        )



if __name__ == "__main__":

    print("\nUEBA AUTHENTICATION SESSION TEST SUITE")
    print("=" * 65)

    unittest.main(verbosity=2)
