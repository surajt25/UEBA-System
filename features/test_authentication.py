
"""
UEBA-VELOX: Authentication Feature Extractor Tests.

Tests authentication event transformation, feature calculation,
entity extraction, deduplication and Feature Store integration.

Uses synthetic events and a temporary SQLite database.
No Elasticsearch connection is required.
"""

import tempfile
import unittest

from pathlib import Path

from features.authentication import AuthenticationFeatureExtractor
from storage.feature_store import FeatureStore

# 1. TEST FIXTURES


def create_authentication_event(
    document_id="event-001",
    event_code="4624",
    outcome="success",
    username="alice",
    domain="VELOX",
    hostname="WORKSTATION-01",
    logon_type="2",
    substatus="0x0",
    logon_id="0x123456"
):

    return {
        "_id": document_id,

        "_source": {
            "@timestamp": "2026-11-30T09:15:00Z",

            "event": {
                "code": event_code,
                "outcome": outcome,
                "category": ["authentication"]
            },

            "user": {
                "name": username,
                "domain": domain
            },

            "host": {
                "name": hostname
            },

            "winlog": {
                "event_data": {
                    "LogonType": logon_type,
                    "SubStatus": substatus,

                    "TargetLogonId": logon_id,
                    "TargetUserName": username,
                    "TargetDomainName": domain
                }
            }
        }
    }


# 2. AUTHENTICATION TEST SUITE

class TestAuthenticationFeatureExtractor(unittest.TestCase):

    def setUp(self):

        self.temp_directory = tempfile.TemporaryDirectory()

        database_path = (
            Path(self.temp_directory.name) / "test_features.db"
        )

        self.feature_store = FeatureStore(
            db_path=database_path,
            hmac_key="test-feature-store-key-1234567890"
        )

        self.extractor = AuthenticationFeatureExtractor(
            source_id="windows_authentication",
            feature_store=self.feature_store
        )

    def tearDown(self):

        self.temp_directory.cleanup()

    # TEST 1: SUCCESSFUL LOGON

    def test_successful_logon(self):

        event = create_authentication_event()

        result = self.extractor.process_batch([event])

        self.assertEqual(result.received_events, 1)
        self.assertEqual(result.authentication_events, 1)
        self.assertEqual(result.new_events, 1)
        self.assertEqual(result.duplicate_events, 0)
        self.assertEqual(result.feature_rows_updated, 2)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        self.assertEqual(len(windows), 1)

        features = windows[0]["features"]

        self.assertEqual(features["successful_logons"], 1)
        self.assertEqual(features["failed_logons"], 0)
        self.assertEqual(features["interactive_logons"], 1)

    # TEST 2: FAILED LOGON

    def test_failed_logon(self):

        event = create_authentication_event(
            document_id="event-002",
            event_code="4625",
            outcome="failure",
            logon_type="3",
            substatus="0xc000006a"
        )

        result = self.extractor.process_batch([event])

        self.assertEqual(result.new_events, 1)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(features["failed_logons"], 1)
        self.assertEqual(features["failed_password_attempts"], 1)
        self.assertEqual(features["network_logons"], 1)

    # TEST 3: DUPLICATE EVENT REJECTION

    def test_duplicate_event_rejection(self):

        event = create_authentication_event()

        first_result = self.extractor.process_batch([event])

        second_result = self.extractor.process_batch([event])

        self.assertEqual(first_result.new_events, 1)
        self.assertEqual(second_result.new_events, 0)
        self.assertEqual(second_result.duplicate_events, 1)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        self.assertEqual(
            windows[0]["features"]["successful_logons"],
            1
        )

    # TEST 4: NON-AUTHENTICATION EVENT

    def test_unrelated_event_ignored(self):

        event = create_authentication_event()

        event["_source"]["event"]["code"] = "4688"

        result = self.extractor.process_batch([event])

        self.assertEqual(result.received_events, 1)
        self.assertEqual(result.authentication_events, 0)
        self.assertEqual(result.ignored_events, 1)
        self.assertEqual(result.new_events, 0)

    # TEST 5: SERVICE LOGON

    def test_service_logon(self):

        event = create_authentication_event(
            document_id="event-005",
            logon_type="5",
            username="SYSTEM",
            domain="NT AUTHORITY"
        )

        result = self.extractor.process_batch([event])

        self.assertEqual(result.new_events, 1)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="nt authority\\system"
        )

        features = windows[0]["features"]

        self.assertEqual(features["service_logons"], 1)

    # TEST 6: MULTIPLE EVENTS IN ONE BATCH

    def test_multiple_events_in_one_batch(self):

        events = [
            create_authentication_event(
                document_id="event-101"
            ),
            create_authentication_event(
                document_id="event-102"
            ),
            create_authentication_event(
                document_id="event-103",
                event_code="4625",
                outcome="failure",
                substatus="0xc000006a"
            )
        ]

        result = self.extractor.process_batch(events)

        self.assertEqual(result.received_events, 3)
        self.assertEqual(result.authentication_events, 3)
        self.assertEqual(result.new_events, 3)
        self.assertEqual(result.duplicate_events, 0)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        self.assertEqual(len(windows), 1)

        features = windows[0]["features"]

        self.assertEqual(features["successful_logons"], 2)
        self.assertEqual(features["failed_logons"], 1)
        self.assertEqual(features["failed_password_attempts"], 1)

    # TEST 7: HOST ENTITY AGGREGATION

    def test_host_entity_aggregation(self):

        events = [
            create_authentication_event(
                document_id="event-201"
            ),
            create_authentication_event(
                document_id="event-202"
            )
        ]

        result = self.extractor.process_batch(events)

        self.assertEqual(result.new_events, 2)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="host",
            entity_id="workstation-01"
        )

        self.assertEqual(len(windows), 1)

        self.assertEqual(
            windows[0]["features"]["successful_logons"],
            2
        )
        

    # TEST 8: TARGET IDENTITY MUST OVERRIDE ECS IDENTITY

    def test_target_identity_preferred_over_subject(self):

        event = create_authentication_event(
            document_id="event-301",
            username="KISHOR-PURANE$",
            domain="WORKGROUP",
            hostname="KISHOR-PURANE",
            logon_type="5"
        )

        event["_source"]["winlog"]["event_data"].update({
            "SubjectUserName": "KISHOR-PURANE$",
            "SubjectDomainName": "WORKGROUP",
            "TargetUserName": "SYSTEM",
            "TargetDomainName": "NT AUTHORITY"
        })

        result = self.extractor.process_batch([event])

        self.assertEqual(result.new_events, 1)

        # Target identity must receive the authentication features.
        target_windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="nt authority\\system"
        )

        self.assertEqual(len(target_windows), 1)

        self.assertEqual(
            target_windows[0]["features"]["service_logons"],
            1
        )

        # ECS user.name must not override the raw target identity.
        incorrect_windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="workgroup\\kishor-purane$"
        )

        self.assertEqual(len(incorrect_windows), 0)
        
    
    # TEST 9: MISSING OUTCOME INFERENCE

    def test_missing_outcome_inferred_from_event_code(self):

        event = create_authentication_event(
            document_id="event-401",
            event_code="4624"
        )

        del event["_source"]["event"]["outcome"]

        result = self.extractor.process_batch([event])

        self.assertEqual(result.new_events, 1)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(features["successful_logons"], 1)
        self.assertEqual(features["failed_logons"], 0)


    # TEST 10: CONTRADICTORY OUTCOME REJECTION

    def test_contradictory_outcome_rejected(self):

        event = create_authentication_event(
            document_id="event-402",
            event_code="4624",
            outcome="failure"
        )

        with self.assertRaisesRegex(
            ValueError,
            "outcome mismatch"
        ):
            self.extractor.process_batch([event])


    # TEST 11: UNSUPPORTED EVENT CODE REJECTION

    def test_unsupported_event_code_rejected_by_calculator(self):

        event = create_authentication_event(
            document_id="event-403",
            event_code="4688"
        )

        with self.assertRaisesRegex(
            ValueError,
            "Unsupported authentication event code"
        ):
            self.extractor._calculate_features(
                event["_source"]
            )
            
    
    # TEST 12: BATCH LOGON (TYPE 4)

    def test_batch_logon(self):

        event = create_authentication_event(
            document_id="event-412",
            logon_type="4"
        )

        self.extractor.process_batch([event])

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(features["batch_logons"], 1)
        self.assertEqual(features["service_logons"], 0)


    # TEST 13: REMOTE INTERACTIVE LOGON / RDP (TYPE 10)

    def test_remote_interactive_logon(self):

        event = create_authentication_event(
            document_id="event-413",
            logon_type="10"
        )

        self.extractor.process_batch([event])

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(
            features["remote_interactive_logons"],
            1
        )

        self.assertEqual(features["interactive_logons"], 0)


    # TEST 14: NEW CREDENTIALS LOGON (TYPE 9)

    def test_new_credentials_logon(self):

        event = create_authentication_event(
            document_id="event-414",
            logon_type="9"
        )

        self.extractor.process_batch([event])

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(
            features["new_credentials_logons"],
            1
        )


    # TEST 15: CACHED INTERACTIVE LOGON (TYPE 11)

    def test_cached_interactive_logon(self):

        event = create_authentication_event(
            document_id="event-415",
            logon_type="11"
        )

        self.extractor.process_batch([event])

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(
            features["cached_interactive_logons"],
            1
        )


    # TEST 16: UNKNOWN LOGON TYPE

    def test_unknown_logon_type(self):

        event = create_authentication_event(
            document_id="event-416",
            logon_type="99"
        )

        self.extractor.process_batch([event])

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(features["authentication_events"], 1)

        logon_type_features = [
            "system_logons",
            "interactive_logons",
            "network_logons",
            "batch_logons",
            "service_logons",
            "unlock_logons",
            "network_cleartext_logons",
            "new_credentials_logons",
            "remote_interactive_logons",
            "cached_interactive_logons",
            "cached_remote_interactive_logons",
            "cached_unlock_logons"
        ]

        for feature in logon_type_features:
            self.assertEqual(
                features[feature],
                0,
                msg=f"Unexpected classification for {feature}"
            )

    
    # TEST 17: SUCCESSFUL LOGOFF (EVENT ID 4634)

    def test_successful_logoff(self):

        event = create_authentication_event(
            document_id="event-501",
            event_code="4634",
            outcome="success",
            logon_type="2"
        )

        # Match the actual Windows event structure
        # observed in Elasticsearch.

        event["_source"]["winlog"]["event_data"].update({
            "TargetUserName": "alice",
            "TargetDomainName": "VELOX",
            "TargetLogonId": "0xd2ef1fa"
        })

        result = self.extractor.process_batch([event])

        self.assertEqual(result.authentication_events, 1)
        self.assertEqual(result.new_events, 1)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        self.assertEqual(len(windows), 1)

        features = windows[0]["features"]

        self.assertEqual(features["logoff_events"], 1)
        self.assertEqual(features["interactive_logoffs"], 1)

        # Logoff must not count as a successful logon.

        self.assertEqual(features["successful_logons"], 0)
        self.assertEqual(features["failed_logons"], 0)
    
    
    # TEST 18: NETWORK LOGOFF

    def test_network_logoff(self):

        event = create_authentication_event(
            document_id="event-502",
            event_code="4634",
            outcome="success",
            logon_type="3"
        )

        self.extractor.process_batch([event])

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        features = windows[0]["features"]

        self.assertEqual(features["logoff_events"], 1)
        self.assertEqual(features["network_logoffs"], 1)
        self.assertEqual(features["interactive_logoffs"], 0)   
    
    
    # TEST 19: SERVICE LOGOFF

    def test_service_logoff(self):

        event = create_authentication_event(
            document_id="event-503",
            event_code="4634",
            outcome="success",
            logon_type="5",
            username="SYSTEM",
            domain="NT AUTHORITY"
        )

        self.extractor.process_batch([event])

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="nt authority\\system"
        )

        features = windows[0]["features"]

        self.assertEqual(features["logoff_events"], 1)
        self.assertEqual(features["service_logoffs"], 1)
        
    
    # TEST 20: DUPLICATE LOGOFF REJECTION
    def test_duplicate_logoff_rejection(self):

        event = create_authentication_event(
            document_id="event-504",
            event_code="4634",
            outcome="success",
            logon_type="2"
        )

        first_result = self.extractor.process_batch([event])

        second_result = self.extractor.process_batch([event])

        self.assertEqual(first_result.new_events, 1)
        self.assertEqual(second_result.new_events, 0)
        self.assertEqual(second_result.duplicate_events, 1)

        windows = self.feature_store.get_entity_windows(
            source_id="windows_authentication",
            entity_type="user",
            entity_id="velox\\alice"
        )

        self.assertEqual(
            windows[0]["features"]["logoff_events"],
            1
        )


# 3. TEST EXECUTION
if __name__ == "__main__":

    print("\nUEBA AUTHENTICATION FEATURE TEST SUITE")
    print("=" * 65)

    unittest.main(verbosity=2)