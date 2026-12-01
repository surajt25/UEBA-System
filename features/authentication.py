
"""
UEBA-VELOX: Windows Authentication Feature Extractor.

Transforms Windows authentication events into numerical
behavioral features for the centralized Feature Store.

Supported events:
    4624 - Successful logon
    4625 - Failed logon

Raw security events are not persisted.
"""

import logging

from dataclasses import dataclass
from typing import Optional

from storage.feature_store import FeatureStore, FeatureStoreResult


logger = logging.getLogger(__name__)


# 1. AUTHENTICATION EVENT CONFIGURATION

SUCCESS_EVENT_CODE = "4624"
FAILURE_EVENT_CODE = "4625"
LOGOFF_EVENT_CODE = "4634"

SUPPORTED_EVENT_CODES = {
    SUCCESS_EVENT_CODE,
    FAILURE_EVENT_CODE,
    LOGOFF_EVENT_CODE
}

WRONG_PASSWORD_SUBSTATUS = "0xc000006a"


# 2. EXTRACTION RESULT

@dataclass(frozen=True)
class AuthenticationBatchResult:

    received_events: int
    authentication_events: int
    ignored_events: int
    processed_events: int
    new_events: int
    duplicate_events: int
    feature_rows_updated: int


# 3. AUTHENTICATION FEATURE EXTRACTOR

class AuthenticationFeatureExtractor:

    def __init__(
        self,
        source_id: str,
        feature_store: Optional[FeatureStore] = None
    ):
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("Source ID cannot be empty.")

        self.source_id = source_id.strip()

        self.feature_store = (
            feature_store
            if feature_store is not None
            else FeatureStore()
        )

    # 4. HELPER METHODS

    @staticmethod
    def _get_nested(data: dict, *keys, default=None):

        current = data

        for key in keys:

            if not isinstance(current, dict):
                return default

            current = current.get(key)

            if current is None:
                return default

        return current

    @staticmethod
    def _normalize_text(value):

        if not isinstance(value, str):
            return None

        value = value.strip()

        if not value:
            return None

        return value

    # 5. AUTHENTICATION EVENT IDENTIFICATION

    def _is_authentication_event(self, source: dict) -> bool:

        event_code = str(
            self._get_nested(source, "event", "code", default="")
        ).strip()

        return event_code in SUPPORTED_EVENT_CODES


    # 6. USER ENTITY IDENTIFICATION

    def _get_user_identity(self, source: dict):

        event_data = self._get_nested(
            source,
            "winlog",
            "event_data",
            default={}
        )

        # Priority 1: Raw Windows target identity.
        # TargetUserName represents the account being authenticated.

        target_username = self._normalize_text(
            event_data.get("TargetUserName")
        )

        target_domain = self._normalize_text(
            event_data.get("TargetDomainName")
        )

        if target_username:

            username = target_username.casefold()

            if target_domain:
                return (
                    f"{target_domain.casefold()}\\{username}"
                )

            return username

        # Priority 2: ECS normalized user identity.
        # Use this only when the raw target username is unavailable.

        username = self._normalize_text(
            self._get_nested(source, "user", "name")
        )

        domain = self._normalize_text(
            self._get_nested(source, "user", "domain")
        )

        if not username:
            return None

        username = username.casefold()

        if domain:
            return f"{domain.casefold()}\\{username}"

        return username
    
    
    # 7. HOST ENTITY IDENTIFICATION

    def _get_host_identity(self, source: dict):

        hostname = (
            self._get_nested(source, "host", "name")
            or self._get_nested(source, "host", "hostname")
        )

        hostname = self._normalize_text(hostname)

        if hostname:
            return hostname.casefold()

        return None

    # 8. AUTHENTICATION FEATURE CALCULATION

    def _calculate_features(self, source: dict) -> dict:

        event_code = str(
            self._get_nested(source, "event", "code", default="")
        ).strip()

        outcome = self._get_nested(
            source,
            "event",
            "outcome"
        )

        # Determine expected outcome from Windows Event ID.

        expected_outcome = {
            SUCCESS_EVENT_CODE: "success",
            FAILURE_EVENT_CODE: "failure",
            LOGOFF_EVENT_CODE: "success"
        }.get(event_code)

        if expected_outcome is None:
            raise ValueError(
                f"Unsupported authentication event code: {event_code}"
            )

        # Infer outcome when ECS outcome is missing.

        if outcome is None:
            outcome = expected_outcome

        outcome = str(outcome).strip().lower()

        if outcome not in ("success", "failure"):
            raise ValueError(
                f"Unexpected authentication outcome: {outcome}"
            )

        # Reject contradictory event classifications.

        if outcome != expected_outcome:
            raise ValueError(
                f"Authentication outcome mismatch: "
                f"Event ID {event_code} expects "
                f"'{expected_outcome}', received '{outcome}'."
            )

        # Extract Windows LogonType.

        logon_type = str(
            self._get_nested(
                source,
                "winlog",
                "event_data",
                "LogonType",
                default=""
            )
        ).strip()

        substatus = str(
            self._get_nested(
                source,
                "winlog",
                "event_data",
                "SubStatus",
                default=""
            )
        ).strip().lower()

        # --------------------------------------------------
        # A. EVENT ID 4634: SUCCESSFUL LOGOFF
        # --------------------------------------------------

        if event_code == LOGOFF_EVENT_CODE:

            logoff_type_features = {
                "0": "system_logoffs",
                "2": "interactive_logoffs",
                "3": "network_logoffs",
                "4": "batch_logoffs",
                "5": "service_logoffs",
                "7": "unlock_logoffs",
                "8": "network_cleartext_logoffs",
                "9": "new_credentials_logoffs",
                "10": "remote_interactive_logoffs",
                "11": "cached_interactive_logoffs",
                "12": "cached_remote_interactive_logoffs",
                "13": "cached_unlock_logoffs"
            }

            # Initialize logoff feature vector.

            features = {
                "authentication_events": 1,
                "successful_logons": 0,
                "failed_logons": 0,
                "failed_password_attempts": 0,
                "logoff_events": 1
            }

            # Initialize all logoff categories.

            for feature_name in logoff_type_features.values():
                features[feature_name] = 0

            # Classify logoff by Windows LogonType.

            feature_name = logoff_type_features.get(logon_type)

            if feature_name:
                features[feature_name] = 1

            return features

        # --------------------------------------------------
        # B. EVENT ID 4624 / 4625: LOGON EVENTS
        # --------------------------------------------------

        logon_type_features = {
            "0": "system_logons",
            "2": "interactive_logons",
            "3": "network_logons",
            "4": "batch_logons",
            "5": "service_logons",
            "7": "unlock_logons",
            "8": "network_cleartext_logons",
            "9": "new_credentials_logons",
            "10": "remote_interactive_logons",
            "11": "cached_interactive_logons",
            "12": "cached_remote_interactive_logons",
            "13": "cached_unlock_logons"
        }

        features = {
            "authentication_events": 1,
            "successful_logons": int(outcome == "success"),
            "failed_logons": int(outcome == "failure"),
            "failed_password_attempts": int(
                outcome == "failure"
                and substatus == WRONG_PASSWORD_SUBSTATUS
            ),
            "logoff_events": 0
        }

        # Initialize all logon categories.

        for feature_name in logon_type_features.values():
            features[feature_name] = 0

        # Classify logon by Windows LogonType.

        feature_name = logon_type_features.get(logon_type)

        if feature_name:
            features[feature_name] = 1

        return features


    # 9. EVENT TRANSFORMATION

    def _transform_event(self, hit: dict):

        if not isinstance(hit, dict):
            raise ValueError("Elasticsearch hit must be a dictionary.")

        document_id = hit.get("_id")
        source = hit.get("_source")

        if not isinstance(document_id, str) or not document_id.strip():
            raise ValueError("Elasticsearch document ID is missing.")

        if not isinstance(source, dict):
            raise ValueError("Elasticsearch document source is invalid.")

        if not self._is_authentication_event(source):
            return None

        event_timestamp = source.get("@timestamp")

        if not event_timestamp:
            raise ValueError(
                "Authentication event is missing @timestamp."
            )

        features = self._calculate_features(source)

        entity_features = []

        # USER ENTITY
        user_identity = self._get_user_identity(source)

        if user_identity:

            entity_features.append({
                "entity_type": "user",
                "entity_id": user_identity,
                "features": features.copy()
            })

        # HOST ENTITY
        host_identity = self._get_host_identity(source)

        if host_identity:

            entity_features.append({
                "entity_type": "host",
                "entity_id": host_identity,
                "features": features.copy()
            })

        # An event without a user or host cannot be
        # associated with a behavioral entity.
        if not entity_features:
            return None

        return {
            "source_id": self.source_id,
            "document_id": document_id,
            "event_timestamp": event_timestamp,
            "entity_features": entity_features
        }

    # 10. BATCH PROCESSING

    def process_batch(
        self,
        hits: list[dict]
    ) -> AuthenticationBatchResult:

        if not isinstance(hits, list):
            raise ValueError("Batch must be a list.")

        transformed_events = []

        ignored_events = 0
        authentication_events = 0

        for hit in hits:

            if not isinstance(hit, dict):
                raise ValueError(
                    "Every Elasticsearch hit must be a dictionary."
                )

            source = hit.get("_source")

            if not isinstance(source, dict):
                raise ValueError(
                    "Elasticsearch hit contains an invalid _source."
                )

            if not self._is_authentication_event(source):
                ignored_events += 1
                continue

            authentication_events += 1

            transformed = self._transform_event(hit)

            if transformed is None:
                ignored_events += 1
                continue

            transformed_events.append(transformed)

        # Do not open a Feature Store transaction
        # when there are no valid authentication events.
        if not transformed_events:

            return AuthenticationBatchResult(
                received_events=len(hits),
                authentication_events=authentication_events,
                ignored_events=ignored_events,
                processed_events=0,
                new_events=0,
                duplicate_events=0,
                feature_rows_updated=0
            )

        # Delegate deduplication, pseudonymization,
        # aggregation and persistence to the Feature Store.
        store_result: FeatureStoreResult = (
            self.feature_store.process_batch(
                transformed_events
            )
        )

        result = AuthenticationBatchResult(
            received_events=len(hits),
            authentication_events=authentication_events,
            ignored_events=ignored_events,
            processed_events=len(transformed_events),
            new_events=store_result.new_events,
            duplicate_events=store_result.duplicate_events,
            feature_rows_updated=store_result.feature_rows_updated
        )

        logger.info(
            "Authentication batch processed | "
            "Received: %s | Authentication: %s | "
            "New: %s | Duplicates: %s | Feature rows: %s",
            result.received_events,
            result.authentication_events,
            result.new_events,
            result.duplicate_events,
            result.feature_rows_updated
        )

        return result
