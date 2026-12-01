
"""
UEBA-VELOX: Windows Authentication Session Manager.

Manages Windows authentication session lifecycles.

Supported events:
    4624 - Successful logon
    4634 - Successful logoff

Features:
1. HMAC-based session pseudonymization.
2. Host-scoped Windows Logon ID matching.
3. Chronological event processing.
4. Duplicate event rejection.
5. Atomic batch processing.
6. Session lifecycle tracking.
7. Session duration calculation.
8. Active and historical session retrieval.

Raw identifiers are never persisted.
"""

import logging

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from storage.feature_store import FeatureStore


logger = logging.getLogger(__name__)


# 1. WINDOWS EVENT CONFIGURATION

LOGON_EVENT_CODE = "4624"
LOGOFF_EVENT_CODE = "4634"

SUPPORTED_EVENT_CODES = {
    LOGON_EVENT_CODE,
    LOGOFF_EVENT_CODE
}


# 2. SESSION PROCESSING RESULT

@dataclass(frozen=True)
class SessionBatchResult:

    received_events: int
    logon_events: int
    logoff_events: int
    ignored_events: int
    sessions_created: int
    sessions_completed: int
    unmatched_logoffs: int
    duplicate_logons: int
    duplicate_logoffs: int


# 3. AUTHENTICATION SESSION MANAGER

class AuthenticationSessionManager:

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

        self.processed_source_id = (
            f"{self.source_id}:authentication_sessions"
        )

    # 4. HELPER METHODS

    @staticmethod
    def _get_nested(data, *keys, default=None):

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

        return value if value else None

    @staticmethod
    def _parse_timestamp(value):

        if not isinstance(value, str):
            raise ValueError("Invalid session timestamp.")

        try:

            timestamp = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

        except ValueError as exc:

            raise ValueError(
                "Invalid session timestamp."
            ) from exc

        if timestamp.tzinfo is None or timestamp.utcoffset() is None:

            raise ValueError(
                "Session timestamp must include timezone."
            )

        return timestamp.astimezone(timezone.utc)

    @staticmethod
    def _format_timestamp(timestamp):

        return timestamp.astimezone(timezone.utc).isoformat()

    # 5. SESSION ENTITY IDENTIFICATION
    
    def _extract_session_identity(
        self,
        source,
        require_user=True
    ):

        event_data = self._get_nested(
            source,
            "winlog",
            "event_data",
            default={}
        )

        event_code = str(
            self._get_nested(
                source,
                "event",
                "code",
                default=""
            )
        ).strip()

        # Both Event ID 4624 (logon) and Event ID 4634 (logoff)
        # record the authenticated session identity in the Target* fields.

        if event_code not in SUPPORTED_EVENT_CODES:
            return None

        logon_id = self._normalize_text(
            event_data.get("TargetLogonId")
        )

        username = self._normalize_text(
            event_data.get("TargetUserName")
        )

        domain = self._normalize_text(
            event_data.get("TargetDomainName")
        )

        if not username:
            username = self._normalize_text(
                self._get_nested(source, "user", "name")
            )
            if username and not domain:
                domain = self._normalize_text(
                    self._get_nested(source, "user", "domain")
                )

        hostname = (
            self._get_nested(source, "host", "name")
            or self._get_nested(source, "host", "hostname")
        )

        hostname = self._normalize_text(hostname)

        logon_type = self._normalize_text(
            event_data.get("LogonType")
        )

        if not logon_id or not hostname:
            return None

        if require_user and not username:
            return None

        user_identity = None

        if username:

            user_identity = username.casefold()

            if domain:
                user_identity = (
                    f"{domain.casefold()}\\{user_identity}"
                )

        return {
            "logon_id": logon_id.casefold(),
            "user_identity": user_identity,
            "host_identity": hostname.casefold(),
            "logon_type": logon_type
        }


    # 6. SESSION KEY GENERATION
    def _generate_session_hash(self, identity):

        # Windows Logon IDs are host-local.
        # Include source and host in session identity.

        session_identity = (
            f"{self.source_id}:"
            f"{identity['host_identity']}:"
            f"{identity['logon_id']}"
        )

        return self.feature_store._hash_identifier(
            session_identity,
            "windows_session"
        )

    def _generate_host_hash(self, identity):

        return self.feature_store._hash_identifier(
            identity["host_identity"],
            "entity"
        )

    def _generate_user_hash(self, identity):

        return self.feature_store._hash_identifier(
            identity["user_identity"],
            "entity"
        )

    # 7. EVENT PREPARATION

    def _prepare_event(self, hit, position):

        if not isinstance(hit, dict):

            raise ValueError(
                "Elasticsearch hit must be a dictionary."
            )

        document_id = self._normalize_text(
            hit.get("_id")
        )

        source = hit.get("_source")

        if not document_id:

            raise ValueError(
                "Elasticsearch document ID is missing."
            )

        if not isinstance(source, dict):

            raise ValueError(
                "Invalid Elasticsearch document source."
            )

        event_code = str(
            self._get_nested(
                source,
                "event",
                "code",
                default=""
            )
        ).strip()

        if event_code not in SUPPORTED_EVENT_CODES:
            return None

        timestamp = self._parse_timestamp(
            source.get("@timestamp")
        )

        is_logon = event_code == LOGON_EVENT_CODE

        identity = self._extract_session_identity(
            source,
            require_user=is_logon
        )

        if identity is None:

            raise ValueError(
                "Unable to extract required session identity "
                f"for Event ID {event_code}."
            )

        return {
            "position": position,
            "event_code": event_code,
            "document_id": document_id,
            "document_id_hash": (
                self.feature_store._hash_identifier(
                    document_id,
                    "document"
                )
            ),
            "timestamp": timestamp,
            "event_timestamp": self._format_timestamp(timestamp),
            "identity": identity,
            "session_key_hash": self._generate_session_hash(
                identity
            ),
            "host_key_hash": self._generate_host_hash(
                identity
            ),
            "user_key_hash": (
                self._generate_user_hash(identity)
                if identity["user_identity"]
                else None
            )
        }

    # 8. SESSION CREATION - EVENT ID 4624

    @staticmethod
    def _create_session_record(
        connection,
        event,
        source_id,
        processed_at
    ):

        identity = event["identity"]

        cursor = connection.execute("""
            INSERT OR IGNORE INTO authentication_sessions (
                source_id,
                session_key_hash,
                user_key_hash,
                host_key_hash,
                logon_type,
                started_at,
                ended_at,
                status,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, NULL, 'active', ?, ?)
        """, (
            source_id,
            event["session_key_hash"],
            event["user_key_hash"],
            event["host_key_hash"],
            identity["logon_type"],
            event["event_timestamp"],
            processed_at,
            processed_at
        ))

        return cursor.rowcount == 1

    # 9. SESSION COMPLETION - EVENT ID 4634

    @staticmethod
    def _close_session_record(
        connection,
        event,
        source_id,
        processed_at
    ):

        # Find the active session using:
        # Source + Host hash + Session hash.

        row = connection.execute("""
            SELECT
                id,
                started_at
            FROM authentication_sessions
            WHERE
                source_id = ?
                AND host_key_hash = ?
                AND session_key_hash = ?
                AND status = 'active'
        """, (
            source_id,
            event["host_key_hash"],
            event["session_key_hash"]
        )).fetchone()

        if row is None:
            return False

        started_at = datetime.fromisoformat(
            row["started_at"]
        )

        ended_at = event["timestamp"]

        if ended_at < started_at:

            raise ValueError(
                "Logoff timestamp cannot precede "
                "the session start timestamp."
            )

        cursor = connection.execute("""
            UPDATE authentication_sessions
            SET
                ended_at = ?,
                status = 'completed',
                updated_at = ?
            WHERE
                id = ?
                AND status = 'active'
        """, (
            event["event_timestamp"],
            processed_at,
            row["id"]
        ))

        return cursor.rowcount == 1

    # 10. BATCH PROCESSING

    def process_batch(
        self,
        hits: list[dict]
    ) -> SessionBatchResult:

        if not isinstance(hits, list):

            raise ValueError(
                "Batch must be a list."
            )

        prepared_events = []

        ignored_events = 0

        # Validate and prepare events before transaction.

        for position, hit in enumerate(hits):

            event = self._prepare_event(
                hit,
                position
            )

            if event is None:

                ignored_events += 1
                continue

            prepared_events.append(event)

        logon_events = sum(
            event["event_code"] == LOGON_EVENT_CODE
            for event in prepared_events
        )

        logoff_events = sum(
            event["event_code"] == LOGOFF_EVENT_CODE
            for event in prepared_events
        )

        # Process chronologically.
        # For equal timestamps, process logon before logoff.

        prepared_events.sort(
            key=lambda event: (
                event["timestamp"],
                0 if event["event_code"] == LOGON_EVENT_CODE else 1,
                event["position"]
            )
        )

        sessions_created = 0
        sessions_completed = 0
        unmatched_logoffs = 0
        duplicate_logons = 0
        duplicate_logoffs = 0

        processed_at = datetime.now(
            timezone.utc
        ).isoformat()

        with self.feature_store._connect() as connection:

            # Entire batch is one atomic transaction.

            connection.execute("BEGIN IMMEDIATE")


            for event in prepared_events:

                # A. SUCCESSFUL LOGON - EVENT ID 4624

                if event["event_code"] == LOGON_EVENT_CODE:

                    cursor = connection.execute("""
                        INSERT OR IGNORE INTO processed_events (
                            source_id,
                            document_id_hash,
                            event_timestamp,
                            processed_at
                        )
                        VALUES (?, ?, ?, ?)
                    """, (
                        self.processed_source_id,
                        event["document_id_hash"],
                        event["event_timestamp"],
                        processed_at
                    ))

                    if cursor.rowcount == 0:
                        duplicate_logons += 1
                        continue

                    created = self._create_session_record(
                        connection,
                        event,
                        self.source_id,
                        processed_at
                    )

                    if created:
                        sessions_created += 1
                    else:
                        logger.warning(
                            "Active session already exists for "
                            "host and Windows Logon ID; ignoring "
                            "conflicting logon."
                        )
                        duplicate_logons += 1

                # B. SUCCESSFUL LOGOFF - EVENT ID 4634

                elif event["event_code"] == LOGOFF_EVENT_CODE:

                    # First check whether this logoff event
                    # has already been successfully processed.

                    existing_event = connection.execute("""
                        SELECT 1
                        FROM processed_events
                        WHERE
                            source_id = ?
                            AND document_id_hash = ?
                    """, (
                        self.processed_source_id,
                        event["document_id_hash"]
                    )).fetchone()

                    if existing_event is not None:
                        duplicate_logoffs += 1
                        continue

                    # Check whether a corresponding active session exists.

                    active_session = connection.execute("""
                        SELECT 1
                        FROM authentication_sessions
                        WHERE
                            source_id = ?
                            AND host_key_hash = ?
                            AND session_key_hash = ?
                            AND status = 'active'
                        LIMIT 1
                    """, (
                        self.source_id,
                        event["host_key_hash"],
                        event["session_key_hash"]
                    )).fetchone()

                    # IMPORTANT:
                    # Do not permanently record unmatched logoff events.
                    # They must remain eligible for future retries.

                    if active_session is None:
                        unmatched_logoffs += 1
                        continue

                    # A matching active session exists.
                    # Now mark the logoff event as processed.

                    cursor = connection.execute("""
                        INSERT OR IGNORE INTO processed_events (
                            source_id,
                            document_id_hash,
                            event_timestamp,
                            processed_at
                        )
                        VALUES (?, ?, ?, ?)
                    """, (
                        self.processed_source_id,
                        event["document_id_hash"],
                        event["event_timestamp"],
                        processed_at
                    ))

                    if cursor.rowcount == 0:
                        duplicate_logoffs += 1
                        continue

                    completed = self._close_session_record(
                        connection,
                        event,
                        self.source_id,
                        processed_at
                    )

                    if completed:
                        sessions_completed += 1
                    else:
                        unmatched_logoffs += 1

                    

        result = SessionBatchResult(
            received_events=len(hits),
            logon_events=logon_events,
            logoff_events=logoff_events,
            ignored_events=ignored_events,
            sessions_created=sessions_created,
            sessions_completed=sessions_completed,
            unmatched_logoffs=unmatched_logoffs,
            duplicate_logons=duplicate_logons,
            duplicate_logoffs=duplicate_logoffs
        )

        logger.info(
            "Authentication sessions processed | "
            "Created: %s | Completed: %s | "
            "Unmatched logoffs: %s | "
            "Duplicate logons: %s | Duplicate logoffs: %s",
            sessions_created,
            sessions_completed,
            unmatched_logoffs,
            duplicate_logons,
            duplicate_logoffs
        )

        return result

    # 11. INDIVIDUAL EVENT PROCESSING

    def create_session(self, hit: dict) -> bool:

        source = hit.get("_source") if isinstance(hit, dict) else None

        event_code = str(
            self._get_nested(
                source or {},
                "event",
                "code",
                default=""
            )
        ).strip()

        if event_code != LOGON_EVENT_CODE:
            raise ValueError(
                "Session creation only supports Event ID 4624."
            )

        result = self.process_batch([hit])

        return result.sessions_created == 1

    def close_session(self, hit: dict) -> bool:

        source = hit.get("_source") if isinstance(hit, dict) else None

        event_code = str(
            self._get_nested(
                source or {},
                "event",
                "code",
                default=""
            )
        ).strip()

        if event_code != LOGOFF_EVENT_CODE:
            raise ValueError(
                "Session closure only supports Event ID 4634."
            )

        result = self.process_batch([hit])

        return result.sessions_completed == 1
    
    
    # 12. SESSION RETRIEVAL

    @staticmethod
    def _format_session_row(row):

        item = dict(row)

        started_at = datetime.fromisoformat(
            item["started_at"]
        )

        ended_at = (
            datetime.fromisoformat(item["ended_at"])
            if item["ended_at"]
            else None
        )

        item["duration_seconds"] = (
            (ended_at - started_at).total_seconds()
            if ended_at is not None
            else None
        )

        # Do not expose pseudonymous identifiers unnecessarily.

        item.pop("session_key_hash", None)
        item.pop("user_key_hash", None)
        item.pop("host_key_hash", None)

        return item

    def get_active_sessions(self):

        with self.feature_store._connect() as connection:

            rows = connection.execute("""
                SELECT
                    source_id,
                    logon_type,
                    started_at,
                    ended_at,
                    status,
                    created_at,
                    updated_at
                FROM authentication_sessions
                WHERE
                    source_id = ?
                    AND status = 'active'
                ORDER BY started_at ASC
            """, (
                self.source_id,
            )).fetchall()

        return [
            self._format_session_row(row)
            for row in rows
        ]

    def get_session_history(self):

        with self.feature_store._connect() as connection:

            rows = connection.execute("""
                SELECT
                    source_id,
                    logon_type,
                    started_at,
                    ended_at,
                    status,
                    created_at,
                    updated_at
                FROM authentication_sessions
                WHERE source_id = ?
                ORDER BY started_at ASC
            """, (
                self.source_id,
            )).fetchall()

        return [
            self._format_session_row(row)
            for row in rows
        ]


# 13. DEFAULT SESSION MANAGER
# Instantiate explicitly when required.
