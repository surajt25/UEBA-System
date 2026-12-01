
"""
UEBA-VELOX: Behavioral Feature Store.

Stores derived numerical behavioral features.
Does not store complete raw security events.

Features:
1. HMAC-based entity pseudonymization.
2. Event deduplication.
3. Time-window feature aggregation.
4. Atomic batch processing.
5. Persistent SQLite storage.
"""

import hashlib
import hmac
import json
import logging
import math
import re
import sqlite3

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from config.settings import settings


logger = logging.getLogger(__name__)


# 1. FEATURE STORE RESULT

@dataclass(frozen=True)
class FeatureStoreResult:

    received_events: int
    new_events: int
    duplicate_events: int
    feature_rows_updated: int


# 2. FEATURE STORE

class FeatureStore:

    def __init__(
        self,
        db_path: Optional[Path] = None,
        hmac_key: Optional[str] = None
    ):

        self.db_path = Path(
            db_path or settings.ingestion.checkpoint_db_path
        ).expanduser()

        key = (
            hmac_key
            if hmac_key is not None
            else settings.feature_store.hmac_key
        )

        if not isinstance(key, str) or len(key.encode("utf-8")) < 32:
            raise ValueError(
                "Feature Store HMAC key must contain "
                "at least 32 bytes."
            )

        self._hmac_key = key.encode("utf-8")

        self.window_minutes = (
            settings.feature_store.default_window_minutes
        )

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.initialize_database()


    # 3. DATABASE CONNECTION
    def _connect(self):

        connection = sqlite3.connect(
            str(self.db_path),
            timeout=30
        )

        connection.row_factory = sqlite3.Row

        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    # 4. DATABASE INITIALIZATION

    def initialize_database(self):

        with self._connect() as connection:

            connection.execute("""
                CREATE TABLE IF NOT EXISTS processed_events (

                    source_id TEXT NOT NULL,

                    document_id_hash TEXT NOT NULL,

                    event_timestamp TEXT NOT NULL,

                    processed_at TEXT NOT NULL,

                    PRIMARY KEY (
                        source_id,
                        document_id_hash
                    )

                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_processed_events_timestamp

                ON processed_events(event_timestamp)
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS entity_feature_windows (

                    id INTEGER PRIMARY KEY AUTOINCREMENT,

                    source_id TEXT NOT NULL,

                    entity_type TEXT NOT NULL,

                    entity_key_hash TEXT NOT NULL,

                    window_start TEXT NOT NULL,

                    window_end TEXT NOT NULL,

                    event_count INTEGER NOT NULL DEFAULT 0,

                    features_json TEXT NOT NULL,

                    created_at TEXT NOT NULL,

                    updated_at TEXT NOT NULL,

                    UNIQUE (
                        source_id,
                        entity_type,
                        entity_key_hash,
                        window_start
                    )

                )
            """)
            
            
            # Authentication session lifecycle storage.
            # Session identity is scoped to source + host + Logon ID.
            # Only one active session may exist for that combination.
            # Completed sessions remain available for historical analysis.

            session_table = connection.execute("""
                SELECT sql
                FROM sqlite_master
                WHERE type = 'table'
                AND name = 'authentication_sessions'
            """).fetchone()
            
            normalized_schema = (
                " ".join(session_table["sql"].lower().split())
                if session_table is not None
                else ""
            )

            old_schema = (
                "unique ( source_id, session_key_hash )"
                in normalized_schema
            )

            if old_schema:

                logger.info(
                    "Migrating authentication session schema."
                )

                connection.execute("""
                    CREATE TABLE authentication_sessions_new (

                        id INTEGER PRIMARY KEY AUTOINCREMENT,

                        source_id TEXT NOT NULL,

                        session_key_hash TEXT NOT NULL,

                        user_key_hash TEXT NOT NULL,

                        host_key_hash TEXT NOT NULL,

                        logon_type TEXT,

                        started_at TEXT NOT NULL,

                        ended_at TEXT,

                        status TEXT NOT NULL DEFAULT 'active',

                        created_at TEXT NOT NULL,

                        updated_at TEXT NOT NULL,

                        CHECK (
                            status IN ('active', 'completed')
                        ),

                        CHECK (
                            (status = 'active' AND ended_at IS NULL)
                            OR
                            (status = 'completed' AND ended_at IS NOT NULL)
                        )
                    )
                """)

                connection.execute("""
                    INSERT INTO authentication_sessions_new (
                        id,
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
                    SELECT
                        id,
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
                    FROM authentication_sessions
                """)

                connection.execute("""
                    DROP TABLE authentication_sessions
                """)

                connection.execute("""
                    ALTER TABLE authentication_sessions_new
                    RENAME TO authentication_sessions
                """)

            else:

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS authentication_sessions (

                        id INTEGER PRIMARY KEY AUTOINCREMENT,

                        source_id TEXT NOT NULL,

                        session_key_hash TEXT NOT NULL,

                        user_key_hash TEXT NOT NULL,

                        host_key_hash TEXT NOT NULL,

                        logon_type TEXT,

                        started_at TEXT NOT NULL,

                        ended_at TEXT,

                        status TEXT NOT NULL DEFAULT 'active',

                        created_at TEXT NOT NULL,

                        updated_at TEXT NOT NULL,

                        CHECK (
                            status IN ('active', 'completed')
                        ),

                        CHECK (
                            (status = 'active' AND ended_at IS NULL)
                            OR
                            (status = 'completed' AND ended_at IS NOT NULL)
                        )
                    )
                """)


            # Session lookup index.
            # 1. Prevent duplicate active sessions.
            # Completed sessions do not block future Logon ID reuse.
            connection.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS
                idx_authentication_active_session_unique

                ON authentication_sessions(
                    source_id,
                    host_key_hash,
                    session_key_hash
                )
                WHERE status = 'active'
            """)

            # 2. Optimize host and session-based lookups.
            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_authentication_host_lookup

                ON authentication_sessions(
                    source_id,
                    host_key_hash,
                    session_key_hash,
                    status
                )
            """)

            # 3. Optimize user-based behavioral analysis.
            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_authentication_user_lookup

                ON authentication_sessions(
                    source_id,
                    user_key_hash,
                    status
                )
            """)
            
            

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_entity_feature_lookup

                ON entity_feature_windows(
                    source_id,
                    entity_type,
                    window_start
                )
            """)

        logger.info(
            "Feature Store initialized: %s",
            self.db_path
        )


    # 5. IDENTIFIER PSEUDONYMIZATION

    def _hash_identifier(
        self,
        value: str,
        purpose: str
    ) -> str:

        message = f"{purpose}:{value}".encode("utf-8")

        return hmac.new(
            self._hmac_key,
            message,
            hashlib.sha256
        ).hexdigest()


    # 6. TIMESTAMP NORMALIZATION

    @staticmethod
    def _parse_timestamp(value, field_name):

        if isinstance(value, str):

            try:
                value = datetime.fromisoformat(
                    value.replace("Z", "+00:00")
                )

            except ValueError as exc:
                raise ValueError(
                    f"Invalid timestamp: {field_name}"
                ) from exc

        if not isinstance(value, datetime):
            raise ValueError(
                f"{field_name} must be a datetime or ISO string."
            )

        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                f"{field_name} must include timezone information."
            )

        return value.astimezone(timezone.utc)

    # 7. TIME WINDOW GENERATION

    def _get_window(self, event_timestamp):

        window_seconds = self.window_minutes * 60

        timestamp_seconds = event_timestamp.timestamp()

        window_start_seconds = (
            math.floor(timestamp_seconds / window_seconds)
            * window_seconds
        )

        window_start = datetime.fromtimestamp(
            window_start_seconds,
            tz=timezone.utc
        )

        window_end = window_start + timedelta(
            minutes=self.window_minutes
        )

        return (
            window_start.isoformat(),
            window_end.isoformat()
        )


    # 8. EVENT VALIDATION

    def _prepare_event(self, event):

        if not isinstance(event, dict):
            raise ValueError("Each event must be a dictionary.")

        source_id = event.get("source_id")
        document_id = event.get("document_id")

        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("Invalid source ID.")

        if not isinstance(document_id, str) or not document_id.strip():
            raise ValueError("Invalid document ID.")

        timestamp = self._parse_timestamp(
            event.get("event_timestamp"),
            "event_timestamp"
        )

        entity_features = event.get("entity_features")

        if not isinstance(entity_features, list):
            raise ValueError(
                "entity_features must be a list."
            )

        window_start, window_end = self._get_window(timestamp)

        prepared_entities = []
        seen_entities = set()

        for item in entity_features:

            if not isinstance(item, dict):
                raise ValueError(
                    "Each entity feature must be a dictionary."
                )

            entity_type = item.get("entity_type")
            entity_id = item.get("entity_id")
            features = item.get("features")

            if not isinstance(entity_type, str) or not entity_type.strip():
                raise ValueError("Invalid entity type.")

            if not isinstance(entity_id, str) or not entity_id.strip():
                raise ValueError("Invalid entity identifier.")

            if not isinstance(features, dict) or not features:
                raise ValueError(
                    "Entity features must be a non-empty dictionary."
                )

            entity_type = entity_type.strip().lower()

            entity_identity = (entity_type, entity_id)

            if entity_identity in seen_entities:
                raise ValueError(
                    "Duplicate entity entry within one event."
                )

            seen_entities.add(entity_identity)

            validated_features = {}

            for name, value in features.items():

                if (
                    not isinstance(name, str)
                    or not re.fullmatch(
                        r"[a-z][a-z0-9_]{0,63}",
                        name
                    )
                ):
                    raise ValueError(
                        f"Invalid feature name: {name}"
                    )

                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(value)
                ):
                    raise ValueError(
                        f"Feature '{name}' must be a finite number."
                    )

                validated_features[name] = value

            prepared_entities.append({
                "entity_type": entity_type,
                "entity_key_hash": self._hash_identifier(
                    entity_id,
                    "entity"
                ),
                "window_start": window_start,
                "window_end": window_end,
                "features": validated_features
            })

        return {
            "source_id": source_id.strip(),
            "document_id_hash": self._hash_identifier(
                document_id,
                "document"
            ),
            "event_timestamp": timestamp.isoformat(),
            "entity_features": prepared_entities
        }


    # 9. BATCH PROCESSING

    def process_batch(self, events: list[dict]) -> FeatureStoreResult:

        if not isinstance(events, list):
            raise ValueError("Events must be provided as a list.")

        # Validate before opening the database transaction.
        prepared_events = [
            self._prepare_event(event)
            for event in events
        ]

        new_events = 0
        duplicate_events = 0
        feature_rows_updated = 0

        processed_at = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:

            # One atomic transaction for the entire batch.
            connection.execute("BEGIN IMMEDIATE")

            for event in prepared_events:

                cursor = connection.execute("""
                    INSERT OR IGNORE INTO processed_events (
                        source_id,
                        document_id_hash,
                        event_timestamp,
                        processed_at
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    event["source_id"],
                    event["document_id_hash"],
                    event["event_timestamp"],
                    processed_at
                ))

                # Event already exists.
                if cursor.rowcount == 0:
                    duplicate_events += 1
                    continue

                new_events += 1

                for entity in event["entity_features"]:

                    key = (
                        event["source_id"],
                        entity["entity_type"],
                        entity["entity_key_hash"],
                        entity["window_start"]
                    )

                    row = connection.execute("""
                        SELECT id, event_count, features_json
                        FROM entity_feature_windows
                        WHERE
                            source_id = ?
                            AND entity_type = ?
                            AND entity_key_hash = ?
                            AND window_start = ?
                    """, key).fetchone()

                    if row is None:

                        connection.execute("""
                            INSERT INTO entity_feature_windows (
                                source_id,
                                entity_type,
                                entity_key_hash,
                                window_start,
                                window_end,
                                event_count,
                                features_json,
                                created_at,
                                updated_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """, (
                            event["source_id"],
                            entity["entity_type"],
                            entity["entity_key_hash"],
                            entity["window_start"],
                            entity["window_end"],
                            1,
                            json.dumps(
                                entity["features"],
                                allow_nan=False
                            ),
                            processed_at,
                            processed_at
                        ))

                    else:

                        existing_features = json.loads(
                            row["features_json"]
                        )

                        for name, value in entity["features"].items():

                            existing_features[name] = (
                                existing_features.get(name, 0) + value
                            )

                        connection.execute("""
                            UPDATE entity_feature_windows
                            SET
                                event_count = event_count + 1,
                                features_json = ?,
                                updated_at = ?
                            WHERE id = ?
                        """, (
                            json.dumps(
                                existing_features,
                                allow_nan=False
                            ),
                            processed_at,
                            row["id"]
                        ))

                    feature_rows_updated += 1

        result = FeatureStoreResult(
            received_events=len(events),
            new_events=new_events,
            duplicate_events=duplicate_events,
            feature_rows_updated=feature_rows_updated
        )

        logger.info(
            "Feature batch processed | New: %s | "
            "Duplicates: %s | Feature rows: %s",
            new_events,
            duplicate_events,
            feature_rows_updated
        )

        return result

    # 10. ENTITY FEATURE RETRIEVAL
    def get_entity_windows(
        self,
        source_id: str,
        entity_type: str,
        entity_id: str
    ):

        entity_hash = self._hash_identifier(
            entity_id,
            "entity"
        )

        with self._connect() as connection:

            rows = connection.execute("""
                SELECT
                    source_id,
                    entity_type,
                    window_start,
                    window_end,
                    event_count,
                    features_json,
                    created_at,
                    updated_at
                FROM entity_feature_windows
                WHERE
                    source_id = ?
                    AND entity_type = ?
                    AND entity_key_hash = ?
                ORDER BY window_start ASC
            """, (
                source_id,
                entity_type.strip().lower(),
                entity_hash
            )).fetchall()

        results = []

        for row in rows:

            item = dict(row)

            item["features"] = json.loads(
                item.pop("features_json")
            )

            results.append(item)

        return results
