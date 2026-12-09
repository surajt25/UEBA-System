"""
UEBA-VELOX: SQLite Storage Schema Definitions and Migrations.

Centralizes schema creation for deduplication, single-window and
multi-window behavioral features, pseudonymous distinct-value sets,
and authentication session lifecycles.
"""

import logging
import sqlite3

logger = logging.getLogger(__name__)

DEFAULT_WINDOW_CONFIGS_MINUTES: tuple[int, ...] = (5, 15, 60, 1440, 10080)


def initialize_feature_store_schema(connection: sqlite3.Connection) -> None:
    """Initialize or migrate all Feature Store tables and indexes."""

    connection.execute("""
        CREATE TABLE IF NOT EXISTS processed_events (
            source_id TEXT NOT NULL,
            document_id_hash TEXT NOT NULL,
            event_timestamp TEXT NOT NULL,
            processed_at TEXT NOT NULL,
            PRIMARY KEY (source_id, document_id_hash)
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_processed_events_timestamp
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
            UNIQUE (source_id, entity_type, entity_key_hash, window_start)
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_entity_feature_lookup
        ON entity_feature_windows(source_id, entity_type, window_start)
    """)

    # Multi-window behavioral storage (5m, 15m, 1h, 24h, 7d).
    connection.execute("""
        CREATE TABLE IF NOT EXISTS entity_behavioral_windows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_key_hash TEXT NOT NULL,
            window_minutes INTEGER NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            event_count INTEGER NOT NULL DEFAULT 0,
            counters_json TEXT NOT NULL,
            extremes_json TEXT NOT NULL DEFAULT '{}',
            agg_distinct_counts_json TEXT NOT NULL DEFAULT '{}',
            aggregation_origin TEXT NOT NULL DEFAULT 'events',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (
                source_id,
                entity_type,
                entity_key_hash,
                window_minutes,
                window_start
            )
        )
    """)

    existing_win_cols = {
        row[1]
        for row in connection.execute("PRAGMA table_info(entity_behavioral_windows)").fetchall()
    }
    if "agg_distinct_counts_json" not in existing_win_cols:
        connection.execute(
            "ALTER TABLE entity_behavioral_windows ADD COLUMN agg_distinct_counts_json TEXT NOT NULL DEFAULT '{}'"
        )
    if "aggregation_origin" not in existing_win_cols:
        connection.execute(
            "ALTER TABLE entity_behavioral_windows ADD COLUMN aggregation_origin TEXT NOT NULL DEFAULT 'events'"
        )

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_behavioral_windows_lookup
        ON entity_behavioral_windows(
            source_id,
            entity_type,
            entity_key_hash,
            window_minutes,
            window_start
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_behavioral_windows_end
        ON entity_behavioral_windows(window_end)
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_behavioral_windows_hash_win
        ON entity_behavioral_windows(entity_key_hash, window_minutes, window_start DESC)
    """)

    # Pseudonymous distinct-item tracking per entity window (stores HMAC hashes only).
    connection.execute("""
        CREATE TABLE IF NOT EXISTS entity_window_distinct_sets (
            source_id TEXT NOT NULL,
            entity_type TEXT NOT NULL,
            entity_key_hash TEXT NOT NULL,
            window_minutes INTEGER NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            metric_name TEXT NOT NULL,
            value_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (
                source_id,
                entity_type,
                entity_key_hash,
                window_minutes,
                window_start,
                metric_name,
                value_hash
            )
        )
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_distinct_sets_window_end
        ON entity_window_distinct_sets(window_end)
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_distinct_sets_hash_win
        ON entity_window_distinct_sets(entity_key_hash, window_minutes, source_id, window_start, metric_name)
    """)

    _initialize_authentication_sessions_table(connection)


def _initialize_authentication_sessions_table(connection: sqlite3.Connection) -> None:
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

    old_schema = "unique ( source_id, session_key_hash )" in normalized_schema

    if old_schema:
        logger.info("Migrating authentication session schema.")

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
                CHECK (status IN ('active', 'completed')),
                CHECK (
                    (status = 'active' AND ended_at IS NULL)
                    OR
                    (status = 'completed' AND ended_at IS NOT NULL)
                )
            )
        """)

        connection.execute("""
            INSERT INTO authentication_sessions_new (
                id, source_id, session_key_hash, user_key_hash,
                host_key_hash, logon_type, started_at, ended_at,
                status, created_at, updated_at
            )
            SELECT
                id, source_id, session_key_hash, user_key_hash,
                host_key_hash, logon_type, started_at, ended_at,
                status, created_at, updated_at
            FROM authentication_sessions
        """)

        connection.execute("DROP TABLE authentication_sessions")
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
                CHECK (status IN ('active', 'completed')),
                CHECK (
                    (status = 'active' AND ended_at IS NULL)
                    OR
                    (status = 'completed' AND ended_at IS NOT NULL)
                )
            )
        """)

    connection.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        idx_authentication_active_session_unique
        ON authentication_sessions(source_id, host_key_hash, session_key_hash)
        WHERE status = 'active'
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_authentication_host_lookup
        ON authentication_sessions(source_id, host_key_hash, session_key_hash, status)
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_authentication_user_lookup
        ON authentication_sessions(source_id, user_key_hash, status)
    """)
