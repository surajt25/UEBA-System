
"""
UEBA-VELOX: SQLite Checkpoint Manager.

Manages ingestion checkpoints and execution history.

SQLite stores ingestion metadata only.
Original security logs remain in Elasticsearch.
"""

import logging
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from config.settings import settings


logger = logging.getLogger(__name__)


# 1. DATABASE INITIALIZATION

class CheckpointManager:

    def __init__(self, db_path: Optional[Path] = None):

        self.db_path = Path(
            db_path or settings.ingestion.checkpoint_db_path
        ).expanduser()

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.initialize_database()

    def _connect(self):

        connection = sqlite3.connect(
            str(self.db_path),
            timeout=30
        )

        connection.row_factory = sqlite3.Row

        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    def initialize_database(self):

        with self._connect() as connection:

            connection.execute("""
                CREATE TABLE IF NOT EXISTS ingestion_checkpoints (

                    source_id TEXT PRIMARY KEY,

                    last_processed_timestamp TEXT,

                    updated_at TEXT NOT NULL,

                    status TEXT NOT NULL DEFAULT 'pending'

                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS ingestion_runs (

                    run_id TEXT PRIMARY KEY,

                    source_id TEXT NOT NULL,

                    started_at TEXT NOT NULL,

                    completed_at TEXT,

                    documents_processed INTEGER NOT NULL DEFAULT 0,

                    batches_processed INTEGER NOT NULL DEFAULT 0,

                    status TEXT NOT NULL,

                    error_message TEXT,

                    FOREIGN KEY (source_id)
                    REFERENCES ingestion_checkpoints(source_id)

                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_ingestion_runs_source

                ON ingestion_runs(source_id)
            """)

        logger.info(
            "Checkpoint database initialized: %s",
            self.db_path
        )


    # 2. SOURCE CHECKPOINT MANAGEMENT

    def register_source(self, source_id: str):

        if not source_id or not source_id.strip():
            raise ValueError("Source ID cannot be empty.")

        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:

            connection.execute("""
                INSERT OR IGNORE INTO ingestion_checkpoints (
                    source_id,
                    last_processed_timestamp,
                    updated_at,
                    status
                )
                VALUES (?, NULL, ?, 'pending')
            """, (source_id, now))

        logger.info("Source registered: %s", source_id)


    def get_checkpoint(self, source_id: str):

        with self._connect() as connection:

            row = connection.execute("""
                SELECT *
                FROM ingestion_checkpoints
                WHERE source_id = ?
            """, (source_id,)).fetchone()

        if row is None:
            return None

        return dict(row)


    def update_checkpoint(
        self,
        source_id: str,
        timestamp: datetime
    ):

        if timestamp.tzinfo is None:
            raise ValueError(
                "Checkpoint timestamp must be timezone-aware."
            )

        now = datetime.now(timezone.utc).isoformat()

        timestamp_value = timestamp.astimezone(
            timezone.utc
        ).isoformat()

        with self._connect() as connection:

            row = connection.execute("""
                SELECT last_processed_timestamp
                FROM ingestion_checkpoints
                WHERE source_id = ?
            """, (source_id,)).fetchone()

            if row is None:
                raise ValueError(
                    f"Source not registered: {source_id}"
                )

            previous = row["last_processed_timestamp"]

            if previous is not None:

                previous_time = datetime.fromisoformat(previous)

                if timestamp.astimezone(timezone.utc) < previous_time:
                    raise ValueError(
                        "Checkpoint cannot move backwards."
                    )

            connection.execute("""
                UPDATE ingestion_checkpoints
                SET
                    last_processed_timestamp = ?,
                    updated_at = ?,
                    status = 'ready'
                WHERE source_id = ?
            """, (timestamp_value, now, source_id))

        logger.info(
            "Checkpoint updated: %s -> %s",
            source_id,
            timestamp_value
        )


    # 3. INGESTION RUN MANAGEMENT

    def start_run(self, source_id: str):

        self.register_source(source_id)

        run_id = str(uuid.uuid4())

        started_at = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:

            connection.execute("""
                INSERT INTO ingestion_runs (
                    run_id,
                    source_id,
                    started_at,
                    status
                )
                VALUES (?, ?, ?, 'running')
            """, (run_id, source_id, started_at))

            connection.execute("""
                UPDATE ingestion_checkpoints
                SET status = 'running'
                WHERE source_id = ?
            """, (source_id,))

        logger.info(
            "Ingestion run started: %s",
            run_id
        )

        return run_id


    def complete_run(
        self,
        run_id: str,
        documents_processed: int,
        batches_processed: int
    ):

        if documents_processed < 0 or batches_processed < 0:
            raise ValueError(
                "Processing counts cannot be negative."
            )

        completed_at = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:

            row = connection.execute("""
                SELECT source_id, status
                FROM ingestion_runs
                WHERE run_id = ?
            """, (run_id,)).fetchone()

            if row is None:
                raise ValueError("Unknown ingestion run.")

            if row["status"] != "running":
                raise ValueError(
                    "Only running ingestion runs can be completed."
                )

            connection.execute("""
                UPDATE ingestion_runs
                SET
                    completed_at = ?,
                    documents_processed = ?,
                    batches_processed = ?,
                    status = 'success'
                WHERE run_id = ?
            """, (
                completed_at,
                documents_processed,
                batches_processed,
                run_id
            ))

            connection.execute("""
                UPDATE ingestion_checkpoints
                SET status = 'ready'
                WHERE source_id = ?
            """, (row["source_id"],))

        logger.info("Ingestion run completed: %s", run_id)


    def fail_run(
        self,
        run_id: str,
        error_message: str
    ):

        completed_at = datetime.now(timezone.utc).isoformat()

        with self._connect() as connection:

            row = connection.execute("""
                SELECT source_id, status
                FROM ingestion_runs
                WHERE run_id = ?
            """, (run_id,)).fetchone()

            if row is None:
                raise ValueError("Unknown ingestion run.")

            if row["status"] != "running":
                raise ValueError(
                    "Only running ingestion runs can fail."
                )

            connection.execute("""
                UPDATE ingestion_runs
                SET
                    completed_at = ?,
                    status = 'failed',
                    error_message = ?
                WHERE run_id = ?
            """, (
                completed_at,
                error_message[:2000],
                run_id
            ))

            connection.execute("""
                UPDATE ingestion_checkpoints
                SET status = 'failed'
                WHERE source_id = ?
            """, (row["source_id"],))

        logger.error(
            "Ingestion run failed: %s",
            run_id
        )


    # 4. INGESTION HISTORY

    def get_run_history(
        self,
        source_id: str,
        limit: int = 10
    ):

        if limit <= 0:
            raise ValueError("History limit must be positive.")

        with self._connect() as connection:

            rows = connection.execute("""
                SELECT *
                FROM ingestion_runs
                WHERE source_id = ?
                ORDER BY started_at DESC
                LIMIT ?
            """, (source_id, limit)).fetchall()

        return [dict(row) for row in rows]


# 5. DEFAULT CHECKPOINT MANAGER

checkpoint_manager = CheckpointManager()
