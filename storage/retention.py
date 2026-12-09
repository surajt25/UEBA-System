"""
UEBA-VELOX: Feature Store Data Retention and Integrity Checks.

Applies configurable retention policies to derived feature tables,
deduplication caches, completed sessions, and entity metadata without
touching production Elasticsearch data.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from typing import Iterator, Optional


@dataclass(frozen=True)
class RetentionPolicy:
    """Configurable retention windows (in days) for local SQLite tables."""

    processed_events_days: int = 180
    feature_windows_days: int = 180
    distinct_sets_days: int = 90
    completed_sessions_days: int = 180
    entity_registry_days: int = 180
    coverage_days: int = 180

    def __post_init__(self) -> None:
        for field_name in (
            "processed_events_days",
            "feature_windows_days",
            "distinct_sets_days",
            "completed_sessions_days",
            "entity_registry_days",
            "coverage_days",
        ):
            if getattr(self, field_name) <= 0:
                raise ValueError(f"{field_name} must be positive.")


@dataclass(frozen=True)
class RetentionResult:
    """Counts of expired rows removed across local tables."""

    executed_at: str
    deleted_processed_events: int
    deleted_feature_windows: int
    deleted_behavioral_windows: int
    deleted_distinct_sets: int
    deleted_completed_sessions: int
    deleted_entity_registry: int
    deleted_entity_relationships: int


class RetentionManager:
    """Enforces retention policies and SQLite integrity checks."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path).expanduser()

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table_name,),
        ).fetchone()
        return row is not None

    def apply_retention(
        self,
        policy: Optional[RetentionPolicy] = None,
        reference_time: Optional[datetime] = None,
        vacuum: bool = False,
        keep_dedup_consistent: bool = True,
    ) -> RetentionResult:
        """Delete expired records atomically according to the retention policy."""

        active_policy = policy if policy is not None else RetentionPolicy()
        now = (
            reference_time.astimezone(timezone.utc)
            if reference_time is not None
            else datetime.now(timezone.utc)
        )
        if now.tzinfo is None:
            raise ValueError("reference_time must be timezone-aware.")

        eff_processed_days = (
            max(active_policy.processed_events_days, active_policy.feature_windows_days)
            if keep_dedup_consistent
            else active_policy.processed_events_days
        )
        cutoffs = {
            "processed": (now - timedelta(days=eff_processed_days)).isoformat(),
            "windows": (now - timedelta(days=active_policy.feature_windows_days)).isoformat(),
            "distinct": (now - timedelta(days=active_policy.distinct_sets_days)).isoformat(),
            "sessions": (now - timedelta(days=active_policy.completed_sessions_days)).isoformat(),
            "entities": (now - timedelta(days=active_policy.entity_registry_days)).isoformat(),
            "coverage": (now - timedelta(days=active_policy.coverage_days)).isoformat(),
        }

        deleted = {
            "processed": 0,
            "feature_windows": 0,
            "behavioral_windows": 0,
            "distinct_sets": 0,
            "sessions": 0,
            "entity_registry": 0,
            "entity_relationships": 0,
        }

        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")

            if self._table_exists(conn, "processed_events"):
                cur = conn.execute(
                    "DELETE FROM processed_events WHERE event_timestamp < ?",
                    (cutoffs["processed"],),
                )
                deleted["processed"] = cur.rowcount

            if self._table_exists(conn, "entity_feature_windows"):
                cur = conn.execute(
                    "DELETE FROM entity_feature_windows WHERE window_end < ?",
                    (cutoffs["windows"],),
                )
                deleted["feature_windows"] = cur.rowcount

            if self._table_exists(conn, "entity_behavioral_windows"):
                cur = conn.execute(
                    "DELETE FROM entity_behavioral_windows WHERE window_end < ?",
                    (cutoffs["windows"],),
                )
                deleted["behavioral_windows"] = cur.rowcount

            if self._table_exists(conn, "entity_window_distinct_sets"):
                cur = conn.execute(
                    "DELETE FROM entity_window_distinct_sets WHERE window_end < ?",
                    (cutoffs["distinct"],),
                )
                deleted["distinct_sets"] = cur.rowcount

            if self._table_exists(conn, "authentication_sessions"):
                cur = conn.execute(
                    """
                    DELETE FROM authentication_sessions
                    WHERE status = 'completed' AND ended_at < ?
                    """,
                    (cutoffs["sessions"],),
                )
                deleted["sessions"] = cur.rowcount

            if self._table_exists(conn, "entity_registry"):
                cur = conn.execute(
                    "DELETE FROM entity_registry WHERE last_seen_at < ?",
                    (cutoffs["entities"],),
                )
                deleted["entity_registry"] = cur.rowcount

            if self._table_exists(conn, "entity_relationships"):
                cur = conn.execute(
                    "DELETE FROM entity_relationships WHERE last_seen_at < ?",
                    (cutoffs["entities"],),
                )
                deleted["entity_relationships"] = cur.rowcount

            if self._table_exists(conn, "entity_relationship_buckets"):
                conn.execute(
                    "DELETE FROM entity_relationship_buckets WHERE bucket_start < ?",
                    (cutoffs["entities"],),
                )

            if self._table_exists(conn, "processed_relationship_events"):
                conn.execute(
                    "DELETE FROM processed_relationship_events WHERE event_timestamp < ?",
                    (cutoffs["processed"],),
                )

            if self._table_exists(conn, "analysis_coverage"):
                conn.execute(
                    "DELETE FROM analysis_coverage WHERE slice_end < ?",
                    (cutoffs["coverage"],),
                )

        if vacuum:
            conn = sqlite3.connect(str(self.db_path), timeout=30)
            try:
                conn.execute("VACUUM")
            finally:
                conn.close()

        return RetentionResult(
            executed_at=now.isoformat(),
            deleted_processed_events=deleted["processed"],
            deleted_feature_windows=deleted["feature_windows"],
            deleted_behavioral_windows=deleted["behavioral_windows"],
            deleted_distinct_sets=deleted["distinct_sets"],
            deleted_completed_sessions=deleted["sessions"],
            deleted_entity_registry=deleted["entity_registry"],
            deleted_entity_relationships=deleted["entity_relationships"],
        )

    def check_integrity(self) -> dict[str, object]:
        """Run SQLite PRAGMA integrity_check and report table counts."""

        with self._db_session() as conn:
            check_row = conn.execute("PRAGMA integrity_check").fetchone()
            status = check_row[0] if check_row else "unknown"

            tables = [
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
                ).fetchall()
            ]
            counts: dict[str, int] = {}
            for tbl in tables:
                # Table names come strictly from sqlite_master.
                counts[tbl] = conn.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]

        return {
            "ok": status == "ok",
            "integrity_check": status,
            "table_counts": counts,
        }
