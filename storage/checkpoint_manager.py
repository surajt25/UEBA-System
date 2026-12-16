
"""
UEBA-VELOX: SQLite Checkpoint Manager.

Manages ingestion checkpoints and execution history.

SQLite stores ingestion metadata only.
Original security logs remain in Elasticsearch.
"""

import json
import logging
import sqlite3
import threading
import uuid

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional, Sequence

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

        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    def initialize_database(self):

        with self._connect() as connection:
            if str(self.db_path) != ":memory:":
                connection.execute("PRAGMA journal_mode = WAL")
                connection.execute("PRAGMA synchronous = NORMAL")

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

            connection.execute("""
                CREATE TABLE IF NOT EXISTS analysis_coverage (
                    source_id TEXT NOT NULL,
                    feature_version TEXT NOT NULL,
                    detector_id TEXT NOT NULL,
                    slice_start TEXT NOT NULL,
                    slice_end TEXT NOT NULL,
                    status TEXT NOT NULL,
                    events_matched INTEGER NOT NULL DEFAULT 0,
                    buckets_written INTEGER NOT NULL DEFAULT 0,
                    missing_fields_json TEXT NOT NULL DEFAULT '[]',
                    last_error TEXT,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (
                        source_id,
                        feature_version,
                        detector_id,
                        slice_start,
                        slice_end
                    )
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_analysis_coverage_lookup
                ON analysis_coverage(source_id, feature_version, detector_id, slice_start, slice_end)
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

    # 4B. INTERVAL COVERAGE TRACKING (MULTI-RANGE BACKFILL & RETRY)

    COVERED_SLICE_STATUSES = frozenset({"completed", "empty_verified"})
    VALID_COVERAGE_STATUSES = frozenset({
        "completed",
        "empty_verified",
        "incomplete",
        "partial",
        "failed",
        "cancelled",
    })

    @staticmethod
    def _ensure_utc(value: datetime | str, field_name: str) -> datetime:
        if isinstance(value, str):
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        elif isinstance(value, datetime):
            dt = value
        else:
            raise ValueError(f"{field_name} must be a timezone-aware datetime or ISO string.")
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError(f"{field_name} must be timezone-aware.")
        return dt.astimezone(timezone.utc)

    def record_coverage(
        self,
        source_id: str,
        feature_version: str,
        detector_id: str,
        slice_start: datetime | str,
        slice_end: datetime | str,
        status: str,
        events_matched: int = 0,
        buckets_written: int = 0,
        missing_fields: Sequence[str] = (),
        last_error: Optional[str] = None,
    ) -> None:
        """Persist completion/partial/empty status for one half-open UTC slice [slice_start, slice_end)."""

        clean_status = status.strip().lower()
        if clean_status not in self.VALID_COVERAGE_STATUSES:
            raise ValueError(f"Invalid coverage status: {status}")

        start_utc = self._ensure_utc(slice_start, "slice_start")
        end_utc = self._ensure_utc(slice_end, "slice_end")
        if start_utc >= end_utc:
            raise ValueError("slice_start must be strictly earlier than slice_end.")

        s_iso = start_utc.isoformat()
        e_iso = end_utc.isoformat()
        now_iso = datetime.now(timezone.utc).isoformat()
        missing_json = json.dumps(sorted({str(f) for f in missing_fields if f}))
        err_val = str(last_error)[:500] if last_error else None

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if clean_status in self.COVERED_SLICE_STATUSES:
                # Clear superseded incomplete/failed rows strictly contained in this verified slice.
                connection.execute("""
                    DELETE FROM analysis_coverage
                    WHERE source_id = ?
                      AND feature_version = ?
                      AND detector_id = ?
                      AND status NOT IN ('completed', 'empty_verified')
                      AND slice_start >= ?
                      AND slice_end <= ?
                """, (source_id, feature_version, detector_id, s_iso, e_iso))

            connection.execute("""
                INSERT INTO analysis_coverage (
                    source_id, feature_version, detector_id,
                    slice_start, slice_end, status,
                    events_matched, buckets_written, missing_fields_json,
                    last_error, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (source_id, feature_version, detector_id, slice_start, slice_end)
                DO UPDATE SET
                    status = excluded.status,
                    events_matched = excluded.events_matched,
                    buckets_written = excluded.buckets_written,
                    missing_fields_json = excluded.missing_fields_json,
                    last_error = excluded.last_error,
                    updated_at = excluded.updated_at
            """, (
                source_id,
                feature_version,
                detector_id,
                s_iso,
                e_iso,
                clean_status,
                max(0, int(events_matched)),
                max(0, int(buckets_written)),
                missing_json,
                err_val,
                now_iso,
            ))

    def get_coverage(
        self,
        source_id: str,
        feature_version: str,
        detector_id: str,
        range_start: Optional[datetime | str] = None,
        range_end: Optional[datetime | str] = None,
    ) -> list[dict[str, Any]]:
        """List stored coverage records optionally overlapping [range_start, range_end)."""

        clauses = ["source_id = ?", "feature_version = ?", "detector_id = ?"]
        params: list[Any] = [source_id, feature_version, detector_id]
        if range_start is not None:
            clauses.append("slice_end > ?")
            params.append(self._ensure_utc(range_start, "range_start").isoformat())
        if range_end is not None:
            clauses.append("slice_start < ?")
            params.append(self._ensure_utc(range_end, "range_end").isoformat())

        with self._connect() as connection:
            rows = connection.execute(f"""
                SELECT *
                FROM analysis_coverage
                WHERE {' AND '.join(clauses)}
                ORDER BY slice_start ASC
            """, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["missing_fields"] = json.loads(item.pop("missing_fields_json") or "[]")
            except Exception:
                item["missing_fields"] = []
            results.append(item)
        return results

    @staticmethod
    def _merge_intervals(
        intervals: list[tuple[datetime, datetime]]
    ) -> list[tuple[datetime, datetime]]:
        if not intervals:
            return []
        ordered = sorted(intervals, key=lambda pair: (pair[0], pair[1]))
        merged: list[tuple[datetime, datetime]] = [ordered[0]]
        for s, e in ordered[1:]:
            prev_s, prev_e = merged[-1]
            if s <= prev_e:
                merged[-1] = (prev_s, max(prev_e, e))
            else:
                merged.append((s, e))
        return merged

    def plan_slices(
        self,
        source_id: str,
        feature_version: str,
        detector_id: str,
        range_start: datetime,
        range_end: datetime,
        slice_hours: Optional[int] = 24,
        overlap_minutes: int = 15,
        use_existing_coverage: bool = True,
        always_reprocess_tail_overlap: bool = False,
    ) -> dict[str, Any]:
        """
        Compute uncovered / incomplete half-open slices across [range_start, range_end)
        without treating a high-watermark checkpoint as proof of historical coverage.
        """

        req_start = self._ensure_utc(range_start, "range_start")
        req_end = self._ensure_utc(range_end, "range_end")
        if req_start >= req_end:
            raise ValueError("range_start must be earlier than range_end.")

        rows = (
            self.get_coverage(source_id, feature_version, detector_id, req_start, req_end)
            if use_existing_coverage
            else []
        )

        covered_raw: list[tuple[datetime, datetime]] = []
        incomplete_raw: list[tuple[datetime, datetime]] = []
        empty_verified_count = 0
        for r in rows:
            s = max(req_start, self._ensure_utc(r["slice_start"], "slice_start"))
            e = min(req_end, self._ensure_utc(r["slice_end"], "slice_end"))
            if s >= e:
                continue
            if r["status"] in self.COVERED_SLICE_STATUSES:
                covered_raw.append((s, e))
                if r["status"] == "empty_verified":
                    empty_verified_count += 1
            else:
                incomplete_raw.append((s, e))

        merged_covered = self._merge_intervals(covered_raw)

        # If new time extends past previous max_covered_end (or tail overlap forced),
        # carve out a bounded overlap window at the trailing covered boundary for late events.
        overlap_delta = timedelta(minutes=max(0, int(overlap_minutes)))
        effective_covered: list[tuple[datetime, datetime]] = []
        overlap_cut_start: Optional[datetime] = None
        if merged_covered and overlap_delta > timedelta(0):
            last_cov_start, last_cov_end = merged_covered[-1]
            if always_reprocess_tail_overlap or req_end > last_cov_end:
                overlap_cut_start = max(req_start, last_cov_end - overlap_delta)

        for s, e in merged_covered:
            if overlap_cut_start is not None and e > overlap_cut_start:
                if s < overlap_cut_start:
                    effective_covered.append((s, overlap_cut_start))
            else:
                effective_covered.append((s, e))

        # Subtract effective_covered from [req_start, req_end) to yield exact gaps.
        gaps: list[tuple[datetime, datetime]] = []
        cursor = req_start
        for cs, ce in effective_covered:
            if cursor < cs:
                gaps.append((cursor, cs))
            if cursor < ce:
                cursor = ce
        if cursor < req_end:
            gaps.append((cursor, req_end))

        merged_incomplete = self._merge_intervals(incomplete_raw)

        def _classify_reason(gs: datetime, ge: datetime) -> str:
            for inc_s, inc_e in merged_incomplete:
                if gs < inc_e and ge > inc_s:
                    return "retry_incomplete"
            if overlap_cut_start is not None and gs >= overlap_cut_start:
                return "overlap_refresh"
            return "missing"

        chunk_delta = (
            timedelta(hours=slice_hours)
            if slice_hours is not None and slice_hours > 0
            else None
        )
        pending_slices: list[dict[str, Any]] = []
        for gs, ge in gaps:
            reason = _classify_reason(gs, ge)
            if chunk_delta is None or (ge - gs) <= chunk_delta:
                pending_slices.append({
                    "slice_start": gs.isoformat(),
                    "slice_end": ge.isoformat(),
                    "reason": reason,
                })
            else:
                sub_cursor = gs
                while sub_cursor < ge:
                    sub_end = min(ge, sub_cursor + chunk_delta)
                    pending_slices.append({
                        "slice_start": sub_cursor.isoformat(),
                        "slice_end": sub_end.isoformat(),
                        "reason": _classify_reason(sub_cursor, sub_end),
                    })
                    sub_cursor = sub_end

        return {
            "source_id": source_id,
            "feature_version": feature_version,
            "detector_id": detector_id,
            "range_start": req_start.isoformat(),
            "range_end": req_end.isoformat(),
            "reused_intervals": [
                {"slice_start": s.isoformat(), "slice_end": e.isoformat()}
                for s, e in effective_covered
            ],
            "pending_slices": pending_slices,
            "empty_verified_slices": empty_verified_count,
            "incomplete_prior_slices": len(merged_incomplete),
        }

    def purge_coverage_before(self, cutoff: datetime | str) -> int:
        cutoff_iso = self._ensure_utc(cutoff, "cutoff").isoformat()
        with self._connect() as connection:
            cur = connection.execute(
                "DELETE FROM analysis_coverage WHERE slice_end < ?",
                (cutoff_iso,),
            )
            return int(cur.rowcount)

    def verify_horizon_coverage(
        self,
        source_id: str,
        range_start: datetime | str,
        range_end: datetime | str,
        expected_pipeline: Optional[tuple[str, str]] = None,
    ) -> dict[str, Any]:
        """
        Verify whether a single coherent `(feature_version, detector_id)` pipeline covers
        the entire half-open UTC interval `[range_start, range_end)` contiguously without gaps,
        and without any overlapping unresolved (`partial`/`incomplete`/`cancelled`) records
        across any pipeline for `source_id`.
        """
        req_start = self._ensure_utc(range_start, "range_start")
        req_end = self._ensure_utc(range_end, "range_end")
        if req_start >= req_end:
            raise ValueError("range_start must be earlier than range_end.")

        exp_pipe = (
            (str(expected_pipeline[0]), str(expected_pipeline[1]))
            if expected_pipeline is not None
            else None
        )

        with self._connect() as connection:
            rows = connection.execute("""
                SELECT feature_version, detector_id, slice_start, slice_end, status
                FROM analysis_coverage
                WHERE source_id = ?
                  AND slice_end > ?
                  AND slice_start < ?
                ORDER BY feature_version ASC, detector_id ASC, slice_start ASC
            """, (source_id, req_start.isoformat(), req_end.isoformat())).fetchall()

        pipelines_seen: set[tuple[str, str]] = set()
        covered_by_pipeline: dict[tuple[str, str], list[tuple[datetime, datetime]]] = {}
        unresolved_records: list[dict[str, Any]] = []

        for r in rows:
            pipe_key = (str(r["feature_version"]), str(r["detector_id"]))
            pipelines_seen.add(pipe_key)
            status = str(r["status"]).strip().lower()
            try:
                raw_s = self._ensure_utc(r["slice_start"], "slice_start")
                raw_e = self._ensure_utc(r["slice_end"], "slice_end")
            except ValueError:
                unresolved_records.append({
                    "pipeline": f"{pipe_key[0]}:{pipe_key[1]}",
                    "status": "malformed_timestamps",
                })
                continue

            clamped_s = max(req_start, raw_s)
            clamped_e = min(req_end, raw_e)
            if clamped_s >= clamped_e:
                continue

            if status in self.COVERED_SLICE_STATUSES:
                covered_by_pipeline.setdefault(pipe_key, []).append((clamped_s, clamped_e))
            else:
                unresolved_records.append({
                    "pipeline": f"{pipe_key[0]}:{pipe_key[1]}",
                    "status": status,
                    "slice_start": clamped_s.isoformat(),
                    "slice_end": clamped_e.isoformat(),
                })

        base_result = {
            "source_id": source_id,
            "range_start": req_start.isoformat(),
            "range_end": req_end.isoformat(),
            "expected_pipeline": list(exp_pipe) if exp_pipe is not None else None,
            "verified_pipeline": None,
            "complete": False,
            "unresolved_count": len(unresolved_records),
            "pipelines_seen": sorted(f"{fv}:{det}" for fv, det in pipelines_seen),
        }

        if unresolved_records:
            return {
                **base_result,
                "reason": "unresolved_overlapping_coverage",
            }

        if not covered_by_pipeline:
            return {
                **base_result,
                "reason": "missing_coverage",
            }

        if exp_pipe is not None:
            intervals = covered_by_pipeline.get(exp_pipe)
            if not intervals:
                return {
                    **base_result,
                    "reason": "pipeline_mismatch",
                }
            merged = self._merge_intervals(intervals)
            if len(merged) == 1 and merged[0][0] <= req_start and merged[0][1] >= req_end:
                return {
                    **base_result,
                    "complete": True,
                    "verified_pipeline": list(exp_pipe),
                    "reason": "ok",
                }
            return {
                **base_result,
                "reason": "coverage_gaps",
            }

        for pipe_key in sorted(covered_by_pipeline.keys()):
            merged = self._merge_intervals(covered_by_pipeline[pipe_key])
            if len(merged) == 1 and merged[0][0] <= req_start and merged[0][1] >= req_end:
                return {
                    **base_result,
                    "complete": True,
                    "verified_pipeline": list(pipe_key),
                    "reason": "ok",
                }

        return {
            **base_result,
            "reason": "coverage_gaps_or_split_pipelines",
        }


# 5. LAZY DEFAULT CHECKPOINT MANAGER

_manager_lock = threading.Lock()
_default_checkpoint_manager: Optional[CheckpointManager] = None


def get_checkpoint_manager() -> CheckpointManager:
    """
    Return the shared CheckpointManager, initializing SQLite lazily on first use.
    """

    global _default_checkpoint_manager

    if _default_checkpoint_manager is None:
        with _manager_lock:
            if _default_checkpoint_manager is None:
                _default_checkpoint_manager = CheckpointManager()

    return _default_checkpoint_manager


class _LazyCheckpointManager:
    """Proxy that defers CheckpointManager database initialization until used."""

    def __getattr__(self, name: str):
        return getattr(get_checkpoint_manager(), name)


checkpoint_manager = _LazyCheckpointManager()
