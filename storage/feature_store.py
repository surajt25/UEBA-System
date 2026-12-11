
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

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from config.settings import settings
from storage.schema import (
    DEFAULT_WINDOW_CONFIGS_MINUTES,
    initialize_feature_store_schema,
)


logger = logging.getLogger(__name__)

COMPLETENESS_META_KEY = "__completeness__"
_ALLOWED_COMPLETENESS_STATUSES = frozenset({"complete", "truncated", "unknown", "incomplete"})
_ALLOWED_DIM_META_KEYS = frozenset({
    "status",
    "sub_aggregation",
    "reason",
    "buckets_returned",
    "configured_size",
    "sum_other_doc_count",
    "doc_count_error_upper_bound",
})


def _sanitize_completeness_metadata(meta: Any) -> Optional[dict[str, Any]]:
    """Validate and sanitize per-window completeness metadata (zero raw event payloads)."""
    if not isinstance(meta, dict):
        return None
    overall = str(meta.get("overall") or "unknown").strip().lower()
    if overall not in _ALLOWED_COMPLETENESS_STATUSES:
        overall = "unknown"
    clean: dict[str, Any] = {
        "overall": overall,
        "slice_partial": bool(meta.get("slice_partial", False)),
    }
    raw_dims = meta.get("dimensions")
    if isinstance(raw_dims, dict) and raw_dims:
        clean_dims: dict[str, dict[str, Any]] = {}
        for dim_name, dim_info in raw_dims.items():
            if not isinstance(dim_name, str) or not dim_name.strip() or not isinstance(dim_info, dict):
                continue
            d_status = str(dim_info.get("status") or "unknown").strip().lower()
            if d_status not in _ALLOWED_COMPLETENESS_STATUSES:
                d_status = "unknown"
            entry: dict[str, Any] = {"status": d_status}
            for k in _ALLOWED_DIM_META_KEYS:
                if k == "status" or k not in dim_info:
                    continue
                val = dim_info[k]
                if val is None or isinstance(val, (int, bool)):
                    entry[k] = val
                elif isinstance(val, str):
                    # Keep only bounded identifier/reason tokens; never store raw telemetry strings.
                    entry[k] = val[:120]
            clean_dims[dim_name.strip()] = entry
        if clean_dims:
            clean["dimensions"] = clean_dims
    return clean


# 1. FEATURE STORE RESULT

@dataclass(frozen=True)
class FeatureStoreResult:

    received_events: int
    new_events: int
    duplicate_events: int
    feature_rows_updated: int


@dataclass(frozen=True)
class BehavioralBatchResult:

    received_events: int
    new_events: int
    duplicate_events: int
    window_rows_updated: int
    distinct_items_recorded: int
    new_document_ids: frozenset[str] = field(
        default_factory=frozenset, repr=False, compare=False
    )


# 2. FEATURE STORE

class FeatureStore:

    def __init__(
        self,
        db_path: Optional[Path] = None,
        hmac_key: Optional[str] = None,
        window_configs_minutes: Optional[tuple[int, ...]] = None,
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

        configs = (
            tuple(sorted(set(window_configs_minutes)))
            if window_configs_minutes is not None
            else DEFAULT_WINDOW_CONFIGS_MINUTES
        )
        if not configs or any(not isinstance(m, int) or isinstance(m, bool) or m <= 0 for m in configs):
            raise ValueError("window_configs_minutes must contain positive integers.")
        self.window_configs_minutes = configs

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

        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute("PRAGMA foreign_keys = ON")

        return connection

    @contextmanager
    def db_session(self) -> Iterator[sqlite3.Connection]:
        """Context manager that commits/rolls back and always closes the SQLite handle."""

        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    # 4. DATABASE INITIALIZATION

    def initialize_database(self):

        with self.db_session() as connection:
            if str(self.db_path) != ":memory:":
                connection.execute("PRAGMA journal_mode = WAL")
                connection.execute("PRAGMA synchronous = NORMAL")
            initialize_feature_store_schema(connection)

        logger.info(
            "Feature Store initialized: %s",
            self.db_path
        )


    # 5. IDENTIFIER PSEUDONYMIZATION

    def hash_identifier(
        self,
        value: str,
        purpose: str
    ) -> str:
        """Compute keyed HMAC-SHA256 pseudonym under a purpose namespace."""

        message = f"{purpose}:{value}".encode("utf-8")

        return hmac.new(
            self._hmac_key,
            message,
            hashlib.sha256
        ).hexdigest()

    def _hash_identifier(
        self,
        value: str,
        purpose: str
    ) -> str:
        return self.hash_identifier(value, purpose)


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

    # 11. MULTI-WINDOW BEHAVIORAL AGGREGATION & DISTINCT SETS

    @staticmethod
    def _compute_window_bounds(
        event_timestamp: datetime,
        window_minutes: int,
    ) -> tuple[str, str]:
        window_seconds = window_minutes * 60
        start_seconds = math.floor(event_timestamp.timestamp() / window_seconds) * window_seconds
        window_start = datetime.fromtimestamp(start_seconds, tz=timezone.utc)
        window_end = window_start + timedelta(minutes=window_minutes)
        return (window_start.isoformat(), window_end.isoformat())

    @staticmethod
    def _validate_metric_name(name: str) -> str:
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name):
            raise ValueError(f"Invalid metric name: {name}")
        return name

    def _prepare_behavioral_event(self, event: dict, dedup_namespace: Optional[str]) -> dict:
        if not isinstance(event, dict):
            raise ValueError("Each behavioral event must be a dictionary.")

        source_id = event.get("source_id")
        document_id = event.get("document_id")
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("Invalid source ID.")
        if not isinstance(document_id, str) or not document_id.strip():
            raise ValueError("Invalid document ID.")

        timestamp = self._parse_timestamp(event.get("event_timestamp"), "event_timestamp")
        entity_observations = event.get("entity_observations")
        if not isinstance(entity_observations, list):
            raise ValueError("entity_observations must be a list.")

        prepared_obs = []
        seen_entities = set()
        for item in entity_observations:
            if not isinstance(item, dict):
                raise ValueError("Each observation must be a dictionary.")

            entity_type = item.get("entity_type")
            entity_id = item.get("entity_id")
            if not isinstance(entity_type, str) or not entity_type.strip():
                raise ValueError("Invalid entity type.")
            if not isinstance(entity_id, str) or not entity_id.strip():
                raise ValueError("Invalid entity identifier.")

            norm_type = entity_type.strip().lower()
            identity_key = (norm_type, entity_id)
            if identity_key in seen_entities:
                raise ValueError("Duplicate entity observation within one event.")
            seen_entities.add(identity_key)

            raw_counters = item.get("counters", {})
            if not isinstance(raw_counters, dict):
                raise ValueError("counters must be a dictionary.")
            counters: dict[str, int | float] = {}
            for name, value in raw_counters.items():
                self._validate_metric_name(name)
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                    raise ValueError(f"Counter '{name}' must be a finite number.")
                counters[name] = value

            raw_distinct = item.get("distinct_sets", {})
            if not isinstance(raw_distinct, dict):
                raise ValueError("distinct_sets must be a dictionary.")
            distinct_hashes: dict[str, list[str]] = {}
            for metric_name, values in raw_distinct.items():
                self._validate_metric_name(metric_name)
                if not isinstance(values, (list, tuple, set)):
                    raise ValueError(f"distinct_sets['{metric_name}'] must be a sequence.")
                hashed_vals: list[str] = []
                for val in values:
                    if isinstance(val, str) and val.strip():
                        h = self.hash_identifier(f"{metric_name}:{val.strip()}", "distinct_value")
                        if h not in hashed_vals:
                            hashed_vals.append(h)
                if hashed_vals:
                    distinct_hashes[metric_name] = hashed_vals

            raw_extremes = item.get("extremes", {})
            if not isinstance(raw_extremes, dict):
                raise ValueError("extremes must be a dictionary.")
            extremes: dict[str, dict[str, float]] = {}
            for metric_name, val in raw_extremes.items():
                self._validate_metric_name(metric_name)
                if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                    raise ValueError(f"Extreme '{metric_name}' must be a finite number.")
                num = float(val)
                extremes[metric_name] = {"min": num, "max": num}

            if not counters and not distinct_hashes and not extremes:
                continue

            prepared_obs.append({
                "entity_type": norm_type,
                "entity_key_hash": self.hash_identifier(entity_id, "entity"),
                "counters": counters,
                "distinct_hashes": distinct_hashes,
                "extremes": extremes,
            })

        clean_source = source_id.strip()
        dedup_source = dedup_namespace or f"{clean_source}:behavioral"
        return {
            "source_id": clean_source,
            "dedup_source_id": dedup_source,
            "document_id": document_id.strip(),
            "document_id_hash": self.hash_identifier(document_id, "document"),
            "timestamp": timestamp,
            "event_timestamp": timestamp.isoformat(),
            "observations": prepared_obs,
        }

    def process_behavioral_batch(
        self,
        events: list[dict],
        window_configs_minutes: Optional[tuple[int, ...]] = None,
        dedup_namespace: Optional[str] = None,
    ) -> BehavioralBatchResult:
        """
        Atomically deduplicate and aggregate multi-window behavioral counters,
        extremes, and pseudonymous distinct-item sets.
        """

        if not isinstance(events, list):
            raise ValueError("Events must be provided as a list.")

        windows = (
            tuple(sorted(set(window_configs_minutes)))
            if window_configs_minutes is not None
            else self.window_configs_minutes
        )
        if not windows or any(not isinstance(m, int) or isinstance(m, bool) or m <= 0 for m in windows):
            raise ValueError("window_configs_minutes must contain positive integers.")

        prepared = [self._prepare_behavioral_event(ev, dedup_namespace) for ev in events]

        new_events = 0
        duplicate_events = 0
        window_rows_updated = 0
        distinct_items_recorded = 0
        new_document_ids: set[str] = set()
        processed_at = datetime.now(timezone.utc).isoformat()

        with self.db_session() as connection:
            connection.execute("BEGIN IMMEDIATE")

            window_aggregates: dict[tuple[str, str, str, int, str], dict] = {}
            distinct_tuples: set[tuple[str, str, str, int, str, str, str, str]] = set()

            for event in prepared:
                cursor = connection.execute("""
                    INSERT OR IGNORE INTO processed_events (
                        source_id, document_id_hash, event_timestamp, processed_at
                    )
                    VALUES (?, ?, ?, ?)
                """, (
                    event["dedup_source_id"],
                    event["document_id_hash"],
                    event["event_timestamp"],
                    processed_at,
                ))

                if cursor.rowcount == 0:
                    duplicate_events += 1
                    continue

                new_events += 1
                new_document_ids.add(event["document_id"])

                for obs in event["observations"]:
                    for win_minutes in windows:
                        win_start, win_end = self._compute_window_bounds(
                            event["timestamp"], win_minutes
                        )
                        w_key = (
                            event["source_id"],
                            obs["entity_type"],
                            obs["entity_key_hash"],
                            win_minutes,
                            win_start,
                        )
                        bucket = window_aggregates.get(w_key)
                        if bucket is None:
                            window_aggregates[w_key] = {
                                "window_end": win_end,
                                "event_count": 1,
                                "counters": dict(obs["counters"]),
                                "extremes": {k: dict(v) for k, v in obs["extremes"].items()},
                            }
                        else:
                            bucket["event_count"] += 1
                            for name, val in obs["counters"].items():
                                bucket["counters"][name] = bucket["counters"].get(name, 0) + val
                            for name, ext in obs["extremes"].items():
                                prev = bucket["extremes"].get(name)
                                if prev is None:
                                    bucket["extremes"][name] = dict(ext)
                                else:
                                    prev["min"] = min(prev["min"], ext["min"])
                                    prev["max"] = max(prev["max"], ext["max"])

                        for metric_name, value_hashes in obs["distinct_hashes"].items():
                            for value_hash in value_hashes:
                                distinct_tuples.add((
                                    event["source_id"],
                                    obs["entity_type"],
                                    obs["entity_key_hash"],
                                    win_minutes,
                                    win_start,
                                    win_end,
                                    metric_name,
                                    value_hash,
                                ))

            for (src_id, ent_type, ent_hash, win_minutes, win_start), bucket in window_aggregates.items():
                row = connection.execute("""
                    SELECT id, counters_json, extremes_json
                    FROM entity_behavioral_windows
                    WHERE source_id = ?
                      AND entity_type = ?
                      AND entity_key_hash = ?
                      AND window_minutes = ?
                      AND window_start = ?
                """, (src_id, ent_type, ent_hash, win_minutes, win_start)).fetchone()

                if row is None:
                    connection.execute("""
                        INSERT INTO entity_behavioral_windows (
                            source_id, entity_type, entity_key_hash,
                            window_minutes, window_start, window_end,
                            event_count, counters_json, extremes_json,
                            created_at, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        src_id,
                        ent_type,
                        ent_hash,
                        win_minutes,
                        win_start,
                        bucket["window_end"],
                        bucket["event_count"],
                        json.dumps(bucket["counters"], allow_nan=False),
                        json.dumps(bucket["extremes"], allow_nan=False),
                        processed_at,
                        processed_at,
                    ))
                else:
                    existing_counters = json.loads(row["counters_json"])
                    for name, val in bucket["counters"].items():
                        existing_counters[name] = existing_counters.get(name, 0) + val

                    existing_extremes = json.loads(row["extremes_json"])
                    for name, ext in bucket["extremes"].items():
                        prev = existing_extremes.get(name)
                        if prev is None:
                            existing_extremes[name] = dict(ext)
                        else:
                            existing_extremes[name] = {
                                "min": min(prev["min"], ext["min"]),
                                "max": max(prev["max"], ext["max"]),
                            }

                    connection.execute("""
                        UPDATE entity_behavioral_windows
                        SET event_count = event_count + ?,
                            counters_json = ?,
                            extremes_json = ?,
                            updated_at = ?
                        WHERE id = ?
                    """, (
                        bucket["event_count"],
                        json.dumps(existing_counters, allow_nan=False),
                        json.dumps(existing_extremes, allow_nan=False),
                        processed_at,
                        row["id"],
                    ))

                window_rows_updated += 1

            if distinct_tuples:
                before_changes = connection.total_changes
                connection.executemany("""
                    INSERT OR IGNORE INTO entity_window_distinct_sets (
                        source_id, entity_type, entity_key_hash,
                        window_minutes, window_start, window_end,
                        metric_name, value_hash, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, [(*t, processed_at) for t in distinct_tuples])
                distinct_items_recorded = connection.total_changes - before_changes

        return BehavioralBatchResult(
            received_events=len(events),
            new_events=new_events,
            duplicate_events=duplicate_events,
            window_rows_updated=window_rows_updated,
            distinct_items_recorded=distinct_items_recorded,
            new_document_ids=frozenset(new_document_ids),
        )

    def claim_new_document_ids(
        self,
        dedup_source_id: str,
        items: Iterable[tuple[str, datetime]],
    ) -> frozenset[str]:
        """Atomically record document IDs in `processed_events` and return newly accepted IDs."""

        item_list = list(items)
        if not item_list:
            return frozenset()
        processed_at = datetime.now(timezone.utc).isoformat()
        accepted: set[str] = set()
        with self.db_session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            for doc_id, ts in item_list:
                doc_hash = self.hash_identifier(doc_id, "document")
                cur = connection.execute("""
                    INSERT OR IGNORE INTO processed_events (
                        source_id, document_id_hash, event_timestamp, processed_at
                    )
                    VALUES (?, ?, ?, ?)
                """, (dedup_source_id, doc_hash, ts.isoformat(), processed_at))
                if cur.rowcount > 0:
                    accepted.add(doc_id)
        return frozenset(accepted)

    def upsert_aggregation_windows(
        self,
        source_id: str,
        window_minutes: int,
        rows: list[dict[str, Any]],
        slice_start: Optional[str] = None,
        slice_end: Optional[str] = None,
        replace_entity_types: Optional[tuple[str, ...]] = None,
    ) -> int:
        """
        Idempotently replace/upsert pre-aggregated Elasticsearch behavioral buckets
        without writing per-event rows to `processed_events`, while optionally
        recording bounded per-window `entity_window_distinct_sets` entries.
        """

        now_iso = datetime.now(timezone.utc).isoformat()
        written = 0
        incoming_keys: set[tuple[str, str, str]] = set()
        distinct_tuples: set[tuple[str, str, str, int, str, str, str, str]] = set()

        with self.db_session() as connection:
            connection.execute("BEGIN IMMEDIATE")
            for row in rows:
                ent_type = str(row["entity_type"]).strip().lower()
                ent_hash = str(row["entity_key_hash"])
                w_start = str(row["window_start"])
                w_end = str(row["window_end"])
                ev_count = int(row.get("event_count", 0))
                counters = {
                    k: v
                    for k, v in (row.get("counters") or {}).items()
                    if not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)
                }
                distinct_counts: dict[str, Any] = {
                    k: int(v)
                    for k, v in (row.get("distinct_counts") or {}).items()
                    if not isinstance(v, bool)
                    and isinstance(v, (int, float))
                    and str(k) != COMPLETENESS_META_KEY
                }
                sanitized_comp = _sanitize_completeness_metadata(row.get("completeness"))
                if sanitized_comp is not None:
                    distinct_counts[COMPLETENESS_META_KEY] = sanitized_comp
                raw_distinct_sets = row.get("distinct_sets") or {}
                if isinstance(raw_distinct_sets, dict):
                    for metric_name, values in raw_distinct_sets.items():
                        self._validate_metric_name(metric_name)
                        if not isinstance(values, (list, tuple, set, frozenset)):
                            raise ValueError(f"distinct_sets['{metric_name}'] must be a sequence.")
                        for val in values:
                            if isinstance(val, str) and val.strip():
                                val_hash = self.hash_identifier(
                                    f"{metric_name}:{val.strip()}",
                                    "distinct_value",
                                )
                                distinct_tuples.add((
                                    source_id,
                                    ent_type,
                                    ent_hash,
                                    int(window_minutes),
                                    w_start,
                                    w_end,
                                    metric_name,
                                    val_hash,
                                ))
                extremes = row.get("extremes") or {}
                incoming_keys.add((ent_type, ent_hash, w_start))

                connection.execute("""
                    INSERT INTO entity_behavioral_windows (
                        source_id, entity_type, entity_key_hash,
                        window_minutes, window_start, window_end,
                        event_count, counters_json, extremes_json,
                        agg_distinct_counts_json, aggregation_origin,
                        created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'es_aggregation', ?, ?)
                    ON CONFLICT (
                        source_id, entity_type, entity_key_hash, window_minutes, window_start
                    )
                    DO UPDATE SET
                        window_end = excluded.window_end,
                        event_count = excluded.event_count,
                        counters_json = excluded.counters_json,
                        extremes_json = excluded.extremes_json,
                        agg_distinct_counts_json = excluded.agg_distinct_counts_json,
                        aggregation_origin = 'es_aggregation',
                        updated_at = excluded.updated_at
                """, (
                    source_id,
                    ent_type,
                    ent_hash,
                    int(window_minutes),
                    w_start,
                    w_end,
                    ev_count,
                    json.dumps(counters, allow_nan=False),
                    json.dumps(extremes, allow_nan=False),
                    json.dumps(distinct_counts, allow_nan=False),
                    now_iso,
                    now_iso,
                ))
                written += 1

            if distinct_tuples:
                connection.executemany("""
                    INSERT OR IGNORE INTO entity_window_distinct_sets (
                        source_id, entity_type, entity_key_hash,
                        window_minutes, window_start, window_end,
                        metric_name, value_hash, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, [(*t, now_iso) for t in distinct_tuples])

            # Remove obsolete es_aggregation buckets inside a replaced slice if events disappeared.
            if slice_start and slice_end and replace_entity_types:
                ph = ",".join("?" for _ in replace_entity_types)
                existing = connection.execute(f"""
                    SELECT id, entity_type, entity_key_hash, window_start
                    FROM entity_behavioral_windows
                    WHERE source_id = ?
                      AND window_minutes = ?
                      AND aggregation_origin = 'es_aggregation'
                      AND entity_type IN ({ph})
                      AND window_start >= ?
                      AND window_start < ?
                """, (source_id, int(window_minutes), *replace_entity_types, slice_start, slice_end)).fetchall()
                stale_rows = [
                    er
                    for er in existing
                    if (er["entity_type"], er["entity_key_hash"], er["window_start"]) not in incoming_keys
                ]
                if stale_rows:
                    connection.executemany(
                        "DELETE FROM entity_behavioral_windows WHERE id = ?",
                        [(er["id"],) for er in stale_rows],
                    )
                    connection.executemany("""
                        DELETE FROM entity_window_distinct_sets
                        WHERE source_id = ?
                          AND entity_type = ?
                          AND entity_key_hash = ?
                          AND window_minutes = ?
                          AND window_start = ?
                    """, [
                        (source_id, er["entity_type"], er["entity_key_hash"], int(window_minutes), er["window_start"])
                        for er in stale_rows
                    ])

        return written

    def get_behavioral_windows(
        self,
        source_id: str,
        entity_type: str,
        entity_id: Optional[str] = None,
        entity_key_hash: Optional[str] = None,
        window_minutes: int = 15,
    ) -> list[dict]:
        """Retrieve multi-window behavioral metrics including exact distinct counts."""

        if entity_key_hash is None:
            if not entity_id:
                raise ValueError("Provide either entity_id or entity_key_hash.")
            target_hash = self.hash_identifier(entity_id, "entity")
        else:
            target_hash = entity_key_hash

        norm_type = entity_type.strip().lower()

        with self.db_session() as connection:
            rows = connection.execute("""
                SELECT
                    source_id, entity_type, entity_key_hash,
                    window_minutes, window_start, window_end,
                    event_count, counters_json, extremes_json,
                    agg_distinct_counts_json, aggregation_origin,
                    created_at, updated_at
                FROM entity_behavioral_windows
                WHERE source_id = ?
                  AND entity_type = ?
                  AND entity_key_hash = ?
                  AND window_minutes = ?
                ORDER BY window_start ASC
            """, (source_id, norm_type, target_hash, window_minutes)).fetchall()

            distinct_rows = connection.execute("""
                SELECT window_start, metric_name, COUNT(*) AS distinct_count
                FROM entity_window_distinct_sets
                WHERE source_id = ?
                  AND entity_type = ?
                  AND entity_key_hash = ?
                  AND window_minutes = ?
                GROUP BY window_start, metric_name
            """, (source_id, norm_type, target_hash, window_minutes)).fetchall()

        distinct_by_window: dict[str, dict[str, int]] = {}
        for drow in distinct_rows:
            distinct_by_window.setdefault(drow["window_start"], {})[drow["metric_name"]] = int(
                drow["distinct_count"]
            )

        results: list[dict] = []
        for row in rows:
            item = dict(row)
            item["counters"] = json.loads(item.pop("counters_json"))
            item["extremes"] = json.loads(item.pop("extremes_json"))
            raw_agg_dist = item.pop("agg_distinct_counts_json", "{}")
            agg_dist = json.loads(raw_agg_dist) if raw_agg_dist else {}
            comp_meta: Optional[dict[str, Any]] = None
            merged_distinct = dict(distinct_by_window.get(item["window_start"], {}))
            if isinstance(agg_dist, dict):
                raw_comp = agg_dist.get(COMPLETENESS_META_KEY)
                if isinstance(raw_comp, dict):
                    comp_meta = _sanitize_completeness_metadata(raw_comp)
                for dk, dv in agg_dist.items():
                    if str(dk) == COMPLETENESS_META_KEY:
                        continue
                    if not isinstance(dv, bool) and isinstance(dv, (int, float)):
                        merged_distinct[dk] = int(dv)
            if comp_meta is None:
                origin = str(item.get("aggregation_origin") or "events").strip().lower()
                if origin == "es_aggregation":
                    comp_meta = {"overall": "unknown", "legacy_unverified": True}
                else:
                    comp_meta = {"overall": "complete"}
            item["aggregation_completeness"] = comp_meta
            item["distinct_counts"] = merged_distinct
            results.append(item)

        return results
