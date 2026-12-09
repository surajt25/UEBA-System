"""
UEBA-VELOX: Pseudonymous Entity Registry.

Tracks known entities (first-seen, last-seen, event counts, sources) using
HMAC-SHA256 pseudonymous hashes so raw identifiers are never persisted.
"""

import hashlib
import hmac
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from entities.entity_resolver import ResolvedEntity
from normalization.validators import parse_utc_timestamp


class EntityRegistry:
    """Maintains pseudonymous entity metadata in memory or SQLite."""

    def __init__(
        self,
        hmac_key: str,
        db_path: Optional[Path] = None,
    ):
        if not isinstance(hmac_key, str) or len(hmac_key.encode("utf-8")) < 32:
            raise ValueError("HMAC key must contain at least 32 bytes.")

        self._hmac_key = hmac_key.encode("utf-8")
        self.db_path = Path(db_path).expanduser() if db_path is not None else None
        self._memory_records: dict[tuple[str, str], dict] = {}

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_db()

    def hash_entity(self, canonical_id: str) -> str:
        """Compute keyed HMAC-SHA256 matching FeatureStore's `entity` namespace."""

        message = f"entity:{canonical_id}".encode("utf-8")
        return hmac.new(self._hmac_key, message, hashlib.sha256).hexdigest()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize_db(self) -> None:
        with self._db_session() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS entity_registry (
                    entity_key_hash TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    coarse_type TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 1,
                    sources_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (entity_type, entity_key_hash)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_entity_registry_coarse
                ON entity_registry (coarse_type, last_seen_at)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_entity_registry_hash
                ON entity_registry (entity_key_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_entity_registry_last_seen
                ON entity_registry (last_seen_at DESC)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_entity_registry_coarse_hash
                ON entity_registry (coarse_type, entity_key_hash)
            """)

    def record_entities(
        self,
        entities: list[ResolvedEntity],
        source_id: str,
        observed_at: datetime,
    ) -> list[str]:
        """Record or update pseudonymous entity entries, returning entity hashes."""

        ts = parse_utc_timestamp(observed_at, "observed_at")
        ts_iso = ts.isoformat()
        now_iso = datetime.now(timezone.utc).isoformat()
        hashes: list[str] = []

        if self.db_path is None:
            for entity in entities:
                entity_hash = self.hash_entity(entity.canonical_id)
                hashes.append(entity_hash)
                key = (entity.entity_type.value, entity_hash)
                existing = self._memory_records.get(key)
                if existing is None:
                    self._memory_records[key] = {
                        "entity_key_hash": entity_hash,
                        "entity_type": entity.entity_type.value,
                        "coarse_type": entity.coarse_type,
                        "first_seen_at": ts_iso,
                        "last_seen_at": ts_iso,
                        "event_count": 1,
                        "sources": [source_id],
                    }
                else:
                    if ts_iso < existing["first_seen_at"]:
                        existing["first_seen_at"] = ts_iso
                    if ts_iso > existing["last_seen_at"]:
                        existing["last_seen_at"] = ts_iso
                    existing["event_count"] += 1
                    if source_id not in existing["sources"]:
                        existing["sources"].append(source_id)
            return hashes

        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for entity in entities:
                entity_hash = self.hash_entity(entity.canonical_id)
                hashes.append(entity_hash)
                row = conn.execute("""
                    SELECT first_seen_at, last_seen_at, event_count, sources_json
                    FROM entity_registry
                    WHERE entity_type = ? AND entity_key_hash = ?
                """, (entity.entity_type.value, entity_hash)).fetchone()

                if row is None:
                    conn.execute("""
                        INSERT INTO entity_registry (
                            entity_key_hash, entity_type, coarse_type,
                            first_seen_at, last_seen_at, event_count,
                            sources_json, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    """, (
                        entity_hash,
                        entity.entity_type.value,
                        entity.coarse_type,
                        ts_iso,
                        ts_iso,
                        json.dumps([source_id]),
                        now_iso,
                    ))
                else:
                    sources = json.loads(row["sources_json"])
                    if source_id not in sources:
                        sources.append(source_id)
                    first_seen = min(row["first_seen_at"], ts_iso)
                    last_seen = max(row["last_seen_at"], ts_iso)
                    conn.execute("""
                        UPDATE entity_registry
                        SET first_seen_at = ?,
                            last_seen_at = ?,
                            event_count = event_count + 1,
                            sources_json = ?,
                            updated_at = ?
                        WHERE entity_type = ? AND entity_key_hash = ?
                    """, (
                        first_seen,
                        last_seen,
                        json.dumps(sources),
                        now_iso,
                        entity.entity_type.value,
                        entity_hash,
                    ))

        return hashes

    def record_entities_batch(
        self,
        items: list[tuple[list[ResolvedEntity], str, datetime]],
    ) -> int:
        """Record a batch of entity observations in a single atomic transaction."""

        if not items:
            return 0

        aggregated: dict[tuple[str, str], dict] = {}
        for entities, source_id, observed_at in items:
            ts_iso = parse_utc_timestamp(observed_at, "observed_at").isoformat()
            for entity in entities:
                entity_hash = self.hash_entity(entity.canonical_id)
                key = (entity.entity_type.value, entity_hash)
                rec = aggregated.get(key)
                if rec is None:
                    aggregated[key] = {
                        "entity_key_hash": entity_hash,
                        "entity_type": entity.entity_type.value,
                        "coarse_type": entity.coarse_type,
                        "first_seen_at": ts_iso,
                        "last_seen_at": ts_iso,
                        "event_count": 1,
                        "sources": [source_id],
                    }
                else:
                    if ts_iso < rec["first_seen_at"]:
                        rec["first_seen_at"] = ts_iso
                    if ts_iso > rec["last_seen_at"]:
                        rec["last_seen_at"] = ts_iso
                    rec["event_count"] += 1
                    if source_id not in rec["sources"]:
                        rec["sources"].append(source_id)

        if not aggregated:
            return 0

        if self.db_path is None:
            for key, rec in aggregated.items():
                existing = self._memory_records.get(key)
                if existing is None:
                    self._memory_records[key] = rec
                else:
                    existing["first_seen_at"] = min(existing["first_seen_at"], rec["first_seen_at"])
                    existing["last_seen_at"] = max(existing["last_seen_at"], rec["last_seen_at"])
                    existing["event_count"] += rec["event_count"]
                    for sid in rec["sources"]:
                        if sid not in existing["sources"]:
                            existing["sources"].append(sid)
            return len(aggregated)

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for rec in aggregated.values():
                row = conn.execute("""
                    SELECT first_seen_at, last_seen_at, event_count, sources_json
                    FROM entity_registry
                    WHERE entity_type = ? AND entity_key_hash = ?
                """, (rec["entity_type"], rec["entity_key_hash"])).fetchone()

                if row is None:
                    conn.execute("""
                        INSERT INTO entity_registry (
                            entity_key_hash, entity_type, coarse_type,
                            first_seen_at, last_seen_at, event_count,
                            sources_json, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        rec["entity_key_hash"],
                        rec["entity_type"],
                        rec["coarse_type"],
                        rec["first_seen_at"],
                        rec["last_seen_at"],
                        rec["event_count"],
                        json.dumps(rec["sources"]),
                        now_iso,
                    ))
                else:
                    sources = json.loads(row["sources_json"])
                    for sid in rec["sources"]:
                        if sid not in sources:
                            sources.append(sid)
                    conn.execute("""
                        UPDATE entity_registry
                        SET first_seen_at = ?,
                            last_seen_at = ?,
                            event_count = event_count + ?,
                            sources_json = ?,
                            updated_at = ?
                        WHERE entity_type = ? AND entity_key_hash = ?
                    """, (
                        min(row["first_seen_at"], rec["first_seen_at"]),
                        max(row["last_seen_at"], rec["last_seen_at"]),
                        rec["event_count"],
                        json.dumps(sources),
                        now_iso,
                        rec["entity_type"],
                        rec["entity_key_hash"],
                    ))

        return len(aggregated)

    def upsert_entity_snapshot_batch(
        self,
        items: list[dict],
        window_minutes: int = 15,
    ) -> int:
        """
        Idempotently register/update entities from pre-aggregated buckets without
        incrementing `event_count` across retries. Derives authoritative `event_count`
        from `entity_behavioral_windows` when available.
        """

        if not items or self.db_path is None:
            return 0

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            has_win_table = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entity_behavioral_windows'"
                ).fetchone()
                is not None
            )
            for item in items:
                ent_type = str(item["entity_type"])
                coarse_type = str(item["coarse_type"])
                ent_hash = str(item["entity_key_hash"])
                source_id = str(item["source_id"])
                first_seen = str(item["first_seen_at"])
                last_seen = str(item["last_seen_at"])
                fallback_count = int(item.get("event_count", 1))

                if has_win_table:
                    sum_row = conn.execute("""
                        SELECT COALESCE(SUM(event_count), 0) AS total_cnt
                        FROM entity_behavioral_windows
                        WHERE entity_key_hash = ?
                          AND window_minutes = ?
                          AND entity_type = ?
                    """, (ent_hash, int(window_minutes), coarse_type)).fetchone()
                    total_count = int(sum_row["total_cnt"]) if sum_row else 0
                    if total_count <= 0:
                        total_count = fallback_count
                else:
                    total_count = fallback_count

                row = conn.execute("""
                    SELECT first_seen_at, last_seen_at, sources_json
                    FROM entity_registry
                    WHERE entity_type = ? AND entity_key_hash = ?
                """, (ent_type, ent_hash)).fetchone()

                if row is None:
                    conn.execute("""
                        INSERT INTO entity_registry (
                            entity_key_hash, entity_type, coarse_type,
                            first_seen_at, last_seen_at, event_count,
                            sources_json, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        ent_hash,
                        ent_type,
                        coarse_type,
                        first_seen,
                        last_seen,
                        total_count,
                        json.dumps([source_id]),
                        now_iso,
                    ))
                else:
                    sources = json.loads(row["sources_json"])
                    if source_id not in sources:
                        sources.append(source_id)
                    conn.execute("""
                        UPDATE entity_registry
                        SET first_seen_at = ?,
                            last_seen_at = ?,
                            event_count = ?,
                            sources_json = ?,
                            updated_at = ?
                        WHERE entity_type = ? AND entity_key_hash = ?
                    """, (
                        min(row["first_seen_at"], first_seen),
                        max(row["last_seen_at"], last_seen),
                        total_count,
                        json.dumps(sources),
                        now_iso,
                        ent_type,
                        ent_hash,
                    ))
        return len(items)

    def get_entity_summary(self, entity_type: str, canonical_id: str) -> Optional[dict]:
        """Look up pseudonymous entity summary by canonical ID."""

        entity_hash = self.hash_entity(canonical_id)
        if self.db_path is None:
            record = self._memory_records.get((entity_type, entity_hash))
            return dict(record) if record is not None else None

        with self._db_session() as conn:
            row = conn.execute("""
                SELECT entity_key_hash, entity_type, coarse_type,
                       first_seen_at, last_seen_at, event_count, sources_json
                FROM entity_registry
                WHERE entity_type = ? AND entity_key_hash = ?
            """, (entity_type, entity_hash)).fetchone()

        if row is None:
            return None

        result = dict(row)
        result["sources"] = json.loads(result.pop("sources_json"))
        return result
