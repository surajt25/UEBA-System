"""
UEBA-VELOX: Entity Relationship Graph & Correlation Model.

Connects resolved entities across log sources using validated behavioral
signals without assuming IPs represent permanent user identities.
"""

import hashlib
import hmac
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from baselines.adaptive_updater import parse_utc_datetime
from entities.entity_resolver import EntityResolver, EntityType, ResolvedEntity
from normalization.ecs_mapper import NormalizedEvent


def floor_to_15m_utc(ts_value: datetime | str) -> Optional[datetime]:
    """Parse timestamp into UTC and floor down to its 15-minute bucket start."""
    dt = parse_utc_datetime(ts_value)
    if dt is None:
        return None
    floored_min = (dt.minute // 15) * 15
    return dt.replace(minute=floored_min, second=0, microsecond=0)


def _merge_confidence(existing: Optional[str], incoming: Optional[str]) -> str:
    """Enforce monotonic confidence upgrades: direct > contextual."""
    e_norm = str(existing or "contextual").strip().lower()
    i_norm = str(incoming or "contextual").strip().lower()
    return "direct" if (e_norm == "direct" or i_norm == "direct") else "contextual"


@dataclass(frozen=True)
class EntityRelationship:
    """Directed pseudonymous relationship observed between two entities."""

    source_entity_type: str
    source_entity_hash: str
    relation_type: str
    target_entity_type: str
    target_entity_hash: str
    source_id: str
    observed_at: str
    confidence: str  # "direct" (same event/session) or "contextual" (ephemeral IP link)


class EntityRelationshipEngine:
    """Extracts and optionally persists pseudonymous entity relationships."""

    def __init__(
        self,
        hmac_key: str,
        resolver: Optional[EntityResolver] = None,
        db_path: Optional[Path] = None,
    ):
        if not isinstance(hmac_key, str) or len(hmac_key.encode("utf-8")) < 32:
            raise ValueError("HMAC key must contain at least 32 bytes.")

        self._hmac_key = hmac_key.encode("utf-8")
        self.resolver = resolver if resolver is not None else EntityResolver()
        self.db_path = Path(db_path).expanduser() if db_path is not None else None
        self._memory_edges: dict[tuple[str, str, str, str, str, str], dict] = {}
        self._memory_buckets: dict[tuple[str, str, str, str, str, str, str], dict] = {}
        self._memory_processed_events: set[tuple[str, str]] = set()

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_db()

    def _hash_entity(self, canonical_id: str) -> str:
        message = f"entity:{canonical_id}".encode("utf-8")
        return hmac.new(self._hmac_key, message, hashlib.sha256).hexdigest()

    def _hash_document(self, document_id: str) -> str:
        message = f"doc:{document_id.strip()}".encode("utf-8")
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
                CREATE TABLE IF NOT EXISTS entity_relationships (
                    source_entity_type TEXT NOT NULL,
                    source_entity_hash TEXT NOT NULL,
                    relation_type TEXT NOT NULL,
                    target_entity_type TEXT NOT NULL,
                    target_entity_hash TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (
                        source_entity_type,
                        source_entity_hash,
                        relation_type,
                        target_entity_type,
                        target_entity_hash,
                        source_id
                    )
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_entity_rel_source
                ON entity_relationships (source_entity_hash, occurrence_count DESC, last_seen_at DESC)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_entity_rel_target
                ON entity_relationships (target_entity_hash, occurrence_count DESC, last_seen_at DESC)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS entity_relationship_buckets (
                    source_entity_type TEXT NOT NULL,
                    source_entity_hash TEXT NOT NULL,
                    relation_type TEXT NOT NULL,
                    target_entity_type TEXT NOT NULL,
                    target_entity_hash TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    bucket_start TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (
                        source_entity_type,
                        source_entity_hash,
                        relation_type,
                        target_entity_type,
                        target_entity_hash,
                        source_id,
                        bucket_start
                    )
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_rel_buckets_time
                ON entity_relationship_buckets (bucket_start)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_rel_buckets_lookup
                ON entity_relationship_buckets (
                    source_entity_type,
                    source_entity_hash,
                    relation_type,
                    bucket_start
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_rel_buckets_target
                ON entity_relationship_buckets (
                    target_entity_type,
                    target_entity_hash,
                    relation_type,
                    bucket_start
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS processed_relationship_events (
                    source_id TEXT NOT NULL,
                    document_id_hash TEXT NOT NULL,
                    event_timestamp TEXT NOT NULL,
                    bucket_start TEXT NOT NULL,
                    processed_at TEXT NOT NULL,
                    PRIMARY KEY (source_id, document_id_hash)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_proc_rel_events_ts
                ON processed_relationship_events (event_timestamp)
            """)

    def extract_relationships(self, event: NormalizedEvent) -> list[EntityRelationship]:
        """Derive validated entity relationships from a single NormalizedEvent."""

        resolved = self.resolver.resolve(event)
        by_role: dict[str, list[ResolvedEntity]] = {}
        for item in resolved:
            by_role.setdefault(item.role, []).append(item)

        ts_iso = event.timestamp.isoformat()
        relationships: list[EntityRelationship] = []

        actors = by_role.get("actor", [])
        hosts = by_role.get("host", [])
        processes = by_role.get("process", [])
        src_ips = by_role.get("source_ip", [])
        dst_ips = by_role.get("destination_ip", [])
        dst_domains = by_role.get("destination_domain", [])
        dns_domains = by_role.get("dns_domain", [])
        files = by_role.get("file", [])

        def _add_rel(
            src: ResolvedEntity,
            rel_type: str,
            dst: ResolvedEntity,
            confidence: str = "direct",
        ) -> None:
            relationships.append(
                EntityRelationship(
                    source_entity_type=src.entity_type.value,
                    source_entity_hash=self._hash_entity(src.canonical_id),
                    relation_type=rel_type,
                    target_entity_type=dst.entity_type.value,
                    target_entity_hash=self._hash_entity(dst.canonical_id),
                    source_id=event.source_id,
                    observed_at=ts_iso,
                    confidence=confidence,
                )
            )

        is_auth = "authentication" in event.event_category or event.event_code in {
            "4624", "4625", "4634", "4647", "4648", "4768", "4769", "4771", "4776"
        }

        for actor in actors:
            for host in hosts:
                rel = "authenticated_on" if is_auth else "active_on"
                _add_rel(actor, rel, host, confidence="direct")
            for proc in processes:
                _add_rel(actor, "executed_process", proc, confidence="direct")
            for f_ent in files:
                _add_rel(actor, "touched_file", f_ent, confidence="direct")
            # Ephemeral source IP attribution stays explicitly "contextual"
            for sip in src_ips:
                _add_rel(actor, "observed_from_ip", sip, confidence="contextual")

        for host in hosts:
            for proc in processes:
                _add_rel(host, "ran_process", proc, confidence="direct")
            for dip in dst_ips:
                _add_rel(host, "connected_to_ip", dip, confidence="direct")
            for ddom in dst_domains:
                _add_rel(host, "connected_to_domain", ddom, confidence="direct")
            for qdom in dns_domains:
                _add_rel(host, "queried_domain", qdom, confidence="direct")
            for sip in src_ips:
                _add_rel(sip, "contacted_host", host, confidence="contextual")

        for proc in processes:
            for dip in dst_ips:
                _add_rel(proc, "connected_to_ip", dip, confidence="direct")
            for qdom in dns_domains:
                _add_rel(proc, "queried_domain", qdom, confidence="direct")
            for f_ent in files:
                _add_rel(proc, "accessed_file", f_ent, confidence="direct")

        return relationships

    def _accumulate_and_write_sqlite(
        self,
        conn: sqlite3.Connection,
        relationships: list[EntityRelationship],
        now_iso: str,
    ) -> int:
        """Aggregate relationships into 15-minute buckets and cumulative edges inside an active transaction."""
        edge_grouped: dict[tuple[str, str, str, str, str, str], dict] = {}
        bucket_grouped: dict[tuple[str, str, str, str, str, str, str], dict] = {}

        for rel in relationships:
            obs_dt = parse_utc_datetime(rel.observed_at)
            obs_iso = obs_dt.isoformat() if obs_dt is not None else str(rel.observed_at)
            b_dt = floor_to_15m_utc(rel.observed_at)
            rel_conf = _merge_confidence(rel.confidence, None)

            ekey = (
                rel.source_entity_type,
                rel.source_entity_hash,
                rel.relation_type,
                rel.target_entity_type,
                rel.target_entity_hash,
                rel.source_id,
            )
            ebucket = edge_grouped.get(ekey)
            if ebucket is None:
                edge_grouped[ekey] = {
                    "ekey": ekey,
                    "confidence": rel_conf,
                    "first_seen_at": obs_iso,
                    "last_seen_at": obs_iso,
                    "first_dt": obs_dt,
                    "last_dt": obs_dt,
                    "count": 1,
                }
            else:
                ebucket["confidence"] = _merge_confidence(ebucket["confidence"], rel_conf)
                if obs_dt is not None and ebucket["first_dt"] is not None:
                    if obs_dt < ebucket["first_dt"]:
                        ebucket["first_dt"] = obs_dt
                        ebucket["first_seen_at"] = obs_iso
                    if obs_dt > ebucket["last_dt"]:
                        ebucket["last_dt"] = obs_dt
                        ebucket["last_seen_at"] = obs_iso
                else:
                    ebucket["first_seen_at"] = min(ebucket["first_seen_at"], obs_iso)
                    ebucket["last_seen_at"] = max(ebucket["last_seen_at"], obs_iso)
                ebucket["count"] += 1

            if b_dt is not None:
                b_iso = b_dt.isoformat()
                bkey = (*ekey, b_iso)
                bb = bucket_grouped.get(bkey)
                if bb is None:
                    bucket_grouped[bkey] = {
                        "bkey": bkey,
                        "confidence": rel_conf,
                        "hit_count": 1,
                    }
                else:
                    bb["confidence"] = _merge_confidence(bb["confidence"], rel_conf)
                    bb["hit_count"] += 1

        for bb in bucket_grouped.values():
            conn.execute("""
                INSERT INTO entity_relationship_buckets (
                    source_entity_type, source_entity_hash, relation_type,
                    target_entity_type, target_entity_hash, source_id,
                    bucket_start, confidence, hit_count, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (
                    source_entity_type, source_entity_hash, relation_type,
                    target_entity_type, target_entity_hash, source_id, bucket_start
                )
                DO UPDATE SET
                    hit_count = entity_relationship_buckets.hit_count + excluded.hit_count,
                    confidence = CASE
                        WHEN LOWER(entity_relationship_buckets.confidence) = 'direct'
                          OR LOWER(excluded.confidence) = 'direct'
                        THEN 'direct'
                        ELSE 'contextual'
                    END,
                    updated_at = excluded.updated_at
            """, (*bb["bkey"], bb["confidence"], bb["hit_count"], now_iso))

        for ebucket in edge_grouped.values():
            conn.execute("""
                INSERT INTO entity_relationships (
                    source_entity_type, source_entity_hash, relation_type,
                    target_entity_type, target_entity_hash, source_id,
                    confidence, first_seen_at, last_seen_at,
                    occurrence_count, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (
                    source_entity_type,
                    source_entity_hash,
                    relation_type,
                    target_entity_type,
                    target_entity_hash,
                    source_id
                )
                DO UPDATE SET
                    confidence = CASE
                        WHEN LOWER(entity_relationships.confidence) = 'direct'
                          OR LOWER(excluded.confidence) = 'direct'
                        THEN 'direct'
                        ELSE 'contextual'
                    END,
                    first_seen_at = MIN(entity_relationships.first_seen_at, excluded.first_seen_at),
                    last_seen_at = MAX(entity_relationships.last_seen_at, excluded.last_seen_at),
                    occurrence_count = entity_relationships.occurrence_count + excluded.occurrence_count,
                    updated_at = excluded.updated_at
            """, (
                *ebucket["ekey"],
                ebucket["confidence"],
                ebucket["first_seen_at"],
                ebucket["last_seen_at"],
                ebucket["count"],
                now_iso,
            ))

        return len(relationships)

    def _accumulate_in_memory(self, relationships: list[EntityRelationship]) -> int:
        now_iso = datetime.now(timezone.utc).isoformat()
        for rel in relationships:
            obs_dt = parse_utc_datetime(rel.observed_at)
            obs_iso = obs_dt.isoformat() if obs_dt is not None else str(rel.observed_at)
            rel_conf = _merge_confidence(rel.confidence, None)
            ekey = (
                rel.source_entity_type,
                rel.source_entity_hash,
                rel.relation_type,
                rel.target_entity_type,
                rel.target_entity_hash,
                rel.source_id,
            )
            existing = self._memory_edges.get(ekey)
            if existing is None:
                self._memory_edges[ekey] = {
                    "source_entity_type": rel.source_entity_type,
                    "source_entity_hash": rel.source_entity_hash,
                    "relation_type": rel.relation_type,
                    "target_entity_type": rel.target_entity_type,
                    "target_entity_hash": rel.target_entity_hash,
                    "source_id": rel.source_id,
                    "confidence": rel_conf,
                    "first_seen_at": obs_iso,
                    "last_seen_at": obs_iso,
                    "occurrence_count": 1,
                }
            else:
                existing["confidence"] = _merge_confidence(existing["confidence"], rel_conf)
                existing["first_seen_at"] = min(existing["first_seen_at"], obs_iso)
                existing["last_seen_at"] = max(existing["last_seen_at"], obs_iso)
                existing["occurrence_count"] += 1

            b_dt = floor_to_15m_utc(rel.observed_at)
            if b_dt is not None:
                b_iso = b_dt.isoformat()
                bkey = (*ekey, b_iso)
                mb = self._memory_buckets.get(bkey)
                if mb is None:
                    self._memory_buckets[bkey] = {
                        "source_entity_type": rel.source_entity_type,
                        "source_entity_hash": rel.source_entity_hash,
                        "relation_type": rel.relation_type,
                        "target_entity_type": rel.target_entity_type,
                        "target_entity_hash": rel.target_entity_hash,
                        "source_id": rel.source_id,
                        "bucket_start": b_iso,
                        "confidence": rel_conf,
                        "hit_count": 1,
                        "updated_at": now_iso,
                    }
                else:
                    mb["confidence"] = _merge_confidence(mb["confidence"], rel_conf)
                    mb["hit_count"] += 1
                    mb["updated_at"] = now_iso
        return len(relationships)

    def record_relationships(self, relationships: list[EntityRelationship]) -> int:
        """
        Persist or aggregate direct-call relationships in memory or SQLite.

        Note: Direct calls without a stable event identifier preserve additive cumulative
        behavior; use `record_event_relationships()` for event-level idempotent persistence.
        """
        if not relationships:
            return 0

        if self.db_path is None:
            return self._accumulate_in_memory(relationships)

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            return self._accumulate_and_write_sqlite(conn, relationships, now_iso)

    def record_event_relationships(
        self,
        event_batches: list[tuple[str, str, datetime | str, list[EntityRelationship]]],
    ) -> int:
        """
        Atomically deduplicate events via `processed_relationship_events` and persist
        only newly admitted events' 15-minute buckets and cumulative relationships in one transaction.
        """
        if not event_batches:
            return 0

        now_iso = datetime.now(timezone.utc).isoformat()
        if self.db_path is None:
            admitted_rels: list[EntityRelationship] = []
            for source_id, document_id, _ts, rels in event_batches:
                if not document_id or not rels:
                    continue
                d_src = f"{str(source_id).strip()}:behavioral"
                d_hash = self._hash_document(str(document_id))
                if (d_src, d_hash) in self._memory_processed_events:
                    continue
                self._memory_processed_events.add((d_src, d_hash))
                admitted_rels.extend(rels)
            if not admitted_rels:
                return 0
            return self._accumulate_in_memory(admitted_rels)

        admitted_rels = []
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for source_id, document_id, observed_at, rels in event_batches:
                if not document_id or not str(document_id).strip() or not rels:
                    continue
                obs_dt = parse_utc_datetime(observed_at)
                b_dt = floor_to_15m_utc(observed_at)
                obs_iso = obs_dt.isoformat() if obs_dt is not None else str(observed_at)
                b_iso = b_dt.isoformat() if b_dt is not None else obs_iso
                d_src = f"{str(source_id).strip()}:behavioral"
                d_hash = self._hash_document(str(document_id))
                cur = conn.execute("""
                    INSERT OR IGNORE INTO processed_relationship_events (
                        source_id, document_id_hash, event_timestamp, bucket_start, processed_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (d_src, d_hash, obs_iso, b_iso, now_iso))
                if cur.rowcount > 0:
                    admitted_rels.extend(rels)

            if not admitted_rels:
                return 0
            return self._accumulate_and_write_sqlite(conn, admitted_rels, now_iso)

    def upsert_bucketed_relationships(
        self,
        bucketed_edges: list[dict],
    ) -> int:
        """
        Idempotently replace relationship hit counts per (edge, bucket_start) and
        recompute the edge's total occurrence_count from stored buckets.
        Enforces direct > contextual confidence upgrades without downgrading existing direct edges.
        """

        if not bucketed_edges:
            return 0

        now_iso = datetime.now(timezone.utc).isoformat()
        if self.db_path is None:
            touched: set[tuple[str, str, str, str, str, str]] = set()
            for edge in bucketed_edges:
                b_dt = floor_to_15m_utc(edge["bucket_start"])
                if b_dt is None:
                    continue
                b_start = b_dt.isoformat()
                ekey = (
                    str(edge["source_entity_type"]),
                    str(edge["source_entity_hash"]),
                    str(edge["relation_type"]),
                    str(edge["target_entity_type"]),
                    str(edge["target_entity_hash"]),
                    str(edge["source_id"]),
                )
                conf = _merge_confidence(edge.get("confidence", "contextual"), None)
                hit_count = max(1, int(edge.get("hit_count", 1)))
                touched.add(ekey)
                bkey = (*ekey, b_start)
                prev_mb = self._memory_buckets.get(bkey)
                eff_conf = _merge_confidence(prev_mb["confidence"] if prev_mb else None, conf)
                self._memory_buckets[bkey] = {
                    "source_entity_type": ekey[0],
                    "source_entity_hash": ekey[1],
                    "relation_type": ekey[2],
                    "target_entity_type": ekey[3],
                    "target_entity_hash": ekey[4],
                    "source_id": ekey[5],
                    "bucket_start": b_start,
                    "confidence": eff_conf,
                    "hit_count": hit_count,
                    "updated_at": now_iso,
                }
            for ekey in touched:
                ebuckets = [v for k, v in self._memory_buckets.items() if k[:6] == ekey]
                first_seen = min(b["bucket_start"] for b in ebuckets)
                last_seen = max(b["bucket_start"] for b in ebuckets)
                total_hits = sum(int(b["hit_count"]) for b in ebuckets)
                agg_conf = "direct" if any(b["confidence"] == "direct" for b in ebuckets) else "contextual"
                prev_e = self._memory_edges.get(ekey)
                self._memory_edges[ekey] = {
                    "source_entity_type": ekey[0],
                    "source_entity_hash": ekey[1],
                    "relation_type": ekey[2],
                    "target_entity_type": ekey[3],
                    "target_entity_hash": ekey[4],
                    "source_id": ekey[5],
                    "confidence": _merge_confidence(prev_e["confidence"] if prev_e else None, agg_conf),
                    "first_seen_at": min(prev_e["first_seen_at"], first_seen) if prev_e else first_seen,
                    "last_seen_at": max(prev_e["last_seen_at"], last_seen) if prev_e else last_seen,
                    "occurrence_count": total_hits,
                }
            return len(touched)

        touched_edges: set[tuple[str, str, str, str, str, str]] = set()
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for edge in bucketed_edges:
                b_dt = floor_to_15m_utc(edge["bucket_start"])
                if b_dt is None:
                    continue
                b_start = b_dt.isoformat()
                ekey = (
                    str(edge["source_entity_type"]),
                    str(edge["source_entity_hash"]),
                    str(edge["relation_type"]),
                    str(edge["target_entity_type"]),
                    str(edge["target_entity_hash"]),
                    str(edge["source_id"]),
                )
                conf = _merge_confidence(edge.get("confidence", "contextual"), None)
                hit_count = max(1, int(edge.get("hit_count", 1)))
                touched_edges.add(ekey)

                conn.execute("""
                    INSERT INTO entity_relationship_buckets (
                        source_entity_type, source_entity_hash, relation_type,
                        target_entity_type, target_entity_hash, source_id,
                        bucket_start, confidence, hit_count, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (
                        source_entity_type, source_entity_hash, relation_type,
                        target_entity_type, target_entity_hash, source_id, bucket_start
                    )
                    DO UPDATE SET
                        hit_count = excluded.hit_count,
                        confidence = CASE
                            WHEN LOWER(entity_relationship_buckets.confidence) = 'direct'
                              OR LOWER(excluded.confidence) = 'direct'
                            THEN 'direct'
                            ELSE 'contextual'
                        END,
                        updated_at = excluded.updated_at
                """, (*ekey, b_start, conf, hit_count, now_iso))

            for ekey in touched_edges:
                agg = conn.execute("""
                    SELECT MIN(bucket_start) AS first_seen,
                           MAX(bucket_start) AS last_seen,
                           COALESCE(SUM(hit_count), 0) AS total_hits,
                           CASE
                               WHEN MAX(CASE WHEN LOWER(confidence) = 'direct' THEN 1 ELSE 0 END) = 1
                               THEN 'direct'
                               ELSE 'contextual'
                           END AS agg_conf
                    FROM entity_relationship_buckets
                    WHERE source_entity_type = ?
                      AND source_entity_hash = ?
                      AND relation_type = ?
                      AND target_entity_type = ?
                      AND target_entity_hash = ?
                      AND source_id = ?
                """, ekey).fetchone()
                first_seen = str(agg["first_seen"])
                last_seen = str(agg["last_seen"])
                total_hits = int(agg["total_hits"])
                conf = str(agg["agg_conf"])
                conn.execute("""
                    INSERT INTO entity_relationships (
                        source_entity_type, source_entity_hash, relation_type,
                        target_entity_type, target_entity_hash, source_id,
                        confidence, first_seen_at, last_seen_at,
                        occurrence_count, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (
                        source_entity_type, source_entity_hash, relation_type,
                        target_entity_type, target_entity_hash, source_id
                    )
                    DO UPDATE SET
                        confidence = CASE
                            WHEN LOWER(entity_relationships.confidence) = 'direct'
                              OR LOWER(excluded.confidence) = 'direct'
                            THEN 'direct'
                            ELSE 'contextual'
                        END,
                        first_seen_at = MIN(entity_relationships.first_seen_at, excluded.first_seen_at),
                        last_seen_at = MAX(entity_relationships.last_seen_at, excluded.last_seen_at),
                        occurrence_count = excluded.occurrence_count,
                        updated_at = excluded.updated_at
                """, (*ekey, conf, first_seen, last_seen, total_hits, now_iso))

        return len(touched_edges)

    def query_relationship_buckets(
        self,
        start_time: datetime | str,
        end_time: datetime | str,
        *,
        entity_type: Optional[EntityType | str] = None,
        entity_hash: Optional[str] = None,
        canonical_id: Optional[str] = None,
        direction: str = "both",
        relation_types: Optional[Iterable[str]] = None,
        source_id: Optional[str] = None,
        confidence: Optional[str] = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        """
        Retrieve 15-minute relationship buckets overlapping `[start_time, end_time)`.

        Safely handles missing or malformed timestamps and avoids unbounded full-table scans
        via indexed `(source/target, relation_type, bucket_start)` / `bucket_start` queries.
        """
        if limit <= 0:
            raise ValueError("limit must be positive.")

        start_dt = parse_utc_datetime(start_time) if start_time is not None else None
        end_dt = parse_utc_datetime(end_time) if end_time is not None else None
        if start_dt is None or end_dt is None or end_dt <= start_dt:
            return []

        bucket_floor_start = floor_to_15m_utc(start_dt)
        if bucket_floor_start is None:
            return []

        eff_hash = entity_hash
        if eff_hash is None and canonical_id:
            eff_hash = self._hash_entity(canonical_id)
        eff_type = (
            entity_type.value
            if isinstance(entity_type, EntityType)
            else (entity_type.strip().lower() if entity_type else None)
        )
        dir_norm = direction.strip().lower()
        if dir_norm not in {"both", "outgoing", "incoming"}:
            raise ValueError("direction must be 'outgoing', 'incoming', or 'both'.")

        rel_filter = tuple(sorted({r.strip() for r in relation_types if r and r.strip()})) if relation_types else ()
        conf_filter = confidence.strip().lower() if confidence else None
        src_filter = source_id.strip() if source_id else None

        floor_iso = bucket_floor_start.isoformat()
        end_iso = end_dt.isoformat()

        def _matches_row(row: dict[str, Any]) -> Optional[dict[str, Any]]:
            b_dt = parse_utc_datetime(row.get("bucket_start"))
            if b_dt is None or b_dt < bucket_floor_start or b_dt >= end_dt:
                return None
            if rel_filter and row["relation_type"] not in rel_filter:
                return None
            if src_filter and row["source_id"] != src_filter:
                return None
            if conf_filter and str(row["confidence"]).strip().lower() != conf_filter:
                return None
            if eff_hash:
                out_match = row["source_entity_hash"] == eff_hash and (
                    eff_type is None or row["source_entity_type"] == eff_type
                )
                in_match = row["target_entity_hash"] == eff_hash and (
                    eff_type is None or row["target_entity_type"] == eff_type
                )
                if dir_norm == "outgoing" and not out_match:
                    return None
                if dir_norm == "incoming" and not in_match:
                    return None
                if dir_norm == "both" and not (out_match or in_match):
                    return None
            out = dict(row)
            out["bucket_start"] = b_dt.isoformat()
            return out

        if self.db_path is None:
            matched: list[dict[str, Any]] = []
            for row in self._memory_buckets.values():
                cleaned = _matches_row(row)
                if cleaned is not None:
                    matched.append(cleaned)
            matched.sort(key=lambda r: (r["bucket_start"], r["source_entity_hash"], r["relation_type"], r["target_entity_hash"]))
            return matched[:limit]

        clauses = ["bucket_start >= ?", "bucket_start < ?"]
        params: list[Any] = [floor_iso, end_iso]
        if rel_filter:
            ph = ",".join("?" for _ in rel_filter)
            clauses.append(f"relation_type IN ({ph})")
            params.extend(rel_filter)
        if src_filter:
            clauses.append("source_id = ?")
            params.append(src_filter)
        if conf_filter:
            clauses.append("LOWER(confidence) = ?")
            params.append(conf_filter)
        if eff_hash:
            if dir_norm == "outgoing":
                if eff_type:
                    clauses.append("source_entity_type = ? AND source_entity_hash = ?")
                    params.extend([eff_type, eff_hash])
                else:
                    clauses.append("source_entity_hash = ?")
                    params.append(eff_hash)
            elif dir_norm == "incoming":
                if eff_type:
                    clauses.append("target_entity_type = ? AND target_entity_hash = ?")
                    params.extend([eff_type, eff_hash])
                else:
                    clauses.append("target_entity_hash = ?")
                    params.append(eff_hash)
            else:
                if eff_type:
                    clauses.append(
                        "((source_entity_type = ? AND source_entity_hash = ?) "
                        "OR (target_entity_type = ? AND target_entity_hash = ?))"
                    )
                    params.extend([eff_type, eff_hash, eff_type, eff_hash])
                else:
                    clauses.append("(source_entity_hash = ? OR target_entity_hash = ?)")
                    params.extend([eff_hash, eff_hash])

        where_sql = " AND ".join(clauses)
        params.append(limit)
        with self._db_session() as conn:
            rows = conn.execute(f"""
                SELECT source_entity_type, source_entity_hash, relation_type,
                       target_entity_type, target_entity_hash, source_id,
                       bucket_start, confidence, hit_count, updated_at
                FROM entity_relationship_buckets
                WHERE {where_sql}
                ORDER BY bucket_start ASC, hit_count DESC
                LIMIT ?
            """, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            cleaned = _matches_row(dict(row))
            if cleaned is not None:
                results.append(cleaned)
        return results

    def query_relationships(
        self,
        start_time: datetime | str,
        end_time: datetime | str,
        *,
        entity_type: Optional[EntityType | str] = None,
        entity_hash: Optional[str] = None,
        canonical_id: Optional[str] = None,
        direction: str = "both",
        relation_types: Optional[Iterable[str]] = None,
        source_id: Optional[str] = None,
        confidence: Optional[str] = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """
        Aggregate time-bounded relationships overlapping `[start_time, end_time)` from 15m buckets.
        """
        buckets = self.query_relationship_buckets(
            start_time=start_time,
            end_time=end_time,
            entity_type=entity_type,
            entity_hash=entity_hash,
            canonical_id=canonical_id,
            direction=direction,
            relation_types=relation_types,
            source_id=source_id,
            confidence=confidence,
            limit=max(limit * 10, 2000),
        )
        if not buckets:
            return []

        grouped: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {}
        for b in buckets:
            ekey = (
                b["source_entity_type"],
                b["source_entity_hash"],
                b["relation_type"],
                b["target_entity_type"],
                b["target_entity_hash"],
                b["source_id"],
            )
            cur = grouped.get(ekey)
            b_start = b["bucket_start"]
            hits = int(b["hit_count"])
            if cur is None:
                grouped[ekey] = {
                    "source_entity_type": ekey[0],
                    "source_entity_hash": ekey[1],
                    "relation_type": ekey[2],
                    "target_entity_type": ekey[3],
                    "target_entity_hash": ekey[4],
                    "source_id": ekey[5],
                    "confidence": _merge_confidence(b["confidence"], None),
                    "first_seen_at": b_start,
                    "last_seen_at": b_start,
                    "occurrence_count": hits,
                    "bucket_count": 1,
                }
            else:
                cur["confidence"] = _merge_confidence(cur["confidence"], b["confidence"])
                cur["first_seen_at"] = min(cur["first_seen_at"], b_start)
                cur["last_seen_at"] = max(cur["last_seen_at"], b_start)
                cur["occurrence_count"] += hits
                cur["bucket_count"] += 1

        results = sorted(
            grouped.values(),
            key=lambda r: (r["last_seen_at"], r["occurrence_count"], r["source_entity_hash"], r["relation_type"]),
            reverse=True,
        )
        return results[:limit]

    def query_authentication_sessions(
        self,
        start_time: datetime | str,
        end_time: datetime | str,
        *,
        user_key_hash: Optional[str] = None,
        host_key_hash: Optional[str] = None,
        source_id: Optional[str] = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Query `authentication_sessions` overlapping `[start_time, end_time)` as direct User<->Host evidence."""
        if self.db_path is None or not self.db_path.exists():
            return []
        start_dt = parse_utc_datetime(start_time) if start_time is not None else None
        end_dt = parse_utc_datetime(end_time) if end_time is not None else None
        if start_dt is None or end_dt is None or end_dt <= start_dt:
            return []

        clauses = ["started_at < ?", "(ended_at IS NULL OR ended_at >= ?)"]
        params: list[Any] = [end_dt.isoformat(), start_dt.isoformat()]
        if user_key_hash:
            clauses.append("user_key_hash = ?")
            params.append(user_key_hash)
        if host_key_hash:
            clauses.append("host_key_hash = ?")
            params.append(host_key_hash)
        if source_id:
            clauses.append("source_id = ?")
            params.append(source_id)

        with self._db_session() as conn:
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'authentication_sessions'"
            ).fetchone()
            if has_tbl is None:
                return []
            params.append(limit)
            rows = conn.execute(f"""
                SELECT source_id, session_key_hash, user_key_hash, host_key_hash,
                       logon_type, started_at, ended_at, status
                FROM authentication_sessions
                WHERE {' AND '.join(clauses)}
                ORDER BY started_at DESC
                LIMIT ?
            """, tuple(params)).fetchall()

        out: list[dict[str, Any]] = []
        for r in rows:
            s_dt = parse_utc_datetime(r["started_at"])
            e_dt = parse_utc_datetime(r["ended_at"]) if r["ended_at"] is not None else None
            if s_dt is None or s_dt >= end_dt:
                continue
            if e_dt is not None and e_dt < start_dt:
                continue
            out.append(dict(r))
        return out

    def get_relationships_for_entity(
        self,
        entity_type: EntityType | str,
        canonical_id: str,
    ) -> list[dict]:
        """Query relationships originating from a canonical entity ID."""

        etype = entity_type.value if isinstance(entity_type, EntityType) else entity_type
        entity_hash = self._hash_entity(canonical_id)

        if self.db_path is None:
            return [
                dict(edge)
                for edge in self._memory_edges.values()
                if edge["source_entity_type"] == etype
                and edge["source_entity_hash"] == entity_hash
            ]

        with self._db_session() as conn:
            rows = conn.execute("""
                SELECT source_entity_type, source_entity_hash, relation_type,
                       target_entity_type, target_entity_hash, source_id,
                       confidence, first_seen_at, last_seen_at, occurrence_count
                FROM entity_relationships
                WHERE source_entity_type = ? AND source_entity_hash = ?
                ORDER BY last_seen_at DESC
            """, (etype, entity_hash)).fetchall()

        return [dict(row) for row in rows]
