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
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from entities.entity_resolver import EntityResolver, EntityType, ResolvedEntity
from normalization.ecs_mapper import NormalizedEvent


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

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_db()

    def _hash_entity(self, canonical_id: str) -> str:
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

    def record_relationships(self, relationships: list[EntityRelationship]) -> int:
        """Persist or aggregate relationships in memory or SQLite."""

        if not relationships:
            return 0

        now_iso = datetime.now(timezone.utc).isoformat()

        # Pre-aggregate duplicate edges in memory before touching SQLite.
        grouped: dict[tuple[str, str, str, str, str, str], dict] = {}
        for rel in relationships:
            key = (
                rel.source_entity_type,
                rel.source_entity_hash,
                rel.relation_type,
                rel.target_entity_type,
                rel.target_entity_hash,
                rel.source_id,
            )
            bucket = grouped.get(key)
            if bucket is None:
                grouped[key] = {
                    "rel": rel,
                    "first_seen_at": rel.observed_at,
                    "last_seen_at": rel.observed_at,
                    "count": 1,
                }
            else:
                bucket["first_seen_at"] = min(bucket["first_seen_at"], rel.observed_at)
                bucket["last_seen_at"] = max(bucket["last_seen_at"], rel.observed_at)
                bucket["count"] += 1

        if self.db_path is None:
            for key, bucket in grouped.items():
                rel = bucket["rel"]
                existing = self._memory_edges.get(key)
                if existing is None:
                    self._memory_edges[key] = {
                        "source_entity_type": rel.source_entity_type,
                        "source_entity_hash": rel.source_entity_hash,
                        "relation_type": rel.relation_type,
                        "target_entity_type": rel.target_entity_type,
                        "target_entity_hash": rel.target_entity_hash,
                        "source_id": rel.source_id,
                        "confidence": rel.confidence,
                        "first_seen_at": bucket["first_seen_at"],
                        "last_seen_at": bucket["last_seen_at"],
                        "occurrence_count": bucket["count"],
                    }
                else:
                    existing["first_seen_at"] = min(existing["first_seen_at"], bucket["first_seen_at"])
                    existing["last_seen_at"] = max(existing["last_seen_at"], bucket["last_seen_at"])
                    existing["occurrence_count"] += bucket["count"]
            return len(relationships)

        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for bucket in grouped.values():
                rel = bucket["rel"]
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
                        first_seen_at = MIN(entity_relationships.first_seen_at, excluded.first_seen_at),
                        last_seen_at = MAX(entity_relationships.last_seen_at, excluded.last_seen_at),
                        occurrence_count = entity_relationships.occurrence_count + excluded.occurrence_count,
                        updated_at = excluded.updated_at
                """, (
                    rel.source_entity_type,
                    rel.source_entity_hash,
                    rel.relation_type,
                    rel.target_entity_type,
                    rel.target_entity_hash,
                    rel.source_id,
                    rel.confidence,
                    bucket["first_seen_at"],
                    bucket["last_seen_at"],
                    bucket["count"],
                    now_iso,
                ))
        return len(relationships)

    def upsert_bucketed_relationships(
        self,
        bucketed_edges: list[dict],
    ) -> int:
        """
        Idempotently replace relationship hit counts per (edge, bucket_start) and
        recompute the edge's total occurrence_count from stored buckets.
        """

        if not bucketed_edges:
            return 0

        now_iso = datetime.now(timezone.utc).isoformat()
        if self.db_path is None:
            return 0

        touched_edges: set[tuple[str, str, str, str, str, str]] = set()
        confidence_by_edge: dict[tuple[str, str, str, str, str, str], str] = {}
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            for edge in bucketed_edges:
                ekey = (
                    str(edge["source_entity_type"]),
                    str(edge["source_entity_hash"]),
                    str(edge["relation_type"]),
                    str(edge["target_entity_type"]),
                    str(edge["target_entity_hash"]),
                    str(edge["source_id"]),
                )
                b_start = str(edge["bucket_start"])
                conf = str(edge.get("confidence", "contextual"))
                hit_count = max(1, int(edge.get("hit_count", 1)))
                touched_edges.add(ekey)
                confidence_by_edge[ekey] = conf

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
                        confidence = excluded.confidence,
                        updated_at = excluded.updated_at
                """, (*ekey, b_start, conf, hit_count, now_iso))

            for ekey in touched_edges:
                agg = conn.execute("""
                    SELECT MIN(bucket_start) AS first_seen,
                           MAX(bucket_start) AS last_seen,
                           COALESCE(SUM(hit_count), 0) AS total_hits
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
                conf = confidence_by_edge[ekey]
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
                        first_seen_at = MIN(entity_relationships.first_seen_at, excluded.first_seen_at),
                        last_seen_at = MAX(entity_relationships.last_seen_at, excluded.last_seen_at),
                        occurrence_count = excluded.occurrence_count,
                        updated_at = excluded.updated_at
                """, (*ekey, conf, first_seen, last_seen, total_hits, now_iso))

        return len(touched_edges)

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
