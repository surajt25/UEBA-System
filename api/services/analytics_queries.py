"""
UEBA-VELOX: Read-Only Parameterized SQLite Queries for Dashboard & API Endpoints.

Exposes only pseudonymous entity hashes and derived behavioral metrics.
Never returns raw usernames, raw hostnames, raw payloads, or secrets.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Iterator, Optional

from entities.identity_vault import IdentityVault
from features.feature_aggregator import FeatureAggregator


def _parse_utc_bound(raw: Optional[str], field_name: str) -> Optional[datetime]:
    """Parse an optional ISO-8601 timestamp query parameter into UTC datetime."""
    if raw is None or not str(raw).strip():
        return None
    text = str(raw).strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name} ISO-8601 timestamp.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def _normalize_time_bounds(
    start_time: Optional[str], end_time: Optional[str]
) -> tuple[Optional[str], Optional[str]]:
    """Validate and normalize half-open [start_time, end_time) UTC ISO strings."""
    s_dt = _parse_utc_bound(start_time, "start_time")
    e_dt = _parse_utc_bound(end_time, "end_time")
    if s_dt is not None and e_dt is not None and s_dt >= e_dt:
        raise ValueError("start_time must be earlier than end_time.")
    return (s_dt.isoformat() if s_dt else None, e_dt.isoformat() if e_dt else None)


class AnalyticsQueryService:
    """Provides parameterized read queries across UEBA local SQLite stores."""

    def __init__(
        self,
        db_path: Path,
        checkpoint_db_path: Optional[Path] = None,
        identity_vault: Optional[IdentityVault] = None,
    ):
        self.db_path = Path(db_path).expanduser()
        self.checkpoint_db_path = (
            Path(checkpoint_db_path).expanduser()
            if checkpoint_db_path is not None
            else self.db_path
        )
        self.identity_vault = identity_vault

    def resolve_labels(self, hashes: Iterable[str], include_labels: bool) -> dict[str, dict[str, Any]]:
        if not include_labels or self.identity_vault is None:
            return {}
        return self.identity_vault.resolve_labels(hashes)

    def _attach_labels_to_items(
        self,
        items: list[dict[str, Any]],
        include_labels: bool,
        hash_field: str = "entity_key_hash",
    ) -> list[dict[str, Any]]:
        if not items or not include_labels or self.identity_vault is None:
            return items
        labels = self.identity_vault.resolve_labels(
            str(it[hash_field]) for it in items if it.get(hash_field)
        )
        for it in items:
            h = str(it.get(hash_field) or "")
            info = labels.get(h)
            if info:
                it["display_label"] = info["label"]
                meta = info.get("metadata") or {}
                if "is_internal" in meta:
                    it["is_internal"] = bool(meta["is_internal"])
        return items

    @contextmanager
    def _db_session(self, path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
        target = path or self.db_path
        conn = sqlite3.connect(str(target), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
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

    def get_health(self) -> dict[str, Any]:
        if not self.db_path.exists():
            return {"status": "ok", "database_initialized": False}
        try:
            with self._db_session() as conn:
                row = conn.execute("SELECT 1").fetchone()
                ok = bool(row and row[0] == 1)
        except sqlite3.DatabaseError:
            ok = False
        return {"status": "ok" if ok else "degraded", "database_initialized": True}

    def get_overview(self, include_labels: bool = False) -> dict[str, Any]:
        if not self.db_path.exists():
            return {
                "total_entities": 0,
                "active_entities_24h": 0,
                "anomalies_detected": 0,
                "open_alerts": 0,
                "critical_alerts": 0,
                "open_incidents": 0,
                "high_risk_users": [],
                "high_risk_hosts": [],
                "high_risk_ips": [],
                "recent_anomalies": [],
                "entity_breakdown": {},
                "mitre_tactics": [],
            }

        cutoff_24h = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()

        with self._db_session() as conn:
            total_entities = 0
            active_24h = 0
            entity_breakdown: dict[str, int] = {}
            if self._table_exists(conn, "entity_registry"):
                total_entities = conn.execute(
                    "SELECT COUNT(DISTINCT entity_key_hash) FROM entity_registry"
                ).fetchone()[0]
                active_24h = conn.execute(
                    "SELECT COUNT(DISTINCT entity_key_hash) FROM entity_registry WHERE last_seen_at >= ?",
                    (cutoff_24h,),
                ).fetchone()[0]
                for brow in conn.execute(
                    "SELECT coarse_type, COUNT(DISTINCT entity_key_hash) AS cnt FROM entity_registry GROUP BY coarse_type"
                ).fetchall():
                    entity_breakdown[str(brow["coarse_type"])] = int(brow["cnt"])

            anomalies_count = 0
            recent_anomalies: list[dict[str, Any]] = []
            mitre_counts: dict[tuple[str, str, str], int] = {}
            if self._table_exists(conn, "anomalies"):
                anomalies_count = conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0]
                rows = conn.execute("""
                    SELECT anomaly_id, detector_type, anomaly_type, source_id,
                           entity_type, entity_key_hash, window_start, window_end,
                           severity, score, confidence, reason, baseline_comparison_json, detected_at
                    FROM anomalies
                    ORDER BY detected_at DESC
                    LIMIT 25
                """).fetchall()
                for r in rows[:15]:
                    d = dict(r)
                    raw_bc = d.pop("baseline_comparison_json", "{}")
                    try:
                        bc = json.loads(raw_bc) if raw_bc else {}
                    except Exception:
                        bc = {}
                    if isinstance(bc, dict) and bc.get("mitre_attack"):
                        d["mitre_attack"] = bc["mitre_attack"]
                    recent_anomalies.append(d)

                for mrow in conn.execute("SELECT baseline_comparison_json FROM anomalies LIMIT 500").fetchall():
                    try:
                        bc = json.loads(mrow["baseline_comparison_json"] or "{}")
                    except Exception:
                        continue
                    mitre = bc.get("mitre_attack") if isinstance(bc, dict) else None
                    if isinstance(mitre, dict) and mitre.get("technique_id"):
                        key = (
                            str(mitre.get("tactic", "Unknown")),
                            str(mitre.get("technique_id", "")),
                            str(mitre.get("technique_name", "")),
                        )
                        mitre_counts[key] = mitre_counts.get(key, 0) + 1

            open_alerts = 0
            critical_alerts = 0
            if self._table_exists(conn, "alerts"):
                open_alerts = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status IN ('new', 'open', 'investigating')"
                ).fetchone()[0]
                critical_alerts = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE severity = 'critical' AND status IN ('new', 'open', 'investigating')"
                ).fetchone()[0]

            open_incidents = 0
            if self._table_exists(conn, "incidents"):
                open_incidents = conn.execute(
                    "SELECT COUNT(*) FROM incidents WHERE status IN ('new', 'open', 'investigating')"
                ).fetchone()[0]

            high_risk_users: list[dict[str, Any]] = []
            high_risk_hosts: list[dict[str, Any]] = []
            high_risk_ips: list[dict[str, Any]] = []
            if self._table_exists(conn, "entity_risk_scores"):
                high_risk_users = [
                    dict(r)
                    for r in conn.execute("""
                        SELECT entity_type, entity_key_hash, risk_score, risk_level,
                               confidence, deduplicated_signal_count, assessed_at
                        FROM entity_risk_scores
                        WHERE entity_type IN ('user', 'human_user', 'service_account', 'privileged_account')
                        ORDER BY risk_score DESC
                        LIMIT 10
                    """).fetchall()
                ]
                high_risk_hosts = [
                    dict(r)
                    for r in conn.execute("""
                        SELECT entity_type, entity_key_hash, risk_score, risk_level,
                               confidence, deduplicated_signal_count, assessed_at
                        FROM entity_risk_scores
                        WHERE entity_type IN ('host', 'workstation', 'server')
                        ORDER BY risk_score DESC
                        LIMIT 10
                    """).fetchall()
                ]
                high_risk_ips = [
                    dict(r)
                    for r in conn.execute("""
                        SELECT entity_type, entity_key_hash, risk_score, risk_level,
                               confidence, deduplicated_signal_count, assessed_at
                        FROM entity_risk_scores
                        WHERE entity_type IN ('network', 'network_endpoint')
                        ORDER BY risk_score DESC
                        LIMIT 10
                    """).fetchall()
                ]

        self._attach_labels_to_items(high_risk_users, include_labels)
        self._attach_labels_to_items(high_risk_hosts, include_labels)
        self._attach_labels_to_items(high_risk_ips, include_labels)
        self._attach_labels_to_items(recent_anomalies, include_labels)

        mitre_tactics = [
            {"tactic": t, "technique_id": tid, "technique_name": tname, "count": cnt}
            for (t, tid, tname), cnt in sorted(mitre_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        ]

        return {
            "total_entities": int(total_entities),
            "active_entities_24h": int(active_24h),
            "anomalies_detected": int(anomalies_count),
            "open_alerts": int(open_alerts),
            "critical_alerts": int(critical_alerts),
            "open_incidents": int(open_incidents),
            "high_risk_users": high_risk_users,
            "high_risk_hosts": high_risk_hosts,
            "high_risk_ips": high_risk_ips,
            "recent_anomalies": recent_anomalies,
            "entity_breakdown": entity_breakdown,
            "mitre_tactics": mitre_tactics,
        }

    def list_entities(
        self,
        entity_type: Optional[str] = None,
        coarse_type: Optional[str] = None,
        min_risk_score: Optional[float] = None,
        search: Optional[str] = None,
        sort_by: str = "risk_score",
        limit: int = 100,
        include_labels: bool = False,
    ) -> list[dict[str, Any]]:
        if not self.db_path.exists():
            return []

        matched_hashes: set[str] = set()
        if search and include_labels and self.identity_vault is not None:
            matched_hashes = self.identity_vault.search_hashes(
                search, coarse_type=coarse_type, limit=200
            )

        with self._db_session() as conn:
            if not self._table_exists(conn, "entity_registry"):
                return []

            has_risk = self._table_exists(conn, "entity_risk_scores")
            clauses: list[str] = []
            params: list[Any] = []

            if entity_type:
                clauses.append("er.entity_type = ?")
                params.append(entity_type.strip().lower())
            if coarse_type:
                clauses.append("er.coarse_type = ?")
                params.append(coarse_type.strip().lower())
            if search:
                cleaned = search.strip().lower()
                if matched_hashes:
                    placeholders = ",".join("?" for _ in matched_hashes)
                    clauses.append(
                        f"(er.entity_key_hash LIKE ? OR er.entity_type LIKE ? OR er.entity_key_hash IN ({placeholders}))"
                    )
                    params.extend([f"{cleaned}%", f"%{cleaned}%", *sorted(matched_hashes)])
                else:
                    clauses.append("(er.entity_key_hash LIKE ? OR er.entity_type LIKE ?)")
                    params.extend([f"{cleaned}%", f"%{cleaned}%"])
            if min_risk_score is not None and has_risk:
                clauses.append("COALESCE(rs.risk_score, 0.0) >= ?")
                params.append(float(min_risk_score))

            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            sort_map = {
                "risk_score": "risk_score DESC, er.last_seen_at DESC",
                "event_count": "er.event_count DESC",
                "last_seen_at": "er.last_seen_at DESC",
            }
            order_sql = sort_map.get(sort_by, "risk_score DESC, er.last_seen_at DESC")
            params.append(limit)

            # Fast path when browsing unfiltered entities sorted by risk_score:
            # avoid sorting 400k+ low-signal file rows by checking high-risk entities first
            # and prioritizing non-file entities via indexed last_seen_at.
            if (
                has_risk
                and not entity_type
                and not coarse_type
                and not search
                and min_risk_score is None
                and sort_by == "risk_score"
            ):
                risk_rows = conn.execute("""
                    SELECT er.entity_key_hash, er.entity_type, er.coarse_type,
                           er.first_seen_at, er.last_seen_at, er.event_count,
                           er.sources_json,
                           rs.risk_score,
                           rs.risk_level
                    FROM entity_risk_scores rs
                    JOIN entity_registry er
                      ON er.entity_key_hash = rs.entity_key_hash
                     AND (rs.entity_type = er.entity_type OR rs.entity_type = er.coarse_type)
                    ORDER BY rs.risk_score DESC, er.last_seen_at DESC
                    LIMIT ?
                """, (limit,)).fetchall()
                rows = list(risk_rows)
                if len(rows) < limit:
                    seen_keys = {(r["entity_type"], r["entity_key_hash"]) for r in rows}
                    extra = conn.execute("""
                        SELECT er.entity_key_hash, er.entity_type, er.coarse_type,
                               er.first_seen_at, er.last_seen_at, er.event_count,
                               er.sources_json,
                               0.0 AS risk_score,
                               'informational' AS risk_level
                        FROM entity_registry er
                        WHERE er.coarse_type != 'file'
                        ORDER BY er.last_seen_at DESC
                        LIMIT ?
                    """, (limit * 2,)).fetchall()
                    for r in extra:
                        k = (r["entity_type"], r["entity_key_hash"])
                        if k not in seen_keys:
                            rows.append(r)
                            seen_keys.add(k)
                            if len(rows) >= limit:
                                break
            elif has_risk:
                sql = f"""
                    SELECT er.entity_key_hash, er.entity_type, er.coarse_type,
                           er.first_seen_at, er.last_seen_at, er.event_count,
                           er.sources_json,
                           COALESCE(rs.risk_score, 0.0) AS risk_score,
                           COALESCE(rs.risk_level, 'informational') AS risk_level
                    FROM entity_registry er
                    LEFT JOIN entity_risk_scores rs
                      ON rs.entity_key_hash = er.entity_key_hash
                     AND (rs.entity_type = er.entity_type OR rs.entity_type = er.coarse_type)
                    {where_sql}
                    ORDER BY {order_sql}
                    LIMIT ?
                """
                rows = conn.execute(sql, tuple(params)).fetchall()
            else:
                sql = f"""
                    SELECT er.entity_key_hash, er.entity_type, er.coarse_type,
                           er.first_seen_at, er.last_seen_at, er.event_count,
                           er.sources_json,
                           0.0 AS risk_score,
                           'informational' AS risk_level
                    FROM entity_registry er
                    {where_sql}
                    ORDER BY er.last_seen_at DESC
                    LIMIT ?
                """
                rows = conn.execute(sql, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["sources"] = json.loads(item.pop("sources_json"))
            results.append(item)
        return self._attach_labels_to_items(results, include_labels)

    def get_entity_detail(
        self, entity_hash: str, include_labels: bool = False
    ) -> Optional[dict[str, Any]]:
        if not self.db_path.exists():
            return None

        with self._db_session() as conn:
            if not self._table_exists(conn, "entity_registry"):
                return None
            rows = conn.execute(
                "SELECT * FROM entity_registry WHERE entity_key_hash = ?",
                (entity_hash,),
            ).fetchall()
            if not rows:
                return None

            primary = dict(rows[0])
            primary["sources"] = json.loads(primary.pop("sources_json"))
            primary["classifications"] = [r["entity_type"] for r in rows]

            if self._table_exists(conn, "entity_risk_scores"):
                risk_row = conn.execute("""
                    SELECT risk_score, risk_level, confidence, raw_signal_count,
                           deduplicated_signal_count, distinct_sources_json,
                           score_breakdown_json, assessed_at
                    FROM entity_risk_scores
                    WHERE entity_key_hash = ?
                    ORDER BY risk_score DESC
                    LIMIT 1
                """, (entity_hash,)).fetchone()
                if risk_row is not None:
                    r_dict = dict(risk_row)
                    r_dict["distinct_sources"] = json.loads(r_dict.pop("distinct_sources_json"))
                    r_dict["score_breakdown"] = json.loads(r_dict.pop("score_breakdown_json"))
                    primary["risk_assessment"] = r_dict
                else:
                    primary["risk_assessment"] = None

            if self._table_exists(conn, "entity_relationships"):
                rels = conn.execute("""
                    SELECT relation_type, target_entity_type, target_entity_hash,
                           source_id, confidence, first_seen_at, last_seen_at, occurrence_count
                    FROM entity_relationships
                    WHERE source_entity_hash = ?
                    ORDER BY occurrence_count DESC, last_seen_at DESC
                    LIMIT 50
                """, (entity_hash,)).fetchall()
                rel_list = [dict(r) for r in rels]

                inbound = conn.execute("""
                    SELECT relation_type, source_entity_type, source_entity_hash,
                           source_id, confidence, first_seen_at, last_seen_at, occurrence_count
                    FROM entity_relationships
                    WHERE target_entity_hash = ?
                    ORDER BY occurrence_count DESC, last_seen_at DESC
                    LIMIT 50
                """, (entity_hash,)).fetchall()
                inbound_list = [dict(r) for r in inbound]

                self._attach_labels_to_items(rel_list, include_labels, hash_field="target_entity_hash")
                self._attach_labels_to_items(inbound_list, include_labels, hash_field="source_entity_hash")
                primary["relationships"] = rel_list
                primary["inbound_relationships"] = inbound_list
            else:
                primary["relationships"] = []
                primary["inbound_relationships"] = []

        self._attach_labels_to_items([primary], include_labels)
        return primary

    def list_ip_analytics(
        self,
        scope: str = "all",
        search: Optional[str] = None,
        sort_by: str = "risk_score",
        limit: int = 100,
        include_labels: bool = False,
    ) -> list[dict[str, Any]]:
        """Aggregate per-IP behavioral telemetry, risk scores, and peer counts."""

        if not self.db_path.exists():
            return []

        matched_hashes: set[str] = set()
        if search and include_labels and self.identity_vault is not None:
            matched_hashes = self.identity_vault.search_hashes(
                search, coarse_type="network", limit=250
            )

        with self._db_session() as conn:
            if not self._table_exists(conn, "entity_registry"):
                return []

            has_risk = self._table_exists(conn, "entity_risk_scores")
            clauses = ["er.coarse_type = 'network'"]
            params: list[Any] = []
            if search:
                cleaned = search.strip().lower()
                if matched_hashes:
                    placeholders = ",".join("?" for _ in matched_hashes)
                    clauses.append(f"(er.entity_key_hash LIKE ? OR er.entity_key_hash IN ({placeholders}))")
                    params.extend([f"{cleaned}%", *sorted(matched_hashes)])
                else:
                    clauses.append("er.entity_key_hash LIKE ?")
                    params.append(f"{cleaned}%")

            where_sql = " AND ".join(clauses)
            if has_risk:
                rows = conn.execute(f"""
                    SELECT er.entity_key_hash, er.entity_type, er.coarse_type,
                           er.first_seen_at, er.last_seen_at, er.event_count,
                           er.sources_json,
                           COALESCE(rs.risk_score, 0.0) AS risk_score,
                           COALESCE(rs.risk_level, 'informational') AS risk_level,
                           COALESCE(rs.deduplicated_signal_count, 0) AS signal_count
                    FROM entity_registry er
                    LEFT JOIN entity_risk_scores rs
                      ON rs.entity_key_hash = er.entity_key_hash
                     AND rs.entity_type IN ('network', 'network_endpoint')
                    WHERE {where_sql}
                    ORDER BY risk_score DESC, er.last_seen_at DESC, er.event_count DESC
                    LIMIT 400
                """, tuple(params)).fetchall()
            else:
                rows = conn.execute(f"""
                    SELECT er.entity_key_hash, er.entity_type, er.coarse_type,
                           er.first_seen_at, er.last_seen_at, er.event_count,
                           er.sources_json,
                           0.0 AS risk_score,
                           'informational' AS risk_level,
                           0 AS signal_count
                    FROM entity_registry er
                    WHERE {where_sql}
                    ORDER BY er.last_seen_at DESC, er.event_count DESC
                    LIMIT 400
                """, tuple(params)).fetchall()

            hashes = [str(r["entity_key_hash"]) for r in rows]
            metrics_by_hash: dict[str, dict[str, int]] = {}
            if hashes and self._table_exists(conn, "entity_behavioral_windows"):
                for i in range(0, len(hashes), 350):
                    chunk = hashes[i : i + 350]
                    ph = ",".join("?" for _ in chunk)
                    wrows = conn.execute(
                        f"""
                        SELECT entity_key_hash, counters_json
                        FROM entity_behavioral_windows
                        WHERE entity_type = 'network'
                          AND window_minutes = 15
                          AND entity_key_hash IN ({ph})
                        """,
                        tuple(chunk),
                    ).fetchall()
                    for wrow in wrows:
                        eh = str(wrow["entity_key_hash"])
                        agg = metrics_by_hash.setdefault(eh, {
                            "ip_auth_attempts": 0,
                            "ip_auth_success": 0,
                            "ip_auth_failures": 0,
                            "ip_rdp_logons": 0,
                            "ip_firewall_allowed": 0,
                            "ip_firewall_blocked": 0,
                            "ip_outbound_connections": 0,
                            "ip_inbound_connections": 0,
                            "ip_unusual_port_connections": 0,
                            "ip_dns_queries": 0,
                            "ip_dns_nxdomain": 0,
                            "ip_external_peer": 0,
                        })
                        try:
                            c = json.loads(wrow["counters_json"])
                        except Exception:
                            c = {}
                        for k in agg:
                            if k == "ip_external_peer":
                                agg[k] = max(agg[k], int(c.get(k, 0)))
                            else:
                                agg[k] += int(c.get(k, 0))

            peer_counts: dict[str, int] = {}
            if hashes and self._table_exists(conn, "entity_relationships"):
                for i in range(0, len(hashes), 350):
                    chunk = hashes[i : i + 350]
                    ph = ",".join("?" for _ in chunk)
                    for rrow in conn.execute(
                        f"""
                        SELECT h, COUNT(*) AS cnt FROM (
                            SELECT target_entity_hash AS h FROM entity_relationships WHERE target_entity_hash IN ({ph})
                            UNION ALL
                            SELECT source_entity_hash AS h FROM entity_relationships WHERE source_entity_hash IN ({ph})
                        ) GROUP BY h
                        """,
                        tuple(chunk) + tuple(chunk),
                    ).fetchall():
                        peer_counts[str(rrow["h"])] = int(rrow["cnt"])

        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["sources"] = json.loads(item.pop("sources_json"))
            beh = metrics_by_hash.get(item["entity_key_hash"], {
                "ip_auth_attempts": 0,
                "ip_auth_success": 0,
                "ip_auth_failures": 0,
                "ip_rdp_logons": 0,
                "ip_firewall_allowed": 0,
                "ip_firewall_blocked": 0,
                "ip_outbound_connections": 0,
                "ip_inbound_connections": 0,
                "ip_unusual_port_connections": 0,
                "ip_dns_queries": 0,
                "ip_dns_nxdomain": 0,
                "ip_external_peer": 0,
            })
            item["behavior"] = beh
            item["related_peer_count"] = peer_counts.get(item["entity_key_hash"], 0)
            items.append(item)

        self._attach_labels_to_items(items, include_labels)

        for item in items:
            if "is_internal" in item:
                item["ip_scope"] = "internal" if item["is_internal"] else "external"
            elif item["behavior"].get("ip_external_peer", 0) > 0:
                item["ip_scope"] = "external"
            else:
                item["ip_scope"] = "unknown"

        if scope == "internal":
            items = [it for it in items if it["ip_scope"] == "internal"]
        elif scope == "external":
            items = [it for it in items if it["ip_scope"] == "external"]
        elif scope == "risky":
            items = [it for it in items if it["risk_score"] > 0 or it["behavior"].get("ip_auth_failures", 0) > 0 or it["behavior"].get("ip_firewall_blocked", 0) > 0]

        if sort_by == "failed_auth":
            items.sort(key=lambda x: (x["behavior"].get("ip_auth_failures", 0), x["risk_score"], x["event_count"]), reverse=True)
        elif sort_by == "firewall_blocked":
            items.sort(key=lambda x: (x["behavior"].get("ip_firewall_blocked", 0), x["risk_score"], x["event_count"]), reverse=True)
        elif sort_by == "event_count":
            items.sort(key=lambda x: (x["event_count"], x["risk_score"]), reverse=True)
        else:
            items.sort(key=lambda x: (x["risk_score"], x["behavior"].get("ip_auth_failures", 0), x["event_count"]), reverse=True)

        return items[:limit]

    def get_ip_detail(
        self,
        entity_hash: str,
        include_labels: bool = False,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 1000,
    ) -> Optional[dict[str, Any]]:
        """Return detailed behavioral profile, peers, baselines, and anomalies for one IP."""

        start_iso, end_iso = _normalize_time_bounds(start_time, end_time)
        detail = self.get_entity_detail(entity_hash, include_labels=include_labels)
        if detail is None:
            return None

        features = self.get_entity_features(
            entity_hash,
            window_minutes=15,
            limit=limit,
            start_time=start_iso,
            end_time=end_iso,
        )
        baselines = self.get_entity_baseline(entity_hash, window_minutes=15)
        peer_baselines = self.get_peer_baselines(entity_hash, window_minutes=15)
        anomalies: list[dict[str, Any]] = []
        with self._db_session() as conn:
            if self._table_exists(conn, "anomalies"):
                clauses = ["entity_key_hash = ?"]
                params: list[Any] = [entity_hash]
                if start_iso is not None:
                    clauses.append("window_start >= ?")
                    params.append(start_iso)
                if end_iso is not None:
                    clauses.append("window_start < ?")
                    params.append(end_iso)
                arows = conn.execute(f"""
                    SELECT anomaly_id, detector_type, anomaly_type, source_id,
                           entity_type, entity_key_hash,
                           window_start, window_end, severity, score, confidence, reason,
                           feature_deviations_json, baseline_comparison_json, detected_at
                    FROM anomalies
                    WHERE {' AND '.join(clauses)}
                    ORDER BY detected_at DESC
                    LIMIT 50
                """, tuple(params)).fetchall()
                for r in arows:
                    item = dict(r)
                    raw_fd = item.pop("feature_deviations_json", "{}")
                    raw_bc = item.pop("baseline_comparison_json", "{}")
                    try:
                        item["feature_deviations"] = json.loads(raw_fd) if raw_fd else {}
                    except Exception:
                        item["feature_deviations"] = {}
                    try:
                        bc = json.loads(raw_bc) if raw_bc else {}
                    except Exception:
                        bc = {}
                    item["baseline_comparison"] = bc if isinstance(bc, dict) else {}
                    if isinstance(bc, dict) and bc.get("mitre_attack"):
                        item["mitre_attack"] = bc["mitre_attack"]
                    anomalies.append(item)

        detail["features"] = features
        detail["baselines"] = baselines
        detail["peer_baselines"] = peer_baselines
        detail["anomalies"] = anomalies
        return detail

    def get_entity_timeline(
        self,
        entity_hash: str,
        limit: int = 100,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        start_iso, end_iso = _normalize_time_bounds(start_time, end_time)
        if not self.db_path.exists():
            return []

        events: list[dict[str, Any]] = []
        with self._db_session() as conn:
            if self._table_exists(conn, "anomalies"):
                a_clauses = ["entity_key_hash = ?"]
                a_params: list[Any] = [entity_hash]
                if start_iso is not None:
                    a_clauses.append("window_start >= ?")
                    a_params.append(start_iso)
                if end_iso is not None:
                    a_clauses.append("window_start < ?")
                    a_params.append(end_iso)
                a_params.append(limit)
                anom_rows = conn.execute(f"""
                    SELECT anomaly_id, detector_type, anomaly_type, source_id,
                           window_start, window_end, severity, score, reason, detected_at
                    FROM anomalies
                    WHERE {' AND '.join(a_clauses)}
                    ORDER BY window_start DESC
                    LIMIT ?
                """, tuple(a_params)).fetchall()
                for row in anom_rows:
                    events.append({
                        "event_kind": "anomaly",
                        "timestamp": row["window_start"],
                        **dict(row),
                    })

            if self._table_exists(conn, "entity_behavioral_windows"):
                w_clauses = ["entity_key_hash = ?", "window_minutes = 15"]
                w_params: list[Any] = [entity_hash]
                if start_iso is not None:
                    w_clauses.append("window_start >= ?")
                    w_params.append(start_iso)
                if end_iso is not None:
                    w_clauses.append("window_start < ?")
                    w_params.append(end_iso)
                w_params.append(limit)
                win_rows = conn.execute(f"""
                    SELECT source_id, entity_type, window_minutes, window_start,
                           window_end, event_count, counters_json
                    FROM entity_behavioral_windows
                    WHERE {' AND '.join(w_clauses)}
                    ORDER BY window_start DESC
                    LIMIT ?
                """, tuple(w_params)).fetchall()
                for row in win_rows:
                    events.append({
                        "event_kind": "feature_window",
                        "timestamp": row["window_start"],
                        "source_id": row["source_id"],
                        "entity_type": row["entity_type"],
                        "window_minutes": row["window_minutes"],
                        "window_end": row["window_end"],
                        "event_count": row["event_count"],
                        "counters": json.loads(row["counters_json"]),
                    })

        events.sort(key=lambda item: item["timestamp"], reverse=True)
        return events[:limit]

    def get_entity_features(
        self,
        entity_hash: str,
        source_id: Optional[str] = None,
        window_minutes: int = 15,
        limit: int = 200,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        start_iso, end_iso = _normalize_time_bounds(start_time, end_time)
        if not self.db_path.exists():
            return []

        with self._db_session() as conn:
            if not self._table_exists(conn, "entity_behavioral_windows"):
                return []

            clauses = ["entity_key_hash = ?", "window_minutes = ?"]
            params: list[Any] = [entity_hash, window_minutes]
            if source_id:
                clauses.append("source_id = ?")
                params.append(source_id.strip())
            if start_iso is not None:
                clauses.append("window_start >= ?")
                params.append(start_iso)
            if end_iso is not None:
                clauses.append("window_start < ?")
                params.append(end_iso)
            where_sql = " AND ".join(clauses)

            has_agg_dist = any(
                col[1] == "agg_distinct_counts_json"
                for col in conn.execute("PRAGMA table_info(entity_behavioral_windows)").fetchall()
            )
            agg_dist_col = ", agg_distinct_counts_json" if has_agg_dist else ""

            rows = conn.execute(f"""
                SELECT source_id, entity_type, entity_key_hash,
                       window_minutes, window_start, window_end,
                       event_count, counters_json, extremes_json{agg_dist_col}
                FROM entity_behavioral_windows
                WHERE {where_sql}
                ORDER BY window_start DESC
                LIMIT ?
            """, (*params, limit)).fetchall()
            rows = list(reversed(rows))

            distinct_map: dict[tuple[str, str], dict[str, int]] = {}
            if self._table_exists(conn, "entity_window_distinct_sets"):
                d_clauses = ["entity_key_hash = ?", "window_minutes = ?"]
                d_params: list[Any] = [entity_hash, window_minutes]
                if source_id:
                    d_clauses.append("source_id = ?")
                    d_params.append(source_id.strip())
                if start_iso is not None:
                    d_clauses.append("window_start >= ?")
                    d_params.append(start_iso)
                if end_iso is not None:
                    d_clauses.append("window_start < ?")
                    d_params.append(end_iso)
                drows = conn.execute(f"""
                    SELECT source_id, window_start, metric_name, COUNT(*) AS cnt
                    FROM entity_window_distinct_sets
                    WHERE {' AND '.join(d_clauses)}
                    GROUP BY source_id, window_start, metric_name
                """, tuple(d_params)).fetchall()
                for dr in drows:
                    distinct_map.setdefault((dr["source_id"], dr["window_start"]), {})[
                        dr["metric_name"]
                    ] = int(dr["cnt"])

        results: list[dict[str, Any]] = []
        for row in rows:
            merged_distinct = dict(distinct_map.get((row["source_id"], row["window_start"]), {}))
            if has_agg_dist and row["agg_distinct_counts_json"]:
                try:
                    agg_dist = json.loads(row["agg_distinct_counts_json"])
                    if isinstance(agg_dist, dict):
                        for dk, dv in agg_dist.items():
                            if str(dk).startswith("__"):
                                continue
                            if not isinstance(dv, bool) and isinstance(dv, (int, float)):
                                merged_distinct[dk] = int(dv)
                except Exception:
                    pass
            item = {
                "source_id": row["source_id"],
                "entity_type": row["entity_type"],
                "entity_key_hash": row["entity_key_hash"],
                "window_minutes": row["window_minutes"],
                "window_start": row["window_start"],
                "window_end": row["window_end"],
                "event_count": row["event_count"],
                "counters": json.loads(row["counters_json"]),
                "extremes": json.loads(row["extremes_json"]),
                "distinct_counts": merged_distinct,
            }
            results.append(FeatureAggregator.enrich_derived_metrics(item))
        return results

    def get_entity_baseline(
        self,
        entity_hash: str,
        source_id: Optional[str] = None,
        window_minutes: int = 15,
    ) -> list[dict[str, Any]]:
        if not self.db_path.exists():
            return []

        with self._db_session() as conn:
            if not self._table_exists(conn, "behavioral_baselines"):
                return []

            clauses = ["entity_key_hash = ?", "window_minutes = ?"]
            params: list[Any] = [entity_hash, window_minutes]
            if source_id:
                clauses.append("source_id = ?")
                params.append(source_id.strip())

            rows = conn.execute(f"""
                SELECT *
                FROM behavioral_baselines
                WHERE {' AND '.join(clauses)}
                ORDER BY confidence_score DESC
            """, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["feature_stats"] = json.loads(item.pop("feature_stats_json"))
            item["temporal_distribution"] = json.loads(item.pop("temporal_json"))
            results.append(item)
        return results

    def get_peer_baselines(
        self,
        entity_hash: str,
        source_id: Optional[str] = None,
        window_minutes: int = 15,
    ) -> list[dict[str, Any]]:
        if not self.db_path.exists():
            return []
        with self._db_session() as conn:
            if not self._table_exists(conn, "behavioral_baselines"):
                return []
            subtypes: list[str] = []
            if self._table_exists(conn, "entity_registry"):
                for erow in conn.execute(
                    "SELECT DISTINCT entity_type, coarse_type FROM entity_registry WHERE entity_key_hash = ?",
                    (entity_hash,),
                ).fetchall():
                    subtypes.extend([str(erow["entity_type"]), str(erow["coarse_type"])])
            clauses = ["baseline_level IN ('peer_group', 'organization')", "window_minutes = ?"]
            params: list[Any] = [window_minutes]
            if subtypes:
                ph = ",".join("?" for _ in set(subtypes))
                clauses.append(f"(entity_type IN ({ph}) OR entity_key_hash = 'organization')")
                params.extend(sorted(set(subtypes)))
            if source_id:
                clauses.append("source_id = ?")
                params.append(source_id.strip())
            rows = conn.execute(f"""
                SELECT *
                FROM behavioral_baselines
                WHERE {' AND '.join(clauses)}
                ORDER BY confidence_score DESC
                LIMIT 10
            """, tuple(params)).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["feature_stats"] = json.loads(item.pop("feature_stats_json"))
            item["temporal_distribution"] = json.loads(item.pop("temporal_json"))
            results.append(item)
        return results

    def get_statistics(
        self,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> dict[str, Any]:
        start_iso, end_iso = _normalize_time_bounds(start_time, end_time)
        if not self.db_path.exists():
            return {
                "authentication": {},
                "network_and_firewall": {},
                "sessions": {"active": 0, "completed": 0, "avg_duration_seconds": None},
                "anomalies_by_severity": {},
                "alerts_by_status": {},
                "hourly_activity": [{"hour": h, "events": 0} for h in range(24)],
            }

        auth_totals = {
            "authentication_events": 0,
            "successful_logons": 0,
            "failed_logons": 0,
            "interactive_logons": 0,
            "network_logons": 0,
            "remote_interactive_logons": 0,
            "service_logons": 0,
        }
        net_totals = {
            "network_connections": 0,
            "outbound_connections": 0,
            "inbound_connections": 0,
            "internal_connections": 0,
            "external_connections": 0,
            "firewall_allowed": 0,
            "firewall_blocked": 0,
            "dns_queries": 0,
            "dns_nxdomain_responses": 0,
        }

        hourly_activity = [{"hour": h, "events": 0} for h in range(24)]
        with self._db_session() as conn:
            if self._table_exists(conn, "entity_behavioral_windows"):
                w_clauses = ["window_minutes = 15", "entity_type = 'host'"]
                w_params: list[Any] = []
                if start_iso is not None:
                    w_clauses.append("window_start >= ?")
                    w_params.append(start_iso)
                if end_iso is not None:
                    w_clauses.append("window_start < ?")
                    w_params.append(end_iso)
                rows = conn.execute(f"""
                    SELECT counters_json, window_start, event_count
                    FROM entity_behavioral_windows
                    WHERE {' AND '.join(w_clauses)}
                """, tuple(w_params)).fetchall()
                for row in rows:
                    try:
                        hour_idx = int(str(row["window_start"])[11:13])
                        if 0 <= hour_idx < 24:
                            hourly_activity[hour_idx]["events"] += int(row["event_count"])
                    except Exception:
                        pass
                    c = json.loads(row["counters_json"])
                    for k in auth_totals:
                        auth_totals[k] += int(c.get(k, 0))
                    for k in net_totals:
                        net_totals[k] += int(c.get(k, 0))

            sessions_summary: dict[str, Any] = {
                "active": 0,
                "completed": 0,
                "avg_duration_seconds": None,
                "recent_sessions": [],
            }
            if self._table_exists(conn, "authentication_sessions"):
                s_clauses: list[str] = []
                s_params: list[Any] = []
                if start_iso is not None:
                    s_clauses.append("started_at >= ?")
                    s_params.append(start_iso)
                if end_iso is not None:
                    s_clauses.append("started_at < ?")
                    s_params.append(end_iso)
                s_where = f"AND {' AND '.join(s_clauses)}" if s_clauses else ""
                sessions_summary["active"] = conn.execute(
                    f"SELECT COUNT(*) FROM authentication_sessions WHERE status = 'active' {s_where}",
                    tuple(s_params),
                ).fetchone()[0]
                sessions_summary["completed"] = conn.execute(
                    f"SELECT COUNT(*) FROM authentication_sessions WHERE status = 'completed' {s_where}",
                    tuple(s_params),
                ).fetchone()[0]
                recent_where = f"WHERE {' AND '.join(s_clauses)}" if s_clauses else ""
                recent = conn.execute(f"""
                    SELECT source_id, logon_type, started_at, ended_at, status
                    FROM authentication_sessions
                    {recent_where}
                    ORDER BY started_at DESC
                    LIMIT 20
                """, tuple(s_params)).fetchall()
                durations = []
                recent_list = []
                for r in recent:
                    item = dict(r)
                    if r["ended_at"]:
                        dur = (
                            datetime.fromisoformat(r["ended_at"])
                            - datetime.fromisoformat(r["started_at"])
                        ).total_seconds()
                        item["duration_seconds"] = round(dur, 2)
                        durations.append(dur)
                    else:
                        item["duration_seconds"] = None
                    recent_list.append(item)
                sessions_summary["recent_sessions"] = recent_list
                if durations:
                    sessions_summary["avg_duration_seconds"] = round(
                        sum(durations) / len(durations), 2
                    )

            anom_sev: dict[str, int] = {}
            if self._table_exists(conn, "anomalies"):
                a_clauses: list[str] = []
                a_params: list[Any] = []
                if start_iso is not None:
                    a_clauses.append("window_start >= ?")
                    a_params.append(start_iso)
                if end_iso is not None:
                    a_clauses.append("window_start < ?")
                    a_params.append(end_iso)
                a_where = f"WHERE {' AND '.join(a_clauses)}" if a_clauses else ""
                for row in conn.execute(
                    f"SELECT severity, COUNT(*) AS cnt FROM anomalies {a_where} GROUP BY severity",
                    tuple(a_params),
                ).fetchall():
                    anom_sev[row["severity"]] = int(row["cnt"])

            alert_status: dict[str, int] = {}
            if self._table_exists(conn, "alerts"):
                al_clauses: list[str] = []
                al_params: list[Any] = []
                if start_iso is not None:
                    al_clauses.append("created_at >= ?")
                    al_params.append(start_iso)
                if end_iso is not None:
                    al_clauses.append("created_at < ?")
                    al_params.append(end_iso)
                al_where = f"WHERE {' AND '.join(al_clauses)}" if al_clauses else ""
                for row in conn.execute(
                    f"SELECT status, COUNT(*) AS cnt FROM alerts {al_where} GROUP BY status",
                    tuple(al_params),
                ).fetchall():
                    alert_status[row["status"]] = int(row["cnt"])

        return {
            "authentication": auth_totals,
            "network_and_firewall": net_totals,
            "sessions": sessions_summary,
            "anomalies_by_severity": anom_sev,
            "alerts_by_status": alert_status,
            "hourly_activity": hourly_activity,
        }

    def list_source_checkpoints(self) -> list[dict[str, Any]]:
        if not self.checkpoint_db_path.exists():
            return []
        with self._db_session(self.checkpoint_db_path) as conn:
            if not self._table_exists(conn, "ingestion_checkpoints"):
                return []
            rows = conn.execute(
                "SELECT * FROM ingestion_checkpoints ORDER BY source_id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def get_stored_history_range(
        self, source_ids: Optional[list[str]] = None
    ) -> dict[str, Any]:
        """Return actual min/max timestamps and window counts persisted in local SQLite."""

        if not self.db_path.exists():
            return {
                "timezone": "UTC",
                "earliest_window_start": None,
                "latest_window_end": None,
                "window_count": 0,
                "by_source": {},
            }

        with self._db_session() as conn:
            if not self._table_exists(conn, "entity_behavioral_windows"):
                return {
                    "timezone": "UTC",
                    "earliest_window_start": None,
                    "latest_window_end": None,
                    "window_count": 0,
                    "by_source": {},
                }
            clauses = ["window_minutes = 15"]
            params: list[Any] = []
            if source_ids:
                ph = ",".join("?" for _ in source_ids)
                clauses.append(f"source_id IN ({ph})")
                params.extend(source_ids)
            where_sql = f"WHERE {' AND '.join(clauses)}"
            rows = conn.execute(f"""
                SELECT source_id,
                       MIN(window_start) AS earliest_start,
                       MAX(window_end) AS latest_end,
                       COUNT(*) AS window_count
                FROM entity_behavioral_windows
                {where_sql}
                GROUP BY source_id
                ORDER BY source_id ASC
            """, tuple(params)).fetchall()

        by_source: dict[str, dict[str, Any]] = {}
        earliest_all: Optional[str] = None
        latest_all: Optional[str] = None
        total_windows = 0
        for r in rows:
            s = str(r["source_id"])
            es = r["earliest_start"]
            le = r["latest_end"]
            cnt = int(r["window_count"])
            by_source[s] = {
                "earliest_window_start": es,
                "latest_window_end": le,
                "window_count": cnt,
            }
            total_windows += cnt
            if es and (earliest_all is None or es < earliest_all):
                earliest_all = es
            if le and (latest_all is None or le > latest_all):
                latest_all = le

        return {
            "timezone": "UTC",
            "earliest_window_start": earliest_all,
            "latest_window_end": latest_all,
            "window_count": total_windows,
            "by_source": by_source,
        }
