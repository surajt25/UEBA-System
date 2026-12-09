"""
UEBA-VELOX: Alert Lifecycle Management Module.

Supports alert creation, deduplication, grouping, status workflows,
analyst comments, severity updates, and full immutable audit trails.
Does NOT execute automated response actions against production systems.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Optional
import uuid


class AlertStatus(str, Enum):
    NEW = "new"
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


VALID_ALERT_STATUSES = frozenset(s.value for s in AlertStatus)
OPEN_ALERT_STATUSES = frozenset({"new", "open", "investigating"})
VALID_SEVERITIES = frozenset({"informational", "low", "medium", "high", "critical"})


class AlertManager:
    """Manages analyst-facing UEBA alerts and audit history in SQLite."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_db()

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize_db(self) -> None:
        with self._db_session() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    dedup_key TEXT NOT NULL,
                    title TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_key_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new',
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    occurrence_count INTEGER NOT NULL DEFAULT 1,
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    related_anomaly_ids_json TEXT NOT NULL,
                    related_event_refs_json TEXT NOT NULL,
                    recommended_steps_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK (status IN ('new', 'open', 'investigating', 'resolved', 'false_positive', 'closed')),
                    CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical'))
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_alerts_dedup_status
                ON alerts(dedup_key, status)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_alerts_entity
                ON alerts(entity_key_hash, status)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alert_comments (
                    comment_id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL,
                    author TEXT NOT NULL,
                    comment TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS alert_audit_log (
                    audit_id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    old_value TEXT,
                    new_value TEXT,
                    note TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (alert_id) REFERENCES alerts(alert_id)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_alert_audit_alert_created
                ON alert_audit_log(alert_id, created_at)
            """)

    @staticmethod
    def _validate_severity(severity: str) -> str:
        norm = severity.strip().lower()
        if norm not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {severity}")
        return norm

    @staticmethod
    def _validate_status(status: str) -> str:
        norm = status.strip().lower()
        if norm not in VALID_ALERT_STATUSES:
            raise ValueError(f"Invalid alert status: {status}")
        return norm

    @staticmethod
    def _merge_unique(existing: list[str], additions: list[str]) -> list[str]:
        merged = list(existing)
        for item in additions:
            if item not in merged:
                merged.append(item)
        return merged

    def create_or_update_alert(
        self,
        title: str,
        alert_type: str,
        entity_type: str,
        entity_key_hash: str,
        severity: str,
        risk_score: float,
        confidence: float,
        first_seen_at: str,
        last_seen_at: str,
        reasons: list[str],
        related_anomaly_ids: Optional[list[str]] = None,
        related_event_refs: Optional[list[dict[str, Any]]] = None,
        recommended_steps: Optional[list[str]] = None,
        dedup_key: Optional[str] = None,
        actor: str = "ueba_engine",
    ) -> tuple[dict[str, Any], bool]:
        """
        Create a new alert or group/deduplicate into an active (`new`/`open`/`investigating`)
        alert sharing the same dedup_key. Returns `(alert_dict, created_new)`.
        """

        clean_sev = self._validate_severity(severity)
        bounded_risk = round(max(0.0, min(100.0, float(risk_score))), 2)
        bounded_conf = round(max(0.0, min(1.0, float(confidence))), 4)
        key = dedup_key or f"{entity_type}:{entity_key_hash}:{alert_type}"
        now_iso = datetime.now(timezone.utc).isoformat()
        anom_ids = list(related_anomaly_ids or [])
        ev_refs = list(related_event_refs or [])
        steps = list(recommended_steps or [])

        severity_rank = {
            "informational": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }

        short_circuit_id: Optional[str] = None
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")

            # Identify anomaly IDs already dismissed as false_positive for this dedup_key
            # so previously dismissed FP evidence cannot silently reopen/re-enter alerts.
            fp_rows = conn.execute("""
                SELECT alert_id, related_anomaly_ids_json
                FROM alerts
                WHERE dedup_key = ?
                  AND status = 'false_positive'
                ORDER BY updated_at DESC, created_at DESC
            """, (key,)).fetchall()
            fp_seen_anoms: set[str] = set()
            for r in fp_rows:
                try:
                    fp_seen_anoms.update(
                        str(aid) for aid in json.loads(r["related_anomaly_ids_json"] or "[]") if aid
                    )
                except Exception:
                    pass

            effective_anoms = (
                [aid for aid in anom_ids if aid not in fp_seen_anoms]
                if anom_ids and fp_seen_anoms
                else list(anom_ids)
            )
            if anom_ids and not effective_anoms and fp_rows:
                short_circuit_id = str(fp_rows[0]["alert_id"])
            else:
                existing = conn.execute("""
                    SELECT *
                    FROM alerts
                    WHERE dedup_key = ?
                      AND status IN ('new', 'open', 'investigating')
                    ORDER BY created_at DESC
                    LIMIT 1
                """, (key,)).fetchone()

                if existing is None:
                    # Guard closed/resolved/false_positive terminal alerts: never reopen or duplicate
                    # when incoming related_anomaly_ids contain only previously triaged evidence.
                    if effective_anoms:
                        term_rows = conn.execute("""
                            SELECT alert_id, related_anomaly_ids_json
                            FROM alerts
                            WHERE dedup_key = ?
                              AND status IN ('resolved', 'false_positive', 'closed')
                            ORDER BY updated_at DESC, created_at DESC
                        """, (key,)).fetchall()
                        if term_rows:
                            seen_terminal_anoms: set[str] = set()
                            for tr in term_rows:
                                try:
                                    seen_terminal_anoms.update(
                                        str(aid) for aid in json.loads(tr["related_anomaly_ids_json"] or "[]") if aid
                                    )
                                except Exception:
                                    pass
                            if all(aid in seen_terminal_anoms for aid in effective_anoms):
                                short_circuit_id = str(term_rows[0]["alert_id"])

                    if short_circuit_id is None:
                        alert_id = str(uuid.uuid4())
                        conn.execute("""
                            INSERT INTO alerts (
                                alert_id, dedup_key, title, alert_type, entity_type,
                                entity_key_hash, status, severity, risk_score, confidence,
                                occurrence_count, first_seen_at, last_seen_at,
                                reasons_json, related_anomaly_ids_json, related_event_refs_json,
                                recommended_steps_json, created_at, updated_at
                            )
                            VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
                        """, (
                            alert_id,
                            key,
                            title.strip(),
                            alert_type.strip(),
                            entity_type.strip().lower(),
                            entity_key_hash,
                            clean_sev,
                            bounded_risk,
                            bounded_conf,
                            first_seen_at,
                            last_seen_at,
                            json.dumps(reasons),
                            json.dumps(effective_anoms),
                            json.dumps(ev_refs),
                            json.dumps(steps),
                            now_iso,
                            now_iso,
                        ))
                        conn.execute("""
                            INSERT INTO alert_audit_log (
                                audit_id, alert_id, action, actor, old_value, new_value, note, created_at
                            )
                            VALUES (?, ?, 'created', ?, NULL, 'new', ?, ?)
                        """, (str(uuid.uuid4()), alert_id, actor, f"severity={clean_sev}", now_iso))
                        created = True
                else:
                    alert_id = existing["alert_id"]
                    existing_anoms = json.loads(existing["related_anomaly_ids_json"])
                    has_new_anomalies = (not effective_anoms) or any(
                        aid not in existing_anoms for aid in effective_anoms
                    )
                    merged_reasons = self._merge_unique(json.loads(existing["reasons_json"]), reasons)
                    merged_anoms = self._merge_unique(existing_anoms, effective_anoms)
                    existing_refs = json.loads(existing["related_event_refs_json"])
                    for ref in ev_refs:
                        if ref not in existing_refs:
                            existing_refs.append(ref)
                    merged_steps = self._merge_unique(
                        json.loads(existing["recommended_steps_json"]), steps
                    )

                    new_sev = (
                        clean_sev
                        if severity_rank[clean_sev] > severity_rank[existing["severity"]]
                        else existing["severity"]
                    )
                    new_risk = max(float(existing["risk_score"]), bounded_risk)
                    new_conf = max(float(existing["confidence"]), bounded_conf)
                    new_first = min(existing["first_seen_at"], first_seen_at)
                    new_last = max(existing["last_seen_at"], last_seen_at)
                    next_occurrence = int(existing["occurrence_count"]) + (1 if has_new_anomalies else 0)

                    conn.execute("""
                        UPDATE alerts
                        SET severity = ?,
                            risk_score = ?,
                            confidence = ?,
                            occurrence_count = ?,
                            first_seen_at = ?,
                            last_seen_at = ?,
                            reasons_json = ?,
                            related_anomaly_ids_json = ?,
                            related_event_refs_json = ?,
                            recommended_steps_json = ?,
                            updated_at = ?
                        WHERE alert_id = ?
                    """, (
                        new_sev,
                        new_risk,
                        new_conf,
                        next_occurrence,
                        new_first,
                        new_last,
                        json.dumps(merged_reasons),
                        json.dumps(merged_anoms),
                        json.dumps(existing_refs),
                        json.dumps(merged_steps),
                        now_iso,
                        alert_id,
                    ))
                    if has_new_anomalies:
                        conn.execute("""
                            INSERT INTO alert_audit_log (
                                audit_id, alert_id, action, actor, old_value, new_value, note, created_at
                            )
                            VALUES (?, ?, 'deduplicated_update', ?, ?, ?, ?, ?)
                        """, (
                            str(uuid.uuid4()),
                            alert_id,
                            actor,
                            str(existing["occurrence_count"]),
                            str(next_occurrence),
                            f"risk_score={new_risk}",
                            now_iso,
                        ))
                    created = False

        if short_circuit_id is not None:
            existing_terminal = self.get_alert(short_circuit_id)
            assert existing_terminal is not None
            return (existing_terminal, False)

        alert = self.get_alert(alert_id)
        assert alert is not None
        return (alert, created)

    def update_status(
        self,
        alert_id: str,
        new_status: str,
        actor: str,
        comment: Optional[str] = None,
    ) -> dict[str, Any]:
        status = self._validate_status(new_status)
        if not actor or not actor.strip():
            raise ValueError("actor cannot be empty.")

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT status FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Unknown alert_id: {alert_id}")

            old_status = row["status"]
            conn.execute("""
                UPDATE alerts
                SET status = ?, updated_at = ?
                WHERE alert_id = ?
            """, (status, now_iso, alert_id))
            conn.execute("""
                INSERT INTO alert_audit_log (
                    audit_id, alert_id, action, actor, old_value, new_value, note, created_at
                )
                VALUES (?, ?, 'status_changed', ?, ?, ?, ?, ?)
            """, (
                str(uuid.uuid4()),
                alert_id,
                actor.strip(),
                old_status,
                status,
                comment.strip()[:1000] if comment else None,
                now_iso,
            ))
            if comment and comment.strip():
                conn.execute("""
                    INSERT INTO alert_comments (comment_id, alert_id, author, comment, created_at)
                    VALUES (?, ?, ?, ?, ?)
                """, (str(uuid.uuid4()), alert_id, actor.strip(), comment.strip()[:2000], now_iso))

        alert = self.get_alert(alert_id)
        assert alert is not None
        return alert

    def update_severity(
        self,
        alert_id: str,
        new_severity: str,
        actor: str,
        reason: Optional[str] = None,
    ) -> dict[str, Any]:
        sev = self._validate_severity(new_severity)
        if not actor or not actor.strip():
            raise ValueError("actor cannot be empty.")

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT severity FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f"Unknown alert_id: {alert_id}")

            old_sev = row["severity"]
            conn.execute(
                "UPDATE alerts SET severity = ?, updated_at = ? WHERE alert_id = ?",
                (sev, now_iso, alert_id),
            )
            conn.execute("""
                INSERT INTO alert_audit_log (
                    audit_id, alert_id, action, actor, old_value, new_value, note, created_at
                )
                VALUES (?, ?, 'severity_changed', ?, ?, ?, ?, ?)
            """, (
                str(uuid.uuid4()),
                alert_id,
                actor.strip(),
                old_sev,
                sev,
                reason.strip()[:1000] if reason else None,
                now_iso,
            ))

        alert = self.get_alert(alert_id)
        assert alert is not None
        return alert

    def add_comment(self, alert_id: str, author: str, comment: str) -> dict[str, Any]:
        if not author or not author.strip():
            raise ValueError("author cannot be empty.")
        if not comment or not comment.strip():
            raise ValueError("comment cannot be empty.")

        now_iso = datetime.now(timezone.utc).isoformat()
        comment_id = str(uuid.uuid4())
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            exists = conn.execute(
                "SELECT 1 FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if exists is None:
                raise ValueError(f"Unknown alert_id: {alert_id}")

            conn.execute("""
                INSERT INTO alert_comments (comment_id, alert_id, author, comment, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (comment_id, alert_id, author.strip(), comment.strip()[:2000], now_iso))
            conn.execute("""
                INSERT INTO alert_audit_log (
                    audit_id, alert_id, action, actor, old_value, new_value, note, created_at
                )
                VALUES (?, ?, 'comment_added', ?, NULL, ?, NULL, ?)
            """, (str(uuid.uuid4()), alert_id, author.strip(), comment_id, now_iso))

        return {
            "comment_id": comment_id,
            "alert_id": alert_id,
            "author": author.strip(),
            "comment": comment.strip()[:2000],
            "created_at": now_iso,
        }

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["reasons"] = json.loads(item.pop("reasons_json"))
        item["related_anomaly_ids"] = json.loads(item.pop("related_anomaly_ids_json"))
        item["related_event_refs"] = json.loads(item.pop("related_event_refs_json"))
        item["recommended_steps"] = json.loads(item.pop("recommended_steps_json"))
        return item

    def get_alert(self, alert_id: str) -> Optional[dict[str, Any]]:
        with self._db_session() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if row is None:
                return None
            comments = conn.execute(
                "SELECT * FROM alert_comments WHERE alert_id = ? ORDER BY created_at ASC",
                (alert_id,),
            ).fetchall()
            audit = conn.execute(
                "SELECT * FROM alert_audit_log WHERE alert_id = ? ORDER BY created_at ASC",
                (alert_id,),
            ).fetchall()

        item = self._row_to_alert(row)
        item["comments"] = [dict(c) for c in comments]
        item["audit_trail"] = [dict(a) for a in audit]
        return item

    def list_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        entity_key_hash: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if limit <= 0:
            raise ValueError("limit must be positive.")

        clauses = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(self._validate_status(status))
        if severity:
            clauses.append("severity = ?")
            params.append(self._validate_severity(severity))
        if entity_key_hash:
            clauses.append("entity_key_hash = ?")
            params.append(entity_key_hash)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        with self._db_session() as conn:
            rows = conn.execute(f"""
                SELECT *
                FROM alerts
                {where_sql}
                ORDER BY risk_score DESC, last_seen_at DESC
                LIMIT ?
            """, tuple(params)).fetchall()

        return [self._row_to_alert(r) for r in rows]
