"""
UEBA-VELOX: Security Incident Grouping and Investigation Management.

Aggregates correlated findings and related alerts into analyst-facing
incidents with timeline, entity context, and investigation status tracking.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Optional
import uuid

from alerts.alert_manager import VALID_ALERT_STATUSES, VALID_SEVERITIES
from risk.correlation_engine import CorrelatedFinding


class IncidentManager:
    """Manages grouped security investigation incidents in SQLite."""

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
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    dedup_key TEXT,
                    title TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_key_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'new',
                    severity TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    time_range_start TEXT NOT NULL,
                    time_range_end TEXT NOT NULL,
                    alert_ids_json TEXT NOT NULL,
                    anomaly_ids_json TEXT NOT NULL,
                    sources_json TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    recommended_steps_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    CHECK (status IN ('new', 'open', 'investigating', 'resolved', 'false_positive', 'closed')),
                    CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical'))
                )
            """)
            cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(incidents)").fetchall()
            }
            if "dedup_key" not in cols:
                conn.execute("ALTER TABLE incidents ADD COLUMN dedup_key TEXT")
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_incidents_dedup_status
                ON incidents(dedup_key, status)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS incident_notes (
                    note_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    author TEXT NOT NULL,
                    note TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                )
            """)

    @staticmethod
    def _merge_unique(existing: list[str], additions: list[str]) -> list[str]:
        merged = list(existing)
        for item in additions:
            if item not in merged:
                merged.append(item)
        return merged

    def upsert_from_finding(
        self,
        finding: CorrelatedFinding,
        alert_ids: Optional[list[str]] = None,
    ) -> tuple[dict[str, Any], bool]:
        """Idempotently create or update an active security incident for a correlated finding."""

        now_iso = datetime.now(timezone.utc).isoformat()
        sev = finding.severity.lower()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {finding.severity}")

        dedup_key = f"{finding.entity_type}:{finding.entity_key_hash}:{finding.scenario}"
        sev_rank = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        in_alerts = list(alert_ids or [])
        in_anoms = list(finding.related_anomaly_ids)
        in_sources = list(finding.related_sources)
        in_reasons = list(finding.detection_reasons)
        in_steps = list(finding.recommended_investigation_steps)

        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("""
                SELECT *
                FROM incidents
                WHERE dedup_key = ?
                  AND status IN ('new', 'open', 'investigating')
                ORDER BY created_at DESC
                LIMIT 1
            """, (dedup_key,)).fetchone()

            if existing is None:
                incident_id = str(uuid.uuid4())
                conn.execute("""
                    INSERT INTO incidents (
                        incident_id, dedup_key, title, scenario, entity_type, entity_key_hash,
                        status, severity, risk_score, confidence,
                        time_range_start, time_range_end, alert_ids_json,
                        anomaly_ids_json, sources_json, reasons_json,
                        recommended_steps_json, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    incident_id,
                    dedup_key,
                    finding.title,
                    finding.scenario,
                    finding.entity_type,
                    finding.entity_key_hash,
                    sev,
                    finding.risk_score,
                    finding.confidence,
                    finding.time_range_start,
                    finding.time_range_end,
                    json.dumps(in_alerts),
                    json.dumps(in_anoms),
                    json.dumps(in_sources),
                    json.dumps(in_reasons),
                    json.dumps(in_steps),
                    now_iso,
                    now_iso,
                ))
                created = True
            else:
                incident_id = existing["incident_id"]
                new_sev = (
                    sev
                    if sev_rank[sev] > sev_rank[existing["severity"]]
                    else existing["severity"]
                )
                conn.execute("""
                    UPDATE incidents
                    SET severity = ?,
                        risk_score = ?,
                        confidence = ?,
                        time_range_start = ?,
                        time_range_end = ?,
                        alert_ids_json = ?,
                        anomaly_ids_json = ?,
                        sources_json = ?,
                        reasons_json = ?,
                        recommended_steps_json = ?,
                        updated_at = ?
                    WHERE incident_id = ?
                """, (
                    new_sev,
                    max(float(existing["risk_score"]), float(finding.risk_score)),
                    max(float(existing["confidence"]), float(finding.confidence)),
                    min(existing["time_range_start"], finding.time_range_start),
                    max(existing["time_range_end"], finding.time_range_end),
                    json.dumps(self._merge_unique(json.loads(existing["alert_ids_json"]), in_alerts)),
                    json.dumps(self._merge_unique(json.loads(existing["anomaly_ids_json"]), in_anoms)),
                    json.dumps(self._merge_unique(json.loads(existing["sources_json"]), in_sources)),
                    json.dumps(self._merge_unique(json.loads(existing["reasons_json"]), in_reasons)),
                    json.dumps(self._merge_unique(json.loads(existing["recommended_steps_json"]), in_steps)),
                    now_iso,
                    incident_id,
                ))
                created = False

        inc = self.get_incident(incident_id)
        assert inc is not None
        return inc, created

    def create_from_finding(
        self,
        finding: CorrelatedFinding,
        alert_ids: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Create or update an investigation incident from a CorrelatedFinding."""

        inc, _ = self.upsert_from_finding(finding, alert_ids=alert_ids)
        return inc

    def update_incident_status(
        self,
        incident_id: str,
        new_status: str,
        actor: str,
        note: Optional[str] = None,
    ) -> dict[str, Any]:
        status = new_status.strip().lower()
        if status not in VALID_ALERT_STATUSES:
            raise ValueError(f"Invalid incident status: {new_status}")
        if not actor or not actor.strip():
            raise ValueError("actor cannot be empty.")

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE incident_id = ?",
                (status, now_iso, incident_id),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Unknown incident_id: {incident_id}")
            if note and note.strip():
                conn.execute("""
                    INSERT INTO incident_notes (note_id, incident_id, author, note, created_at)
                    VALUES (?, ?, ?, ?, ?)
                """, (str(uuid.uuid4()), incident_id, actor.strip(), note.strip()[:2000], now_iso))

        inc = self.get_incident(incident_id)
        assert inc is not None
        return inc

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["alert_ids"] = json.loads(item.pop("alert_ids_json"))
        item["anomaly_ids"] = json.loads(item.pop("anomaly_ids_json"))
        item["sources"] = json.loads(item.pop("sources_json"))
        item["reasons"] = json.loads(item.pop("reasons_json"))
        item["recommended_steps"] = json.loads(item.pop("recommended_steps_json"))
        return item

    def get_incident(self, incident_id: str) -> Optional[dict[str, Any]]:
        with self._db_session() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                return None
            notes = conn.execute(
                "SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY created_at ASC",
                (incident_id,),
            ).fetchall()

        inc = self._row_to_incident(row)
        inc["notes"] = [dict(n) for n in notes]
        return inc

    def list_incidents(
        self,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if status:
            norm = status.strip().lower()
            if norm not in VALID_ALERT_STATUSES:
                raise ValueError(f"Invalid incident status: {status}")
            clauses.append("status = ?")
            params.append(norm)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        with self._db_session() as conn:
            rows = conn.execute(f"""
                SELECT * FROM incidents
                {where_sql}
                ORDER BY risk_score DESC, updated_at DESC
                LIMIT ?
            """, tuple(params)).fetchall()

        return [self._row_to_incident(r) for r in rows]
