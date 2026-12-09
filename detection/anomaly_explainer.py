"""
UEBA-VELOX: Anomaly Finding Model, Explainability Helpers, and Persistence.

An anomaly is an investigative behavioral signal, never proof of an attack.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Optional
import uuid


def severity_from_score(score: float) -> str:
    """Map normalized anomaly score [0.0, 1.0] to a severity label."""

    if score >= 0.85:
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.45:
        return "medium"
    if score >= 0.25:
        return "low"
    return "informational"


def extract_feature_vector(window: dict[str, Any]) -> dict[str, float]:
    """Flatten counters, distinct_counts, derived_metrics, and features into one float dict."""

    merged: dict[str, float] = {}
    for section in ("counters", "distinct_counts", "derived_metrics", "features", "feature_vector"):
        block = window.get(section)
        if isinstance(block, dict):
            for k, v in block.items():
                if not isinstance(v, bool) and isinstance(v, (int, float)):
                    merged[k] = float(v)
    return merged


@dataclass(frozen=True)
class AnomalyFinding:
    """Explainable behavioral anomaly signal."""

    anomaly_id: str
    detector_type: str  # "rule", "statistical", "ml"
    anomaly_type: str
    source_id: str
    entity_type: str
    entity_key_hash: str
    window_start: str
    window_end: str
    severity: str
    score: float  # normalized [0.0, 1.0]
    confidence: float  # [0.0, 1.0]
    reason: str
    feature_deviations: dict[str, dict[str, Any]] = field(default_factory=dict)
    baseline_comparison: dict[str, Any] = field(default_factory=dict)
    detected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    first_detected_at: Optional[str] = None
    is_confirmed_malicious: bool = False  # Always False: signal requires analyst review.

    @classmethod
    def compute_finding_key(
        cls,
        detector_type: str,
        anomaly_type: str,
        source_id: str,
        entity_type: str,
        entity_key_hash: str,
        window_start: str,
        window_end: str,
    ) -> str:
        return (
            f"{detector_type}|{anomaly_type}|{source_id}|"
            f"{entity_type}|{entity_key_hash}|{window_start}|{window_end}"
        )

    @classmethod
    def create(
        cls,
        detector_type: str,
        anomaly_type: str,
        source_id: str,
        entity_type: str,
        entity_key_hash: str,
        window_start: str,
        window_end: str,
        score: float,
        confidence: float,
        reason: str,
        feature_deviations: Optional[dict[str, dict[str, Any]]] = None,
        baseline_comparison: Optional[dict[str, Any]] = None,
        severity: Optional[str] = None,
        detected_at: Optional[str] = None,
        first_detected_at: Optional[str] = None,
    ) -> "AnomalyFinding":
        bounded_score = max(0.0, min(1.0, float(score)))
        bounded_conf = max(0.0, min(1.0, float(confidence)))
        fkey = cls.compute_finding_key(
            detector_type, anomaly_type, source_id,
            entity_type, entity_key_hash, window_start, window_end,
        )
        deterministic_id = str(uuid.uuid5(uuid.NAMESPACE_URL, fkey))
        now_iso = detected_at or datetime.now(timezone.utc).isoformat()
        return cls(
            anomaly_id=deterministic_id,
            detector_type=detector_type,
            anomaly_type=anomaly_type,
            source_id=source_id,
            entity_type=entity_type,
            entity_key_hash=entity_key_hash,
            window_start=window_start,
            window_end=window_end,
            severity=severity or severity_from_score(bounded_score),
            score=round(bounded_score, 4),
            confidence=round(bounded_conf, 4),
            reason=reason,
            feature_deviations=feature_deviations or {},
            baseline_comparison=baseline_comparison or {},
            detected_at=now_iso,
            first_detected_at=first_detected_at,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "anomaly_id": self.anomaly_id,
            "detector_type": self.detector_type,
            "anomaly_type": self.anomaly_type,
            "source_id": self.source_id,
            "entity_type": self.entity_type,
            "entity_key_hash": self.entity_key_hash,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "severity": self.severity,
            "score": self.score,
            "confidence": self.confidence,
            "reason": self.reason,
            "feature_deviations": self.feature_deviations,
            "baseline_comparison": self.baseline_comparison,
            "detected_at": self.detected_at,
            "first_detected_at": self.first_detected_at,
            "is_confirmed_malicious": self.is_confirmed_malicious,
        }


class AnomalyStore:
    """SQLite persistence and query store for AnomalyFinding records."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_db()

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize_db(self) -> None:
        with self._db_session() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS anomalies (
                    anomaly_id TEXT PRIMARY KEY,
                    detector_type TEXT NOT NULL,
                    anomaly_type TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_key_hash TEXT NOT NULL,
                    window_start TEXT NOT NULL,
                    window_end TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    reason TEXT NOT NULL,
                    feature_deviations_json TEXT NOT NULL,
                    baseline_comparison_json TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    first_detected_at TEXT,
                    score_updated_at TEXT
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_anomalies_entity
                ON anomalies(entity_key_hash, window_start)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_anomalies_severity
                ON anomalies(severity, detected_at)
            """)
            cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(anomalies)").fetchall()
            }
            if "finding_key" not in cols:
                conn.execute("ALTER TABLE anomalies ADD COLUMN finding_key TEXT")
            if "first_detected_at" not in cols:
                # Leave historical rows NULL; original availability timestamps cannot be reliably reconstructed.
                conn.execute("ALTER TABLE anomalies ADD COLUMN first_detected_at TEXT")
            if "score_updated_at" not in cols:
                # Leave historical rows NULL; score persistence timestamps cannot be reliably reconstructed.
                conn.execute("ALTER TABLE anomalies ADD COLUMN score_updated_at TEXT")
            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_anomalies_finding_key
                ON anomalies(finding_key)
                WHERE finding_key IS NOT NULL
            """)

    def save_findings(self, findings: list[AnomalyFinding]) -> int:
        if not findings:
            return 0
        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            persisted_now_iso = datetime.now(timezone.utc).isoformat()
            for f in findings:
                fkey = AnomalyFinding.compute_finding_key(
                    f.detector_type,
                    f.anomaly_type,
                    f.source_id,
                    f.entity_type,
                    f.entity_key_hash,
                    f.window_start,
                    f.window_end,
                )
                conn.execute("""
                    INSERT INTO anomalies (
                        anomaly_id, finding_key, detector_type, anomaly_type, source_id,
                        entity_type, entity_key_hash, window_start, window_end,
                        severity, score, confidence, reason,
                        feature_deviations_json, baseline_comparison_json,
                        detected_at, first_detected_at, score_updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(finding_key) WHERE finding_key IS NOT NULL
                    DO UPDATE SET
                        severity = excluded.severity,
                        score = excluded.score,
                        confidence = excluded.confidence,
                        reason = excluded.reason,
                        feature_deviations_json = excluded.feature_deviations_json,
                        baseline_comparison_json = excluded.baseline_comparison_json,
                        detected_at = excluded.detected_at,
                        score_updated_at = CASE
                            WHEN ABS(anomalies.score - excluded.score) > 1e-9
                              OR ABS(anomalies.confidence - excluded.confidence) > 1e-9
                              OR anomalies.severity != excluded.severity
                            THEN excluded.score_updated_at
                            ELSE anomalies.score_updated_at
                        END
                """, (
                    f.anomaly_id,
                    fkey,
                    f.detector_type,
                    f.anomaly_type,
                    f.source_id,
                    f.entity_type,
                    f.entity_key_hash,
                    f.window_start,
                    f.window_end,
                    f.severity,
                    f.score,
                    f.confidence,
                    f.reason,
                    json.dumps(f.feature_deviations),
                    json.dumps(f.baseline_comparison),
                    f.detected_at,
                    f.first_detected_at if f.first_detected_at is not None else persisted_now_iso,
                    persisted_now_iso,
                ))
        return len(findings)

    def list_anomalies(
        self,
        entity_key_hash: Optional[str] = None,
        severity: Optional[str] = None,
        detector_type: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if limit <= 0:
            raise ValueError("limit must be positive.")

        clauses = []
        params: list[Any] = []
        if entity_key_hash:
            clauses.append("entity_key_hash = ?")
            params.append(entity_key_hash)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.strip().lower())
        if detector_type:
            clauses.append("detector_type = ?")
            params.append(detector_type.strip().lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        with self._db_session() as conn:
            rows = conn.execute(f"""
                SELECT *
                FROM anomalies
                {where_sql}
                ORDER BY detected_at DESC
                LIMIT ?
            """, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["feature_deviations"] = json.loads(item.pop("feature_deviations_json"))
            item["baseline_comparison"] = json.loads(item.pop("baseline_comparison_json"))
            item["is_confirmed_malicious"] = False
            results.append(item)
        return results

    def get_anomaly(self, anomaly_id: str) -> Optional[dict[str, Any]]:
        with self._db_session() as conn:
            row = conn.execute(
                "SELECT * FROM anomalies WHERE anomaly_id = ?",
                (anomaly_id,),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["feature_deviations"] = json.loads(item.pop("feature_deviations_json"))
        item["baseline_comparison"] = json.loads(item.pop("baseline_comparison_json"))
        item["is_confirmed_malicious"] = False
        return item
