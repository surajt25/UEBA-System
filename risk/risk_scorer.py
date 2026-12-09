"""
UEBA-VELOX: Explainable Behavioral Risk Scoring Engine.

Combines anomaly signals into normalized 0-100 risk scores while avoiding
double-counting overlapping detections on the same entity window.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Optional

from detection.anomaly_explainer import AnomalyFinding


@dataclass(frozen=True)
class RiskScoringConfig:
    """Configurable thresholds and weighting for 0-100 entity risk scoring."""

    informational_max: float = 24.99
    low_max: float = 49.99
    medium_max: float = 74.99
    high_max: float = 89.99

    # Criticality multipliers by entity classification / privilege
    entity_criticality_weights: dict[str, float] = field(default_factory=lambda: {
        "privileged_account": 1.25,
        "server": 1.20,
        "service_account": 1.15,
        "human_user": 1.0,
        "user": 1.0,
        "workstation": 1.0,
        "host": 1.0,
        "network_endpoint": 1.0,
        "network": 1.0,
        "external_ip": 1.15,
        "process": 0.95,
    })

    # Detector trust weights when deduplicating overlapping window signals
    detector_weights: dict[str, float] = field(default_factory=lambda: {
        "rule": 0.90,
        "statistical": 0.85,
        "ml": 0.75,
    })

    cross_source_bonus_per_source: float = 6.0
    max_cross_source_bonus: float = 18.0


def risk_level_from_score(score: float, config: Optional[RiskScoringConfig] = None) -> str:
    """Map 0-100 risk score to a documented severity category."""

    cfg = config if config is not None else RiskScoringConfig()
    if score <= cfg.informational_max:
        return "informational"
    if score <= cfg.low_max:
        return "low"
    if score <= cfg.medium_max:
        return "medium"
    if score <= cfg.high_max:
        return "high"
    return "critical"


@dataclass(frozen=True)
class EntityRiskAssessment:
    """Explainable 0-100 behavioral risk assessment for one entity."""

    entity_type: str
    entity_key_hash: str
    risk_score: float
    risk_level: str
    confidence: float
    raw_signal_count: int
    deduplicated_signal_count: int
    distinct_sources: tuple[str, ...]
    contributing_anomaly_ids: tuple[str, ...]
    score_breakdown: dict[str, Any]
    assessed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "entity_key_hash": self.entity_key_hash,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "confidence": self.confidence,
            "raw_signal_count": self.raw_signal_count,
            "deduplicated_signal_count": self.deduplicated_signal_count,
            "distinct_sources": list(self.distinct_sources),
            "contributing_anomaly_ids": list(self.contributing_anomaly_ids),
            "score_breakdown": self.score_breakdown,
            "assessed_at": self.assessed_at,
        }


class RiskScorer:
    """Computes deduplicated, explainable 0-100 risk scores and optionally persists them."""

    def __init__(
        self,
        config: Optional[RiskScoringConfig] = None,
        db_path: Optional[Path] = None,
    ):
        self.config = config if config is not None else RiskScoringConfig()
        self.db_path = Path(db_path).expanduser() if db_path is not None else None
        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize_db()

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        assert self.db_path is not None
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
                CREATE TABLE IF NOT EXISTS entity_risk_scores (
                    entity_type TEXT NOT NULL,
                    entity_key_hash TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    risk_level TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    raw_signal_count INTEGER NOT NULL,
                    deduplicated_signal_count INTEGER NOT NULL,
                    distinct_sources_json TEXT NOT NULL,
                    contributing_anomalies_json TEXT NOT NULL,
                    score_breakdown_json TEXT NOT NULL,
                    assessed_at TEXT NOT NULL,
                    PRIMARY KEY (entity_type, entity_key_hash)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_entity_risk_score_desc
                ON entity_risk_scores (risk_score DESC)
            """)

    def score_entity(
        self,
        entity_type: str,
        entity_key_hash: str,
        anomalies: list[AnomalyFinding],
        entity_subtype: Optional[str] = None,
        asset_criticality_multiplier: float = 1.0,
        persist: bool = True,
    ) -> EntityRiskAssessment:
        """
        Compute a 0-100 behavioral risk score for one entity.

        Overlapping detections from multiple detectors in the same
        `(source_id, window_start)` bucket are collapsed into a single
        combined window signal to prevent double-counting.
        """

        if asset_criticality_multiplier <= 0:
            raise ValueError("asset_criticality_multiplier must be positive.")

        now_iso = datetime.now(timezone.utc).isoformat()
        relevant = [a for a in anomalies if a.entity_key_hash == entity_key_hash]

        if not relevant:
            assessment = EntityRiskAssessment(
                entity_type=entity_type,
                entity_key_hash=entity_key_hash,
                risk_score=0.0,
                risk_level="informational",
                confidence=0.0,
                raw_signal_count=0,
                deduplicated_signal_count=0,
                distinct_sources=(),
                contributing_anomaly_ids=(),
                score_breakdown={"reason": "No anomalous signals observed."},
                assessed_at=now_iso,
            )
            if persist and self.db_path is not None:
                self._persist_assessment(assessment)
            return assessment

        # Group by (source_id, window_start) to avoid double-counting one event burst.
        grouped: dict[tuple[str, str], list[AnomalyFinding]] = {}
        for item in relevant:
            grouped.setdefault((item.source_id, item.window_start), []).append(item)

        window_strengths: list[float] = []
        confidences: list[float] = []
        distinct_sources = sorted({item.source_id for item in relevant})

        for _bucket, group_items in grouped.items():
            weighted = []
            for item in group_items:
                d_weight = self.config.detector_weights.get(item.detector_type, 0.8)
                # Blend signal severity with confidence and detector reliability
                eff = item.score * (0.65 + 0.35 * item.confidence) * d_weight
                weighted.append(eff)
                confidences.append(item.confidence)

            weighted.sort(reverse=True)
            # Peak signal + small corroboration boost (capped) when independent detectors agree
            distinct_detectors = len({item.detector_type for item in group_items})
            corroboration = min(0.12, 0.06 * max(0, distinct_detectors - 1))
            window_strengths.append(min(0.95, weighted[0] + corroboration))

        # Saturating combination across distinct windows/sources (diminishing marginal returns)
        survival = 1.0
        for strength in sorted(window_strengths, reverse=True):
            survival *= (1.0 - min(0.92, strength))
        base_score = (1.0 - survival) * 85.0

        cross_source_bonus = min(
            self.config.max_cross_source_bonus,
            max(0, len(distinct_sources) - 1) * self.config.cross_source_bonus_per_source,
        )

        subtype_key = (entity_subtype or entity_type).strip().lower()
        priv_mult = self.config.entity_criticality_weights.get(subtype_key, 1.0)
        combined_mult = priv_mult * asset_criticality_multiplier

        final_score = round(min(100.0, max(0.0, (base_score + cross_source_bonus) * combined_mult)), 2)
        level = risk_level_from_score(final_score, self.config)
        avg_conf = round(sum(confidences) / len(confidences), 4)

        mitre_techniques: list[dict[str, str]] = []
        seen_tech: set[str] = set()
        detector_summary: dict[str, dict[str, Any]] = {}
        for item in relevant:
            dstat = detector_summary.setdefault(item.detector_type, {"count": 0, "max_score": 0.0})
            dstat["count"] += 1
            dstat["max_score"] = round(max(dstat["max_score"], item.score), 3)
            mitre = (item.baseline_comparison or {}).get("mitre_attack")
            if isinstance(mitre, dict) and mitre.get("technique_id") and mitre["technique_id"] not in seen_tech:
                seen_tech.add(mitre["technique_id"])
                mitre_techniques.append(mitre)

        assessment = EntityRiskAssessment(
            entity_type=entity_type,
            entity_key_hash=entity_key_hash,
            risk_score=final_score,
            risk_level=level,
            confidence=avg_conf,
            raw_signal_count=len(relevant),
            deduplicated_signal_count=len(grouped),
            distinct_sources=tuple(distinct_sources),
            contributing_anomaly_ids=tuple(a.anomaly_id for a in relevant),
            score_breakdown={
                "base_saturating_score": round(base_score, 2),
                "cross_source_bonus": round(cross_source_bonus, 2),
                "criticality_multiplier": round(combined_mult, 3),
                "deduplicated_window_buckets": len(grouped),
                "detector_contributions": detector_summary,
                "mitre_techniques": mitre_techniques,
            },
            assessed_at=now_iso,
        )

        if persist and self.db_path is not None:
            self._persist_assessment(assessment)

        return assessment

    def _persist_assessment(self, assessment: EntityRiskAssessment) -> None:
        with self._db_session() as conn:
            conn.execute("""
                INSERT INTO entity_risk_scores (
                    entity_type, entity_key_hash, risk_score, risk_level,
                    confidence, raw_signal_count, deduplicated_signal_count,
                    distinct_sources_json, contributing_anomalies_json,
                    score_breakdown_json, assessed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (entity_type, entity_key_hash)
                DO UPDATE SET
                    risk_score = excluded.risk_score,
                    risk_level = excluded.risk_level,
                    confidence = excluded.confidence,
                    raw_signal_count = excluded.raw_signal_count,
                    deduplicated_signal_count = excluded.deduplicated_signal_count,
                    distinct_sources_json = excluded.distinct_sources_json,
                    contributing_anomalies_json = excluded.contributing_anomalies_json,
                    score_breakdown_json = excluded.score_breakdown_json,
                    assessed_at = excluded.assessed_at
            """, (
                assessment.entity_type,
                assessment.entity_key_hash,
                assessment.risk_score,
                assessment.risk_level,
                assessment.confidence,
                assessment.raw_signal_count,
                assessment.deduplicated_signal_count,
                json.dumps(list(assessment.distinct_sources)),
                json.dumps(list(assessment.contributing_anomaly_ids)),
                json.dumps(assessment.score_breakdown),
                assessment.assessed_at,
            ))

    def get_top_risk_entities(
        self,
        entity_type: Optional[str] = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        if self.db_path is None:
            return []
        clauses = []
        params: list[Any] = []
        if entity_type:
            clauses.append("entity_type = ?")
            params.append(entity_type.strip().lower())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        with self._db_session() as conn:
            rows = conn.execute(f"""
                SELECT *
                FROM entity_risk_scores
                {where_sql}
                ORDER BY risk_score DESC
                LIMIT ?
            """, tuple(params)).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["distinct_sources"] = json.loads(item.pop("distinct_sources_json"))
            item["contributing_anomaly_ids"] = json.loads(item.pop("contributing_anomalies_json"))
            item["score_breakdown"] = json.loads(item.pop("score_breakdown_json"))
            results.append(item)
        return results
