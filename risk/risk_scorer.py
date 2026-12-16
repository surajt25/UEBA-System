"""
UEBA-VELOX: Explainable Behavioral Risk Scoring Engine.

Combines anomaly signals into normalized 0-100 risk scores while avoiding
double-counting overlapping detections on the same entity window.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Iterator, Optional

from baselines.adaptive_updater import parse_utc_datetime
from config.settings import settings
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
    risk_lookback_days: int = settings.analysis.risk_lookback_days
    risk_half_life_days: float = settings.analysis.risk_half_life_days

    def __post_init__(self) -> None:
        if (
            isinstance(self.risk_lookback_days, bool)
            or not isinstance(self.risk_lookback_days, int)
            or self.risk_lookback_days <= 0
        ):
            raise ValueError("risk_lookback_days must be a positive integer.")
        if (
            isinstance(self.risk_half_life_days, bool)
            or not isinstance(self.risk_half_life_days, (int, float))
            or not math.isfinite(float(self.risk_half_life_days))
            or float(self.risk_half_life_days) <= 0.0
        ):
            raise ValueError("risk_half_life_days must be a finite positive number.")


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
        reference_time: Optional[datetime] = None,
        excluded_false_positive_count: int = 0,
    ) -> EntityRiskAssessment:
        """
        Compute a 0-100 behavioral risk score for one entity.

        Overlapping detections from multiple detectors in the same
        `(source_id, window_start)` bucket are collapsed into a single
        combined window signal to prevent double-counting.

        When `reference_time` is provided, applies the configured
        `risk_lookback_days` horizon and single exponential time decay
        (`2 ** (-age_days / risk_half_life_days)`); callers omitting
        `reference_time` retain exact un-decayed behavior.
        """

        if asset_criticality_multiplier <= 0:
            raise ValueError("asset_criticality_multiplier must be positive.")

        ref_dt: Optional[datetime] = None
        horizon_start: Optional[datetime] = None
        if reference_time is not None:
            ref_dt = parse_utc_datetime(reference_time)
            if ref_dt is None:
                raise ValueError("reference_time must be a valid UTC datetime.")
            horizon_start = ref_dt - timedelta(days=self.config.risk_lookback_days)

        now_iso = datetime.now(timezone.utc).isoformat()
        raw_matching = [a for a in anomalies if a.entity_key_hash == entity_key_hash]

        # Deduplicate identical anomalies across overlapping/historical + current inputs.
        deduped_by_key: dict[str, AnomalyFinding] = {}
        for item in raw_matching:
            fkey = AnomalyFinding.compute_finding_key(
                item.detector_type,
                item.anomaly_type,
                item.source_id,
                item.entity_type,
                item.entity_key_hash,
                item.window_start,
                item.window_end,
            )
            prev_item = deduped_by_key.get(fkey)
            if prev_item is None or item.score >= prev_item.score:
                deduped_by_key[fkey] = item

        relevant: list[tuple[AnomalyFinding, float, str]] = []
        half_life = float(self.config.risk_half_life_days)
        for item in deduped_by_key.values():
            ws_dt = parse_utc_datetime(item.window_start)
            we_dt = parse_utc_datetime(item.window_end)
            norm_ws = ws_dt.isoformat() if ws_dt is not None else item.window_start
            if ref_dt is not None:
                assert horizon_start is not None
                if ws_dt is None or we_dt is None or we_dt <= ws_dt:
                    continue
                if we_dt > ref_dt or we_dt < horizon_start:
                    continue
                age_days = max(0.0, (ref_dt - we_dt).total_seconds() / 86400.0)
                decay = 2.0 ** (-age_days / half_life)
            else:
                decay = 1.0
            relevant.append((item, decay, norm_ws))

        if not relevant:
            breakdown: dict[str, Any] = {"reason": "No anomalous signals observed."}
            if ref_dt is not None:
                breakdown.update({
                    "risk_lookback_days": self.config.risk_lookback_days,
                    "risk_half_life_days": half_life,
                    "reference_time": ref_dt.isoformat(),
                    "excluded_false_positive_count": int(excluded_false_positive_count),
                })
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
                score_breakdown=breakdown,
                assessed_at=now_iso,
            )
            if persist and self.db_path is not None:
                self._persist_assessment(assessment)
            return assessment

        # Group by (source_id, normalized_window_start) to avoid double-counting one event burst.
        grouped: dict[tuple[str, str], list[tuple[AnomalyFinding, float]]] = {}
        for item, decay, norm_ws in relevant:
            grouped.setdefault((item.source_id, norm_ws), []).append((item, decay))

        window_strengths: list[float] = []
        confidences: list[float] = []
        distinct_sources = sorted({item.source_id for item, _, _ in relevant})
        max_decay_by_source: dict[str, float] = {}

        for (src_id, _bucket_ws), group_items in grouped.items():
            weighted = []
            bucket_max_decay = 0.0
            for item, decay in group_items:
                d_weight = self.config.detector_weights.get(item.detector_type, 0.8)
                # Blend signal severity with confidence, detector reliability, and temporal decay
                eff = item.score * (0.65 + 0.35 * item.confidence) * d_weight * decay
                weighted.append(eff)
                confidences.append(item.confidence)
                if decay > bucket_max_decay:
                    bucket_max_decay = decay

            weighted.sort(reverse=True)
            distinct_detectors = len({item.detector_type for item, _ in group_items})
            corroboration = min(0.12, 0.06 * max(0, distinct_detectors - 1)) * bucket_max_decay
            window_strengths.append(min(0.95, weighted[0] + corroboration))
            max_decay_by_source[src_id] = max(max_decay_by_source.get(src_id, 0.0), bucket_max_decay)

        # Saturating combination across distinct windows/sources (diminishing marginal returns)
        survival = 1.0
        for strength in sorted(window_strengths, reverse=True):
            survival *= (1.0 - min(0.92, strength))
        base_score = (1.0 - survival) * 85.0

        sorted_source_decays = sorted(max_decay_by_source.values(), reverse=True)
        extra_sources_weight = sum(sorted_source_decays[1:]) if len(sorted_source_decays) > 1 else 0.0
        cross_source_bonus = min(
            self.config.max_cross_source_bonus,
            extra_sources_weight * self.config.cross_source_bonus_per_source,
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
        contributing_ids: list[str] = []
        for item, _decay, _nws in relevant:
            contributing_ids.append(item.anomaly_id)
            dstat = detector_summary.setdefault(item.detector_type, {"count": 0, "max_score": 0.0})
            dstat["count"] += 1
            dstat["max_score"] = round(max(dstat["max_score"], item.score), 3)
            mitre = (item.baseline_comparison or {}).get("mitre_attack")
            if isinstance(mitre, dict) and mitre.get("technique_id") and mitre["technique_id"] not in seen_tech:
                seen_tech.add(mitre["technique_id"])
                mitre_techniques.append(mitre)

        score_breakdown: dict[str, Any] = {
            "base_saturating_score": round(base_score, 2),
            "cross_source_bonus": round(cross_source_bonus, 2),
            "criticality_multiplier": round(combined_mult, 3),
            "deduplicated_window_buckets": len(grouped),
            "detector_contributions": detector_summary,
            "mitre_techniques": mitre_techniques,
        }
        if ref_dt is not None:
            score_breakdown.update({
                "risk_lookback_days": self.config.risk_lookback_days,
                "risk_half_life_days": half_life,
                "reference_time": ref_dt.isoformat(),
                "excluded_false_positive_count": int(excluded_false_positive_count),
            })

        assessment = EntityRiskAssessment(
            entity_type=entity_type,
            entity_key_hash=entity_key_hash,
            risk_score=final_score,
            risk_level=level,
            confidence=avg_conf,
            raw_signal_count=len(relevant),
            deduplicated_signal_count=len(grouped),
            distinct_sources=tuple(distinct_sources),
            contributing_anomaly_ids=tuple(contributing_ids),
            score_breakdown=score_breakdown,
            assessed_at=now_iso,
        )

        if persist and self.db_path is not None:
            self._persist_assessment(assessment)

        return assessment

    def load_eligible_historical_anomalies(
        self,
        entity_key_hash: str,
        *,
        entity_type: Optional[str] = None,
        source_ids: Optional[Iterable[str]] = None,
        reference_time: Optional[datetime] = None,
        lookback_days: Optional[int] = None,
        replay_mode: str = "operational_rescore",
    ) -> tuple[list[AnomalyFinding], dict[str, int]]:
        """
        Load eligible stored anomalies for one entity within the configured lookback horizon.

        Enforces:
          - Telemetry causality: `window_end <= reference_time`
          - Horizon bound: `window_end >= reference_time - lookback_days`
          - In `historical_backtest`: `first_detected_at <= reference_time` and
            `score_updated_at <= reference_time` (failing closed on NULL or future values)
          - Excludes findings linked to `"false_positive"` alerts (retains resolved/closed/open)
        """
        stats: dict[str, int] = {
            "unknown_anomaly_availability": 0,
            "unknown_anomaly_score_version": 0,
            "excluded_false_positives": 0,
        }
        if self.db_path is None or not self.db_path.exists():
            return ([], stats)

        ref_dt = parse_utc_datetime(reference_time) if reference_time is not None else datetime.now(timezone.utc)
        if ref_dt is None:
            raise ValueError("reference_time must be a valid UTC datetime.")
        effective_lookback = lookback_days if lookback_days is not None else self.config.risk_lookback_days
        if effective_lookback <= 0:
            raise ValueError("lookback_days must be positive.")
        horizon_start = ref_dt - timedelta(days=effective_lookback)

        src_filter = tuple(sorted({s.strip() for s in source_ids if s and s.strip()})) if source_ids else ()
        clauses = ["entity_key_hash = ?"]
        params: list[Any] = [entity_key_hash]
        if entity_type:
            clauses.append("entity_type = ?")
            params.append(entity_type.strip().lower())
        if src_filter:
            placeholders = ",".join("?" for _ in src_filter)
            clauses.append(f"source_id IN ({placeholders})")
            params.extend(src_filter)

        with self._db_session() as conn:
            has_anom = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'anomalies'"
            ).fetchone()
            if has_anom is None:
                return ([], stats)

            anom_cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(anomalies)").fetchall()
            }
            first_col = ", first_detected_at" if "first_detected_at" in anom_cols else ""
            score_col = ", score_updated_at" if "score_updated_at" in anom_cols else ""
            rows = conn.execute(
                f"""
                SELECT anomaly_id, detector_type, anomaly_type, source_id,
                       entity_type, entity_key_hash, window_start, window_end,
                       severity, score, confidence, reason,
                       feature_deviations_json, baseline_comparison_json,
                       detected_at{first_col}{score_col}
                FROM anomalies
                WHERE {' AND '.join(clauses)}
                ORDER BY window_start ASC
                """,
                tuple(params),
            ).fetchall()

            if not rows:
                return ([], stats)

            fp_anomaly_ids: set[str] = set()
            legacy_fp_spans: list[tuple[datetime, datetime]] = []
            has_alerts = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'alerts'"
            ).fetchone()
            if has_alerts is not None:
                alert_rows = conn.execute(
                    """
                    SELECT alert_id, status, first_seen_at, last_seen_at,
                           related_anomaly_ids_json, created_at
                    FROM alerts
                    WHERE entity_key_hash = ?
                    """,
                    (entity_key_hash,),
                ).fetchall()
                audit_by_aid: dict[str, list[tuple[datetime, str]]] = {}
                if replay_mode == "historical_backtest" and alert_rows:
                    has_audit = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'alert_audit_log'"
                    ).fetchone()
                    if has_audit is not None:
                        aids = [str(r["alert_id"]) for r in alert_rows]
                        for offset in range(0, len(aids), 400):
                            chunk = aids[offset:offset + 400]
                            ph = ",".join("?" for _ in chunk)
                            for arow in conn.execute(
                                f"""
                                SELECT alert_id, new_value, created_at
                                FROM alert_audit_log
                                WHERE alert_id IN ({ph})
                                  AND action IN ('created', 'status_changed')
                                ORDER BY created_at ASC, rowid ASC
                                """,
                                tuple(chunk),
                            ).fetchall():
                                ev_dt = parse_utc_datetime(arow["created_at"])
                                if ev_dt is not None and arow["new_value"]:
                                    audit_by_aid.setdefault(str(arow["alert_id"]), []).append(
                                        (ev_dt, str(arow["new_value"]).strip().lower())
                                    )

                for ar in alert_rows:
                    aid = str(ar["alert_id"])
                    if replay_mode == "historical_backtest":
                        created_dt = parse_utc_datetime(ar["created_at"])
                        if created_dt is None or ref_dt < created_dt:
                            continue
                        resolved_st: Optional[str] = None
                        for ev_dt, new_st in audit_by_aid.get(aid, ()):
                            if ev_dt <= ref_dt:
                                resolved_st = new_st
                            else:
                                break
                        eff_status = resolved_st or "new"
                    else:
                        eff_status = str(ar["status"]).strip().lower()

                    if eff_status != "false_positive":
                        continue

                    try:
                        rel_ids = json.loads(ar["related_anomaly_ids_json"] or "[]")
                    except Exception:
                        rel_ids = []
                    linked = [str(x) for x in rel_ids if isinstance(x, str) and x.strip()]
                    if linked:
                        fp_anomaly_ids.update(linked)
                    else:
                        fs_dt = parse_utc_datetime(ar["first_seen_at"])
                        ls_dt = parse_utc_datetime(ar["last_seen_at"])
                        if fs_dt is not None and ls_dt is not None and fs_dt <= ls_dt and (ls_dt - fs_dt) <= timedelta(hours=24):
                            legacy_fp_spans.append((fs_dt, ls_dt))

        eligible: list[AnomalyFinding] = []
        for row in rows:
            ws_dt = parse_utc_datetime(row["window_start"])
            we_dt = parse_utc_datetime(row["window_end"])
            if ws_dt is None or we_dt is None or we_dt <= ws_dt:
                continue
            if we_dt > ref_dt or we_dt < horizon_start:
                continue

            if replay_mode == "historical_backtest":
                avail_dt = parse_utc_datetime(row["first_detected_at"]) if first_col else None
                if avail_dt is None or avail_dt > ref_dt:
                    stats["unknown_anomaly_availability"] += 1
                    continue
                score_dt = parse_utc_datetime(row["score_updated_at"]) if score_col else None
                if score_dt is None or score_dt > ref_dt:
                    stats["unknown_anomaly_score_version"] += 1
                    continue

            anom_id = str(row["anomaly_id"])
            is_fp = anom_id in fp_anomaly_ids
            if not is_fp and legacy_fp_spans:
                for fs_dt, ls_dt in legacy_fp_spans:
                    overlaps = (ws_dt <= fs_dt < we_dt) if fs_dt == ls_dt else (ws_dt < ls_dt and we_dt > fs_dt)
                    if overlaps:
                        is_fp = True
                        break
            if is_fp:
                stats["excluded_false_positives"] += 1
                continue

            eligible.append(
                AnomalyFinding(
                    anomaly_id=anom_id,
                    detector_type=str(row["detector_type"]),
                    anomaly_type=str(row["anomaly_type"]),
                    source_id=str(row["source_id"]),
                    entity_type=str(row["entity_type"]),
                    entity_key_hash=str(row["entity_key_hash"]),
                    window_start=str(row["window_start"]),
                    window_end=str(row["window_end"]),
                    severity=str(row["severity"]),
                    score=float(row["score"]),
                    confidence=float(row["confidence"]),
                    reason=str(row["reason"]),
                    feature_deviations=json.loads(row["feature_deviations_json"] or "{}"),
                    baseline_comparison=json.loads(row["baseline_comparison_json"] or "{}"),
                    detected_at=str(row["detected_at"]),
                    first_detected_at=row["first_detected_at"] if first_col else None,
                )
            )

        return (eligible, stats)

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

    def list_non_zero_risk_entities(self) -> list[tuple[str, str]]:
        """
        Return deterministically sorted `(entity_type, entity_key_hash)` pairs from
        `entity_risk_scores` whose persisted risk score exceeds `0.0`.
        """
        if self.db_path is None or not self.db_path.exists():
            return []
        with self._db_session() as conn:
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'entity_risk_scores'"
            ).fetchone()
            if has_tbl is None:
                return []
            rows = conn.execute("""
                SELECT entity_type, entity_key_hash
                FROM entity_risk_scores
                WHERE risk_score > 0.0
                ORDER BY entity_type ASC, entity_key_hash ASC
            """).fetchall()
        return [(str(row["entity_type"]), str(row["entity_key_hash"])) for row in rows]
