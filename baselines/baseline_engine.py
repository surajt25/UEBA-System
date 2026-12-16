"""
UEBA-VELOX: Adaptive Behavioral Baseline Engine.

Builds, versions, persists, and resolves multi-level behavioral baselines
(individual user, individual host, service account, process, peer group,
and organization) in SQLite using pseudonymous entity hashes.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Iterator, Optional

from baselines.adaptive_updater import (
    BaselineExclusionPolicy,
    DriftReport,
    detect_concept_drift,
    filter_eligible_windows,
    parse_utc_datetime,
)
from baselines.confidence import BaselineConfidence, evaluate_baseline_confidence
from baselines.statistical_baseline import (
    FeatureStats,
    TemporalDistribution,
    compute_feature_stats,
    compute_temporal_distribution,
)


class BaselineLevel(str, Enum):
    INDIVIDUAL_USER = "individual_user"
    INDIVIDUAL_HOST = "individual_host"
    SERVICE_ACCOUNT = "service_account"
    APPLICATION_PROCESS = "application_process"
    NETWORK_ENDPOINT = "network_endpoint"
    PEER_GROUP = "peer_group"
    ORGANIZATION = "organization"


@dataclass(frozen=True)
class EntityBaseline:
    """Versioned behavioral baseline for an entity, peer group, or organization."""

    baseline_level: BaselineLevel
    source_id: str
    entity_type: str
    entity_key_hash: str
    window_minutes: int
    version: int
    observation_start: str
    observation_end: str
    sample_count: int
    excluded_window_count: int
    confidence: BaselineConfidence
    feature_stats: dict[str, FeatureStats]
    temporal_distribution: TemporalDistribution
    last_updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_level": self.baseline_level.value,
            "source_id": self.source_id,
            "entity_type": self.entity_type,
            "entity_key_hash": self.entity_key_hash,
            "window_minutes": self.window_minutes,
            "version": self.version,
            "observation_start": self.observation_start,
            "observation_end": self.observation_end,
            "sample_count": self.sample_count,
            "excluded_window_count": self.excluded_window_count,
            "confidence": {
                "score": self.confidence.score,
                "learning_status": self.confidence.learning_status,
                "sample_count": self.confidence.sample_count,
                "observation_days": self.confidence.observation_days,
                "min_samples_required": self.confidence.min_samples_required,
                "min_observation_days": self.confidence.min_observation_days,
            },
            "feature_stats": {k: v.to_dict() for k, v in self.feature_stats.items()},
            "temporal_distribution": self.temporal_distribution.to_dict(),
            "last_updated_at": self.last_updated_at,
        }


class BaselineEngine:
    """Computes, versions, and stores adaptive behavioral baselines in SQLite."""

    def __init__(
        self,
        db_path: Path,
        min_samples_required: int = 20,
        min_observation_days: float = 7.0,
        rolling_days: int = 30,
        ema_alpha: float = 0.2,
    ):
        self.db_path = Path(db_path).expanduser()
        self.min_samples_required = min_samples_required
        self.min_observation_days = min_observation_days
        self.rolling_days = rolling_days
        self.ema_alpha = ema_alpha
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_db()

    def config_version_key(
        self,
        exclusion_policy: Optional[BaselineExclusionPolicy] = None,
    ) -> tuple[Any, ...]:
        """Return deterministic baseline configuration key for cache invalidation."""
        policy = exclusion_policy if exclusion_policy is not None else BaselineExclusionPolicy()
        return (
            int(self.rolling_days),
            int(self.min_samples_required),
            float(self.min_observation_days),
            float(self.ema_alpha),
            policy.config_key(),
        )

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
            if str(self.db_path) != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS behavioral_baselines (
                    baseline_level TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_key_hash TEXT NOT NULL,
                    window_minutes INTEGER NOT NULL,
                    version INTEGER NOT NULL,
                    observation_start TEXT NOT NULL,
                    observation_end TEXT NOT NULL,
                    sample_count INTEGER NOT NULL,
                    excluded_window_count INTEGER NOT NULL DEFAULT 0,
                    confidence_score REAL NOT NULL,
                    learning_status TEXT NOT NULL,
                    feature_stats_json TEXT NOT NULL,
                    temporal_json TEXT NOT NULL,
                    last_updated_at TEXT NOT NULL,
                    PRIMARY KEY (
                        baseline_level,
                        source_id,
                        entity_type,
                        entity_key_hash,
                        window_minutes
                    )
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS behavioral_baseline_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    baseline_level TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    entity_key_hash TEXT NOT NULL,
                    window_minutes INTEGER NOT NULL,
                    version INTEGER NOT NULL,
                    sample_count INTEGER NOT NULL,
                    confidence_score REAL NOT NULL,
                    learning_status TEXT NOT NULL,
                    feature_stats_json TEXT NOT NULL,
                    temporal_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_baselines_hash_win
                ON behavioral_baselines (entity_key_hash, window_minutes)
            """)

    @staticmethod
    def _extract_numeric_vectors(windows: Iterable[dict[str, Any]]) -> dict[str, list[float]]:
        """Extract aligned numeric series across all observed feature names."""

        ordered = sorted(
            windows,
            key=lambda w: parse_utc_datetime(w.get("window_start")) or datetime.min.replace(tzinfo=timezone.utc),
        )
        feature_names: set[str] = set()
        extracted_maps: list[dict[str, float]] = []

        for win in ordered:
            merged: dict[str, float] = {}
            for section in ("counters", "distinct_counts", "derived_metrics", "features", "feature_vector"):
                block = win.get(section)
                if isinstance(block, dict):
                    for k, v in block.items():
                        if not isinstance(v, bool) and isinstance(v, (int, float)):
                            merged[k] = float(v)
            feature_names.update(merged.keys())
            extracted_maps.append(merged)

        series: dict[str, list[float]] = {name: [] for name in sorted(feature_names)}
        for row_map in extracted_maps:
            for name in series:
                series[name].append(row_map.get(name, 0.0))

        return series

    def compute_baseline_snapshot(
        self,
        baseline_level: BaselineLevel,
        source_id: str,
        entity_type: str,
        entity_key_hash: str,
        window_minutes: int,
        windows: list[dict[str, Any]],
        exclusion_policy: Optional[BaselineExclusionPolicy] = None,
        reference_time: Optional[datetime] = None,
        previous: Optional[EntityBaseline] = None,
        version: int = 1,
    ) -> Optional[EntityBaseline]:
        """Compute an in-memory point-in-time EntityBaseline strictly bounded by reference_time."""

        eligible, excluded_count = filter_eligible_windows(
            windows,
            policy=exclusion_policy,
            rolling_days=self.rolling_days,
            reference_time=reference_time,
        )
        if not eligible:
            return None

        ordered = sorted(
            eligible,
            key=lambda w: parse_utc_datetime(w.get("window_start")) or datetime.min.replace(tzinfo=timezone.utc),
        )
        obs_start_str = str(ordered[0]["window_start"])
        obs_end_str = str(ordered[-1].get("window_end") or ordered[-1]["window_start"])
        obs_start = datetime.fromisoformat(obs_start_str.replace("Z", "+00:00"))
        obs_end = datetime.fromisoformat(obs_end_str.replace("Z", "+00:00"))

        confidence = evaluate_baseline_confidence(
            sample_count=len(ordered),
            observation_start=obs_start,
            observation_end=obs_end,
            min_samples_required=self.min_samples_required,
            min_observation_days=self.min_observation_days,
        )

        series = self._extract_numeric_vectors(ordered)
        stats: dict[str, FeatureStats] = {}
        for name, values in series.items():
            prev_ema = (
                previous.feature_stats[name].ema
                if previous is not None and name in previous.feature_stats
                else None
            )
            stats[name] = compute_feature_stats(
                values,
                ema_alpha=self.ema_alpha,
                previous_ema=prev_ema,
            )

        temporal = compute_temporal_distribution(
            str(w["window_start"]) for w in ordered if w.get("window_start")
        )

        return EntityBaseline(
            baseline_level=baseline_level,
            source_id=source_id,
            entity_type=entity_type,
            entity_key_hash=entity_key_hash,
            window_minutes=window_minutes,
            version=version,
            observation_start=obs_start_str,
            observation_end=obs_end_str,
            sample_count=len(ordered),
            excluded_window_count=excluded_count,
            confidence=confidence,
            feature_stats=stats,
            temporal_distribution=temporal,
            last_updated_at=datetime.now(timezone.utc).isoformat(),
        )

    @staticmethod
    def select_effective_baseline(
        own: Optional[EntityBaseline],
        peer: Optional[EntityBaseline],
        org: Optional[EntityBaseline],
    ) -> Optional[EntityBaseline]:
        """Resolve effective point-in-time baseline using own -> peer -> org fallback."""

        if own is not None and own.confidence.learning_status == "established":
            return own
        if peer is not None and (own is None or peer.confidence.score > own.confidence.score):
            return peer
        if org is not None and (own is None or org.confidence.score > own.confidence.score):
            return org
        return own

    def build_and_store_baseline(
        self,
        baseline_level: BaselineLevel,
        source_id: str,
        entity_type: str,
        entity_key_hash: str,
        window_minutes: int,
        windows: list[dict[str, Any]],
        exclusion_policy: Optional[BaselineExclusionPolicy] = None,
        reference_time: Optional[datetime] = None,
    ) -> tuple[Optional[EntityBaseline], list[DriftReport]]:
        """
        Compute an updated baseline from eligible feature windows, archive the
        previous version if present, detect concept drift, and persist atomically.
        """

        eligible, excluded_count = filter_eligible_windows(
            windows,
            policy=exclusion_policy,
            rolling_days=self.rolling_days,
            reference_time=reference_time,
        )

        if not eligible:
            return (None, [])

        ordered = sorted(
            eligible,
            key=lambda w: parse_utc_datetime(w.get("window_start")) or datetime.min.replace(tzinfo=timezone.utc),
        )
        obs_start_str = str(ordered[0]["window_start"])
        obs_end_str = str(ordered[-1].get("window_end") or ordered[-1]["window_start"])

        obs_start = datetime.fromisoformat(obs_start_str.replace("Z", "+00:00"))
        obs_end = datetime.fromisoformat(obs_end_str.replace("Z", "+00:00"))

        confidence = evaluate_baseline_confidence(
            sample_count=len(ordered),
            observation_start=obs_start,
            observation_end=obs_end,
            min_samples_required=self.min_samples_required,
            min_observation_days=self.min_observation_days,
        )

        previous = self.get_baseline(
            baseline_level=baseline_level,
            source_id=source_id,
            entity_type=entity_type,
            entity_key_hash=entity_key_hash,
            window_minutes=window_minutes,
        )

        series = self._extract_numeric_vectors(ordered)
        stats: dict[str, FeatureStats] = {}
        for name, values in series.items():
            prev_ema = (
                previous.feature_stats[name].ema
                if previous is not None and name in previous.feature_stats
                else None
            )
            stats[name] = compute_feature_stats(
                values,
                ema_alpha=self.ema_alpha,
                previous_ema=prev_ema,
            )

        temporal = compute_temporal_distribution(
            str(w["window_start"]) for w in ordered if w.get("window_start")
        )

        drift_reports: list[DriftReport] = []
        if previous is not None:
            drift_reports = detect_concept_drift(previous.feature_stats, stats)

        version = (previous.version + 1) if previous is not None else 1
        now_iso = datetime.now(timezone.utc).isoformat()

        baseline = EntityBaseline(
            baseline_level=baseline_level,
            source_id=source_id,
            entity_type=entity_type,
            entity_key_hash=entity_key_hash,
            window_minutes=window_minutes,
            version=version,
            observation_start=obs_start_str,
            observation_end=obs_end_str,
            sample_count=len(ordered),
            excluded_window_count=excluded_count,
            confidence=confidence,
            feature_stats=stats,
            temporal_distribution=temporal,
            last_updated_at=now_iso,
        )

        stats_json = json.dumps({k: v.to_dict() for k, v in stats.items()})
        temporal_json = json.dumps(temporal.to_dict())

        with self._db_session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if previous is not None:
                conn.execute("""
                    INSERT INTO behavioral_baseline_history (
                        baseline_level, source_id, entity_type, entity_key_hash,
                        window_minutes, version, sample_count, confidence_score,
                        learning_status, feature_stats_json, temporal_json, recorded_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    previous.baseline_level.value,
                    previous.source_id,
                    previous.entity_type,
                    previous.entity_key_hash,
                    previous.window_minutes,
                    previous.version,
                    previous.sample_count,
                    previous.confidence.score,
                    previous.confidence.learning_status,
                    json.dumps({k: v.to_dict() for k, v in previous.feature_stats.items()}),
                    json.dumps(previous.temporal_distribution.to_dict()),
                    now_iso,
                ))

            conn.execute("""
                INSERT INTO behavioral_baselines (
                    baseline_level, source_id, entity_type, entity_key_hash,
                    window_minutes, version, observation_start, observation_end,
                    sample_count, excluded_window_count, confidence_score,
                    learning_status, feature_stats_json, temporal_json, last_updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (
                    baseline_level, source_id, entity_type, entity_key_hash, window_minutes
                )
                DO UPDATE SET
                    version = excluded.version,
                    observation_start = excluded.observation_start,
                    observation_end = excluded.observation_end,
                    sample_count = excluded.sample_count,
                    excluded_window_count = excluded.excluded_window_count,
                    confidence_score = excluded.confidence_score,
                    learning_status = excluded.learning_status,
                    feature_stats_json = excluded.feature_stats_json,
                    temporal_json = excluded.temporal_json,
                    last_updated_at = excluded.last_updated_at
            """, (
                baseline.baseline_level.value,
                baseline.source_id,
                baseline.entity_type,
                baseline.entity_key_hash,
                baseline.window_minutes,
                baseline.version,
                baseline.observation_start,
                baseline.observation_end,
                baseline.sample_count,
                baseline.excluded_window_count,
                baseline.confidence.score,
                baseline.confidence.learning_status,
                stats_json,
                temporal_json,
                baseline.last_updated_at,
            ))

        return (baseline, drift_reports)

    def _row_to_baseline(self, row: sqlite3.Row) -> EntityBaseline:
        obs_start = datetime.fromisoformat(row["observation_start"].replace("Z", "+00:00"))
        obs_end = datetime.fromisoformat(row["observation_end"].replace("Z", "+00:00"))
        confidence = evaluate_baseline_confidence(
            sample_count=int(row["sample_count"]),
            observation_start=obs_start,
            observation_end=obs_end,
            min_samples_required=self.min_samples_required,
            min_observation_days=self.min_observation_days,
        )
        raw_stats = json.loads(row["feature_stats_json"])
        feature_stats = {k: FeatureStats.from_dict(v) for k, v in raw_stats.items()}
        temporal = TemporalDistribution.from_dict(json.loads(row["temporal_json"]))

        return EntityBaseline(
            baseline_level=BaselineLevel(row["baseline_level"]),
            source_id=row["source_id"],
            entity_type=row["entity_type"],
            entity_key_hash=row["entity_key_hash"],
            window_minutes=int(row["window_minutes"]),
            version=int(row["version"]),
            observation_start=row["observation_start"],
            observation_end=row["observation_end"],
            sample_count=int(row["sample_count"]),
            excluded_window_count=int(row["excluded_window_count"]),
            confidence=confidence,
            feature_stats=feature_stats,
            temporal_distribution=temporal,
            last_updated_at=row["last_updated_at"],
        )

    def get_baseline(
        self,
        baseline_level: BaselineLevel,
        source_id: str,
        entity_type: str,
        entity_key_hash: str,
        window_minutes: int = 15,
    ) -> Optional[EntityBaseline]:
        with self._db_session() as conn:
            row = conn.execute("""
                SELECT *
                FROM behavioral_baselines
                WHERE baseline_level = ?
                  AND source_id = ?
                  AND entity_type = ?
                  AND entity_key_hash = ?
                  AND window_minutes = ?
            """, (
                baseline_level.value,
                source_id,
                entity_type.strip().lower(),
                entity_key_hash,
                window_minutes,
            )).fetchone()

        return self._row_to_baseline(row) if row is not None else None

    def get_baseline_history(
        self,
        baseline_level: BaselineLevel,
        source_id: str,
        entity_type: str,
        entity_key_hash: str,
        window_minutes: int = 15,
    ) -> list[dict[str, Any]]:
        with self._db_session() as conn:
            rows = conn.execute("""
                SELECT version, sample_count, confidence_score, learning_status, recorded_at
                FROM behavioral_baseline_history
                WHERE baseline_level = ?
                  AND source_id = ?
                  AND entity_type = ?
                  AND entity_key_hash = ?
                  AND window_minutes = ?
                ORDER BY version DESC
            """, (
                baseline_level.value,
                source_id,
                entity_type.strip().lower(),
                entity_key_hash,
                window_minutes,
            )).fetchall()
        return [dict(r) for r in rows]

    def resolve_effective_baseline(
        self,
        primary_level: BaselineLevel,
        source_id: str,
        entity_type: str,
        entity_key_hash: str,
        window_minutes: int = 15,
        peer_group_key: Optional[str] = None,
    ) -> Optional[EntityBaseline]:
        """
        Return the entity's own baseline if established; otherwise fall back
        to peer-group or organization baseline if available and higher-confidence,
        or return the learning/cold-start entity baseline.
        """

        own = self.get_baseline(
            primary_level, source_id, entity_type, entity_key_hash, window_minutes
        )
        if own is not None and own.confidence.learning_status == "established":
            return own

        if peer_group_key:
            peer = self.get_baseline(
                BaselineLevel.PEER_GROUP, source_id, entity_type, peer_group_key, window_minutes
            )
            if peer is not None and (own is None or peer.confidence.score > own.confidence.score):
                return peer

        org = self.get_baseline(
            BaselineLevel.ORGANIZATION, source_id, entity_type, "organization", window_minutes
        )
        if org is not None and (own is None or org.confidence.score > own.confidence.score):
            return org

        return own
