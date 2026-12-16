"""
UEBA-VELOX: Analysis Execution Coordinator & Background Job Runner.

Orchestrates read-only Elasticsearch extraction (aggregation-first and bounded
PIT + search_after paths), coverage-aware backfill & overlap reprocessing,
strictly point-in-time baseline and causal ML evaluation, risk scoring,
correlation, and idempotent alert/incident persistence.
"""

from bisect import bisect_left, bisect_right
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator, Literal, Optional
import uuid

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from baselines.adaptive_updater import (
    BaselineExclusionPolicy,
    filter_eligible_windows,
    parse_utc_datetime,
)
from baselines.baseline_engine import BaselineEngine, BaselineLevel, EntityBaseline
import config.settings as _settings_module
from config.settings import settings
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore, extract_feature_vector
from detection.detector_registry import (
    ALL_CHECK_IDS,
    check_supports_source,
    validate_checks,
)
from detection.ml_detector import MLAnomalyDetector
from detection.rule_engine import BehavioralRuleContext, RuleEngine
from detection.statistical_detector import StatisticalDetector
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from entities.identity_vault import IdentityVault, resolve_optional_identity_vault
from extraction.aggregation_engine import (
    AggregationEngine,
    inspect_source_fields,
    supports_aggregation_first,
)
from extraction.es_client import get_es_client
from extraction.extractor import extract_source
from extraction.source_registry import get_enabled_sources, get_source
from features.authentication_sessions import AuthenticationSessionManager
from features.feature_aggregator import FEATURE_SET_VERSION, FeatureAggregator
from normalization.event_normalizer import EventNormalizer
from risk.correlation_engine import CorrelationEngine
from risk.risk_scorer import RiskScorer
from storage.checkpoint_manager import CheckpointManager
from storage.feature_store import FeatureStore
from storage.retention import RetentionManager

logger = logging.getLogger(__name__)


class AnalysisAlreadyRunningError(RuntimeError):
    """Raised when a concurrent analysis run overlaps an active scope."""


class _JobCancelled(Exception):
    """Internal control-flow signal raised when an analyst cancels an active job."""


LEGACY_ALERT_MAX_SPAN = timedelta(hours=24)


@dataclass(frozen=True)
class _WindowMeta:
    """Immutable precomputed metadata and BLAKE2b signature for one feature window."""

    win: dict[str, Any]
    source_id: str
    entity_type: str
    entity_key_hash: str
    window_start_str: str
    window_end_str: str
    ws_dt: datetime
    we_dt: datetime
    ws_ts: float
    we_ts: float
    feat_sig: bytes


@dataclass(frozen=True)
class _StoredAnomalyMeta:
    anomaly_id: str
    source_id: str
    entity_type: str
    entity_key_hash: str
    ws_ts: float
    we_dt: datetime
    avail_dt: Optional[datetime]
    risk_score: float


@dataclass(frozen=True)
class _AlertMeta:
    alert_id: str
    entity_type: str
    entity_key_hash: str
    status: str
    risk_score: float
    created_at_dt: Optional[datetime]
    first_dt: Optional[datetime]
    last_dt: Optional[datetime]
    related_anomaly_ids: tuple[str, ...]
    is_legacy_unlinked: bool


_PROCESS_HISTORY_SOURCES = frozenset({
    "sysmon_windows",
    "linux_sysmon",
    "powershell",
    "linux_audit",
    "linux_audit_manager",
})
_HOST_HISTORY_SOURCES = frozenset({
    "authentication",
    "active_directory",
    "sysmon_windows",
    "linux_sysmon",
    "powershell",
    "linux_audit",
    "linux_audit_manager",
})
_COMPLETENESS_SEVERITY = {"complete": 0, "unknown": 1, "incomplete": 2, "truncated": 3}


def _worse_comp_status(a: str, b: str) -> str:
    return a if _COMPLETENESS_SEVERITY.get(a, 1) >= _COMPLETENESS_SEVERITY.get(b, 1) else b


def _extract_comp_for_dims(comp: dict[str, Any], target_dims: tuple[str, ...]) -> str:
    if not isinstance(comp, dict):
        return "unknown"
    dims = comp.get("dimensions") or {}
    worst = "complete"
    if isinstance(dims, dict):
        for k in target_dims:
            entry = dims.get(k)
            if isinstance(entry, dict):
                worst = _worse_comp_status(worst, str(entry.get("status") or "unknown").lower())
    if comp.get("slice_partial") or comp.get("legacy_unverified") or str(comp.get("overall") or "") == "unknown":
        worst = _worse_comp_status(worst, "unknown")
    return worst


def _build_window_meta(
    win: dict[str, Any],
    source_id: str,
    entity_type: str,
    entity_key_hash: str,
) -> _WindowMeta:
    """Validate production window bounds and precompute immutable BLAKE2b-128 feature digest."""

    ws_dt = parse_utc_datetime(win.get("window_start"))
    we_dt = parse_utc_datetime(win.get("window_end"))
    if ws_dt is None or we_dt is None:
        raise ValueError(
            "Production feature window is missing or has malformed window_start/window_end."
        )
    if we_dt <= ws_dt:
        raise ValueError("Production feature window window_end must be greater than window_start.")

    features = extract_feature_vector(win)
    payload = json.dumps(
        [
            FEATURE_SET_VERSION,
            source_id,
            entity_type,
            entity_key_hash,
            ws_dt.isoformat(),
            we_dt.isoformat(),
            int(win.get("event_count", 0)),
            str(win.get("updated_at", "")),
            sorted((k, round(float(v), 8)) for k, v in features.items()),
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    feat_sig = hashlib.blake2b(payload, digest_size=16).digest()
    return _WindowMeta(
        win=win,
        source_id=source_id,
        entity_type=entity_type,
        entity_key_hash=entity_key_hash,
        window_start_str=str(win["window_start"]),
        window_end_str=str(win["window_end"]),
        ws_dt=ws_dt,
        we_dt=we_dt,
        ws_ts=ws_dt.timestamp(),
        we_ts=we_dt.timestamp(),
        feat_sig=feat_sig,
    )


def _compute_seq_digest(chunks: list[bytes]) -> bytes:
    """Compute a deterministic, order-sensitive BLAKE2b-128 digest over fixed-width chunks."""
    if not chunks:
        return b""
    return hashlib.blake2b(b"".join(chunks), digest_size=16).digest()


@dataclass(frozen=True)
class AnalysisScope:
    source_ids: tuple[str, ...]
    mode: Literal["recent", "historical_hunt"] = "recent"
    checks: tuple[str, ...] = ()
    lookback_days: Optional[int] = None
    baseline_days: Optional[int] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    batch_size: Optional[int] = None
    window_minutes: int = 15
    slice_hours: Optional[int] = None
    overlap_minutes: int = 15
    incremental: bool = True
    rescore_only: bool = False
    query_strategy: Literal["auto", "aggregation_first", "events_pit"] = "auto"
    enforce_retention: bool = False
    baseline_replay_mode: Literal["operational_rescore", "historical_backtest"] = "operational_rescore"


class AnalysisRunner:
    """Thread-safe coordinator executing end-to-end UEBA analysis jobs."""

    ML_RETRAIN_STRIDE = 16
    ML_MIN_PRIOR_WINDOWS = 12
    ML_MAX_TRAIN_WINDOWS = 400

    def __init__(
        self,
        analytics_db_path: Path,
        checkpoint_db_path: Optional[Path] = None,
        hmac_key: Optional[str] = None,
        es_client: Optional[Any] = None,
        identity_vault: Optional[IdentityVault] = None,
        _skip_vault_missing_warning: bool = False,
    ):
        self.analytics_db_path = Path(analytics_db_path).expanduser()
        self.checkpoint_db_path = (
            Path(checkpoint_db_path).expanduser()
            if checkpoint_db_path is not None
            else self.analytics_db_path
        )
        self.hmac_key = (
            hmac_key if hmac_key is not None else _settings_module.settings.feature_store.hmac_key
        )
        self.es_client = es_client
        if identity_vault is not None:
            self.identity_vault = identity_vault
        else:
            vault_path = self.analytics_db_path.with_name(
                f"{self.analytics_db_path.stem}_identity_vault.db"
            )
            self.identity_vault = resolve_optional_identity_vault(
                hmac_key=self.hmac_key,
                db_path=vault_path,
                warn_if_missing_key=not _skip_vault_missing_warning,
            )
        self._lock = threading.Lock()
        self._active_sources: set[str] = set()
        self._cancel_events: dict[str, threading.Event] = {}
        self.analytics_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_db()

    @contextmanager
    def _db_session(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.analytics_db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize_db(self) -> None:
        with self._db_session() as conn:
            if str(self.analytics_db_path) != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS analysis_runs (
                    analysis_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    sources_json TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    data_range_start TEXT,
                    data_range_end TEXT,
                    events_processed INTEGER NOT NULL DEFAULT 0,
                    entities_processed INTEGER NOT NULL DEFAULT 0,
                    anomalies_detected INTEGER NOT NULL DEFAULT 0,
                    alerts_created INTEGER NOT NULL DEFAULT 0,
                    incidents_created INTEGER NOT NULL DEFAULT 0,
                    error_summary TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                )
            """)
            cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(analysis_runs)").fetchall()
            }
            if "metadata_json" not in cols:
                conn.execute(
                    "ALTER TABLE analysis_runs ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'"
                )
            conn.execute("""
                UPDATE analysis_runs
                SET status = 'cancelled',
                    finished_at = COALESCE(finished_at, ?),
                    error_summary = COALESCE(error_summary, 'Interrupted by server restart')
                WHERE status IN ('queued', 'running')
            """, (datetime.now(timezone.utc).isoformat(),))

    def validate_scope(self, scope: AnalysisScope) -> tuple[str, ...]:
        enabled = get_enabled_sources()
        if not scope.source_ids:
            selected = tuple(sorted(enabled.keys()))
        else:
            cleaned = []
            for sid in scope.source_ids:
                src = get_source(sid)
                if not src.enabled:
                    raise ValueError(f"Source '{sid}' is disabled.")
                if sid not in cleaned:
                    cleaned.append(sid)
            selected = tuple(cleaned)

        if not selected:
            raise ValueError("No enabled sources available for analysis.")

        if scope.lookback_days is not None:
            if scope.lookback_days <= 0 or scope.lookback_days > settings.analysis.max_lookback_days:
                raise ValueError("lookback_days outside configured bounds.")

        if scope.baseline_days is not None:
            if scope.baseline_days < 0 or scope.baseline_days > settings.analysis.max_lookback_days:
                raise ValueError("baseline_days outside configured bounds.")

        if scope.checks:
            validate_checks(scope.checks)

        return selected

    @staticmethod
    def resolve_intervals(scope: AnalysisScope, now: Optional[datetime] = None) -> dict[str, Any]:
        """Resolve half-open UTC intervals `[fetch_start, score_end)` and `[score_start, score_end)`."""

        ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        max_hist_days = settings.analysis.max_lookback_days

        if scope.start_time is not None and scope.end_time is not None:
            score_start = scope.start_time.astimezone(timezone.utc)
            score_end = scope.end_time.astimezone(timezone.utc)
        else:
            score_end = (
                scope.end_time.astimezone(timezone.utc)
                if scope.end_time is not None
                else ref_now
            )
            default_days = 60 if scope.mode == "historical_hunt" else 1
            days = scope.lookback_days if scope.lookback_days is not None else default_days
            score_start = score_end - timedelta(days=days)

        if score_start >= score_end:
            raise ValueError("Resolved start_time must be earlier than end_time.")

        if (score_end - score_start) > timedelta(days=max_hist_days):
            raise ValueError("Requested range exceeds configured max_lookback_days.")

        if scope.mode == "recent" and scope.baseline_days and scope.baseline_days > 0 and scope.start_time is None:
            earliest_allowed = score_end - timedelta(days=max_hist_days)
            fetch_start = max(earliest_allowed, score_start - timedelta(days=scope.baseline_days))
        else:
            fetch_start = score_start

        return {
            "timezone": "UTC",
            "mode": scope.mode,
            "fetch_start": fetch_start,
            "score_start": score_start,
            "score_end": score_end,
            "fetch_start_iso": fetch_start.isoformat(),
            "score_start_iso": score_start.isoformat(),
            "score_end_iso": score_end.isoformat(),
        }

    def start_job(self, scope: AnalysisScope, background: bool = True) -> dict[str, Any]:
        """Register an analysis job with concurrency guard and launch execution."""

        selected_sources = self.validate_scope(scope)
        selected_checks = validate_checks(scope.checks)
        intervals = self.resolve_intervals(scope)

        with self._lock:
            overlap = set(selected_sources) & self._active_sources
            if overlap:
                raise AnalysisAlreadyRunningError(
                    f"Analysis already running for source(s): {', '.join(sorted(overlap))}"
                )
            self._active_sources.update(selected_sources)

        analysis_id = str(uuid.uuid4())
        cancel_event = threading.Event()
        with self._lock:
            self._cancel_events[analysis_id] = cancel_event
        started_at = datetime.now(timezone.utc).isoformat()

        init_metadata: dict[str, Any] = {
            "mode": scope.mode,
            "timezone": "UTC",
            "checks": list(selected_checks),
            "query_strategy": scope.query_strategy,
            "resolved_start": intervals["fetch_start_iso"],
            "resolved_end": intervals["score_end_iso"],
            "score_range_start": intervals["score_start_iso"],
            "score_range_end": intervals["score_end_iso"],
            "progress": {
                "total_slices": 0,
                "completed_slices": 0,
                "reused_slices": 0,
                "empty_verified_slices": 0,
                "incomplete_slices": 0,
                "partial_slices": 0,
                "es_queries": 0,
                "verification_queries": 0,
                "current_source": None,
                "current_slice": None,
            },
            "source_summaries": {},
            "stored_history_range": None,
            "aggregation_completeness_warnings": [],
            "novelty_suppressed_due_to_incomplete_history": {
                "new_process_execution": 0,
                "new_host_access": 0,
                "newly_discovered_host": 0,
            },
        }

        with self._db_session() as conn:
            conn.execute("""
                INSERT INTO analysis_runs (
                    analysis_id, status, sources_json, started_at,
                    data_range_start, data_range_end, metadata_json
                )
                VALUES (?, 'queued', ?, ?, ?, ?, ?)
            """, (
                analysis_id,
                json.dumps(list(selected_sources)),
                started_at,
                intervals["score_start_iso"],
                intervals["score_end_iso"],
                json.dumps(init_metadata),
            ))

        if background:
            thread = threading.Thread(
                target=self._execute_job,
                args=(analysis_id, selected_sources, selected_checks, scope, intervals),
                daemon=True,
            )
            thread.start()
        else:
            self._execute_job(analysis_id, selected_sources, selected_checks, scope, intervals)

        job = self.get_job(analysis_id)
        assert job is not None
        return job

    def _update_job_record(
        self,
        analysis_id: str,
        metadata: dict[str, Any],
        events_processed: int,
        entities_processed: int,
        anomalies_detected: Optional[int] = None,
        alerts_created: Optional[int] = None,
        incidents_created: Optional[int] = None,
        status_val: Optional[str] = None,
        finished_at: Optional[str] = None,
        error_summary: Optional[str] = None,
    ) -> None:
        sets = [
            "events_processed = ?",
            "entities_processed = ?",
            "metadata_json = ?",
        ]
        params: list[Any] = [events_processed, entities_processed, json.dumps(metadata)]
        if anomalies_detected is not None:
            sets.append("anomalies_detected = ?")
            params.append(anomalies_detected)
        if alerts_created is not None:
            sets.append("alerts_created = ?")
            params.append(alerts_created)
        if incidents_created is not None:
            sets.append("incidents_created = ?")
            params.append(incidents_created)
        if status_val is not None:
            sets.append("status = ?")
            params.append(status_val)
        if finished_at is not None:
            sets.append("finished_at = ?")
            params.append(finished_at)
        if error_summary is not None:
            sets.append("error_summary = ?")
            params.append(error_summary)

        params.append(analysis_id)
        with self._db_session() as conn:
            conn.execute(
                f"UPDATE analysis_runs SET {', '.join(sets)} WHERE analysis_id = ?",
                tuple(params),
            )

    @staticmethod
    def _parse_dt(iso_str: str) -> datetime:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)

    @staticmethod
    def _level_for_entity(entity_type: str, subtype: str) -> BaselineLevel:
        if subtype == "service_account":
            return BaselineLevel.SERVICE_ACCOUNT
        if entity_type == "user":
            return BaselineLevel.INDIVIDUAL_USER
        if entity_type == "host":
            return BaselineLevel.INDIVIDUAL_HOST
        if entity_type == "network":
            return BaselineLevel.NETWORK_ENDPOINT
        return BaselineLevel.APPLICATION_PROCESS

    @staticmethod
    def _build_ml_detector() -> MLAnomalyDetector:
        """Instantiate configured unsupervised ML detector for window scoring."""
        return MLAnomalyDetector(n_estimators=25, max_samples=64, random_state=42)

    def _load_historical_risk_metadata(
        self,
        entity_hashes: set[str],
        max_end_dt: Optional[datetime],
        replay_mode: str,
    ) -> dict[str, Any]:
        """
        Batch-load stored anomalies, alerts, and (for historical_backtest) alert_audit_log
        transitions in constant chunked SQLite queries (avoiding per-window N+1 reads).
        """
        anomalies_by_win: dict[tuple[str, str, str, float], list[_StoredAnomalyMeta]] = {}
        alerts_by_anomaly_id: dict[str, list[_AlertMeta]] = {}
        legacy_alerts_by_entity: dict[tuple[str, str], list[_AlertMeta]] = {}
        audit_by_alert_id: dict[str, list[tuple[datetime, str]]] = {}
        warnings: dict[str, int] = {
            "unknown_anomaly_availability": 0,
            "unknown_anomaly_score_version": 0,
            "unknown_alert_history": 0,
            "skipped_unbounded_legacy_alerts": 0,
        }
        seen_unknown_alert_ids: set[str] = set()

        if not entity_hashes:
            return {
                "anomalies_by_win": anomalies_by_win,
                "alerts_by_anomaly_id": alerts_by_anomaly_id,
                "legacy_alerts_by_entity": legacy_alerts_by_entity,
                "audit_by_alert_id": audit_by_alert_id,
                "warnings": warnings,
                "seen_unknown_alert_ids": seen_unknown_alert_ids,
            }

        sorted_hashes = sorted(entity_hashes)
        all_alert_ids: list[str] = []

        with self._db_session() as conn:
            for offset in range(0, len(sorted_hashes), 400):
                chunk = sorted_hashes[offset:offset + 400]
                placeholders = ",".join("?" for _ in chunk)

                anom_rows = conn.execute(
                    f"""
                    SELECT anomaly_id, entity_type, entity_key_hash, source_id,
                           window_start, window_end, score, first_detected_at
                    FROM anomalies
                    WHERE entity_key_hash IN ({placeholders})
                    """,
                    tuple(chunk),
                ).fetchall()
                for row in anom_rows:
                    ws_dt = parse_utc_datetime(row["window_start"])
                    we_dt = parse_utc_datetime(row["window_end"])
                    if ws_dt is None or we_dt is None:
                        continue
                    if max_end_dt is not None and ws_dt >= max_end_dt:
                        continue
                    avail_dt = parse_utc_datetime(row["first_detected_at"])
                    if replay_mode == "historical_backtest" and avail_dt is None:
                        warnings["unknown_anomaly_availability"] += 1
                    meta = _StoredAnomalyMeta(
                        anomaly_id=str(row["anomaly_id"]),
                        source_id=str(row["source_id"]),
                        entity_type=str(row["entity_type"]).strip().lower(),
                        entity_key_hash=str(row["entity_key_hash"]),
                        ws_ts=ws_dt.timestamp(),
                        we_dt=we_dt,
                        avail_dt=avail_dt,
                        risk_score=round(max(0.0, min(1.0, float(row["score"]))) * 100.0, 4),
                    )
                    key = (meta.entity_type, meta.entity_key_hash, meta.source_id, meta.ws_ts)
                    anomalies_by_win.setdefault(key, []).append(meta)

                alert_rows = conn.execute(
                    f"""
                    SELECT alert_id, entity_type, entity_key_hash, status, risk_score,
                           first_seen_at, last_seen_at, related_anomaly_ids_json, created_at
                    FROM alerts
                    WHERE entity_key_hash IN ({placeholders})
                    """,
                    tuple(chunk),
                ).fetchall()
                for row in alert_rows:
                    try:
                        parsed_ids = json.loads(row["related_anomaly_ids_json"] or "[]")
                    except Exception:
                        parsed_ids = []
                    related_ids = tuple(
                        str(aid) for aid in parsed_ids if isinstance(aid, str) and aid.strip()
                    )
                    is_legacy = len(related_ids) == 0
                    first_dt = parse_utc_datetime(row["first_seen_at"])
                    last_dt = parse_utc_datetime(row["last_seen_at"])
                    created_dt = parse_utc_datetime(row["created_at"])

                    if is_legacy:
                        if (
                            first_dt is None
                            or last_dt is None
                            or first_dt > last_dt
                            or (last_dt - first_dt) > LEGACY_ALERT_MAX_SPAN
                        ):
                            warnings["skipped_unbounded_legacy_alerts"] += 1
                            continue

                    alert_meta = _AlertMeta(
                        alert_id=str(row["alert_id"]),
                        entity_type=str(row["entity_type"]).strip().lower(),
                        entity_key_hash=str(row["entity_key_hash"]),
                        status=str(row["status"]).strip().lower(),
                        risk_score=float(row["risk_score"]),
                        created_at_dt=created_dt,
                        first_dt=first_dt,
                        last_dt=last_dt,
                        related_anomaly_ids=related_ids,
                        is_legacy_unlinked=is_legacy,
                    )
                    all_alert_ids.append(alert_meta.alert_id)
                    if related_ids:
                        for aid in related_ids:
                            alerts_by_anomaly_id.setdefault(aid, []).append(alert_meta)
                    else:
                        legacy_alerts_by_entity.setdefault(
                            (alert_meta.entity_type, alert_meta.entity_key_hash), []
                        ).append(alert_meta)

            if replay_mode == "historical_backtest" and all_alert_ids:
                for offset in range(0, len(all_alert_ids), 400):
                    id_chunk = all_alert_ids[offset:offset + 400]
                    placeholders = ",".join("?" for _ in id_chunk)
                    audit_rows = conn.execute(
                        f"""
                        SELECT alert_id, new_value, created_at
                        FROM alert_audit_log
                        WHERE alert_id IN ({placeholders})
                          AND action IN ('created', 'status_changed')
                        ORDER BY created_at ASC, rowid ASC
                        """,
                        tuple(id_chunk),
                    ).fetchall()
                    for row in audit_rows:
                        ev_dt = parse_utc_datetime(row["created_at"])
                        if ev_dt is None or not row["new_value"]:
                            continue
                        audit_by_alert_id.setdefault(str(row["alert_id"]), []).append(
                            (ev_dt, str(row["new_value"]).strip().lower())
                        )

        return {
            "anomalies_by_win": anomalies_by_win,
            "alerts_by_anomaly_id": alerts_by_anomaly_id,
            "legacy_alerts_by_entity": legacy_alerts_by_entity,
            "audit_by_alert_id": audit_by_alert_id,
            "warnings": warnings,
            "seen_unknown_alert_ids": seen_unknown_alert_ids,
        }

    @staticmethod
    def _reconstruct_alert_status_at(
        alert: _AlertMeta,
        cutoff_dt: datetime,
        replay_mode: str,
        audit_by_alert_id: dict[str, list[tuple[datetime, str]]],
        warnings: Optional[dict[str, int]] = None,
        seen_unknown_alert_ids: Optional[set[str]] = None,
    ) -> Optional[str]:
        if replay_mode == "operational_rescore":
            return alert.status
        if alert.created_at_dt is None or cutoff_dt < alert.created_at_dt:
            return None
        transitions = audit_by_alert_id.get(alert.alert_id, [])
        if not transitions:
            if warnings is not None and seen_unknown_alert_ids is not None:
                if alert.alert_id not in seen_unknown_alert_ids:
                    seen_unknown_alert_ids.add(alert.alert_id)
                    warnings["unknown_alert_history"] = warnings.get("unknown_alert_history", 0) + 1
            return "new"
        resolved_status: Optional[str] = None
        for ev_dt, new_status in transitions:
            if ev_dt <= cutoff_dt:
                resolved_status = new_status
            else:
                break
        if resolved_status is None:
            return "new"
        return resolved_status

    @classmethod
    def _resolve_window_risk_state(
        cls,
        meta: _WindowMeta,
        cutoff_dt: datetime,
        replay_mode: str,
        policy: BaselineExclusionPolicy,
        risk_meta: dict[str, Any],
        intra_job_flags: dict[tuple[str, str, str, float], list[tuple[datetime, float, bool, str]]],
    ) -> tuple[bool, Optional[dict[str, Any]], bytes]:
        """
        Resolve point-in-time exclusion eligibility for `meta` at `cutoff_dt`
        without mutating shared `meta.win` dictionaries.
        Returns `(is_eligible, overlay_or_none, deterministic_risk_tag)`.
        """
        win_key = (meta.entity_type, meta.entity_key_hash, meta.source_id, meta.ws_ts)
        stored_anoms = risk_meta["anomalies_by_win"].get(win_key, ())
        alerts_by_aid = risk_meta["alerts_by_anomaly_id"]
        audit_by_aid = risk_meta["audit_by_alert_id"]
        blocked_set = set(policy.blocked_statuses)

        eligible_anoms: list[_StoredAnomalyMeta] = []
        for anom in stored_anoms:
            if anom.we_dt > cutoff_dt:
                continue
            if replay_mode == "historical_backtest":
                if anom.avail_dt is None or anom.avail_dt > cutoff_dt:
                    continue
            eligible_anoms.append(anom)

        linked_statuses: list[str] = []
        fp_anomaly_ids: set[str] = set()
        operational_alert_risks: list[float] = []

        for anom in eligible_anoms:
            for alert in alerts_by_aid.get(anom.anomaly_id, ()):
                st = cls._reconstruct_alert_status_at(
                    alert,
                    cutoff_dt,
                    replay_mode,
                    audit_by_aid,
                    warnings=risk_meta.get("warnings"),
                    seen_unknown_alert_ids=risk_meta.get("seen_unknown_alert_ids"),
                )
                if st is None:
                    continue
                linked_statuses.append(st)
                if st == "false_positive":
                    fp_anomaly_ids.add(anom.anomaly_id)
                elif replay_mode == "operational_rescore":
                    operational_alert_risks.append(alert.risk_score)

        legacy_risks: list[float] = []
        for alert in risk_meta["legacy_alerts_by_entity"].get((meta.entity_type, meta.entity_key_hash), ()):
            assert alert.first_dt is not None and alert.last_dt is not None
            overlaps = (
                (meta.ws_dt <= alert.first_dt < meta.we_dt)
                if alert.first_dt == alert.last_dt
                else (meta.ws_dt < alert.last_dt and meta.we_dt > alert.first_dt)
            )
            if not overlaps:
                continue
            st = cls._reconstruct_alert_status_at(
                alert,
                cutoff_dt,
                replay_mode,
                audit_by_aid,
                warnings=risk_meta.get("warnings"),
                seen_unknown_alert_ids=risk_meta.get("seen_unknown_alert_ids"),
            )
            if st is None:
                continue
            linked_statuses.append(st)
            if replay_mode == "operational_rescore" or st in blocked_set:
                legacy_risks.append(alert.risk_score)

        intra_scores: list[float] = []
        intra_suspicious = False
        for known_at_dt, i_score, i_susp, i_aid in intra_job_flags.get(win_key, ()):
            if known_at_dt <= cutoff_dt:
                # If analyst explicitly cleared this deterministic finding as false_positive,
                # respect the FP decision unless a new/different blocked alert exists.
                if replay_mode == "operational_rescore" and i_aid in fp_anomaly_ids:
                    continue
                intra_scores.append(i_score)
                if i_susp:
                    intra_suspicious = True

        has_blocked_status = any(st in blocked_set for st in linked_statuses)
        has_fp = any(st == "false_positive" for st in linked_statuses)
        approved = has_fp and (not has_blocked_status) and (not intra_suspicious)

        risk_candidates: list[float] = [a.risk_score for a in eligible_anoms]
        risk_candidates.extend(operational_alert_risks)
        risk_candidates.extend(legacy_risks)
        risk_candidates.extend(intra_scores)
        max_risk = max(risk_candidates) if risk_candidates else None

        primary_status: Optional[str] = None
        if has_blocked_status:
            for candidate_st in linked_statuses:
                if candidate_st in blocked_set:
                    primary_status = candidate_st
                    break
        elif linked_statuses:
            primary_status = linked_statuses[-1]

        is_susp = (not approved) and (
            intra_suspicious
            or has_blocked_status
            or (max_risk is not None and max_risk >= policy.max_allowed_risk_score)
        )

        if (not eligible_anoms) and (not linked_statuses) and (not intra_scores):
            return True, None, b"\x01\x00\x00\x00"

        overlay: dict[str, Any] = {
            "approved_for_baseline": approved,
            "is_suspicious": is_susp,
            "risk_score": max_risk,
            "alert_status": primary_status,
        }
        is_elig = policy.is_eligible(overlay)
        tag_payload = f"{int(is_elig)}|{int(approved)}|{int(is_susp)}|{primary_status or ''}|{round(max_risk or 0.0, 2)}".encode(
            "utf-8"
        )
        risk_tag = hashlib.blake2b(tag_payload, digest_size=8).digest()
        return is_elig, overlay, risk_tag

    @staticmethod
    def _norm_coarse_entity_type(raw_type: str) -> str:
        t = str(raw_type or "").strip().lower()
        if t in {"user", "human_user", "service_account", "privileged_account"}:
            return "user"
        if t in {"host", "workstation", "server"}:
            return "host"
        if t in {"network", "network_endpoint", "ip", "external_ip"}:
            return "network"
        return t

    def _load_behavioral_novelty_history(
        self,
        *,
        window_minutes: int,
        max_end_dt: Optional[datetime],
    ) -> dict[str, Any]:
        """
        Pre-load batched distinct-set, relationship-bucket, completeness metadata,
        and host/org timeline metadata bounded strictly at `max_end_dt` for causal
        point-in-time evaluation.
        """
        distinct_at_window: dict[tuple[str, str, str, float, str], set[str]] = {}
        distinct_events: dict[tuple[str, str, str], list[tuple[float, float, frozenset[str]]]] = {}
        rel_at_window: dict[tuple[str, str, str, float, str], set[str]] = {}
        rel_events: dict[tuple[str, str, str], list[tuple[float, float, frozenset[str]]]] = {}
        host_earliest_we_ts: dict[str, float] = {}
        sorted_host_first_we_ts: list[float] = []
        org_we_ts: list[float] = []
        org_min_ws_prefix: list[float] = []
        window_completeness: dict[tuple[str, str, str, float], dict[str, Any]] = {}
        proc_incomplete_events: dict[tuple[str, str], list[tuple[float, str]]] = {}
        host_incomplete_events: dict[tuple[str, str], list[tuple[float, str]]] = {}
        org_host_incomplete_events: list[tuple[float, str]] = []
        incomplete_coverage_by_source: dict[str, list[tuple[float, float, str]]] = {}

        max_end_ts = max_end_dt.timestamp() if max_end_dt is not None else None
        win_seconds = max(60, int(window_minutes) * 60)

        with self._db_session() as conn:
            has_distinct = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entity_window_distinct_sets'"
                ).fetchone()
                is not None
            )
            if has_distinct:
                d_sql = """
                    SELECT entity_type, entity_key_hash, source_id,
                           window_start, window_end, metric_name, value_hash
                    FROM entity_window_distinct_sets
                    WHERE window_minutes = ?
                      AND metric_name IN ('unique_processes', 'unique_hosts')
                """
                grouped_dist: dict[tuple[str, str, str, float, float, str], set[str]] = {}
                for row in conn.execute(d_sql, (int(window_minutes),)).fetchall():
                    ws_dt = parse_utc_datetime(row["window_start"])
                    we_dt = parse_utc_datetime(row["window_end"])
                    if ws_dt is None or we_dt is None:
                        continue
                    ws_ts = ws_dt.timestamp()
                    we_ts = we_dt.timestamp()
                    if max_end_ts is not None and ws_ts >= max_end_ts:
                        continue
                    etype = self._norm_coarse_entity_type(row["entity_type"])
                    ehash = str(row["entity_key_hash"])
                    sid = str(row["source_id"])
                    mname = str(row["metric_name"])
                    vhash = str(row["value_hash"])
                    distinct_at_window.setdefault((etype, ehash, sid, ws_ts, mname), set()).add(vhash)
                    grouped_dist.setdefault((etype, ehash, mname, we_ts, ws_ts, sid), set()).add(vhash)

                for (etype, ehash, mname, we_ts, ws_ts, _sid), vals in grouped_dist.items():
                    distinct_events.setdefault((etype, ehash, mname), []).append(
                        (we_ts, ws_ts, frozenset(vals))
                    )
                for ev_list in distinct_events.values():
                    ev_list.sort(key=lambda x: (x[0], x[1]))

            has_rel_buckets = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entity_relationship_buckets'"
                ).fetchone()
                is not None
            )
            if has_rel_buckets:
                r_sql = """
                    SELECT source_entity_type, source_entity_hash, relation_type,
                           target_entity_hash, source_id, bucket_start
                    FROM entity_relationship_buckets
                    WHERE relation_type IN ('authenticated_on', 'active_on', 'executed_process', 'ran_process')
                """
                grouped_rel: dict[tuple[str, str, str, float, float, str], set[str]] = {}
                for row in conn.execute(r_sql).fetchall():
                    b_dt = parse_utc_datetime(row["bucket_start"])
                    if b_dt is None:
                        continue
                    b_ws_ts = b_dt.timestamp()
                    # entity_relationship_buckets always uses fixed 15-minute UTC buckets.
                    b_we_ts = (b_dt + timedelta(minutes=15)).timestamp()
                    if max_end_ts is not None and b_ws_ts >= max_end_ts:
                        continue
                    aligned_ws_ts = float((int(b_ws_ts) // win_seconds) * win_seconds)
                    src_coarse = self._norm_coarse_entity_type(row["source_entity_type"])
                    src_hash = str(row["source_entity_hash"])
                    rel_type = str(row["relation_type"])
                    rel_group = "process" if rel_type in {"executed_process", "ran_process"} else "host"
                    tgt_hash = str(row["target_entity_hash"])
                    sid = str(row["source_id"])
                    rel_at_window.setdefault((src_coarse, src_hash, sid, aligned_ws_ts, rel_group), set()).add(tgt_hash)
                    grouped_rel.setdefault((src_coarse, src_hash, rel_group, b_we_ts, b_ws_ts, sid), set()).add(tgt_hash)

                for (src_coarse, src_hash, rel_group, b_we_ts, b_ws_ts, _sid), vals in grouped_rel.items():
                    rel_events.setdefault((src_coarse, src_hash, rel_group), []).append(
                        (b_we_ts, b_ws_ts, frozenset(vals))
                    )
                for ev_list in rel_events.values():
                    ev_list.sort(key=lambda x: (x[0], x[1]))

            has_win = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='entity_behavioral_windows'"
                ).fetchone()
                is not None
            )
            if has_win:
                win_cols = {
                    r[1]
                    for r in conn.execute("PRAGMA table_info(entity_behavioral_windows)").fetchall()
                }
                extra_cols = ""
                if "agg_distinct_counts_json" in win_cols:
                    extra_cols += ", agg_distinct_counts_json"
                if "aggregation_origin" in win_cols:
                    extra_cols += ", aggregation_origin"
                w_sql = f"""
                    SELECT source_id, entity_type, entity_key_hash,
                           window_start, window_end{extra_cols}
                    FROM entity_behavioral_windows
                    WHERE window_minutes = ?
                """
                org_pairs: list[tuple[float, float]] = []
                for row in conn.execute(w_sql, (int(window_minutes),)).fetchall():
                    ws_dt = parse_utc_datetime(row["window_start"])
                    we_dt = parse_utc_datetime(row["window_end"])
                    if ws_dt is None or we_dt is None:
                        continue
                    ws_ts = ws_dt.timestamp()
                    we_ts = we_dt.timestamp()
                    if max_end_ts is not None and ws_ts >= max_end_ts:
                        continue
                    sid = str(row["source_id"])
                    coarse_t = self._norm_coarse_entity_type(row["entity_type"])
                    ehash = str(row["entity_key_hash"])
                    org_pairs.append((we_ts, ws_ts))
                    if coarse_t == "host":
                        prev = host_earliest_we_ts.get(ehash)
                        if prev is None or we_ts < prev:
                            host_earliest_we_ts[ehash] = we_ts

                    comp_dict: Optional[dict[str, Any]] = None
                    if "agg_distinct_counts_json" in win_cols and row["agg_distinct_counts_json"]:
                        try:
                            parsed_ad = json.loads(row["agg_distinct_counts_json"])
                            if isinstance(parsed_ad, dict) and isinstance(parsed_ad.get("__completeness__"), dict):
                                comp_dict = parsed_ad["__completeness__"]
                        except Exception:
                            comp_dict = None
                    if comp_dict is None:
                        origin = (
                            str(row["aggregation_origin"] or "events").strip().lower()
                            if "aggregation_origin" in win_cols
                            else "events"
                        )
                        if origin == "es_aggregation":
                            comp_dict = {"overall": "unknown", "legacy_unverified": True}
                        else:
                            comp_dict = {"overall": "complete"}
                    window_completeness[(coarse_t, ehash, sid, ws_ts)] = comp_dict

                    if sid in _PROCESS_HISTORY_SOURCES and coarse_t in {"user", "host"}:
                        pst = _extract_comp_for_dims(comp_dict, ("unique_processes", "process_relationships"))
                        if pst != "complete":
                            proc_incomplete_events.setdefault((coarse_t, ehash), []).append((we_ts, pst))

                    if sid in _HOST_HISTORY_SOURCES and coarse_t == "user":
                        hst = _extract_comp_for_dims(comp_dict, ("unique_hosts", "user_host_relationships"))
                        if hst != "complete":
                            host_incomplete_events.setdefault((coarse_t, ehash), []).append((we_ts, hst))

                    if sid in _HOST_HISTORY_SOURCES:
                        org_st = _extract_comp_for_dims(comp_dict, ("unique_hosts", "user_host_relationships"))
                        if org_st != "complete":
                            org_host_incomplete_events.append((we_ts, org_st))

                sorted_host_first_we_ts = sorted(host_earliest_we_ts.values())
                org_pairs.sort(key=lambda p: p[0])
                running_min = float("inf")
                for we_ts, ws_ts in org_pairs:
                    org_we_ts.append(we_ts)
                    if ws_ts < running_min:
                        running_min = ws_ts
                    org_min_ws_prefix.append(running_min)
                for ev_list in proc_incomplete_events.values():
                    ev_list.sort(key=lambda x: x[0])
                for ev_list in host_incomplete_events.values():
                    ev_list.sort(key=lambda x: x[0])
                org_host_incomplete_events.sort(key=lambda x: x[0])

        if self.checkpoint_db_path and Path(self.checkpoint_db_path).exists():
            try:
                cp_conn = sqlite3.connect(str(self.checkpoint_db_path), timeout=10)
                cp_conn.row_factory = sqlite3.Row
                try:
                    has_cov = (
                        cp_conn.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analysis_coverage'"
                        ).fetchone()
                        is not None
                    )
                    if has_cov:
                        for row in cp_conn.execute("""
                            SELECT source_id, slice_start, slice_end, status
                            FROM analysis_coverage
                            WHERE status IN ('partial', 'incomplete', 'cancelled')
                        """).fetchall():
                            s_dt = parse_utc_datetime(row["slice_start"])
                            e_dt = parse_utc_datetime(row["slice_end"])
                            if s_dt is None or e_dt is None:
                                continue
                            s_ts = s_dt.timestamp()
                            e_ts = e_dt.timestamp()
                            if max_end_ts is not None and s_ts >= max_end_ts:
                                continue
                            incomplete_coverage_by_source.setdefault(str(row["source_id"]), []).append(
                                (s_ts, e_ts, str(row["status"]))
                            )
                finally:
                    cp_conn.close()
            except Exception as exc:
                logger.warning("Unable to inspect checkpoint analysis_coverage for completeness: %s", type(exc).__name__)

        return {
            "distinct_at_window": distinct_at_window,
            "distinct_events": distinct_events,
            "rel_at_window": rel_at_window,
            "rel_events": rel_events,
            "host_earliest_we_ts": host_earliest_we_ts,
            "sorted_host_first_we_ts": sorted_host_first_we_ts,
            "org_we_ts": org_we_ts,
            "org_min_ws_prefix": org_min_ws_prefix,
            "window_completeness": window_completeness,
            "proc_incomplete_events": proc_incomplete_events,
            "host_incomplete_events": host_incomplete_events,
            "org_host_incomplete_events": org_host_incomplete_events,
            "incomplete_coverage_by_source": incomplete_coverage_by_source,
        }

    @staticmethod
    def _collect_prior_novelty_state(
        events_list: list[tuple[float, float, frozenset[str]]],
        cutoff_ts: float,
    ) -> tuple[set[str], int]:
        """Collect all distinct value hashes observed strictly before `cutoff_ts` (we_ts <= cutoff_ts)."""
        prior_vals: set[str] = set()
        prior_win_starts: set[float] = set()
        for we_ts, ws_ts, vals in events_list:
            if we_ts > cutoff_ts:
                break
            prior_vals.update(vals)
            prior_win_starts.add(ws_ts)
        return prior_vals, len(prior_win_starts)

    @staticmethod
    def _evaluate_mixed_novelty_dimension(
        *,
        distinct_at_window: dict[tuple[str, str, str, float, str], set[str]],
        distinct_events: dict[tuple[str, str, str], list[tuple[float, float, frozenset[str]]]],
        rel_at_window: dict[tuple[str, str, str, float, str], set[str]],
        rel_events: dict[tuple[str, str, str], list[tuple[float, float, frozenset[str]]]],
        entity_type: str,
        entity_hash: str,
        source_id: str,
        t_i_ts: float,
        distinct_metric: str,
        rel_group: str,
        flagged_dist_hashes: set[str],
        flagged_rel_hashes: set[str],
    ) -> tuple[int, int, int, set[str], set[str]]:
        """
        Evaluate strictly causal novelty across both `entity_window_distinct_sets`
        (distinct_value HMAC namespace) and `entity_relationship_buckets`
        (entity HMAC namespace) while keeping both hash namespaces strictly separate.
        """
        cur_dist = distinct_at_window.get((entity_type, entity_hash, source_id, t_i_ts, distinct_metric)) or set()
        cur_rel = rel_at_window.get((entity_type, entity_hash, source_id, t_i_ts, rel_group)) or set()

        prior_d_vals, prior_d_wins = AnalysisRunner._collect_prior_novelty_state(
            distinct_events.get((entity_type, entity_hash, distinct_metric), []),
            t_i_ts,
        )
        prior_r_vals, prior_r_wins = AnalysisRunner._collect_prior_novelty_state(
            rel_events.get((entity_type, entity_hash, rel_group), []),
            t_i_ts,
        )

        novel_d = (cur_dist - prior_d_vals - flagged_dist_hashes) if cur_dist else set()
        novel_r = (cur_rel - prior_r_vals - flagged_rel_hashes) if cur_rel else set()

        prior_count = max(len(prior_d_vals), len(prior_r_vals))
        prior_wins = max(prior_d_wins, prior_r_wins)

        if cur_dist and cur_rel:
            novel_count = min(len(novel_d), len(novel_r))
        elif cur_dist:
            novel_count = len(novel_d)
        elif cur_rel:
            novel_count = len(novel_r)
        else:
            novel_count = 0

        return novel_count, prior_count, prior_wins, novel_d, novel_r

    def _execute_job(
        self,
        analysis_id: str,
        selected_sources: tuple[str, ...],
        selected_checks: tuple[str, ...],
        scope: AnalysisScope,
        intervals: dict[str, Any],
    ) -> None:
        events_processed = 0
        touched_entities: set[tuple[str, str]] = set()
        anomalies_detected = 0
        alerts_created = 0
        incidents_created = 0
        enabled_checks_set = frozenset(selected_checks)

        fetch_start_dt: datetime = intervals["fetch_start"]
        score_start_dt: datetime = intervals["score_start"]
        score_end_dt: datetime = intervals["score_end"]
        score_start_iso = intervals["score_start_iso"]
        score_end_iso = intervals["score_end_iso"]

        metadata: dict[str, Any] = {
            "mode": scope.mode,
            "baseline_replay_mode": scope.baseline_replay_mode,
            "timezone": "UTC",
            "checks": list(selected_checks),
            "query_strategy": scope.query_strategy,
            "resolved_start": intervals["fetch_start_iso"],
            "resolved_end": score_end_iso,
            "score_range_start": score_start_iso,
            "score_range_end": score_end_iso,
            "historical_replay_warnings": {
                "unknown_anomaly_availability": 0,
                "unknown_anomaly_score_version": 0,
                "unknown_alert_history": 0,
                "skipped_unbounded_legacy_alerts": 0,
            },
            "progress": {
                "total_slices": 0,
                "completed_slices": 0,
                "reused_slices": 0,
                "empty_verified_slices": 0,
                "incomplete_slices": 0,
                "partial_slices": 0,
                "es_queries": 0,
                "verification_queries": 0,
                "current_source": None,
                "current_slice": None,
            },
            "source_summaries": {},
            "stored_history_range": None,
            "aggregation_completeness_warnings": [],
            "novelty_suppressed_due_to_incomplete_history": {
                "new_process_execution": 0,
                "new_host_access": 0,
                "newly_discovered_host": 0,
            },
        }
        self._update_job_record(analysis_id, metadata, 0, 0, status_val="running")

        def _check_cancel() -> bool:
            ev = self._cancel_events.get(analysis_id)
            return bool(ev is not None and ev.is_set())

        risk_meta: Optional[dict[str, Any]] = None
        try:
            fs = FeatureStore(db_path=self.analytics_db_path, hmac_key=self.hmac_key)
            cm = CheckpointManager(db_path=self.checkpoint_db_path)
            normalizer = EventNormalizer()
            resolver = EntityResolver()
            registry = EntityRegistry(hmac_key=self.hmac_key, db_path=self.analytics_db_path)
            rel_engine = EntityRelationshipEngine(
                hmac_key=self.hmac_key,
                resolver=resolver,
                db_path=self.analytics_db_path,
            )
            aggregator = FeatureAggregator(
                feature_store=fs,
                entity_resolver=resolver,
                entity_registry=registry,
                relationship_engine=rel_engine,
                identity_vault=self.identity_vault,
                include_network_endpoint=True,
            )
            session_mgr = AuthenticationSessionManager("authentication", feature_store=fs)
            baseline_engine = BaselineEngine(db_path=self.analytics_db_path, rolling_days=60)
            rule_engine = RuleEngine()
            stat_detector = StatisticalDetector()
            anom_store = AnomalyStore(self.analytics_db_path)
            risk_scorer = RiskScorer(db_path=self.analytics_db_path)
            corr_engine = CorrelationEngine(risk_scorer=risk_scorer)
            alert_mgr = AlertManager(self.analytics_db_path)
            inc_mgr = IncidentManager(self.analytics_db_path)

            active_es_client = self.es_client
            if not scope.rescore_only and active_es_client is None:
                active_es_client = get_es_client()

            agg_engine = AggregationEngine(
                es_client=active_es_client,
                feature_store=fs,
                entity_registry=registry,
                relationship_engine=rel_engine,
                identity_vault=self.identity_vault,
                resolver=resolver,
                rule_config=rule_engine.config,
            )

            any_partial_source = False
            source_errors: dict[str, str] = {}
            source_pipelines: dict[str, tuple[str, str]] = {}

            for sid in selected_sources:
                if _check_cancel():
                    raise _JobCancelled("Cancelled by analyst.")

                src = get_source(sid)
                source_event_codes = (
                    list(src.default_event_codes) if src.default_event_codes else None
                )
                effective_batch_size = scope.batch_size or 2500
                metadata["progress"]["current_source"] = sid

                compatible_checks = [cid for cid in selected_checks if check_supports_source(cid, sid)]
                unsupported_checks = [cid for cid in selected_checks if not check_supports_source(cid, sid)]
                check_statuses: dict[str, str] = {
                    cid: "unsupported_by_source" for cid in unsupported_checks
                }
                for cid in compatible_checks:
                    check_statuses[cid] = "pending"

                src_summary: dict[str, Any] = {
                    "source_id": sid,
                    "status": "pending",
                    "mode_used": "stored_history" if scope.rescore_only else "pending",
                    "reused_intervals": [],
                    "pending_slices_planned": 0,
                    "completed_slices": 0,
                    "empty_verified_slices": 0,
                    "partial_slices": 0,
                    "incomplete_slices": 0,
                    "unavailable_fields": [],
                    "telemetry_profile": "standard",
                    "check_statuses": check_statuses,
                    "aggregation_completeness": {
                        "status": "complete",
                        "incomplete_window_count": 0,
                        "impacted_dimensions": [],
                        "diagnostics": [],
                    },
                }
                metadata["source_summaries"][sid] = src_summary

                if not compatible_checks:
                    src_summary["status"] = "unsupported_by_source"
                    src_summary["mode_used"] = "unsupported"
                    self._update_job_record(
                        analysis_id, metadata, events_processed, len(touched_entities)
                    )
                    continue

                if scope.rescore_only:
                    src_summary["status"] = "completed"
                    src_summary["mode_used"] = "stored_history"
                    continue

                use_agg = False
                field_res = None
                if scope.query_strategy in {"auto", "aggregation_first"} and supports_aggregation_first(active_es_client, sid):
                    use_agg = True
                    field_res = inspect_source_fields(active_es_client, sid)

                if field_res is not None:
                    src_summary["telemetry_profile"] = field_res.telemetry_profile
                    if field_res.unavailable_dimensions:
                        missing_list = sorted({
                            f for vals in field_res.unavailable_dimensions.values() for f in vals
                        })
                        src_summary["unavailable_fields"] = missing_list
                        if "traffic_burst" in compatible_checks and sid not in {"iis_access", "firewall", "sysmon_windows", "linux_sysmon"}:
                            check_statuses["traffic_burst"] = "unsupported_by_source"
                        if "ip_behavior" in compatible_checks and "network" in field_res.unavailable_dimensions:
                            check_statuses["ip_behavior"] = "unsupported_by_source"
                        if "auth_failures" in compatible_checks and "auth_failures" in field_res.unavailable_dimensions:
                            check_statuses["auth_failures"] = "unsupported_by_source"

                feature_version = "agg:v1" if use_agg else "events:v2"
                detector_cov_key = "aggregation" if use_agg else "events"
                source_pipelines[sid] = (feature_version, detector_cov_key)
                src_summary["mode_used"] = "es_aggregation" if use_agg else "events_pit"

                if scope.slice_hours is not None:
                    eff_slice_hours: Optional[int] = scope.slice_hours
                elif (
                    scope.mode == "historical_hunt"
                    or use_agg
                    or (scope.baseline_days is not None and scope.baseline_days > 0 and scope.start_time is None)
                ):
                    eff_slice_hours = 24
                else:
                    eff_slice_hours = None

                plan = cm.plan_slices(
                    source_id=sid,
                    feature_version=feature_version,
                    detector_id=detector_cov_key,
                    range_start=fetch_start_dt,
                    range_end=score_end_dt,
                    slice_hours=eff_slice_hours,
                    overlap_minutes=scope.overlap_minutes,
                    use_existing_coverage=scope.incremental,
                )

                reused = plan["reused_intervals"]
                pending_slices = plan["pending_slices"]
                src_summary["reused_intervals"] = reused
                src_summary["pending_slices_planned"] = len(pending_slices)

                metadata["progress"]["reused_slices"] += len(reused)
                metadata["progress"]["total_slices"] += len(reused) + len(pending_slices)
                self._update_job_record(
                    analysis_id, metadata, events_processed, len(touched_entities)
                )

                if not pending_slices:
                    src_summary["status"] = "empty_verified" if plan.get("empty_verified_slices", 0) > 0 and len(reused) == plan.get("empty_verified_slices", 0) else "reused_coverage"
                    src_summary["empty_verified_slices"] = plan.get("empty_verified_slices", 0)
                    continue

                for sl in pending_slices:
                    if _check_cancel():
                        cm.record_coverage(
                            source_id=sid,
                            feature_version=feature_version,
                            detector_id=detector_cov_key,
                            slice_start=sl["slice_start"],
                            slice_end=sl["slice_end"],
                            status="cancelled",
                            last_error="Cancelled before slice execution",
                        )
                        raise _JobCancelled("Cancelled by analyst.")

                    s_dt = self._parse_dt(sl["slice_start"])
                    e_dt = self._parse_dt(sl["slice_end"])
                    metadata["progress"]["current_slice"] = f"{sl['slice_start']} -> {sl['slice_end']}"

                    if use_agg:
                        try:
                            agg_out = agg_engine.run_slice_aggregations(
                                source_id=sid,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                window_minutes=scope.window_minutes,
                                field_res=field_res,
                                cancel_check=_check_cancel,
                            )
                        except Exception as exc:
                            if _check_cancel():
                                cm.record_coverage(
                                    source_id=sid,
                                    feature_version=feature_version,
                                    detector_id=detector_cov_key,
                                    slice_start=s_dt,
                                    slice_end=e_dt,
                                    status="cancelled",
                                    last_error="Cancelled by analyst.",
                                )
                                raise _JobCancelled("Cancelled by analyst.") from exc
                            cm.record_coverage(
                                source_id=sid,
                                feature_version=feature_version,
                                detector_id=detector_cov_key,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                status="incomplete",
                                last_error=f"{type(exc).__name__}: {str(exc)[:200]}",
                            )
                            src_summary["incomplete_slices"] += 1
                            metadata["progress"]["incomplete_slices"] += 1
                            any_partial_source = True
                            source_errors[sid] = f"{type(exc).__name__}: {str(exc)[:200]}"
                            src_summary["error_message"] = source_errors[sid]
                            src_summary["status"] = "partial"
                            break

                        metadata["progress"]["es_queries"] += agg_out.es_queries
                        metadata["progress"]["verification_queries"] += agg_out.verification_queries
                        events_processed += agg_out.events_matched
                        touched_entities.update(agg_out.touched_entities)

                        if agg_out.completeness_status != "complete" or agg_out.incomplete_dimensions:
                            comp_sum = src_summary["aggregation_completeness"]
                            comp_sum["status"] = _worse_comp_status(
                                comp_sum["status"],
                                agg_out.completeness_status,
                            )
                            comp_sum["incomplete_window_count"] += len(
                                {
                                    (d.get("entity_key_hash"), d.get("window_start"))
                                    for d in agg_out.incomplete_dimensions
                                }
                            )
                            dims_union = set(comp_sum["impacted_dimensions"])
                            for d in agg_out.incomplete_dimensions:
                                dims_union.add(str(d.get("behavioral_dimension") or "unknown"))
                                if len(comp_sum["diagnostics"]) < 50:
                                    comp_sum["diagnostics"].append(dict(d))
                            comp_sum["impacted_dimensions"] = sorted(dims_union)
                            warn_entry = {
                                "source_id": sid,
                                "completeness": agg_out.completeness_status,
                                "slice_start": agg_out.slice_start,
                                "slice_end": agg_out.slice_end,
                                "impacted_dimensions": comp_sum["impacted_dimensions"],
                            }
                            if warn_entry not in metadata["aggregation_completeness_warnings"]:
                                metadata["aggregation_completeness_warnings"].append(warn_entry)

                        if agg_out.partial or agg_out.timed_out or agg_out.shard_failures > 0:
                            any_partial_source = True
                            cm.record_coverage(
                                source_id=sid,
                                feature_version=feature_version,
                                detector_id=detector_cov_key,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                status="partial",
                                events_matched=agg_out.events_matched,
                                buckets_written=agg_out.buckets_written,
                                missing_fields=agg_out.unavailable_fields,
                                last_error=agg_out.error_message,
                            )
                            src_summary["partial_slices"] += 1
                            metadata["progress"]["partial_slices"] += 1
                        else:
                            cov_status = "completed" if agg_out.events_matched > 0 else "empty_verified"
                            cm.record_coverage(
                                source_id=sid,
                                feature_version=feature_version,
                                detector_id=detector_cov_key,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                status=cov_status,
                                events_matched=agg_out.events_matched,
                                buckets_written=agg_out.buckets_written,
                                missing_fields=agg_out.unavailable_fields,
                            )
                            src_summary["completed_slices"] += 1
                            metadata["progress"]["completed_slices"] += 1
                            if cov_status == "empty_verified":
                                src_summary["empty_verified_slices"] += 1
                                metadata["progress"]["empty_verified_slices"] += 1
                    else:
                        def _process_batch(hits: list[dict], current_sid: str = sid) -> None:
                            nonlocal events_processed
                            if _check_cancel():
                                raise _JobCancelled("Cancelled by analyst.")

                            norm_res = normalizer.normalize_batch(current_sid, hits)
                            aggregator.process_normalized_events(norm_res.normalized_events)

                            if current_sid == "authentication":
                                valid_session_hits = [
                                    h
                                    for h in hits
                                    if str(h.get("_source", {}).get("event", {}).get("code", "")).strip()
                                    in {"4624", "4634"}
                                    and h.get("_source", {}).get("winlog", {}).get("event_data", {}).get("TargetLogonId")
                                    and (
                                        h.get("_source", {}).get("host", {}).get("name")
                                        or h.get("_source", {}).get("host", {}).get("hostname")
                                    )
                                ]
                                if valid_session_hits:
                                    try:
                                        session_mgr.process_batch(valid_session_hits)
                                    except ValueError:
                                        logger.warning("Skipped malformed authentication session batch slice.")

                            for ev in norm_res.normalized_events:
                                for ent in resolver.resolve(ev):
                                    if ent.coarse_type in {"user", "host", "process", "network"}:
                                        touched_entities.add(
                                            (ent.coarse_type, fs.hash_identifier(ent.canonical_id, "entity"))
                                        )
                            events_processed += len(hits)
                            self._update_job_record(
                                analysis_id, metadata, events_processed, len(touched_entities)
                            )

                        try:
                            ext_res = extract_source(
                                source_id=sid,
                                start_time=s_dt,
                                end_time=e_dt,
                                batch_size=effective_batch_size,
                                event_codes=source_event_codes,
                                use_default_fields=True,
                                batch_processor=_process_batch,
                                es_client=active_es_client,
                            )
                        except _JobCancelled:
                            cm.record_coverage(
                                source_id=sid,
                                feature_version=feature_version,
                                detector_id=detector_cov_key,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                status="cancelled",
                                last_error="Cancelled mid-slice",
                            )
                            src_summary["incomplete_slices"] += 1
                            metadata["progress"]["incomplete_slices"] += 1
                            raise
                        except Exception as exc:
                            cm.record_coverage(
                                source_id=sid,
                                feature_version=feature_version,
                                detector_id=detector_cov_key,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                status="incomplete",
                                last_error=f"{type(exc).__name__}: {str(exc)[:200]}",
                            )
                            src_summary["incomplete_slices"] += 1
                            metadata["progress"]["incomplete_slices"] += 1
                            any_partial_source = True
                            source_errors[sid] = f"{type(exc).__name__}: {str(exc)[:200]}"
                            src_summary["error_message"] = source_errors[sid]
                            src_summary["status"] = "partial"
                            break

                        metadata["progress"]["es_queries"] += max(1, ext_res.total_batches)
                        if ext_res.partial or ext_res.timed_out or ext_res.shard_failures > 0:
                            any_partial_source = True
                            cm.record_coverage(
                                source_id=sid,
                                feature_version=feature_version,
                                detector_id=detector_cov_key,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                status="partial",
                                events_matched=ext_res.total_documents,
                                last_error="Partial ES response",
                            )
                            src_summary["partial_slices"] += 1
                            metadata["progress"]["partial_slices"] += 1
                        else:
                            cov_status = "completed" if ext_res.total_documents > 0 else "empty_verified"
                            cm.record_coverage(
                                source_id=sid,
                                feature_version=feature_version,
                                detector_id=detector_cov_key,
                                slice_start=s_dt,
                                slice_end=e_dt,
                                status=cov_status,
                                events_matched=ext_res.total_documents,
                            )
                            if ext_res.checkpoint_timestamp is not None:
                                cm.register_source(sid)
                                existing_cp = cm.get_checkpoint(sid)
                                prev_ts = (
                                    self._parse_dt(existing_cp["last_processed_timestamp"])
                                    if existing_cp and existing_cp.get("last_processed_timestamp")
                                    else None
                                )
                                if prev_ts is None or ext_res.checkpoint_timestamp > prev_ts:
                                    cm.update_checkpoint(sid, ext_res.checkpoint_timestamp)
                            src_summary["completed_slices"] += 1
                            metadata["progress"]["completed_slices"] += 1
                            if cov_status == "empty_verified":
                                src_summary["empty_verified_slices"] += 1
                                metadata["progress"]["empty_verified_slices"] += 1

                    self._update_job_record(
                        analysis_id, metadata, events_processed, len(touched_entities)
                    )

                if src_summary["partial_slices"] > 0 or src_summary["incomplete_slices"] > 0:
                    src_summary["status"] = "partial"
                elif (
                    src_summary["empty_verified_slices"] == len(pending_slices) + len(reused)
                    and src_summary["empty_verified_slices"] > 0
                ):
                    src_summary["status"] = "empty_verified"
                else:
                    src_summary["status"] = "completed"

            # Discover ALL entities with windows inside [score_start, score_end) across selected sources
            # (so reused historical coverage / rescore_only evaluates older days even when recent days are quiet).
            with self._db_session() as conn:
                placeholders = ",".join("?" for _ in selected_sources)
                q_params: list[Any] = [scope.window_minutes, *selected_sources]
                range_filter_sql = ""
                if scope.rescore_only and scope.lookback_days is None and scope.start_time is None:
                    range_filter_sql = ""
                else:
                    range_filter_sql = " AND window_start >= ? AND window_start < ?"
                    q_params.extend([score_start_iso, score_end_iso])
                rows = conn.execute(
                    f"""
                    SELECT DISTINCT entity_type, entity_key_hash
                    FROM entity_behavioral_windows
                    WHERE window_minutes = ?
                      AND source_id IN ({placeholders})
                      AND entity_type IN ('user', 'host', 'process', 'network')
                      {range_filter_sql}
                    """,
                    tuple(q_params),
                ).fetchall()
                for row in rows:
                    touched_entities.add((str(row["entity_type"]), str(row["entity_key_hash"])))

                if scope.rescore_only:
                    hist_rows = conn.execute(
                        f"""
                        SELECT MIN(window_start) AS earliest_start, MAX(window_end) AS latest_end, COUNT(*) AS cnt
                        FROM entity_behavioral_windows
                        WHERE window_minutes = ?
                          AND source_id IN ({placeholders})
                        """,
                        (scope.window_minutes, *selected_sources),
                    ).fetchone()
                    if hist_rows:
                        metadata["stored_history_range"] = {
                            "timezone": "UTC",
                            "earliest_window_start": hist_rows["earliest_start"],
                            "latest_window_end": hist_rows["latest_end"],
                            "window_count": int(hist_rows["cnt"]),
                        }

            self._update_job_record(
                analysis_id, metadata, events_processed, len(touched_entities)
            )

            entity_subtypes: dict[str, str] = {}
            with self._db_session() as conn:
                if touched_entities:
                    for row in conn.execute(
                        "SELECT entity_key_hash, entity_type FROM entity_registry"
                    ).fetchall():
                        entity_subtypes.setdefault(str(row["entity_key_hash"]), str(row["entity_type"]))

            # Load full chronological window series up to score_end (or unfiltered if rescore_only unbounded)
            entity_windows_cache: dict[tuple[str, str, str], list[_WindowMeta]] = {}
            peer_window_pool: dict[tuple[str, str, str], list[_WindowMeta]] = {}
            org_window_pool: dict[tuple[str, str], list[_WindowMeta]] = {}

            unbounded_rescore = bool(
                scope.rescore_only and scope.lookback_days is None and scope.start_time is None
            )

            for entity_type, entity_hash in sorted(touched_entities):
                subtype = entity_subtypes.get(entity_hash, entity_type)
                for sid in selected_sources:
                    raw_windows = aggregator.get_entity_feature_vectors(
                        source_id=sid,
                        entity_type=entity_type,
                        entity_key_hash=entity_hash,
                        window_minutes=scope.window_minutes,
                    )
                    if not raw_windows:
                        continue
                    metas: list[_WindowMeta] = []
                    for raw_w in raw_windows:
                        meta = _build_window_meta(raw_w, sid, entity_type, entity_hash)
                        # Strict upper bound: NEVER leak windows >= score_end into scoring or baselines
                        if unbounded_rescore or meta.ws_dt < score_end_dt:
                            metas.append(meta)
                    if not metas:
                        continue
                    metas.sort(key=lambda m: (m.ws_ts, m.we_ts, m.entity_key_hash, m.source_id))
                    entity_windows_cache[(entity_type, entity_hash, sid)] = metas
                    peer_window_pool.setdefault((sid, entity_type, subtype), []).extend(metas)
                    org_window_pool.setdefault((sid, entity_type), []).extend(metas)

            # Pre-load batched historical anomaly, alert, and audit-log metadata (zero N+1 queries)
            all_entity_hashes = {h for _, h in touched_entities}
            risk_meta = self._load_historical_risk_metadata(
                entity_hashes=all_entity_hashes,
                max_end_dt=score_end_dt if not unbounded_rescore else None,
                replay_mode=scope.baseline_replay_mode,
            )
            metadata["historical_replay_warnings"] = dict(risk_meta["warnings"])

            exclusion_policy = BaselineExclusionPolicy()
            baseline_cfg_key = (
                baseline_engine.config_version_key(exclusion_policy),
                FEATURE_SET_VERSION,
                scope.baseline_replay_mode,
            )

            # Intra-job causal risk overlay (keyed by (entity_type, entity_hash, sid, ws_ts)),
            # kept strictly out-of-band so shared window dictionaries remain immutable.
            intra_job_flags: dict[
                tuple[str, str, str, float], list[tuple[datetime, float, bool, str]]
            ] = {}
            group_overlay_epochs: dict[tuple[Any, ...], int] = {}

            # Pre-sort peer/org pools chronologically using numeric UTC timestamps
            peer_sorted: dict[tuple[str, str, str], tuple[list[float], list[_WindowMeta]]] = {}
            for k, pool_list in peer_window_pool.items():
                ordered_pool = sorted(
                    pool_list,
                    key=lambda m: (m.ws_ts, m.we_ts, m.entity_key_hash, m.source_id),
                )
                peer_sorted[k] = ([m.ws_ts for m in ordered_pool], ordered_pool)

            org_sorted: dict[tuple[str, str], tuple[list[float], list[_WindowMeta]]] = {}
            for k, pool_list in org_window_pool.items():
                ordered_pool = sorted(
                    pool_list,
                    key=lambda m: (m.ws_ts, m.we_ts, m.entity_key_hash, m.source_id),
                )
                org_sorted[k] = ([m.ws_ts for m in ordered_pool], ordered_pool)

            peer_cache: dict[tuple[Any, ...], Optional[EntityBaseline]] = {}
            org_cache: dict[tuple[Any, ...], Optional[EntityBaseline]] = {}
            pool_resolution_cache: dict[tuple[Any, ...], tuple[Any, ...]] = {}

            def _resolve_prior_slice(
                candidate_metas: list[_WindowMeta],
                cutoff_dt: datetime,
                tail_cap: Optional[int] = None,
            ) -> tuple[
                list[_WindowMeta],
                list[bytes],
                list[dict[str, Any]],
                list[dict[str, Any]],
                bytes,
                bytes,
                int,
                set[tuple[str, str, float]],
            ]:
                """
                Enforce [cutoff_dt - rolling_days, cutoff_dt] half-open UTC bounds,
                apply non-mutating risk exclusion overlays, and compute BLAKE2b digests.
                """
                cutoff_ts = cutoff_dt.timestamp()
                lower_ts = (cutoff_dt - timedelta(days=baseline_engine.rolling_days)).timestamp()

                eligible_metas: list[_WindowMeta] = []
                eligible_chunks: list[bytes] = []
                excluded_chunks: list[bytes] = []
                eval_windows: list[dict[str, Any]] = []
                excluded_pairs: list[tuple[_WindowMeta, dict[str, Any]]] = []
                excluded_keys: set[tuple[str, str, float]] = set()

                for m in candidate_metas:
                    if m.we_ts > cutoff_ts:
                        continue
                    if m.ws_ts < lower_ts:
                        continue
                    is_elig, overlay, r_tag = self._resolve_window_risk_state(
                        meta=m,
                        cutoff_dt=cutoff_dt,
                        replay_mode=scope.baseline_replay_mode,
                        policy=exclusion_policy,
                        risk_meta=risk_meta,
                        intra_job_flags=intra_job_flags,
                    )
                    if is_elig:
                        eligible_metas.append(m)
                        eligible_chunks.append(m.feat_sig + r_tag)
                        eval_windows.append(m.win if overlay is None else {**m.win, **overlay})
                    else:
                        excluded_chunks.append(m.feat_sig + r_tag)
                        assert overlay is not None
                        excluded_pairs.append((m, overlay))
                        excluded_keys.add((m.source_id, m.entity_key_hash, m.ws_ts))

                if tail_cap is not None and len(eligible_metas) > tail_cap:
                    eligible_metas = eligible_metas[-tail_cap:]
                    eligible_chunks = eligible_chunks[-tail_cap:]
                    eval_windows = eval_windows[-tail_cap:]

                elig_digest = _compute_seq_digest(eligible_chunks)
                excl_digest = _compute_seq_digest(excluded_chunks)
                # Include excluded shallow overlays from the active rolling span so
                # compute_baseline_snapshot reports the exact excluded_window_count.
                snapshot_inputs: list[dict[str, Any]] = list(eval_windows)
                for ex_meta, ex_overlay in excluded_pairs:
                    snapshot_inputs.append({**ex_meta.win, **ex_overlay})

                return (
                    eligible_metas,
                    eligible_chunks,
                    eval_windows,
                    snapshot_inputs,
                    elig_digest,
                    excl_digest,
                    len(excluded_pairs),
                    excluded_keys,
                )

            def _get_group_baseline_before(
                group_kind: BaselineLevel,
                cache_store: dict[tuple[Any, ...], Optional[EntityBaseline]],
                entry: Optional[tuple[list[float], list[_WindowMeta]]],
                cache_scope: tuple[Any, ...],
                sid: str,
                entity_type: str,
                target_key_hash: str,
                t_i_dt: datetime,
            ) -> Optional[EntityBaseline]:
                if not entry:
                    return None
                starts_ts, pool = entry
                t_i_ts = t_i_dt.timestamp()
                cutoff_idx = bisect_left(starts_ts, t_i_ts)
                if cutoff_idx < 5:
                    return None
                lower_ts = (t_i_dt - timedelta(days=baseline_engine.rolling_days)).timestamp()
                lower_idx = bisect_left(starts_ts, lower_ts, 0, cutoff_idx)

                overlay_epoch = group_overlay_epochs.get(cache_scope, 0)
                fast_key = (cache_scope, t_i_ts, lower_idx, cutoff_idx, overlay_epoch, baseline_cfg_key)
                if fast_key in pool_resolution_cache:
                    ck = pool_resolution_cache[fast_key]
                    if ck in cache_store:
                        return cache_store[ck]

                candidate_metas = pool[lower_idx:cutoff_idx]
                (
                    elig_metas,
                    _chunks,
                    _eval_wins,
                    snapshot_inputs,
                    elig_digest,
                    excl_digest,
                    excl_count,
                    _excl_keys,
                ) = _resolve_prior_slice(candidate_metas, t_i_dt, tail_cap=400)

                ck = (
                    cache_scope,
                    len(elig_metas),
                    excl_count,
                    elig_metas[0].ws_ts if elig_metas else None,
                    elig_metas[-1].ws_ts if elig_metas else None,
                    elig_digest,
                    excl_digest,
                    baseline_cfg_key,
                )
                pool_resolution_cache[fast_key] = ck
                if ck in cache_store:
                    return cache_store[ck]

                if len(elig_metas) < 5:
                    cache_store[ck] = None
                    return None

                snap = baseline_engine.compute_baseline_snapshot(
                    baseline_level=group_kind,
                    source_id=sid,
                    entity_type=entity_type,
                    entity_key_hash=target_key_hash,
                    window_minutes=scope.window_minutes,
                    windows=snapshot_inputs,
                    exclusion_policy=exclusion_policy,
                    reference_time=t_i_dt,
                )
                cache_store[ck] = snap
                return snap

            run_stat_check = "behavioral_deviation" in enabled_checks_set or "ip_behavior" in enabled_checks_set
            run_ml_check = "behavioral_deviation" in enabled_checks_set
            novelty_history = self._load_behavioral_novelty_history(
                window_minutes=scope.window_minutes,
                max_end_dt=score_end_dt if not unbounded_rescore else None,
            )
            distinct_at_window = novelty_history["distinct_at_window"]
            distinct_events = novelty_history["distinct_events"]
            rel_at_window = novelty_history["rel_at_window"]
            rel_events = novelty_history["rel_events"]
            host_earliest_we_ts = novelty_history["host_earliest_we_ts"]
            sorted_host_first_we_ts = novelty_history["sorted_host_first_we_ts"]
            org_we_ts = novelty_history["org_we_ts"]
            org_min_ws_prefix = novelty_history["org_min_ws_prefix"]
            window_completeness = novelty_history["window_completeness"]
            proc_incomplete_events = novelty_history["proc_incomplete_events"]
            host_incomplete_events = novelty_history["host_incomplete_events"]
            org_host_incomplete_events = novelty_history["org_host_incomplete_events"]
            incomplete_coverage_by_source = novelty_history["incomplete_coverage_by_source"]
            triggered_new_hosts: set[str] = set()
            active_work_schedule = _settings_module.settings.work_schedule
            job_current_anomalies_for_cross: list[AnomalyFinding] = []

            # Evaluate every eligible window in [score_start, score_end) using strictly causal history
            for entity_type, entity_hash in sorted(touched_entities):
                if _check_cancel():
                    raise _JobCancelled("Cancelled by analyst.")

                subtype = entity_subtypes.get(entity_hash, entity_type)
                entity_anomalies: list[AnomalyFinding] = []
                entity_windows_scored: list[dict[str, Any]] = []
                flagged_proc_dist_hashes: set[str] = set()
                flagged_proc_rel_hashes: set[str] = set()
                flagged_host_dist_hashes: set[str] = set()
                flagged_host_rel_hashes: set[str] = set()

                for sid in selected_sources:
                    window_metas = entity_windows_cache.get((entity_type, entity_hash, sid))
                    if not window_metas:
                        continue
                    compatible = [cid for cid in selected_checks if check_supports_source(cid, sid)]
                    if not compatible:
                        continue

                    src_summary = metadata["source_summaries"].get(sid, {})
                    check_statuses = src_summary.get("check_statuses", {})
                    if unbounded_rescore:
                        eval_indices = list(range(len(window_metas)))
                    else:
                        eval_indices = [
                            idx
                            for idx, m in enumerate(window_metas)
                            if score_start_dt <= m.ws_dt < score_end_dt
                        ]
                    if not eval_indices:
                        continue

                    starts_ts = [m.ws_ts for m in window_metas]
                    level = self._level_for_entity(entity_type, subtype)
                    last_seq_consumed_we_ts: float = float("-inf")
                    seq_lookback_sec = float(rule_engine.config.auth_sequence_lookback_minutes * 60)

                    ml_model: Optional[MLAnomalyDetector] = None
                    ml_last_config_key: Optional[tuple[Any, ...]] = None
                    ml_last_tail_ws_ts: Optional[float] = None
                    ml_last_sigs: dict[tuple[str, str, float], bytes] = {}

                    prev_own_fast_state: Optional[tuple[int, int, int, tuple[Any, ...]]] = None
                    next_overlap_unlock_ts: Optional[float] = None
                    cached_own_key: Optional[tuple[Any, ...]] = None
                    cached_own_base: Optional[EntityBaseline] = None
                    cached_own_elig_metas: list[_WindowMeta] = []
                    cached_own_eval_wins: list[dict[str, Any]] = []
                    cached_own_elig_chunks: list[bytes] = []
                    cached_own_excl_keys: set[tuple[str, str, float]] = set()
                    entity_overlay_epoch = 0

                    for idx in eval_indices:
                        meta = window_metas[idx]
                        win = meta.win
                        entity_windows_scored.append(win)
                        t_i_dt = meta.ws_dt
                        t_i_ts = meta.ws_ts
                        lower_ts = (t_i_dt - timedelta(days=baseline_engine.rolling_days)).timestamp()

                        # Strict point-in-time boundary: window_start >= t_i - rolling_days and window_end <= t_i
                        prior_end = bisect_left(starts_ts, t_i_ts)
                        prior_start = bisect_left(starts_ts, lower_ts, 0, prior_end)

                        can_short_circuit = (
                            scope.baseline_replay_mode == "operational_rescore"
                            and prev_own_fast_state == (prior_start, prior_end, entity_overlay_epoch, baseline_cfg_key)
                            and (next_overlap_unlock_ts is None or t_i_ts < next_overlap_unlock_ts)
                        )
                        if can_short_circuit:
                            elig_metas = cached_own_elig_metas
                            eval_wins = cached_own_eval_wins
                            elig_chunks = cached_own_elig_chunks
                        else:
                            cand_slice = window_metas[prior_start:prior_end]
                            overlap_we_candidates = [m.we_ts for m in cand_slice if m.we_ts > t_i_ts]
                            next_overlap_unlock_ts = min(overlap_we_candidates) if overlap_we_candidates else None
                            (
                                elig_metas,
                                elig_chunks,
                                eval_wins,
                                snapshot_inputs,
                                elig_digest,
                                excl_digest,
                                excl_count,
                                excluded_keys_now,
                            ) = _resolve_prior_slice(cand_slice, t_i_dt)

                            own_cache_key = (
                                len(elig_metas),
                                excl_count,
                                elig_metas[0].ws_ts if elig_metas else None,
                                elig_metas[-1].ws_ts if elig_metas else None,
                                elig_digest,
                                excl_digest,
                                baseline_cfg_key,
                            )
                            if own_cache_key != cached_own_key:
                                cached_own_base = (
                                    baseline_engine.compute_baseline_snapshot(
                                        baseline_level=level,
                                        source_id=sid,
                                        entity_type=entity_type,
                                        entity_key_hash=entity_hash,
                                        window_minutes=scope.window_minutes,
                                        windows=snapshot_inputs,
                                        exclusion_policy=exclusion_policy,
                                        reference_time=t_i_dt,
                                    )
                                    if elig_metas
                                    else None
                                )
                                cached_own_key = own_cache_key

                            prev_own_fast_state = (prior_start, prior_end, entity_overlay_epoch, baseline_cfg_key)
                            cached_own_elig_metas = elig_metas
                            cached_own_eval_wins = eval_wins
                            cached_own_elig_chunks = elig_chunks
                            cached_own_excl_keys = excluded_keys_now

                        peer_base = _get_group_baseline_before(
                            BaselineLevel.PEER_GROUP,
                            peer_cache,
                            peer_sorted.get((sid, entity_type, subtype)),
                            ("peer", sid, entity_type, subtype),
                            sid,
                            entity_type,
                            subtype,
                            t_i_dt,
                        )
                        org_base = _get_group_baseline_before(
                            BaselineLevel.ORGANIZATION,
                            org_cache,
                            org_sorted.get((sid, entity_type)),
                            ("org", sid, entity_type),
                            sid,
                            entity_type,
                            "organization",
                            t_i_dt,
                        )
                        effective_baseline = BaselineEngine.select_effective_baseline(
                            cached_own_base, peer_base, org_base
                        )

                        # Build strictly causal behavioral context for novelty, off-shift, and sequence rules
                        def _prior_incomplete_status(
                            events_list: list[tuple[float, str]],
                            cutoff_ts: float,
                            relevant_sources: frozenset[str],
                        ) -> str:
                            st = "complete"
                            for we_ts, ev_st in events_list:
                                if we_ts > cutoff_ts:
                                    break
                                st = _worse_comp_status(st, ev_st)
                            for r_sid in relevant_sources:
                                if r_sid not in selected_sources:
                                    continue
                                for s_ts, _e_ts, cov_st in incomplete_coverage_by_source.get(r_sid, []):
                                    if s_ts < cutoff_ts:
                                        st = _worse_comp_status(st, "unknown" if cov_st in {"partial", "incomplete", "cancelled"} else cov_st)
                            return st

                        cur_win_comp = window_completeness.get(
                            (entity_type, entity_hash, sid, t_i_ts),
                            {"overall": "complete"},
                        )
                        cur_proc_comp = (
                            _extract_comp_for_dims(cur_win_comp, ("unique_processes", "process_relationships"))
                            if entity_type in {"user", "host"}
                            else "complete"
                        )
                        cur_host_comp = (
                            _extract_comp_for_dims(cur_win_comp, ("unique_hosts", "user_host_relationships"))
                            if entity_type == "user"
                            else "complete"
                        )
                        disc_comp = (
                            _extract_comp_for_dims(cur_win_comp, ("discovery_commands",))
                            if entity_type in {"user", "host"}
                            else "complete"
                        )

                        proc_hist_status = (
                            _prior_incomplete_status(
                                proc_incomplete_events.get((entity_type, entity_hash), []),
                                t_i_ts,
                                _PROCESS_HISTORY_SOURCES,
                            )
                            if entity_type in {"user", "host"}
                            else "complete"
                        )
                        proc_hist_complete = proc_hist_status == "complete"

                        host_hist_status = (
                            _prior_incomplete_status(
                                host_incomplete_events.get((entity_type, entity_hash), []),
                                t_i_ts,
                                _HOST_HISTORY_SOURCES,
                            )
                            if entity_type == "user"
                            else "complete"
                        )
                        host_hist_complete = host_hist_status == "complete"

                        org_host_hist_status = (
                            _prior_incomplete_status(
                                org_host_incomplete_events,
                                t_i_ts,
                                _HOST_HISTORY_SOURCES,
                            )
                            if entity_type == "host"
                            else "complete"
                        )
                        org_host_hist_complete = org_host_hist_status == "complete"

                        novel_proc_count = 0
                        prior_proc_count = 0
                        prior_proc_wins = 0
                        novel_proc_dist_vals: set[str] = set()
                        novel_proc_rel_vals: set[str] = set()
                        if entity_type in {"user", "host"}:
                            (
                                novel_proc_count,
                                prior_proc_count,
                                prior_proc_wins,
                                novel_proc_dist_vals,
                                novel_proc_rel_vals,
                            ) = self._evaluate_mixed_novelty_dimension(
                                distinct_at_window=distinct_at_window,
                                distinct_events=distinct_events,
                                rel_at_window=rel_at_window,
                                rel_events=rel_events,
                                entity_type=entity_type,
                                entity_hash=entity_hash,
                                source_id=sid,
                                t_i_ts=t_i_ts,
                                distinct_metric="unique_processes",
                                rel_group="process",
                                flagged_dist_hashes=flagged_proc_dist_hashes,
                                flagged_rel_hashes=flagged_proc_rel_hashes,
                            )
                            if (
                                not proc_hist_complete
                                and novel_proc_count > 0
                                and prior_proc_wins >= rule_engine.config.min_prior_process_windows
                                and prior_proc_count >= 1
                            ):
                                metadata["novelty_suppressed_due_to_incomplete_history"]["new_process_execution"] += 1

                        novel_host_count = 0
                        prior_host_count = 0
                        prior_host_wins = 0
                        novel_host_dist_vals: set[str] = set()
                        novel_host_rel_vals: set[str] = set()
                        if entity_type == "user":
                            (
                                novel_host_count,
                                prior_host_count,
                                prior_host_wins,
                                novel_host_dist_vals,
                                novel_host_rel_vals,
                            ) = self._evaluate_mixed_novelty_dimension(
                                distinct_at_window=distinct_at_window,
                                distinct_events=distinct_events,
                                rel_at_window=rel_at_window,
                                rel_events=rel_events,
                                entity_type=entity_type,
                                entity_hash=entity_hash,
                                source_id=sid,
                                t_i_ts=t_i_ts,
                                distinct_metric="unique_hosts",
                                rel_group="host",
                                flagged_dist_hashes=flagged_host_dist_hashes,
                                flagged_rel_hashes=flagged_host_rel_hashes,
                            )
                            if (
                                not host_hist_complete
                                and novel_host_count > 0
                                and prior_host_wins >= rule_engine.config.min_prior_host_access_windows
                                and prior_host_count >= 1
                            ):
                                metadata["novelty_suppressed_due_to_incomplete_history"]["new_host_access"] += 1

                        is_new_host_here = False
                        org_prior_wins_before = 0
                        org_prior_days_before = 0.0
                        org_prior_hosts_before = 0
                        if entity_type == "host" and entity_hash not in triggered_new_hosts:
                            earliest_we = host_earliest_we_ts.get(entity_hash)
                            if earliest_we is not None and abs(earliest_we - meta.we_ts) < 1e-6:
                                is_new_host_here = True
                                org_prior_wins_before = bisect_right(org_we_ts, t_i_ts)
                                if org_prior_wins_before > 0:
                                    earliest_org_ws = org_min_ws_prefix[org_prior_wins_before - 1]
                                    org_prior_days_before = max(0.0, (t_i_ts - earliest_org_ws) / 86400.0)
                                org_prior_hosts_before = bisect_right(sorted_host_first_we_ts, t_i_ts)
                                if (
                                    not org_host_hist_complete
                                    and org_prior_wins_before >= rule_engine.config.min_org_prior_windows_for_new_host
                                    and org_prior_days_before >= rule_engine.config.min_org_prior_days_for_new_host
                                    and org_prior_hosts_before >= rule_engine.config.min_org_prior_hosts_for_new_host
                                ):
                                    metadata["novelty_suppressed_due_to_incomplete_history"]["newly_discovered_host"] += 1

                        prior_seq_fails = 0.0
                        seq_lower_ts = t_i_ts - seq_lookback_sec
                        for pm_idx in range(idx - 1, -1, -1):
                            pm = window_metas[pm_idx]
                            if pm.ws_ts < seq_lower_ts:
                                break
                            if pm.we_ts > t_i_ts or pm.we_ts <= last_seq_consumed_we_ts:
                                continue
                            pm_counters = pm.win.get("counters", {})
                            if entity_type == "network":
                                prior_seq_fails += float(pm_counters.get("ip_auth_failures", 0) or 0)
                            else:
                                prior_seq_fails += float(pm_counters.get("failed_logons", 0) or 0)

                        rule_ctx = BehavioralRuleContext(
                            entity_subtype=subtype,
                            work_schedule=active_work_schedule,
                            novel_process_count=novel_proc_count,
                            prior_process_count=prior_proc_count,
                            prior_process_windows=prior_proc_wins,
                            novel_host_access_count=novel_host_count,
                            prior_host_access_count=prior_host_count,
                            prior_host_access_windows=prior_host_wins,
                            is_newly_discovered_host=is_new_host_here,
                            org_prior_windows_before=org_prior_wins_before,
                            org_prior_days_before=org_prior_days_before,
                            org_prior_hosts_before=org_prior_hosts_before,
                            prior_failed_logons_in_sequence_window=prior_seq_fails,
                            sequence_lookback_minutes=rule_engine.config.auth_sequence_lookback_minutes,
                            process_history_complete=proc_hist_complete,
                            process_history_status=proc_hist_status,
                            current_process_completeness=cur_proc_comp,
                            host_access_history_complete=host_hist_complete,
                            host_access_history_status=host_hist_status,
                            current_host_access_completeness=cur_host_comp,
                            org_host_history_complete=org_host_hist_complete,
                            org_host_history_status=org_host_hist_status,
                            discovery_completeness=disc_comp,
                        )

                        step_findings: list[AnomalyFinding] = []
                        # 1) Rule-based checks always continue when required window evidence is present
                        rule_hits = rule_engine.evaluate_window(
                            win,
                            baseline=effective_baseline,
                            enabled_checks=enabled_checks_set,
                            context=rule_ctx,
                        )
                        for rh in rule_hits:
                            if rh.anomaly_type == "new_process_execution" and novel_proc_count > 0:
                                if novel_proc_dist_vals:
                                    flagged_proc_dist_hashes.update(novel_proc_dist_vals)
                                if novel_proc_rel_vals:
                                    flagged_proc_rel_hashes.update(novel_proc_rel_vals)
                            elif rh.anomaly_type == "new_host_access" and novel_host_count > 0:
                                if novel_host_dist_vals:
                                    flagged_host_dist_hashes.update(novel_host_dist_vals)
                                if novel_host_rel_vals:
                                    flagged_host_rel_hashes.update(novel_host_rel_vals)
                            elif rh.anomaly_type == "newly_discovered_host":
                                triggered_new_hosts.add(entity_hash)
                            elif rh.anomaly_type == "failed_then_success_authentication":
                                last_seq_consumed_we_ts = meta.we_ts
                        step_findings.extend(rule_hits)
                        for cid in compatible:
                            if cid != "behavioral_deviation" and check_statuses.get(cid) != "unsupported_by_source":
                                check_statuses[cid] = "evaluated"

                        # 2) Statistical deviation detector (respects strict prior history boundary)
                        if run_stat_check:
                            if (
                                effective_baseline is not None
                                and effective_baseline.confidence.learning_status != "cold_start"
                            ):
                                step_findings.extend(
                                    stat_detector.evaluate_window(win, baseline=effective_baseline)
                                )
                                check_statuses["behavioral_deviation"] = "evaluated"
                            elif check_statuses.get("behavioral_deviation") == "pending":
                                check_statuses["behavioral_deviation"] = "insufficient_history"

                        # 3) Causal Isolation Forest (reuses model across stride unless rolling/data/config changes)
                        if run_ml_check:
                            if len(elig_metas) < self.ML_MIN_PRIOR_WINDOWS:
                                if check_statuses.get("behavioral_deviation") in {"pending", "insufficient_history"}:
                                    check_statuses["behavioral_deviation"] = "insufficient_history"
                            else:
                                cur_train_metas = elig_metas[-self.ML_MAX_TRAIN_WINDOWS:]
                                cur_train_chunks = elig_chunks[-self.ML_MAX_TRAIN_WINDOWS:]
                                cur_train_wins = eval_wins[-self.ML_MAX_TRAIN_WINDOWS:]
                                cur_sigs = {
                                    (m.source_id, m.entity_key_hash, m.ws_ts): chunk
                                    for m, chunk in zip(cur_train_metas, cur_train_chunks)
                                }
                                candidate_detector = self._build_ml_detector()
                                cur_ml_config_key = (
                                    candidate_detector.config_version_key(),
                                    FEATURE_SET_VERSION,
                                    baseline_cfg_key,
                                )

                                need_retrain = ml_model is None or cur_ml_config_key != ml_last_config_key
                                if not need_retrain and ml_last_tail_ws_ts is not None:
                                    overlap_keys = cur_sigs.keys() & ml_last_sigs.keys()
                                    retro_mutated = any(
                                        cur_sigs[k] != ml_last_sigs[k] for k in overlap_keys
                                    )
                                    newly_excluded = bool(
                                        ml_last_sigs.keys() & cached_own_excl_keys
                                    )
                                    entered = sum(
                                        1 for m in cur_train_metas if m.ws_ts > ml_last_tail_ws_ts
                                    )
                                    evicted = len(ml_last_sigs) - len(overlap_keys)
                                    if (
                                        retro_mutated
                                        or newly_excluded
                                        or entered >= self.ML_RETRAIN_STRIDE
                                        or evicted >= self.ML_RETRAIN_STRIDE
                                    ):
                                        need_retrain = True

                                if need_retrain:
                                    ml_model = candidate_detector
                                    ml_model.train_and_validate(cur_train_wins)
                                    ml_last_config_key = cur_ml_config_key
                                    ml_last_tail_ws_ts = cur_train_metas[-1].ws_ts
                                    ml_last_sigs = cur_sigs

                                step_findings.extend(ml_model.detect([win]))
                                check_statuses["behavioral_deviation"] = "evaluated"

                        entity_anomalies.extend(step_findings)

                        # Record intra-job suspicious discoveries into job-local overlay (no mutation of win)
                        if step_findings:
                            flag_key = (entity_type, entity_hash, sid, t_i_ts)
                            recorded_any = False
                            for finding in step_findings:
                                norm_risk = float(finding.score) * 100.0
                                if norm_risk >= exclusion_policy.max_allowed_risk_score:
                                    intra_job_flags.setdefault(flag_key, []).append(
                                        (meta.we_dt, norm_risk, True, finding.anomaly_id)
                                    )
                                    recorded_any = True
                            if recorded_any:
                                entity_overlay_epoch += 1
                                p_scope = ("peer", sid, entity_type, subtype)
                                o_scope = ("org", sid, entity_type)
                                group_overlay_epochs[p_scope] = group_overlay_epochs.get(p_scope, 0) + 1
                                group_overlay_epochs[o_scope] = group_overlay_epochs.get(o_scope, 0) + 1

                    # Persist final individual baseline summary cleanly respecting resolved overlays at score_end_dt
                    if window_metas:
                        (
                            _elig_m,
                            _chunks,
                            _eval_w,
                            final_snapshot_inputs,
                            _ed,
                            _exd,
                            _ec,
                            _ek,
                        ) = _resolve_prior_slice(window_metas, score_end_dt)
                        if final_snapshot_inputs:
                            baseline_engine.build_and_store_baseline(
                                baseline_level=level,
                                source_id=sid,
                                entity_type=entity_type,
                                entity_key_hash=entity_hash,
                                window_minutes=scope.window_minutes,
                                windows=final_snapshot_inputs,
                                exclusion_policy=exclusion_policy,
                                reference_time=score_end_dt,
                            )

                historical_anoms, hist_risk_stats = risk_scorer.load_eligible_historical_anomalies(
                    entity_key_hash=entity_hash,
                    entity_type=entity_type,
                    reference_time=score_end_dt,
                    replay_mode=scope.baseline_replay_mode,
                )
                if hist_risk_stats.get("unknown_anomaly_score_version", 0) > 0:
                    risk_meta["warnings"]["unknown_anomaly_score_version"] += int(
                        hist_risk_stats["unknown_anomaly_score_version"]
                    )

                if entity_anomalies:
                    anom_store.save_findings(entity_anomalies)
                    anomalies_detected += len(entity_anomalies)

                # Resolve false-positive anomaly IDs for current-run findings cleanly so rescoring excludes FPs
                fp_excluded_count = int(hist_risk_stats.get("excluded_false_positives", 0))
                current_fp_aids: set[str] = set()
                if entity_anomalies:
                    alerts_by_aid = risk_meta["alerts_by_anomaly_id"]
                    audit_by_aid = risk_meta["audit_by_alert_id"]
                    for curr_anom in entity_anomalies:
                        for al in alerts_by_aid.get(curr_anom.anomaly_id, ()):
                            st = self._reconstruct_alert_status_at(
                                al,
                                score_end_dt,
                                scope.baseline_replay_mode,
                                audit_by_aid,
                            )
                            if st == "false_positive":
                                current_fp_aids.add(curr_anom.anomaly_id)
                                break

                merged_risk_map: dict[str, AnomalyFinding] = {}
                for h_anom in historical_anoms:
                    hk = AnomalyFinding.compute_finding_key(
                        h_anom.detector_type,
                        h_anom.anomaly_type,
                        h_anom.source_id,
                        h_anom.entity_type,
                        h_anom.entity_key_hash,
                        h_anom.window_start,
                        h_anom.window_end,
                    )
                    merged_risk_map[hk] = h_anom
                for c_anom in entity_anomalies:
                    if c_anom.anomaly_id in current_fp_aids:
                        if all(h.anomaly_id != c_anom.anomaly_id for h in historical_anoms):
                            fp_excluded_count += 1
                        continue
                    ck = AnomalyFinding.compute_finding_key(
                        c_anom.detector_type,
                        c_anom.anomaly_type,
                        c_anom.source_id,
                        c_anom.entity_type,
                        c_anom.entity_key_hash,
                        c_anom.window_start,
                        c_anom.window_end,
                    )
                    merged_risk_map[ck] = c_anom

                assessment = risk_scorer.score_entity(
                    entity_type=entity_type,
                    entity_key_hash=entity_hash,
                    anomalies=list(merged_risk_map.values()),
                    entity_subtype=subtype,
                    reference_time=score_end_dt,
                    excluded_false_positive_count=fp_excluded_count,
                )

                correlated = corr_engine.correlate_entity(
                    entity_type=entity_type,
                    entity_key_hash=entity_hash,
                    anomalies=entity_anomalies,
                    windows=entity_windows_scored,
                    entity_subtype=subtype,
                )

                for finding in correlated:
                    alert, created_new = alert_mgr.create_or_update_alert(
                        title=finding.title,
                        alert_type=finding.scenario,
                        entity_type=entity_type,
                        entity_key_hash=entity_hash,
                        severity=finding.severity,
                        risk_score=finding.risk_score,
                        confidence=finding.confidence,
                        first_seen_at=finding.time_range_start,
                        last_seen_at=finding.time_range_end,
                        reasons=list(finding.detection_reasons),
                        related_anomaly_ids=list(finding.related_anomaly_ids),
                        recommended_steps=list(finding.recommended_investigation_steps),
                    )
                    if created_new:
                        alerts_created += 1
                    _, inc_new = inc_mgr.upsert_from_finding(finding, alert_ids=[alert["alert_id"]])
                    if inc_new:
                        incidents_created += 1

                if not correlated and assessment.risk_score >= 50.0 and entity_anomalies:
                    top_anom = max(entity_anomalies, key=lambda a: a.score)
                    _, created_new = alert_mgr.create_or_update_alert(
                        title=f"Behavioral anomaly: {top_anom.anomaly_type}",
                        alert_type=top_anom.anomaly_type,
                        entity_type=entity_type,
                        entity_key_hash=entity_hash,
                        severity=assessment.risk_level,
                        risk_score=assessment.risk_score,
                        confidence=assessment.confidence,
                        first_seen_at=min(a.window_start for a in entity_anomalies),
                        last_seen_at=max(a.window_end for a in entity_anomalies),
                        reasons=[a.reason for a in entity_anomalies[:5]],
                        related_anomaly_ids=[a.anomaly_id for a in entity_anomalies],
                        recommended_steps=[
                            "Inspect entity timeline, recent sessions, and baseline feature deviations."
                        ],
                    )
                    if created_new:
                        alerts_created += 1

                if entity_anomalies:
                    job_current_anomalies_for_cross.extend(
                        a for a in entity_anomalies if a.anomaly_id not in current_fp_aids
                    )

            # Cross-entity behavioral correlation over verified current-run non-FP anomalies
            # Emits investigative alerts only (never modifies individual entity_risk_scores or escalates incidents).
            cross_entity_findings_count = 0
            cross_entity_alerts_created = 0
            if job_current_anomalies_for_cross and not _check_cancel():
                cross_findings = corr_engine.correlate_cross_entity(
                    job_current_anomalies_for_cross,
                    relationship_engine=rel_engine,
                )
                cross_entity_findings_count = len(cross_findings)
                for cf in cross_findings:
                    if _check_cancel():
                        raise _JobCancelled("Cancelled by analyst.")
                    canonical_involved = sorted(
                        (
                            str(item.get("entity_type", "")).strip().lower(),
                            str(item.get("entity_key_hash", "")).strip(),
                        )
                        for item in (cf.involved_entities or ())
                    )
                    inv_key = "|".join(f"{et}:{eh}" for et, eh in canonical_involved)
                    cross_dedup_key = (
                        f"cross:{cf.scenario}:{inv_key}"
                        if inv_key
                        else f"cross:{cf.scenario}:{cf.entity_type}:{cf.entity_key_hash}"
                    )
                    _, created_new = alert_mgr.create_or_update_alert(
                        title=cf.title,
                        alert_type=cf.scenario,
                        entity_type=cf.entity_type,
                        entity_key_hash=cf.entity_key_hash,
                        severity=cf.severity,
                        risk_score=cf.risk_score,
                        confidence=cf.confidence,
                        first_seen_at=cf.time_range_start,
                        last_seen_at=cf.time_range_end,
                        reasons=list(cf.detection_reasons),
                        related_anomaly_ids=list(cf.related_anomaly_ids),
                        recommended_steps=list(cf.recommended_investigation_steps),
                        dedup_key=cross_dedup_key,
                    )
                    if created_new:
                        alerts_created += 1
                        cross_entity_alerts_created += 1

            metadata["cross_entity"] = {
                "findings_count": cross_entity_findings_count,
                "alerts_created": cross_entity_alerts_created,
            }

            # Persist final peer/org baselines from causally eligible non-poisoned history up to score_end
            for (sid, entity_type, subtype), (_starts_ts, pool) in peer_sorted.items():
                (
                    elig_peer,
                    _c,
                    _w,
                    peer_snap_inputs,
                    _ed,
                    _exd,
                    _ec,
                    _ek,
                ) = _resolve_prior_slice(pool, score_end_dt, tail_cap=400)
                if len(elig_peer) >= 5:
                    baseline_engine.build_and_store_baseline(
                        baseline_level=BaselineLevel.PEER_GROUP,
                        source_id=sid,
                        entity_type=entity_type,
                        entity_key_hash=subtype,
                        window_minutes=scope.window_minutes,
                        windows=peer_snap_inputs,
                        exclusion_policy=exclusion_policy,
                        reference_time=score_end_dt,
                    )
            for (sid, entity_type), (_starts_ts, pool) in org_sorted.items():
                (
                    elig_org,
                    _c,
                    _w,
                    org_snap_inputs,
                    _ed,
                    _exd,
                    _ec,
                    _ek,
                ) = _resolve_prior_slice(pool, score_end_dt, tail_cap=400)
                if len(elig_org) >= 5:
                    baseline_engine.build_and_store_baseline(
                        baseline_level=BaselineLevel.ORGANIZATION,
                        source_id=sid,
                        entity_type=entity_type,
                        entity_key_hash="organization",
                        window_minutes=scope.window_minutes,
                        windows=org_snap_inputs,
                        exclusion_policy=exclusion_policy,
                        reference_time=score_end_dt,
                    )

            # Completeness-gated stale-entity risk recalculation for untouched non-zero entities.
            enabled_sources_all = tuple(sorted(get_enabled_sources().keys()))
            horizon_days = int(risk_scorer.config.risk_lookback_days)
            horizon_start_dt = score_end_dt - timedelta(days=horizon_days)
            acceptable_summary_statuses = {"completed", "empty_verified", "reused_coverage"}

            sweep_skip_reason: Optional[str] = None
            cov_summary_by_source: dict[str, Any] = {}

            if _check_cancel():
                raise _JobCancelled("Cancelled by analyst.")
            if scope.rescore_only:
                sweep_skip_reason = "rescore_only_prohibited"
            elif source_errors or any_partial_source:
                sweep_skip_reason = "source_errors_or_partial_sources"
            elif (
                metadata["progress"]["incomplete_slices"] > 0
                or metadata["progress"]["partial_slices"] > 0
            ):
                sweep_skip_reason = "incomplete_or_partial_slices"
            elif set(selected_sources) != set(enabled_sources_all):
                sweep_skip_reason = "source_filtered_job"
            elif "behavioral_deviation" not in enabled_checks_set:
                sweep_skip_reason = "behavioral_deviation_inactive"
            else:
                for sid in enabled_sources_all:
                    ss = metadata["source_summaries"].get(sid, {})
                    if (
                        ss.get("status") not in acceptable_summary_statuses
                        or ss.get("incomplete_slices", 0) > 0
                        or ss.get("partial_slices", 0) > 0
                    ):
                        sweep_skip_reason = f"source_summary_incomplete:{sid}"
                        cov_summary_by_source[sid] = {
                            "complete": False,
                            "reason": f"summary_status:{ss.get('status')}",
                        }
                        break
                    cov_res = cm.verify_horizon_coverage(
                        source_id=sid,
                        range_start=horizon_start_dt,
                        range_end=score_end_dt,
                        expected_pipeline=source_pipelines.get(sid),
                    )
                    cov_summary_by_source[sid] = {
                        "complete": bool(cov_res["complete"]),
                        "reason": cov_res["reason"],
                        "verified_pipeline": cov_res["verified_pipeline"],
                        "unresolved_count": cov_res["unresolved_count"],
                    }
                    if not cov_res["complete"]:
                        sweep_skip_reason = f"incomplete_horizon_coverage:{sid}:{cov_res['reason']}"
                        break

            if sweep_skip_reason is not None:
                metadata["stale_entity_sweep"] = {
                    "executed": False,
                    "reason": sweep_skip_reason,
                    "swept_entities": 0,
                    "risk_horizon_days": horizon_days,
                    "coverage_summary": cov_summary_by_source,
                }
            else:
                non_zero_entities = risk_scorer.list_non_zero_risk_entities()
                stale_targets = [
                    (et, eh)
                    for et, eh in non_zero_entities
                    if (et, eh) not in touched_entities
                ]
                if stale_targets:
                    with self._db_session() as conn:
                        for row in conn.execute(
                            "SELECT entity_key_hash, entity_type FROM entity_registry"
                        ).fetchall():
                            entity_subtypes.setdefault(
                                str(row["entity_key_hash"]), str(row["entity_type"])
                            )

                swept_count = 0
                sweep_avail_warnings = 0
                sweep_score_warnings = 0
                sweep_fp_excluded = 0
                for stale_et, stale_eh in stale_targets:
                    if _check_cancel():
                        raise _JobCancelled("Cancelled by analyst.")
                    stale_subtype = entity_subtypes.get(stale_eh, stale_et)
                    hist_anoms, hist_stats = risk_scorer.load_eligible_historical_anomalies(
                        entity_key_hash=stale_eh,
                        entity_type=stale_et,
                        reference_time=score_end_dt,
                        replay_mode=scope.baseline_replay_mode,
                    )
                    avail_w = int(hist_stats.get("unknown_anomaly_availability", 0))
                    score_w = int(hist_stats.get("unknown_anomaly_score_version", 0))
                    fp_ex = int(hist_stats.get("excluded_false_positives", 0))
                    sweep_avail_warnings += avail_w
                    sweep_score_warnings += score_w
                    sweep_fp_excluded += fp_ex
                    if risk_meta is not None:
                        risk_meta["warnings"]["unknown_anomaly_availability"] += avail_w
                        risk_meta["warnings"]["unknown_anomaly_score_version"] += score_w

                    risk_scorer.score_entity(
                        entity_type=stale_et,
                        entity_key_hash=stale_eh,
                        anomalies=hist_anoms,
                        entity_subtype=stale_subtype,
                        reference_time=score_end_dt,
                        excluded_false_positive_count=fp_ex,
                    )
                    swept_count += 1

                metadata["stale_entity_sweep"] = {
                    "executed": True,
                    "reason": "eligible",
                    "swept_entities": swept_count,
                    "risk_horizon_days": horizon_days,
                    "horizon_start": horizon_start_dt.isoformat(),
                    "horizon_end": score_end_dt.isoformat(),
                    "coverage_summary": cov_summary_by_source,
                    "warnings": {
                        "unknown_anomaly_availability": sweep_avail_warnings,
                        "unknown_anomaly_score_version": sweep_score_warnings,
                        "excluded_false_positives": sweep_fp_excluded,
                    },
                }

            # Optional configurable retention sweep wired cleanly
            if scope.enforce_retention:
                ret_mgr = RetentionManager(self.analytics_db_path)
                ret_res = ret_mgr.apply_retention(reference_time=score_end_dt)
                cm.purge_coverage_before(score_end_dt - timedelta(days=180))
                metadata["retention"] = {
                    "executed_at": ret_res.executed_at,
                    "deleted_behavioral_windows": ret_res.deleted_behavioral_windows,
                    "deleted_processed_events": ret_res.deleted_processed_events,
                }

            if risk_meta is not None:
                metadata["historical_replay_warnings"] = dict(risk_meta["warnings"])
            metadata["progress"]["current_source"] = None
            metadata["progress"]["current_slice"] = None
            total_successful_work = (
                metadata["progress"]["completed_slices"]
                + metadata["progress"]["reused_slices"]
                + metadata["progress"]["empty_verified_slices"]
            )
            if source_errors and total_successful_work == 0 and not scope.rescore_only:
                final_status = "failed"
                first_err = next(iter(source_errors.values()))
                err_msg = first_err
            elif source_errors or any_partial_source:
                final_status = "completed"
                err_parts = [f"{k}: {v}" for k, v in source_errors.items()]
                detail_suffix = f" ({'; '.join(err_parts)})" if err_parts else ""
                err_msg = (
                    "Partial Elasticsearch coverage on one or more slices; incomplete intervals remain eligible for retry"
                    + detail_suffix
                )[:300]
            else:
                final_status = "completed"
                err_msg = None
            finished_at = datetime.now(timezone.utc).isoformat()
            self._update_job_record(
                analysis_id,
                metadata,
                events_processed,
                len(touched_entities),
                anomalies_detected=anomalies_detected,
                alerts_created=alerts_created,
                incidents_created=incidents_created,
                status_val=final_status,
                finished_at=finished_at,
                error_summary=err_msg,
            )

        except _JobCancelled:
            finished_at = datetime.now(timezone.utc).isoformat()
            logger.info("Analysis job %s cancelled by analyst.", analysis_id)
            if risk_meta is not None:
                metadata["historical_replay_warnings"] = dict(risk_meta["warnings"])
            metadata["progress"]["current_source"] = None
            metadata["progress"]["current_slice"] = None
            self._update_job_record(
                analysis_id,
                metadata,
                events_processed,
                len(touched_entities),
                anomalies_detected=anomalies_detected,
                alerts_created=alerts_created,
                incidents_created=incidents_created,
                status_val="cancelled",
                finished_at=finished_at,
                error_summary="Cancelled by analyst (completed slices preserved).",
            )

        except Exception as exc:
            finished_at = datetime.now(timezone.utc).isoformat()
            logger.exception("Analysis job %s failed", analysis_id)
            if risk_meta is not None:
                metadata["historical_replay_warnings"] = dict(risk_meta["warnings"])
            metadata["progress"]["current_source"] = None
            metadata["progress"]["current_slice"] = None
            self._update_job_record(
                analysis_id,
                metadata,
                events_processed,
                len(touched_entities),
                anomalies_detected=anomalies_detected,
                alerts_created=alerts_created,
                incidents_created=incidents_created,
                status_val="failed",
                finished_at=finished_at,
                error_summary=f"{type(exc).__name__}: {str(exc)[:300]}",
            )
        finally:
            with self._lock:
                self._active_sources.difference_update(selected_sources)
                self._cancel_events.pop(analysis_id, None)

    def cancel_job(self, analysis_id: str) -> Optional[dict[str, Any]]:
        """Signal an active analysis job to stop cleanly between slices/batches."""

        with self._lock:
            ev = self._cancel_events.get(analysis_id)
            if ev is not None:
                ev.set()

        job = self.get_job(analysis_id)
        if job is None:
            return None
        if job["status"] == "queued":
            with self._db_session() as conn:
                conn.execute("""
                    UPDATE analysis_runs
                    SET status = 'cancelled',
                        finished_at = ?,
                        error_summary = 'Cancelled before start.'
                    WHERE analysis_id = ? AND status = 'queued'
                """, (datetime.now(timezone.utc).isoformat(), analysis_id))
            job = self.get_job(analysis_id)
        return job

    @staticmethod
    def _row_to_job(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["sources"] = json.loads(item.pop("sources_json"))
        raw_meta = item.pop("metadata_json", "{}")
        try:
            meta = json.loads(raw_meta) if raw_meta else {}
        except Exception:
            meta = {}
        item.update(meta if isinstance(meta, dict) else {})
        return item

    def get_job(self, analysis_id: str) -> Optional[dict[str, Any]]:
        with self._db_session() as conn:
            row = conn.execute(
                "SELECT * FROM analysis_runs WHERE analysis_id = ?",
                (analysis_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_job(row)

    def list_jobs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._db_session() as conn:
            rows = conn.execute(
                "SELECT * FROM analysis_runs ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_job(row) for row in rows]
