"""
UEBA-VELOX: Analysis Execution Coordinator & Background Job Runner.

Orchestrates read-only Elasticsearch extraction (aggregation-first and bounded
PIT + search_after paths), coverage-aware backfill & overlap reprocessing,
strictly point-in-time baseline and causal ML evaluation, risk scoring,
correlation, and idempotent alert/incident persistence.
"""

from bisect import bisect_left
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator, Literal, Optional
import uuid

from alerts.alert_manager import AlertManager
from alerts.incident_manager import IncidentManager
from baselines.adaptive_updater import filter_eligible_windows
from baselines.baseline_engine import BaselineEngine, BaselineLevel, EntityBaseline
from config.settings import settings
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from detection.detector_registry import (
    ALL_CHECK_IDS,
    check_supports_source,
    validate_checks,
)
from detection.ml_detector import MLAnomalyDetector
from detection.rule_engine import RuleEngine
from detection.statistical_detector import StatisticalDetector
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from entities.identity_vault import IdentityVault
from extraction.aggregation_engine import (
    AggregationEngine,
    inspect_source_fields,
    supports_aggregation_first,
)
from extraction.es_client import get_es_client
from extraction.extractor import extract_source
from extraction.source_registry import get_enabled_sources, get_source
from features.authentication_sessions import AuthenticationSessionManager
from features.feature_aggregator import FeatureAggregator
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
    ):
        self.analytics_db_path = Path(analytics_db_path).expanduser()
        self.checkpoint_db_path = (
            Path(checkpoint_db_path).expanduser()
            if checkpoint_db_path is not None
            else self.analytics_db_path
        )
        self.hmac_key = (
            hmac_key if hmac_key is not None else settings.feature_store.hmac_key
        )
        self.es_client = es_client
        if identity_vault is not None:
            self.identity_vault = identity_vault
        elif isinstance(self.hmac_key, str) and len(self.hmac_key.encode("utf-8")) >= 32:
            vault_path = self.analytics_db_path.with_name(
                f"{self.analytics_db_path.stem}_identity_vault.db"
            )
            self.identity_vault = IdentityVault(hmac_key=self.hmac_key, db_path=vault_path)
        else:
            self.identity_vault = None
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
            "timezone": "UTC",
            "checks": list(selected_checks),
            "query_strategy": scope.query_strategy,
            "resolved_start": intervals["fetch_start_iso"],
            "resolved_end": score_end_iso,
            "score_range_start": score_start_iso,
            "score_range_end": score_end_iso,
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
        }
        self._update_job_record(analysis_id, metadata, 0, 0, status_val="running")

        def _check_cancel() -> bool:
            ev = self._cancel_events.get(analysis_id)
            return bool(ev is not None and ev.is_set())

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
                if scope.query_strategy == "aggregation_first":
                    use_agg = True
                    field_res = inspect_source_fields(active_es_client, sid)
                elif scope.query_strategy == "auto" and supports_aggregation_first(active_es_client, sid):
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
            entity_windows_cache: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
            peer_window_pool: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
            org_window_pool: dict[tuple[str, str], list[dict[str, Any]]] = {}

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
                    # Strict upper bound: NEVER leak windows >= score_end into scoring or baselines
                    windows = (
                        raw_windows
                        if unbounded_rescore
                        else [w for w in raw_windows if str(w["window_start"]) < score_end_iso]
                    )
                    if not windows:
                        continue
                    entity_windows_cache[(entity_type, entity_hash, sid)] = windows
                    peer_window_pool.setdefault((sid, entity_type, subtype), []).extend(windows)
                    org_window_pool.setdefault((sid, entity_type), []).extend(windows)

            # Pre-sort peer/org pools chronologically for O(log N) strictly causal < t_i lookup
            peer_sorted: dict[tuple[str, str, str], tuple[list[str], list[dict[str, Any]]]] = {}
            for k, pool_list in peer_window_pool.items():
                ordered_pool = sorted(pool_list, key=lambda w: str(w["window_start"]))
                peer_sorted[k] = ([str(w["window_start"]) for w in ordered_pool], ordered_pool)

            org_sorted: dict[tuple[str, str], tuple[list[str], list[dict[str, Any]]]] = {}
            for k, pool_list in org_window_pool.items():
                ordered_pool = sorted(pool_list, key=lambda w: str(w["window_start"]))
                org_sorted[k] = ([str(w["window_start"]) for w in ordered_pool], ordered_pool)

            peer_cache: dict[tuple[str, str, str, int], Optional[EntityBaseline]] = {}
            org_cache: dict[tuple[str, str, int], Optional[EntityBaseline]] = {}

            def _get_peer_baseline_before(
                sid: str, entity_type: str, subtype: str, t_i: str, t_i_dt: datetime
            ) -> Optional[EntityBaseline]:
                entry = peer_sorted.get((sid, entity_type, subtype))
                if not entry:
                    return None
                starts, pool = entry
                cutoff_idx = bisect_left(starts, t_i)
                if cutoff_idx < 5:
                    return None
                ck = (sid, entity_type, subtype, cutoff_idx)
                if ck in peer_cache:
                    return peer_cache[ck]
                prior_slice = pool[max(0, cutoff_idx - 400):cutoff_idx]
                snap = baseline_engine.compute_baseline_snapshot(
                    baseline_level=BaselineLevel.PEER_GROUP,
                    source_id=sid,
                    entity_type=entity_type,
                    entity_key_hash=subtype,
                    window_minutes=scope.window_minutes,
                    windows=prior_slice,
                    reference_time=t_i_dt,
                )
                peer_cache[ck] = snap
                return snap

            def _get_org_baseline_before(
                sid: str, entity_type: str, t_i: str, t_i_dt: datetime
            ) -> Optional[EntityBaseline]:
                entry = org_sorted.get((sid, entity_type))
                if not entry:
                    return None
                starts, pool = entry
                cutoff_idx = bisect_left(starts, t_i)
                if cutoff_idx < 5:
                    return None
                ck = (sid, entity_type, cutoff_idx)
                if ck in org_cache:
                    return org_cache[ck]
                prior_slice = pool[max(0, cutoff_idx - 400):cutoff_idx]
                snap = baseline_engine.compute_baseline_snapshot(
                    baseline_level=BaselineLevel.ORGANIZATION,
                    source_id=sid,
                    entity_type=entity_type,
                    entity_key_hash="organization",
                    window_minutes=scope.window_minutes,
                    windows=prior_slice,
                    reference_time=t_i_dt,
                )
                org_cache[ck] = snap
                return snap

            run_stat_check = "behavioral_deviation" in enabled_checks_set or "ip_behavior" in enabled_checks_set
            run_ml_check = "behavioral_deviation" in enabled_checks_set

            # Persist final peer/org baselines from eligible history up to score_end
            for (sid, entity_type, subtype), (starts, pool) in peer_sorted.items():
                if len(pool) >= 5:
                    baseline_engine.build_and_store_baseline(
                        baseline_level=BaselineLevel.PEER_GROUP,
                        source_id=sid,
                        entity_type=entity_type,
                        entity_key_hash=subtype,
                        window_minutes=scope.window_minutes,
                        windows=pool[-400:],
                        reference_time=score_end_dt,
                    )
            for (sid, entity_type), (starts, pool) in org_sorted.items():
                if len(pool) >= 5:
                    baseline_engine.build_and_store_baseline(
                        baseline_level=BaselineLevel.ORGANIZATION,
                        source_id=sid,
                        entity_type=entity_type,
                        entity_key_hash="organization",
                        window_minutes=scope.window_minutes,
                        windows=pool[-400:],
                        reference_time=score_end_dt,
                    )

            # Evaluate every eligible window in [score_start, score_end) using strictly < t_i history
            for entity_type, entity_hash in sorted(touched_entities):
                if _check_cancel():
                    raise _JobCancelled("Cancelled by analyst.")

                subtype = entity_subtypes.get(entity_hash, entity_type)
                entity_anomalies: list[AnomalyFinding] = []
                entity_windows_scored: list[dict[str, Any]] = []

                for sid in selected_sources:
                    windows = entity_windows_cache.get((entity_type, entity_hash, sid))
                    if not windows:
                        continue
                    compatible = [cid for cid in selected_checks if check_supports_source(cid, sid)]
                    if not compatible:
                        continue

                    src_summary = metadata["source_summaries"].get(sid, {})
                    check_statuses = src_summary.get("check_statuses", {})
                    if unbounded_rescore:
                        eval_indices = list(range(len(windows)))
                    else:
                        eval_indices = [
                            idx
                            for idx, w in enumerate(windows)
                            if score_start_iso <= str(w["window_start"]) < score_end_iso
                        ]
                    if not eval_indices:
                        continue

                    starts = [str(w["window_start"]) for w in windows]
                    level = self._level_for_entity(entity_type, subtype)

                    ml_model: Optional[MLAnomalyDetector] = None
                    last_ml_train_prior_count = -999
                    cached_own_prior_count = -1
                    cached_own_base: Optional[EntityBaseline] = None

                    for idx in eval_indices:
                        win = windows[idx]
                        entity_windows_scored.append(win)
                        t_i = str(win["window_start"])
                        t_i_dt = self._parse_dt(t_i)

                        # Strict point-in-time boundary: ONLY windows strictly earlier than t_i
                        prior_end = bisect_left(starts, t_i)
                        prior_windows = windows[:prior_end]
                        eligible_prior, _ = filter_eligible_windows(
                            prior_windows,
                            rolling_days=baseline_engine.rolling_days,
                            reference_time=t_i_dt,
                        )

                        if len(eligible_prior) != cached_own_prior_count:
                            cached_own_base = (
                                baseline_engine.compute_baseline_snapshot(
                                    baseline_level=level,
                                    source_id=sid,
                                    entity_type=entity_type,
                                    entity_key_hash=entity_hash,
                                    window_minutes=scope.window_minutes,
                                    windows=eligible_prior,
                                    reference_time=t_i_dt,
                                )
                                if eligible_prior
                                else None
                            )
                            cached_own_prior_count = len(eligible_prior)

                        peer_base = _get_peer_baseline_before(sid, entity_type, subtype, t_i, t_i_dt)
                        org_base = _get_org_baseline_before(sid, entity_type, t_i, t_i_dt)
                        effective_baseline = BaselineEngine.select_effective_baseline(
                            cached_own_base, peer_base, org_base
                        )

                        # 1) Rule-based checks always continue when required window evidence is present
                        rule_hits = rule_engine.evaluate_window(
                            win,
                            baseline=effective_baseline,
                            enabled_checks=enabled_checks_set,
                        )
                        entity_anomalies.extend(rule_hits)
                        for cid in compatible:
                            if cid != "behavioral_deviation" and check_statuses.get(cid) != "unsupported_by_source":
                                check_statuses[cid] = "evaluated"

                        # 2) Statistical deviation detector (respects strict prior history boundary)
                        if run_stat_check:
                            if (
                                effective_baseline is not None
                                and effective_baseline.confidence.learning_status != "cold_start"
                            ):
                                entity_anomalies.extend(
                                    stat_detector.evaluate_window(win, baseline=effective_baseline)
                                )
                                check_statuses["behavioral_deviation"] = "evaluated"
                            elif check_statuses.get("behavioral_deviation") == "pending":
                                check_statuses["behavioral_deviation"] = "insufficient_history"

                        # 3) Causal Isolation Forest (reuses model across stride epoch without retraining per window)
                        if run_ml_check:
                            if len(eligible_prior) < self.ML_MIN_PRIOR_WINDOWS:
                                if check_statuses.get("behavioral_deviation") in {"pending", "insufficient_history"}:
                                    check_statuses["behavioral_deviation"] = "insufficient_history"
                            else:
                                if (
                                    ml_model is None
                                    or (len(eligible_prior) - last_ml_train_prior_count) >= self.ML_RETRAIN_STRIDE
                                ):
                                    ml_model = MLAnomalyDetector(
                                        n_estimators=25, max_samples=64, random_state=42
                                    )
                                    ml_model.train_and_validate(
                                        eligible_prior[-self.ML_MAX_TRAIN_WINDOWS:]
                                    )
                                    last_ml_train_prior_count = len(eligible_prior)
                                entity_anomalies.extend(ml_model.detect([win]))
                                check_statuses["behavioral_deviation"] = "evaluated"

                    # Persist final baseline summary for this entity & source cleanly
                    if windows:
                        baseline_engine.build_and_store_baseline(
                            baseline_level=level,
                            source_id=sid,
                            entity_type=entity_type,
                            entity_key_hash=entity_hash,
                            window_minutes=scope.window_minutes,
                            windows=windows,
                            reference_time=score_end_dt,
                        )

                if entity_anomalies:
                    anom_store.save_findings(entity_anomalies)
                    anomalies_detected += len(entity_anomalies)

                assessment = risk_scorer.score_entity(
                    entity_type=entity_type,
                    entity_key_hash=entity_hash,
                    anomalies=entity_anomalies,
                    entity_subtype=subtype,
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
