"""
UEBA-VELOX: Read-Only Parameterized SQLite Queries for Dashboard & API Endpoints.

Exposes only pseudonymous entity hashes and derived behavioral metrics.
Never returns raw usernames, raw hostnames, raw payloads, or secrets.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Iterator, Optional

from detection.detector_registry import (
    ANOMALY_TYPE_TO_CATEGORY,
    BEHAVIORAL_ACTIVITY_CATEGORIES,
    get_behavioral_category_metadata,
    resolve_behavioral_category,
)
from detection.rule_engine import MITRE_ATTACK_MAP
from entities.identity_vault import IdentityVault
from extraction.source_registry import get_all_sources
from features.feature_aggregator import FeatureAggregator
from normalization.ecs_mapper import normalize_ip
from storage.checkpoint_manager import CheckpointManager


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


_ALLOWED_DATA_QUALITY_ORIGINS = frozenset({"events", "es_aggregation"})
_ALLOWED_COMP_STATUSES = frozenset({"complete", "truncated", "unknown", "incomplete"})
_ALLOWED_COV_STATUSES = frozenset({"completed", "empty_verified", "partial", "incomplete", "cancelled"})
_ALLOWED_QUALITY_STATUSES = frozenset({
    "verified_complete",
    "complete_by_origin",
    "partial",
    "legacy_unverified",
    "missing_window",
    "invalid_provenance",
    "unknown",
    "unavailable",
})
_SAN_FIELD_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,64}$")


def _parse_utc_datetime_optional(raw: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp into UTC datetime, returning None if invalid."""
    if raw is None or not str(raw).strip():
        return None
    text = str(raw).strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def _evaluate_activity_data_quality(
    *,
    anomaly_window_start: Optional[str],
    anomaly_window_end: Optional[str],
    window_row: Optional[dict[str, Any]],
    baseline_comparison: Any,
    coverage_available: bool,
    coverage_rows: Optional[list[dict[str, Any]]],
    expected_window_minutes: int = 15,
) -> dict[str, Any]:
    """
    Pure evaluator producing a sanitized `data_quality` provenance assessment
    without executing database queries or exposing raw error/event strings.
    """
    issues: list[str] = []
    bc = baseline_comparison if isinstance(baseline_comparison, dict) else {}

    # 1. Validate anomaly time window and interval duration
    ws_dt = _parse_utc_datetime_optional(anomaly_window_start)
    we_dt = _parse_utc_datetime_optional(anomaly_window_end)
    window_valid = ws_dt is not None and we_dt is not None and ws_dt < we_dt
    if not window_valid:
        issues.append("invalid_time_window")

    win_minutes = expected_window_minutes
    if window_row is not None:
        raw_wm = window_row.get("window_minutes")
        if raw_wm is not None:
            try:
                win_minutes = int(raw_wm)
            except (TypeError, ValueError):
                win_minutes = -1
        row_ws = _parse_utc_datetime_optional(window_row.get("window_start"))
        row_we = _parse_utc_datetime_optional(window_row.get("window_end"))
        if (window_row.get("window_start") is not None or window_row.get("window_end") is not None) and (
            row_ws is None or row_we is None or row_ws >= row_we
        ):
            window_valid = False
            if "invalid_time_window" not in issues:
                issues.append("invalid_time_window")

    if window_valid:
        actual_sec = (we_dt - ws_dt).total_seconds()
        if win_minutes <= 0 or abs(actual_sec - (win_minutes * 60)) > 1.0:
            issues.append("inconsistent_interval")

    # 2. Evaluate overlapping analysis_coverage rows & sanitized coverage diagnostics
    has_invalid_cov = False
    invalid_cov_meta = False
    cov_statuses: set[str] = set()
    events_matched_total = 0
    buckets_written_total = 0
    missing_dims: set[str] = set()
    reason_codes: list[str] = []

    def _add_reason(code: str) -> None:
        if code not in reason_codes:
            reason_codes.append(code)

    if not coverage_available:
        coverage_status = "coverage_unavailable"
        _add_reason("coverage_unavailable")
    elif not coverage_rows:
        coverage_status = "unobserved"
    else:
        for crow in coverage_rows:
            cst = str(crow.get("status") or "").strip().lower()
            s_cov = _parse_utc_datetime_optional(crow.get("slice_start"))
            e_cov = _parse_utc_datetime_optional(crow.get("slice_end"))
            if cst not in _ALLOWED_COV_STATUSES or s_cov is None or e_cov is None or s_cov >= e_cov:
                has_invalid_cov = True
            else:
                cov_statuses.add(cst)
            raw_ev = crow.get("events_matched")
            raw_bk = crow.get("buckets_written")
            if isinstance(raw_ev, int) and not isinstance(raw_ev, bool) and raw_ev >= 0:
                events_matched_total += raw_ev
            if isinstance(raw_bk, int) and not isinstance(raw_bk, bool) and raw_bk >= 0:
                buckets_written_total += raw_bk

            raw_mf = crow.get("missing_fields_json")
            if raw_mf is not None and raw_mf != "":
                try:
                    parsed_mf = json.loads(raw_mf) if isinstance(raw_mf, str) else raw_mf
                    if not isinstance(parsed_mf, list):
                        invalid_cov_meta = True
                    else:
                        for mf in parsed_mf:
                            if isinstance(mf, str) and _SAN_FIELD_RE.fullmatch(mf.strip()):
                                missing_dims.add(mf.strip())
                            elif mf is not None:
                                invalid_cov_meta = True
                except Exception:
                    invalid_cov_meta = True

        if "incomplete" in cov_statuses:
            coverage_status = "incomplete"
            issues.append("incomplete_coverage")
            _add_reason("incomplete_coverage")
        elif "partial" in cov_statuses:
            coverage_status = "partial"
            issues.append("partial_coverage")
            _add_reason("partial_coverage")
        elif "cancelled" in cov_statuses:
            coverage_status = "incomplete"
            issues.append("incomplete_coverage")
            _add_reason("cancelled_processing")
        elif has_invalid_cov:
            coverage_status = "invalid_coverage"
            issues.append("invalid_coverage")
            _add_reason("invalid_coverage_metadata")
        else:
            coverage_status = "available"

        if "cancelled" in cov_statuses:
            _add_reason("cancelled_processing")
        if missing_dims:
            _add_reason("missing_dimensions")
        if invalid_cov_meta:
            _add_reason("invalid_coverage_metadata")

    # 3. Evaluate window provenance & completeness metadata
    origin = "unknown"
    metadata_valid = window_row is not None
    legacy_unverified = False
    win_overall: Optional[str] = None
    slice_partial = False
    raw_comp_present = False
    dim_issues: list[str] = []

    if window_row is None:
        issues.append("missing_window")
    else:
        raw_origin = window_row.get("aggregation_origin")
        norm_origin = str(raw_origin).strip().lower() if raw_origin is not None and str(raw_origin).strip() else "events"
        if norm_origin not in _ALLOWED_DATA_QUALITY_ORIGINS:
            origin = norm_origin
            metadata_valid = False
            issues.append("unrecognized_origin")
        else:
            origin = norm_origin

        raw_ad = window_row.get("agg_distinct_counts_json")
        parsed_ad: Any = {}
        if raw_ad is not None and raw_ad != "":
            if isinstance(raw_ad, dict):
                parsed_ad = raw_ad
            elif isinstance(raw_ad, str):
                try:
                    parsed_ad = json.loads(raw_ad)
                except Exception:
                    parsed_ad = None
                    metadata_valid = False
                    issues.append("malformed_metadata_json")
            else:
                parsed_ad = None
                metadata_valid = False
                issues.append("malformed_metadata_json")
            if parsed_ad is not None and not isinstance(parsed_ad, dict):
                metadata_valid = False
                issues.append("malformed_metadata_json")
                parsed_ad = None

        if isinstance(parsed_ad, dict) and "__completeness__" in parsed_ad:
            raw_comp_present = True
            raw_comp = parsed_ad["__completeness__"]
            if not isinstance(raw_comp, dict):
                metadata_valid = False
                issues.append("non_object_completeness_metadata")
            else:
                ov_raw = str(raw_comp.get("overall") or "").strip().lower()
                if ov_raw not in _ALLOWED_COMP_STATUSES:
                    metadata_valid = False
                    issues.append("invalid_completeness_status")
                else:
                    win_overall = ov_raw
                slice_partial = bool(raw_comp.get("slice_partial", False))
                if slice_partial:
                    issues.append("slice_partial")
                if "dimensions" in raw_comp and raw_comp["dimensions"] is not None:
                    raw_dims = raw_comp["dimensions"]
                    if not isinstance(raw_dims, dict):
                        metadata_valid = False
                        issues.append("invalid_dimensions_structure")
                    else:
                        for d_name, d_info in raw_dims.items():
                            if not isinstance(d_name, str) or not d_name.strip() or not isinstance(d_info, dict):
                                metadata_valid = False
                                if "invalid_dimensions_structure" not in issues:
                                    issues.append("invalid_dimensions_structure")
                                continue
                            d_st = str(d_info.get("status") or "").strip().lower()
                            if d_st not in _ALLOWED_COMP_STATUSES:
                                metadata_valid = False
                                if "invalid_dimensions_structure" not in issues:
                                    issues.append("invalid_dimensions_structure")
                            elif d_st != "complete":
                                dim_issues.append(f"dimension:{d_name.strip()}:{d_st}")
                                issues.append(f"dimension:{d_name.strip()}:{d_st}")
        elif metadata_valid:
            if origin == "es_aggregation":
                legacy_unverified = True
                issues.append("legacy_unverified")

    # 4. Detector-level completeness & conflict detection
    raw_bc_comp = bc.get("aggregation_completeness")
    bc_status: Optional[str] = None
    if raw_bc_comp is not None:
        if not isinstance(raw_bc_comp, dict):
            metadata_valid = False
            issues.append("malformed_detector_completeness")
        else:
            cand_bc = str(raw_bc_comp.get("status") or raw_bc_comp.get("overall") or "").strip().lower()
            if cand_bc:
                bc_status = cand_bc

    if window_row is not None and metadata_valid:
        win_claims_complete = (win_overall == "complete" and not slice_partial and not dim_issues)
        win_claims_incomplete = (win_overall in {"truncated", "incomplete"} or slice_partial or bool(dim_issues))
        if win_claims_complete and (
            bc_status in {"truncated", "incomplete", "partial"}
            or coverage_status in {"partial", "incomplete"}
        ):
            issues.append("conflicting_provenance")
        elif win_claims_incomplete and bc_status == "complete":
            issues.append("conflicting_provenance")

    # 5. Final machine-readable quality status classification
    verified = False
    if (
        not window_valid
        or "inconsistent_interval" in issues
        or (window_row is not None and not metadata_valid)
        or "malformed_detector_completeness" in issues
        or "conflicting_provenance" in issues
        or coverage_status == "invalid_coverage"
    ):
        status = "invalid_provenance"
    elif window_row is None:
        status = "missing_window"
    elif (
        coverage_status in {"partial", "incomplete"}
        or win_overall in {"truncated", "incomplete"}
        or slice_partial
        or bool(dim_issues)
        or bc_status in {"truncated", "incomplete", "partial"}
    ):
        status = "partial"
    elif legacy_unverified:
        status = "legacy_unverified"
    elif win_overall == "complete":
        status = "verified_complete"
        verified = True
    elif origin == "events" and not raw_comp_present:
        status = "complete_by_origin"
    else:
        status = "unknown"

    dedup_issues: list[str] = []
    for iss in issues:
        if iss not in dedup_issues:
            dedup_issues.append(iss)

    agg_truncated = bool(
        win_overall in {"truncated", "incomplete"}
        or slice_partial
        or dim_issues
        or bc_status in {"truncated", "incomplete", "partial"}
    )
    if agg_truncated:
        _add_reason("aggregation_truncated")

    # Conservative planner-aligned remediation eligibility (strictly read-only)
    planner_would_retry = False
    planner_skips_completed = False
    if window_valid and coverage_available and coverage_rows and ws_dt is not None and we_dt is not None:
        by_pipeline: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for crow in coverage_rows:
            pkey = (
                str(crow.get("feature_version") or "v1"),
                str(crow.get("detector_id") or "default"),
            )
            by_pipeline.setdefault(pkey, []).append(crow)

        for prows in by_pipeline.values():
            cov_intervals: list[tuple[datetime, datetime]] = []
            inc_intervals: list[tuple[datetime, datetime]] = []
            for cr in prows:
                cs = _parse_utc_datetime_optional(cr.get("slice_start"))
                ce = _parse_utc_datetime_optional(cr.get("slice_end"))
                cst = str(cr.get("status") or "").strip().lower()
                if cs is None or ce is None or cs >= ce:
                    continue
                if cst in CheckpointManager.COVERED_SLICE_STATUSES:
                    cov_intervals.append((cs, ce))
                elif cst in _ALLOWED_COV_STATUSES:
                    inc_intervals.append((cs, ce))
            merged_cov = CheckpointManager._merge_intervals(cov_intervals)
            merged_inc = CheckpointManager._merge_intervals(inc_intervals)
            is_covered = any(cs <= ws_dt and ce >= we_dt for cs, ce in merged_cov)
            overlaps_inc = any(ws_dt < ie and we_dt > inc_s for inc_s, ie in merged_inc)
            if is_covered:
                planner_skips_completed = True
            elif overlaps_inc:
                planner_would_retry = True

    if status == "invalid_provenance":
        rem_elig = {
            "status": "not_applicable",
            "reason_code": "invalid_provenance",
            "automated_action_available": False,
        }
    elif status == "missing_window":
        rem_elig = {
            "status": "unknown",
            "reason_code": "missing_window",
            "automated_action_available": False,
        }
    elif status == "legacy_unverified" and not planner_would_retry:
        rem_elig = {
            "status": "unknown",
            "reason_code": "legacy_unverified",
            "automated_action_available": False,
        }
    elif status in {"verified_complete", "complete_by_origin"}:
        rem_elig = {
            "status": "not_needed",
            "reason_code": status,
            "automated_action_available": False,
        }
    elif status == "partial" or (status == "legacy_unverified" and planner_would_retry):
        if planner_would_retry:
            rem_elig = {
                "status": "eligible_retry",
                "reason_code": "retry_incomplete",
                "automated_action_available": False,
            }
        elif planner_skips_completed and agg_truncated:
            rem_elig = {
                "status": "requires_full_reaggregation",
                "reason_code": "aggregation_truncated_covered_slice",
                "automated_action_available": False,
            }
        else:
            rem_elig = {
                "status": "unknown",
                "reason_code": coverage_status if coverage_status != "available" else "unknown_remediation_state",
                "automated_action_available": False,
            }
    else:
        rem_elig = {
            "status": "unknown",
            "reason_code": "unknown_provenance",
            "automated_action_available": False,
        }

    return {
        "status": status,
        "origin": origin,
        "verified": verified,
        "legacy_unverified": legacy_unverified,
        "issues": dedup_issues,
        "coverage_status": coverage_status,
        "metadata_valid": metadata_valid,
        "window_valid": window_valid,
        "coverage_diagnostics": {
            "coverage_status": coverage_status,
            "reason_codes": reason_codes,
            "events_matched": events_matched_total,
            "buckets_written": buckets_written_total,
            "missing_dimensions": sorted(missing_dims),
        },
        "remediation_eligibility": rem_elig,
    }


class AnalyticsQueryService:
    """Provides parameterized read queries across UEBA local SQLite stores."""

    def __init__(
        self,
        db_path: Path,
        checkpoint_db_path: Optional[Path] = None,
        identity_vault: Optional[IdentityVault] = None,
        hmac_key: Optional[str] = None,
    ):
        self.db_path = Path(db_path).expanduser()
        self.checkpoint_db_path = (
            Path(checkpoint_db_path).expanduser()
            if checkpoint_db_path is not None
            else self.db_path
        )
        self.identity_vault = identity_vault
        if hmac_key is not None and len(hmac_key.encode("utf-8")) >= 32:
            self._hmac_key: Optional[bytes] = hmac_key.encode("utf-8")
        else:
            self._hmac_key = None

    def _hash_entity_id(self, value: str) -> Optional[str]:
        clean = str(value).strip()
        if not clean:
            return None
        if self.identity_vault is not None:
            return self.identity_vault.hash_entity(clean)
        if self._hmac_key is not None:
            msg = f"entity:{clean}".encode("utf-8")
            return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()
        return None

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

    _BEHAVIORAL_ENTITY_GROUPS: dict[str, tuple[str, ...]] = {
        "user": ("user", "human_user", "service_account", "privileged_account"),
        "human_user": ("human_user",),
        "service_account": ("service_account",),
        "privileged_account": ("privileged_account",),
        "host": ("host", "workstation", "server"),
        "workstation": ("workstation",),
        "server": ("server",),
        "network": ("network", "network_endpoint"),
        "network_endpoint": ("network_endpoint",),
        "process": ("process",),
        "file": ("file", "file_resource"),
        "file_resource": ("file_resource",),
        "application": ("application",),
    }

    _VALID_SEVERITIES = frozenset({"informational", "low", "medium", "high", "critical"})

    def _resolve_entity_filter_hashes(
        self,
        raw_value: str,
        *,
        coarse_type: str,
        include_labels: bool,
    ) -> set[str]:
        cleaned = raw_value.strip()
        if not cleaned:
            return set()
        if re.fullmatch(r"[a-f0-9]{64}", cleaned.lower()):
            return {cleaned.lower()}

        hashes: set[str] = set()
        if include_labels and self.identity_vault is not None and self.identity_vault.enabled:
            vault_query = cleaned
            if coarse_type == "network":
                norm_ip_v = normalize_ip(cleaned)
                if norm_ip_v:
                    vault_query = norm_ip_v
            hashes.update(self.identity_vault.search_hashes(vault_query, coarse_type=coarse_type, limit=200))

        # Exact pseudonym fallback even when Identity Vault label resolution is disabled
        candidates = [cleaned, cleaned.casefold()]
        if coarse_type == "network":
            norm_ip_v = normalize_ip(cleaned)
            if norm_ip_v:
                candidates.append(norm_ip_v)
        for cand in candidates:
            h = self._hash_entity_id(cand)
            if h:
                hashes.add(h)
        return hashes

    @staticmethod
    def _parse_completeness_from_row(
        raw_agg_dist: Optional[str],
        aggregation_origin: Optional[str],
        baseline_comp: dict[str, Any],
    ) -> Optional[dict[str, Any]]:
        comp: Optional[dict[str, Any]] = None
        if raw_agg_dist:
            try:
                parsed = json.loads(raw_agg_dist)
                if isinstance(parsed, dict) and isinstance(parsed.get("__completeness__"), dict):
                    comp = parsed["__completeness__"]
            except Exception:
                comp = None
        if comp is None and aggregation_origin is not None:
            origin = str(aggregation_origin).strip().lower()
            if origin == "es_aggregation":
                comp = {"overall": "unknown", "legacy_unverified": True}
            elif origin == "events":
                comp = {"overall": "complete"}
        if isinstance(baseline_comp.get("aggregation_completeness"), dict):
            bc_comp = baseline_comp["aggregation_completeness"]
            if comp is None:
                comp = dict(bc_comp)
            else:
                comp = {**comp, "rule_context": bc_comp}
        return comp

    def _build_behavioral_where(
        self,
        *,
        category: Optional[str] = None,
        anomaly_type: Optional[str] = None,
        severity: Optional[str] = None,
        source_id: Optional[str] = None,
        entity_type: Optional[str] = None,
        user: Optional[str] = None,
        ip: Optional[str] = None,
        host: Optional[str] = None,
        search: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        include_labels: bool = False,
    ) -> tuple[str, list[Any]]:
        start_iso, end_iso = _normalize_time_bounds(start_time, end_time)

        clauses: list[str] = []
        params: list[Any] = []

        # Constrain to registered behavioral activity types (intersected with category/anomaly_type)
        allowed_types = set(ANOMALY_TYPE_TO_CATEGORY.keys())
        resolved_cat = resolve_behavioral_category(category)
        if resolved_cat is not None:
            cat_types = set(BEHAVIORAL_ACTIVITY_CATEGORIES[resolved_cat]["anomaly_types"])
            allowed_types &= cat_types

        if anomaly_type is not None and str(anomaly_type).strip():
            norm_atype = str(anomaly_type).strip().lower()
            if norm_atype not in ANOMALY_TYPE_TO_CATEGORY:
                raise ValueError(f"Unknown behavioral activity anomaly_type: {anomaly_type}")
            allowed_types &= {norm_atype}

        if not allowed_types:
            clauses.append("1 = 0")
        else:
            sorted_types = sorted(allowed_types)
            ph = ",".join("?" for _ in sorted_types)
            clauses.append(f"anomaly_type IN ({ph})")
            params.extend(sorted_types)

        if severity is not None and str(severity).strip():
            norm_sev = str(severity).strip().lower()
            if norm_sev not in self._VALID_SEVERITIES:
                raise ValueError(f"Invalid severity: {severity}")
            clauses.append("severity = ?")
            params.append(norm_sev)

        if source_id is not None and str(source_id).strip():
            norm_src = str(source_id).strip().lower()
            if norm_src not in get_all_sources():
                raise ValueError(f"Unknown source_id: {source_id}")
            clauses.append("source_id = ?")
            params.append(norm_src)

        if entity_type is not None and str(entity_type).strip():
            norm_et = str(entity_type).strip().lower()
            group = self._BEHAVIORAL_ENTITY_GROUPS.get(norm_et)
            if group is None:
                raise ValueError(f"Unsupported entity_type: {entity_type}")
            ph = ",".join("?" for _ in group)
            clauses.append(f"entity_type IN ({ph})")
            params.extend(group)

        for val, coarse_t, ent_group_key in (
            (user, "user", "user"),
            (ip, "network", "network"),
            (host, "host", "host"),
        ):
            if val is not None and str(val).strip():
                group = self._BEHAVIORAL_ENTITY_GROUPS[ent_group_key]
                ph_t = ",".join("?" for _ in group)
                clauses.append(f"entity_type IN ({ph_t})")
                params.extend(group)

                matched = self._resolve_entity_filter_hashes(
                    val,
                    coarse_type=coarse_t,
                    include_labels=include_labels,
                )
                if not matched:
                    clauses.append("1 = 0")
                else:
                    sorted_h = sorted(matched)
                    ph_h = ",".join("?" for _ in sorted_h)
                    clauses.append(f"entity_key_hash IN ({ph_h})")
                    params.extend(sorted_h)

        if search is not None and str(search).strip():
            cleaned_s = str(search).strip().lower()
            search_hashes: set[str] = set()
            if include_labels and self.identity_vault is not None and self.identity_vault.enabled:
                search_hashes.update(self.identity_vault.search_hashes(search, limit=200))
            for cand in {search.strip(), cleaned_s}:
                h = self._hash_entity_id(cand)
                if h:
                    search_hashes.add(h)
            norm_ip_s = normalize_ip(cleaned_s)
            if norm_ip_s:
                h_ip = self._hash_entity_id(norm_ip_s)
                if h_ip:
                    search_hashes.add(h_ip)

            escaped_s = (
                cleaned_s
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            like_pat = f"%{escaped_s}%"
            sub_clauses = [
                "entity_key_hash LIKE ? ESCAPE '\\'",
                "anomaly_type LIKE ? ESCAPE '\\'",
                "source_id LIKE ? ESCAPE '\\'",
            ]
            sub_params: list[Any] = [f"{escaped_s}%", like_pat, like_pat]
            if search_hashes:
                sorted_sh = sorted(search_hashes)
                ph_sh = ",".join("?" for _ in sorted_sh)
                sub_clauses.append(f"entity_key_hash IN ({ph_sh})")
                sub_params.extend(sorted_sh)
            clauses.append(f"({' OR '.join(sub_clauses)})")
            params.extend(sub_params)

        if start_iso is not None:
            clauses.append("REPLACE(window_start, 'Z', '+00:00') >= ?")
            params.append(start_iso)
        if end_iso is not None:
            clauses.append("REPLACE(window_start, 'Z', '+00:00') < ?")
            params.append(end_iso)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    @staticmethod
    def _empty_behavioral_summaries() -> dict[str, Any]:
        return {
            "total_matching": 0,
            "by_category": {
                cat_id: {"label": str(spec["label"]), "count": 0}
                for cat_id, spec in BEHAVIORAL_ACTIVITY_CATEGORIES.items()
            },
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "informational": 0,
            },
            "by_quality": {
                "verified_complete": 0,
                "complete_by_origin": 0,
                "partial": 0,
                "legacy_unverified": 0,
                "missing_window": 0,
                "invalid_provenance": 0,
                "unknown": 0,
                "unavailable": 0,
            },
        }

    _VALID_BUCKET_MINUTES = frozenset({15, 60, 360, 1440})

    @classmethod
    def _resolve_behavioral_bucket_minutes(
        cls,
        start_time: Optional[str],
        end_time: Optional[str],
        requested: Optional[int],
    ) -> int:
        if requested is not None:
            if requested not in cls._VALID_BUCKET_MINUTES:
                raise ValueError("bucket_minutes must be one of 15, 60, 360, 1440.")
            return requested
        s_dt = _parse_utc_bound(start_time, "start_time")
        e_dt = _parse_utc_bound(end_time, "end_time")
        if s_dt is not None and e_dt is not None:
            span_hours = (e_dt - s_dt).total_seconds() / 3600.0
            if span_hours <= 36.0:
                return 60
            if span_hours <= 24.0 * 10.0:
                return 360
        return 1440

    def _load_behavioral_coverage_rows(
        self,
        windows_needed: list[tuple[str, str, str]],
    ) -> tuple[bool, dict[tuple[str, str, str], list[dict[str, Any]]]]:
        """
        Batch-load overlapping `analysis_coverage` records from `self.checkpoint_db_path`
        using a single parameterized SQL query (zero N+1 queries, read-only).
        """
        if self.checkpoint_db_path is None or not self.checkpoint_db_path.exists():
            return False, {}

        seen_targets: set[tuple[str, str, str]] = set()
        parsed_targets: list[tuple[str, str, str, datetime, datetime]] = []
        for sid, ws, we in windows_needed:
            key_t = (sid, ws, we)
            if key_t in seen_targets:
                continue
            seen_targets.add(key_t)
            ws_dt = _parse_utc_datetime_optional(ws)
            we_dt = _parse_utc_datetime_optional(we)
            if sid and ws_dt is not None and we_dt is not None and ws_dt < we_dt:
                parsed_targets.append((sid, ws, we, ws_dt, we_dt))

        with self._db_session(self.checkpoint_db_path) as cp_conn:
            if not self._table_exists(cp_conn, "analysis_coverage"):
                return False, {}
            if not parsed_targets:
                return True, {}

            sources = sorted({t[0] for t in parsed_targets})
            min_start = min(t[3] for t in parsed_targets).isoformat()
            max_end = max(t[4] for t in parsed_targets).isoformat()
            ph_s = ",".join("?" for _ in sources)
            cov_rows = cp_conn.execute(
                f"""
                SELECT source_id, feature_version, detector_id,
                       slice_start, slice_end, status,
                       events_matched, buckets_written, missing_fields_json
                FROM analysis_coverage
                WHERE source_id IN ({ph_s})
                  AND REPLACE(slice_start, 'Z', '+00:00') < ?
                  AND REPLACE(slice_end, 'Z', '+00:00') > ?
                """,
                (*sources, max_end, min_start),
            ).fetchall()

        rows_by_source: dict[str, list[dict[str, Any]]] = {}
        for cr in cov_rows:
            row_dict = {
                "source_id": str(cr["source_id"]),
                "feature_version": cr["feature_version"],
                "detector_id": cr["detector_id"],
                "slice_start": cr["slice_start"],
                "slice_end": cr["slice_end"],
                "status": cr["status"],
                "events_matched": cr["events_matched"],
                "buckets_written": cr["buckets_written"],
                "missing_fields_json": cr["missing_fields_json"],
                "_start_dt": _parse_utc_datetime_optional(cr["slice_start"]),
                "_end_dt": _parse_utc_datetime_optional(cr["slice_end"]),
            }
            rows_by_source.setdefault(row_dict["source_id"], []).append(row_dict)

        coverage_by_key: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for sid, ws, we, ws_dt, we_dt in parsed_targets:
            matched: list[dict[str, Any]] = []
            for cr in rows_by_source.get(sid, ()):
                cs = cr["_start_dt"]
                ce = cr["_end_dt"]
                if cs is None or ce is None or cs >= ce:
                    matched.append({
                        "feature_version": cr["feature_version"],
                        "detector_id": cr["detector_id"],
                        "slice_start": cr["slice_start"],
                        "slice_end": cr["slice_end"],
                        "status": cr["status"],
                        "events_matched": cr["events_matched"],
                        "buckets_written": cr["buckets_written"],
                        "missing_fields_json": cr["missing_fields_json"],
                    })
                elif cs < we_dt and ce > ws_dt:
                    matched.append({
                        "feature_version": cr["feature_version"],
                        "detector_id": cr["detector_id"],
                        "slice_start": cr["slice_start"],
                        "slice_end": cr["slice_end"],
                        "status": cr["status"],
                        "events_matched": cr["events_matched"],
                        "buckets_written": cr["buckets_written"],
                        "missing_fields_json": cr["missing_fields_json"],
                    })
            coverage_by_key[(sid, ws, we)] = matched

        return True, coverage_by_key

    def list_behavioral_activity(
        self,
        *,
        category: Optional[str] = None,
        anomaly_type: Optional[str] = None,
        severity: Optional[str] = None,
        source_id: Optional[str] = None,
        entity_type: Optional[str] = None,
        user: Optional[str] = None,
        ip: Optional[str] = None,
        host: Optional[str] = None,
        search: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        bucket_minutes: Optional[int] = None,
        quality_status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        include_labels: bool = False,
    ) -> dict[str, Any]:
        """List persisted behavioral activity findings with summaries, timeline, pagination, and safe enrichment."""
        if limit < 1 or limit > 200:
            raise ValueError("limit must be between 1 and 200.")
        if offset < 0 or offset > 10000:
            raise ValueError("offset must be between 0 and 10000.")
        norm_quality_filter: Optional[str] = None
        if quality_status is not None and str(quality_status).strip():
            norm_quality_filter = str(quality_status).strip().lower()
            if norm_quality_filter not in _ALLOWED_QUALITY_STATUSES:
                raise ValueError(f"Invalid quality_status: {quality_status}")
        resolved_bucket_minutes = self._resolve_behavioral_bucket_minutes(
            start_time, end_time, bucket_minutes
        )

        where_sql, params = self._build_behavioral_where(
            category=category,
            anomaly_type=anomaly_type,
            severity=severity,
            source_id=source_id,
            entity_type=entity_type,
            user=user,
            ip=ip,
            host=host,
            search=search,
            start_time=start_time,
            end_time=end_time,
            include_labels=include_labels,
        )

        summaries = self._empty_behavioral_summaries()
        if not self.db_path.exists():
            return {
                "activities": [],
                "count": 0,
                "total": 0,
                "limit": limit,
                "offset": offset,
                "has_more": False,
                "pagination": {
                    "limit": limit,
                    "offset": offset,
                    "total": 0,
                    "returned": 0,
                    "has_more": False,
                },
                "summaries": summaries,
                "timeline": [],
                "timeline_bucket_minutes": resolved_bucket_minutes,
            }

        with self._db_session() as conn:
            if not self._table_exists(conn, "anomalies"):
                return {
                    "activities": [],
                    "count": 0,
                    "total": 0,
                    "limit": limit,
                    "offset": offset,
                    "has_more": False,
                    "pagination": {
                        "limit": limit,
                        "offset": offset,
                        "total": 0,
                        "returned": 0,
                        "has_more": False,
                    },
                    "summaries": summaries,
                }

            sum_rows = conn.execute(
                f"""
                SELECT anomaly_type, severity, COUNT(*) AS cnt
                FROM anomalies
                {where_sql}
                GROUP BY anomaly_type, severity
                """,
                tuple(params),
            ).fetchall()

            all_meta_rows = conn.execute(
                f"""
                SELECT anomaly_id, anomaly_type, source_id, entity_type, entity_key_hash,
                       window_start, window_end, severity, baseline_comparison_json
                FROM anomalies
                {where_sql}
                ORDER BY REPLACE(window_start, 'Z', '+00:00') DESC,
                         REPLACE(detected_at, 'Z', '+00:00') DESC,
                         anomaly_id ASC
                """,
                tuple(params),
            ).fetchall()

            comp_by_win: dict[tuple[str, str, str, str], dict[str, Any]] = {}
            win_rows_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}
            if all_meta_rows and self._table_exists(conn, "entity_behavioral_windows"):
                win_cols = {
                    c[1]
                    for c in conn.execute("PRAGMA table_info(entity_behavioral_windows)").fetchall()
                }
                extra_wcols = ""
                if "agg_distinct_counts_json" in win_cols:
                    extra_wcols += ", agg_distinct_counts_json"
                if "aggregation_origin" in win_cols:
                    extra_wcols += ", aggregation_origin"
                meta_sources = sorted({str(r["source_id"]) for r in all_meta_rows})
                ph_ms = ",".join("?" for _ in meta_sources)
                wrows = conn.execute(
                    f"""
                    SELECT source_id, entity_type, entity_key_hash,
                           window_minutes, window_start, window_end{extra_wcols}
                    FROM entity_behavioral_windows
                    WHERE window_minutes = 15
                      AND source_id IN ({ph_ms})
                    """,
                    tuple(meta_sources),
                ).fetchall()
                for wr in wrows:
                    wdict = dict(wr)
                    wkey = (
                        str(wdict["source_id"]),
                        str(wdict["entity_type"]),
                        str(wdict["entity_key_hash"]),
                        str(wdict["window_start"]),
                    )
                    win_rows_by_key[wkey] = wdict
                    if "agg_distinct_counts_json" in win_cols and "aggregation_origin" in win_cols:
                        comp = self._parse_completeness_from_row(
                            wdict.get("agg_distinct_counts_json"),
                            wdict.get("aggregation_origin"),
                            {},
                        )
                        if comp is not None:
                            comp_by_win[wkey] = comp

            coverage_available, coverage_by_key = self._load_behavioral_coverage_rows(
                [(str(r["source_id"]), str(r["window_start"]), str(r["window_end"])) for r in all_meta_rows]
            )

            dq_by_id: dict[str, dict[str, Any]] = {}
            filtered_meta_rows: list[Any] = []
            for mr in all_meta_rows:
                raw_bc_m = mr["baseline_comparison_json"]
                try:
                    bc_m = json.loads(raw_bc_m) if raw_bc_m else {}
                except Exception:
                    bc_m = {}
                if not isinstance(bc_m, dict):
                    bc_m = {}
                etype_m = str(mr["entity_type"])
                coarse_m = "network" if etype_m == "network_endpoint" else (
                    "user" if etype_m in {"human_user", "service_account", "privileged_account"} else (
                        "host" if etype_m in {"workstation", "server"} else etype_m
                    )
                )
                exact_wk = (str(mr["source_id"]), etype_m, str(mr["entity_key_hash"]), str(mr["window_start"]))
                coarse_wk = (str(mr["source_id"]), coarse_m, str(mr["entity_key_hash"]), str(mr["window_start"]))
                matched_wr = win_rows_by_key.get(exact_wk) or win_rows_by_key.get(coarse_wk)
                cov_k = (str(mr["source_id"]), str(mr["window_start"]), str(mr["window_end"]))
                dq = _evaluate_activity_data_quality(
                    anomaly_window_start=mr["window_start"],
                    anomaly_window_end=mr["window_end"],
                    window_row=matched_wr,
                    baseline_comparison=bc_m,
                    coverage_available=coverage_available,
                    coverage_rows=coverage_by_key.get(cov_k, []),
                )
                aid_m = str(mr["anomaly_id"])
                dq_by_id[aid_m] = dq
                dq_st = str(dq.get("status") or "unavailable")
                if dq_st in summaries["by_quality"]:
                    summaries["by_quality"][dq_st] += 1
                else:
                    summaries["by_quality"]["unavailable"] += 1

                if norm_quality_filter is None or dq_st == norm_quality_filter:
                    filtered_meta_rows.append(mr)

            bucket_sec = resolved_bucket_minutes * 60
            buckets_map: dict[int, dict[str, Any]] = {}
            if norm_quality_filter is None:
                timeline_rows = conn.execute(
                    f"""
                    SELECT (CAST(strftime('%s', REPLACE(window_start, 'Z', '+00:00')) AS INTEGER) / ?) * ? AS bucket_epoch,
                           severity,
                           COUNT(*) AS cnt
                    FROM anomalies
                    {where_sql}
                    GROUP BY bucket_epoch, severity
                    ORDER BY bucket_epoch ASC
                    """,
                    (bucket_sec, bucket_sec, *params),
                ).fetchall()

                total = 0
                for srow in sum_rows:
                    cnt = int(srow["cnt"])
                    total += cnt
                    cat_id = ANOMALY_TYPE_TO_CATEGORY.get(str(srow["anomaly_type"]))
                    if cat_id and cat_id in summaries["by_category"]:
                        summaries["by_category"][cat_id]["count"] += cnt
                    sev_k = str(srow["severity"] or "").strip().lower()
                    if sev_k in summaries["by_severity"]:
                        summaries["by_severity"][sev_k] += cnt
                summaries["total_matching"] = total

                page_rows = conn.execute(
                    f"""
                    SELECT anomaly_id, detector_type, anomaly_type, source_id,
                           entity_type, entity_key_hash, window_start, window_end,
                           severity, score, confidence, reason,
                           feature_deviations_json, baseline_comparison_json,
                           detected_at
                    FROM anomalies
                    {where_sql}
                    ORDER BY REPLACE(window_start, 'Z', '+00:00') DESC,
                             REPLACE(detected_at, 'Z', '+00:00') DESC,
                             anomaly_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (*params, limit, offset),
                ).fetchall()

                for trow in timeline_rows:
                    raw_ep = trow["bucket_epoch"]
                    if raw_ep is None:
                        continue
                    ep = int(raw_ep)
                    entry = buckets_map.get(ep)
                    if entry is None:
                        entry = {
                            "bucket_start": datetime.fromtimestamp(ep, tz=timezone.utc).isoformat(),
                            "critical": 0,
                            "high": 0,
                            "medium": 0,
                            "low": 0,
                            "informational": 0,
                            "total": 0,
                        }
                        buckets_map[ep] = entry
                    sev_t = str(trow["severity"] or "").strip().lower()
                    cnt_t = int(trow["cnt"])
                    if sev_t in self._VALID_SEVERITIES:
                        entry[sev_t] += cnt_t
                    entry["total"] += cnt_t
            else:
                total = len(filtered_meta_rows)
                summaries["total_matching"] = total
                for mr in filtered_meta_rows:
                    cat_id = ANOMALY_TYPE_TO_CATEGORY.get(str(mr["anomaly_type"]))
                    if cat_id and cat_id in summaries["by_category"]:
                        summaries["by_category"][cat_id]["count"] += 1
                    sev_k = str(mr["severity"] or "").strip().lower()
                    if sev_k in summaries["by_severity"]:
                        summaries["by_severity"][sev_k] += 1
                    ws_dt_t = _parse_utc_datetime_optional(mr["window_start"])
                    if ws_dt_t is not None:
                        ep = (int(ws_dt_t.timestamp()) // bucket_sec) * bucket_sec
                        entry = buckets_map.get(ep)
                        if entry is None:
                            entry = {
                                "bucket_start": datetime.fromtimestamp(ep, tz=timezone.utc).isoformat(),
                                "critical": 0,
                                "high": 0,
                                "medium": 0,
                                "low": 0,
                                "informational": 0,
                                "total": 0,
                            }
                            buckets_map[ep] = entry
                        if sev_k in self._VALID_SEVERITIES:
                            entry[sev_k] += 1
                        entry["total"] += 1

                page_slice_ids = [str(mr["anomaly_id"]) for mr in filtered_meta_rows[offset : offset + limit]]
                if page_slice_ids:
                    ph_id = ",".join("?" for _ in page_slice_ids)
                    raw_page = conn.execute(
                        f"""
                        SELECT anomaly_id, detector_type, anomaly_type, source_id,
                               entity_type, entity_key_hash, window_start, window_end,
                               severity, score, confidence, reason,
                               feature_deviations_json, baseline_comparison_json,
                               detected_at
                        FROM anomalies
                        WHERE anomaly_id IN ({ph_id})
                        """,
                        tuple(page_slice_ids),
                    ).fetchall()
                    by_pid = {str(pr["anomaly_id"]): pr for pr in raw_page}
                    page_rows = [by_pid[pid] for pid in page_slice_ids if pid in by_pid]
                else:
                    page_rows = []

        activities: list[dict[str, Any]] = []
        for r in page_rows:
            item = dict(r)
            cat_meta = get_behavioral_category_metadata(str(item["anomaly_type"]))
            if cat_meta is not None:
                item.update(cat_meta)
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
            if not isinstance(bc, dict):
                bc = {}
            item["baseline_comparison"] = bc
            item["mitre_attack"] = bc.get("mitre_attack") or MITRE_ATTACK_MAP.get(str(item["anomaly_type"]))

            coarse_ent = "network" if item["entity_type"] == "network_endpoint" else (
                "user" if item["entity_type"] in {"human_user", "service_account", "privileged_account"} else (
                    "host" if item["entity_type"] in {"workstation", "server"} else str(item["entity_type"])
                )
            )
            exact_wkey = (str(item["source_id"]), str(item["entity_type"]), str(item["entity_key_hash"]), str(item["window_start"]))
            coarse_wkey = (str(item["source_id"]), coarse_ent, str(item["entity_key_hash"]), str(item["window_start"]))
            win_comp = comp_by_win.get(exact_wkey) or comp_by_win.get(coarse_wkey)
            if win_comp is not None or isinstance(bc.get("aggregation_completeness"), dict):
                merged_comp = dict(win_comp) if win_comp is not None else {}
                if isinstance(bc.get("aggregation_completeness"), dict):
                    if not merged_comp:
                        merged_comp = dict(bc["aggregation_completeness"])
                    else:
                        merged_comp["rule_context"] = bc["aggregation_completeness"]
                item["aggregation_completeness"] = merged_comp

            item["data_quality"] = dq_by_id.get(str(item["anomaly_id"]))
            activities.append(item)

        # If both bounds are provided and total buckets <= 200, include genuine 0-count intervals
        timeline: list[dict[str, Any]] = []
        if total > 0:
            s_bound = _parse_utc_bound(start_time, "start_time")
            e_bound = _parse_utc_bound(end_time, "end_time")
            if s_bound is not None and e_bound is not None:
                s_ep = (int(s_bound.timestamp()) // bucket_sec) * bucket_sec
                e_ep = int(e_bound.timestamp())
                grid_count = max(0, (e_ep - s_ep + bucket_sec - 1) // bucket_sec)
                if 1 <= grid_count <= 200:
                    for ep in range(s_ep, s_ep + grid_count * bucket_sec, bucket_sec):
                        if ep >= e_ep:
                            break
                        timeline.append(
                            buckets_map.get(
                                ep,
                                {
                                    "bucket_start": datetime.fromtimestamp(ep, tz=timezone.utc).isoformat(),
                                    "critical": 0,
                                    "high": 0,
                                    "medium": 0,
                                    "low": 0,
                                    "informational": 0,
                                    "total": 0,
                                },
                            )
                        )
            if not timeline:
                timeline = [buckets_map[ep] for ep in sorted(buckets_map.keys())]

        self._attach_labels_to_items(activities, include_labels=include_labels)
        has_more = (offset + len(activities)) < total
        return {
            "activities": activities,
            "count": len(activities),
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "pagination": {
                "limit": limit,
                "offset": offset,
                "total": total,
                "returned": len(activities),
                "has_more": has_more,
            },
            "summaries": summaries,
            "timeline": timeline,
            "timeline_bucket_minutes": resolved_bucket_minutes,
        }

    def get_behavioral_activity_detail(
        self,
        activity_id: str,
        *,
        include_labels: bool = False,
    ) -> Optional[dict[str, Any]]:
        """Retrieve a single behavioral activity finding and safe investigation context."""
        if not self.db_path.exists():
            return None

        with self._db_session() as conn:
            if not self._table_exists(conn, "anomalies"):
                return None

            row = conn.execute(
                "SELECT * FROM anomalies WHERE anomaly_id = ?",
                (activity_id,),
            ).fetchone()
            if row is None:
                return None

            item = dict(row)
            cat_meta = get_behavioral_category_metadata(str(item["anomaly_type"]))
            if cat_meta is None:
                return None
            item.update(cat_meta)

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
            if not isinstance(bc, dict):
                bc = {}
            item["baseline_comparison"] = bc
            item["mitre_attack"] = bc.get("mitre_attack") or MITRE_ATTACK_MAP.get(str(item["anomaly_type"]))

            ehash = str(item["entity_key_hash"])
            sid = str(item["source_id"])
            etype = str(item["entity_type"])
            wstart = str(item["window_start"])

            coarse_ent = "network" if etype == "network_endpoint" else (
                "user" if etype in {"human_user", "service_account", "privileged_account"} else (
                    "host" if etype in {"workstation", "server"} else etype
                )
            )

            win_summary: Optional[dict[str, Any]] = None
            raw_agg_dist: Optional[str] = None
            agg_origin: Optional[str] = None
            wrow_dict: Optional[dict[str, Any]] = None
            if self._table_exists(conn, "entity_behavioral_windows"):
                win_cols = {
                    c[1]
                    for c in conn.execute("PRAGMA table_info(entity_behavioral_windows)").fetchall()
                }
                extra = ""
                if "agg_distinct_counts_json" in win_cols:
                    extra += ", agg_distinct_counts_json"
                if "aggregation_origin" in win_cols:
                    extra += ", aggregation_origin"
                wrow = conn.execute(
                    f"""
                    SELECT event_count, counters_json, window_minutes, window_start, window_end{extra}
                    FROM entity_behavioral_windows
                    WHERE source_id = ?
                      AND entity_key_hash = ?
                      AND window_start = ?
                      AND window_minutes = 15
                      AND entity_type IN (?, ?)
                    ORDER BY CASE WHEN entity_type = ? THEN 0 ELSE 1 END
                    LIMIT 1
                    """,
                    (sid, ehash, wstart, etype, coarse_ent, etype),
                ).fetchone()
                if wrow is not None:
                    wrow_dict = dict(wrow)
                    raw_agg_dist = wrow["agg_distinct_counts_json"] if "agg_distinct_counts_json" in win_cols else None
                    agg_origin = wrow["aggregation_origin"] if "aggregation_origin" in win_cols else None
                    distinct_counts: dict[str, int] = {}
                    if self._table_exists(conn, "entity_window_distinct_sets"):
                        for dr in conn.execute(
                            """
                            SELECT metric_name, COUNT(*) AS cnt
                            FROM entity_window_distinct_sets
                            WHERE source_id = ?
                              AND entity_key_hash = ?
                              AND window_start = ?
                              AND window_minutes = 15
                              AND entity_type IN (?, ?)
                            GROUP BY metric_name
                            """,
                            (sid, ehash, wstart, etype, coarse_ent),
                        ).fetchall():
                            distinct_counts[str(dr["metric_name"])] = int(dr["cnt"])
                    if raw_agg_dist:
                        try:
                            parsed_ad = json.loads(raw_agg_dist)
                            if isinstance(parsed_ad, dict):
                                for dk, dv in parsed_ad.items():
                                    if not str(dk).startswith("__") and not isinstance(dv, bool) and isinstance(dv, (int, float)):
                                        distinct_counts[str(dk)] = int(dv)
                        except Exception:
                            pass
                    try:
                        counters_val = json.loads(wrow["counters_json"])
                    except Exception:
                        counters_val = {}
                    win_summary = {
                        "window_minutes": int(wrow["window_minutes"]),
                        "event_count": int(wrow["event_count"]),
                        "counters": counters_val,
                        "distinct_counts": distinct_counts,
                        "aggregation_origin": agg_origin or "events",
                    }

            item["aggregation_completeness"] = self._parse_completeness_from_row(
                raw_agg_dist, agg_origin, bc
            )
            item["window_summary"] = win_summary

            cov_avail, cov_map = self._load_behavioral_coverage_rows(
                [(sid, wstart, str(item["window_end"]))]
            )
            item["data_quality"] = _evaluate_activity_data_quality(
                anomaly_window_start=wstart,
                anomaly_window_end=item.get("window_end"),
                window_row=wrow_dict,
                baseline_comparison=bc,
                coverage_available=cov_avail,
                coverage_rows=cov_map.get((sid, wstart, str(item["window_end"])), []),
            )

            entity_context: dict[str, Any] = {
                "entity_key_hash": ehash,
                "entity_type": etype,
                "classifications": [],
                "risk_score": None,
                "risk_level": None,
            }
            if self._table_exists(conn, "entity_registry"):
                erows = conn.execute(
                    "SELECT entity_type FROM entity_registry WHERE entity_key_hash = ?",
                    (ehash,),
                ).fetchall()
                entity_context["classifications"] = [str(er["entity_type"]) for er in erows]
            if self._table_exists(conn, "entity_risk_scores"):
                rrow = conn.execute(
                    """
                    SELECT risk_score, risk_level
                    FROM entity_risk_scores
                    WHERE entity_key_hash = ?
                    ORDER BY risk_score DESC
                    LIMIT 1
                    """,
                    (ehash,),
                ).fetchone()
                if rrow is not None:
                    entity_context["risk_score"] = float(rrow["risk_score"])
                    entity_context["risk_level"] = str(rrow["risk_level"])
            item["entity_context"] = entity_context

            related_alerts: list[dict[str, Any]] = []
            if self._table_exists(conn, "alerts"):
                arows = conn.execute(
                    """
                    SELECT alert_id, title, severity, status, created_at, updated_at, related_anomaly_ids_json
                    FROM alerts
                    WHERE entity_key_hash = ?
                    ORDER BY updated_at DESC
                    LIMIT 100
                    """,
                    (ehash,),
                ).fetchall()
                for ar in arows:
                    try:
                        rel_ids = json.loads(ar["related_anomaly_ids_json"] or "[]")
                    except Exception:
                        rel_ids = []
                    if activity_id in rel_ids:
                        related_alerts.append({
                            "alert_id": str(ar["alert_id"]),
                            "title": str(ar["title"]),
                            "severity": str(ar["severity"]),
                            "status": str(ar["status"]),
                            "created_at": str(ar["created_at"]),
                            "updated_at": str(ar["updated_at"]),
                        })
            item["related_alerts"] = related_alerts

        self._attach_labels_to_items([item], include_labels=include_labels)
        return item
