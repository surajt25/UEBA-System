"""
UEBA-VELOX: Aggregation-First Elasticsearch Extraction & Evidence Engine.

Performs read-only, time-bounded `size: 0` Elasticsearch aggregations using
paginated `composite` buckets so no entities are silently dropped by top-N limits,
verifies approximate distinct counts near rule thresholds, checks field
availability via `field_caps`, and provides narrow PIT/search_after evidence
queries for analyst drilldown without persisting raw event payloads.
"""

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import logging
from typing import Any, Callable, Optional

from config.settings import settings
from detection.rule_engine import RuleConfig
from entities.entity_registry import EntityRegistry
from entities.entity_resolver import EntityResolver
from entities.identity_vault import IdentityVault
from extraction.es_client import get_es_client
from extraction.pagination import iter_search_batches_with_meta
from extraction.query_builder import build_source_query
from extraction.source_registry import get_source
from features.endpoint import (
    DEFAULT_SCRIPT_INTERPRETERS,
    DEFAULT_SUSPICIOUS_PARENTS,
    _DISCOVERY_PROC_EXACT,
    classify_discovery_command,
)
from features.file_access import DEFAULT_SENSITIVE_PATH_MARKERS, FileFeatureExtractor
from normalization.validators import extract_basename, is_internal_ip, normalize_ip, split_domain_user
from storage.feature_store import FeatureStore

logger = logging.getLogger(__name__)


SOURCE_CANDIDATE_FIELDS: dict[str, tuple[str, ...]] = {
    "authentication": (
        "@timestamp",
        "event.code",
        "event.outcome",
        "event.category",
        "user.name",
        "user.name.keyword",
        "user.domain",
        "user.domain.keyword",
        "winlog.event_data.TargetUserName",
        "winlog.event_data.TargetUserName.keyword",
        "winlog.event_data.TargetDomainName",
        "winlog.event_data.TargetDomainName.keyword",
        "winlog.event_data.SubjectUserName",
        "winlog.event_data.SubjectUserName.keyword",
        "winlog.event_data.SubjectDomainName",
        "winlog.event_data.SubjectDomainName.keyword",
        "winlog.event_data.LogonType",
        "winlog.event_data.IpAddress",
        "winlog.event_data.WorkstationName",
        "source.ip",
        "host.name",
        "host.name.keyword",
        "host.hostname",
    ),
    "firewall": (
        "@timestamp",
        "event.code",
        "event.outcome",
        "event.action",
        "host.name",
        "host.name.keyword",
        "host.hostname",
        "source.ip",
        "source.address",
        "destination.ip",
        "destination.address",
        "destination.port",
        "winlog.event_data.SourceAddress",
        "winlog.event_data.DestAddress",
        "winlog.event_data.DestPort",
        "network.direction",
        "network.bytes",
        "source.bytes",
        "destination.bytes",
    ),
    "iis_access": (
        "@timestamp",
        "event.category",
        "event.outcome",
        "source.ip",
        "host.name",
        "host.name.keyword",
        "http.request.method",
        "url.path",
        "http.response.status_code",
        "http.response.bytes",
        "source.bytes",
        "network.bytes",
    ),
    "sysmon_windows": (
        "@timestamp",
        "event.code",
        "event.category",
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "process.name",
        "process.name.keyword",
        "process.executable",
        "process.executable.keyword",
        "process.parent.name",
        "process.parent.name.keyword",
        "process.command_line",
        "source.ip",
        "destination.ip",
        "destination.port",
        "network.bytes",
        "user.name",
        "user.name.keyword",
        "winlog.event_data.Image",
        "winlog.event_data.Image.keyword",
        "winlog.event_data.ParentImage",
        "winlog.event_data.ParentImage.keyword",
        "winlog.event_data.CommandLine",
        "winlog.event_data.SourceIp",
        "winlog.event_data.DestinationIp",
        "winlog.event_data.DestinationPort",
        "winlog.event_data.User",
        "winlog.event_data.User.keyword",
    ),
    "linux_sysmon": (
        "@timestamp",
        "event.code",
        "event.category",
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "process.name",
        "process.name.keyword",
        "process.executable",
        "process.executable.keyword",
        "process.parent.name",
        "process.parent.name.keyword",
        "process.command_line",
        "source.ip",
        "destination.ip",
        "destination.port",
        "network.bytes",
        "user.name",
        "user.name.keyword",
    ),
    "powershell": (
        "@timestamp",
        "event.code",
        "event.category",
        "event.action",
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "host.hostname",
        "user.name",
        "user.name.keyword",
        "user.domain",
        "process.name",
        "process.name.keyword",
        "process.executable",
        "process.executable.keyword",
        "process.parent.name",
        "process.parent.name.keyword",
        "process.command_line",
        "winlog.event_data.CommandLine",
        "winlog.event_data.Image",
        "winlog.event_data.Image.keyword",
        "winlog.event_data.ParentImage",
        "winlog.event_data.ParentImage.keyword",
    ),
    "linux_audit": (
        "@timestamp",
        "event.code",
        "event.category",
        "event.action",
        "event.action.keyword",
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "host.hostname",
        "user.name",
        "user.name.keyword",
        "user.domain",
        "process.name",
        "process.name.keyword",
        "process.executable",
        "process.executable.keyword",
        "process.parent.name",
        "process.parent.name.keyword",
        "process.command_line",
        "file.path",
        "file.path.keyword",
        "file.size",
        "source.ip",
        "destination.ip",
        "destination.port",
        "network.direction",
        "network.direction.keyword",
        "network.bytes",
    ),
    "linux_audit_manager": (
        "@timestamp",
        "event.code",
        "event.category",
        "event.action",
        "event.action.keyword",
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "host.hostname",
        "user.name",
        "user.name.keyword",
        "user.domain",
        "process.name",
        "process.name.keyword",
        "process.executable",
        "process.executable.keyword",
        "process.parent.name",
        "process.parent.name.keyword",
        "process.command_line",
        "file.path",
        "file.path.keyword",
        "file.size",
        "source.ip",
        "destination.ip",
        "destination.port",
        "network.direction",
        "network.direction.keyword",
        "network.bytes",
    ),
    "file_integrity": (
        "@timestamp",
        "event.code",
        "event.category",
        "event.action",
        "event.action.keyword",
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "host.hostname",
        "user.name",
        "user.name.keyword",
        "process.name",
        "process.name.keyword",
        "process.executable",
        "process.executable.keyword",
        "file.path",
        "file.path.keyword",
        "file.size",
    ),
}


@dataclass(frozen=True)
class FieldResolution:
    source_id: str
    aggregatable_fields: frozenset[str]
    all_fields: frozenset[str]
    resolved_roles: dict[str, Optional[str]]
    unavailable_dimensions: dict[str, tuple[str, ...]]
    telemetry_profile: str


@dataclass
class SliceAggregationOutcome:
    source_id: str
    slice_start: str
    slice_end: str
    events_matched: int = 0
    buckets_written: int = 0
    es_queries: int = 0
    verification_queries: int = 0
    timed_out: bool = False
    shard_failures: int = 0
    partial: bool = False
    touched_entities: set[tuple[str, str]] = field(default_factory=set)
    unavailable_fields: list[str] = field(default_factory=list)
    telemetry_profile: str = "standard"
    error_message: Optional[str] = None
    completeness_status: str = "complete"
    incomplete_dimensions: list[dict[str, Any]] = field(default_factory=list)


def _unwrap_es_body(resp: Any) -> Optional[dict[str, Any]]:
    """Extract a plain dict from either a dict response or Elastic ObjectApiResponse."""

    if isinstance(resp, dict):
        return resp
    body = getattr(resp, "body", None)
    if isinstance(body, dict):
        return body
    if isinstance(resp, Mapping):
        return dict(resp)
    return None


def supports_aggregation_first(es_client: Any, source_id: str) -> bool:
    """
    Detect whether `source_id` has an aggregation plan AND the Elasticsearch client
    returns structured `field_caps` mappings (as opposed to unconfigured mock stubs).
    """

    if source_id not in SOURCE_CANDIDATE_FIELDS or es_client is None:
        return False
    try:
        candidates = list(SOURCE_CANDIDATE_FIELDS[source_id])
        resp = es_client.field_caps(index=get_source(source_id).data_stream, fields=candidates)
        unwrapped = _unwrap_es_body(resp)
        if not unwrapped:
            return False
        fields_obj = _unwrap_es_body(unwrapped.get("fields"))
        if fields_obj is None:
            return False
        if source_id == "file_integrity":
            res = inspect_source_fields(es_client, source_id)
            return bool(res.resolved_roles.get("file_path"))
        return True
    except Exception:
        return False


def inspect_source_fields(es_client: Any, source_id: str) -> FieldResolution:
    """Inspect aggregatable ECS / Winlog fields for a source via read-only `field_caps`."""

    src = get_source(source_id)
    candidates = list(SOURCE_CANDIDATE_FIELDS.get(source_id, ("@timestamp", "host.name", "source.ip", "user.name")))
    resp = es_client.field_caps(index=src.data_stream, fields=candidates)
    unwrapped = _unwrap_es_body(resp) or {}
    fields_map = _unwrap_es_body(unwrapped.get("fields")) or {}

    aggregatable: set[str] = set()
    searchable: set[str] = set()
    all_fields: set[str] = set()
    for fname, type_info in fields_map.items():
        type_dict = _unwrap_es_body(type_info)
        if not type_dict:
            continue
        all_fields.add(fname)
        for details in type_dict.values():
            det_map = _unwrap_es_body(details) or {}
            if bool(det_map.get("aggregatable")):
                aggregatable.add(fname)
            if bool(det_map.get("searchable", det_map.get("aggregatable"))):
                searchable.add(fname)

    def _pick(*options: str) -> Optional[str]:
        for opt in options:
            if opt in aggregatable:
                return opt
        return None

    def _pick_searchable(*options: str) -> Optional[str]:
        for opt in options:
            if opt in searchable or opt in aggregatable:
                return opt
        return None

    ts_field = _pick("@timestamp")
    user_field = _pick(
        "winlog.event_data.TargetUserName.keyword",
        "winlog.event_data.TargetUserName",
        "user.name.keyword",
        "user.name",
        "winlog.event_data.User.keyword",
        "winlog.event_data.User",
    )
    subject_user_field = _pick(
        "winlog.event_data.SubjectUserName.keyword",
        "winlog.event_data.SubjectUserName",
    )
    subject_domain_field = _pick(
        "winlog.event_data.SubjectDomainName.keyword",
        "winlog.event_data.SubjectDomainName",
    )
    host_field = _pick(
        "host.name.keyword",
        "host.name",
        "host.hostname",
        "winlog.event_data.WorkstationName",
    )
    process_field = _pick(
        "process.name.keyword",
        "process.name",
        "process.executable.keyword",
        "process.executable",
        "winlog.event_data.Image.keyword",
        "winlog.event_data.Image",
    )
    process_executable_field = _pick(
        "process.executable.keyword",
        "process.executable",
        "winlog.event_data.Image.keyword",
        "winlog.event_data.Image",
    )
    process_parent_field = _pick(
        "process.parent.name.keyword",
        "process.parent.name",
        "winlog.event_data.ParentImage.keyword",
        "winlog.event_data.ParentImage",
    )
    process_cmdline_field = _pick_searchable(
        "process.command_line",
        "winlog.event_data.CommandLine",
    )
    event_category_field = _pick("event.category")
    event_action_field = _pick("event.action.keyword", "event.action")
    file_path_field = _pick(
        "file.path.keyword",
        "file.path",
        "winlog.event_data.TargetFilename.keyword",
        "winlog.event_data.TargetFilename",
    )
    file_path_searchable_field = _pick_searchable(
        "file.path",
        "file.path.keyword",
        "winlog.event_data.TargetFilename",
    )
    file_size_field = _pick("file.size")
    network_direction_field = _pick("network.direction.keyword", "network.direction")
    src_ip_field = _pick(
        "source.ip",
        "source.address",
        "winlog.event_data.IpAddress",
        "winlog.event_data.SourceIp",
        "winlog.event_data.SourceAddress",
    )
    dst_ip_field = _pick(
        "destination.ip",
        "destination.address",
        "winlog.event_data.DestinationIp",
        "winlog.event_data.DestAddress",
    )
    dst_port_field = _pick(
        "destination.port",
        "winlog.event_data.DestinationPort",
        "winlog.event_data.DestPort",
    )
    code_field = _pick("event.code")
    outcome_field = _pick("event.outcome")
    logon_type_field = _pick("winlog.event_data.LogonType")
    http_method_field = _pick("http.request.method")
    url_path_field = _pick("url.path")
    bytes_field = _pick("network.bytes", "source.bytes", "http.response.bytes")

    unavailable: dict[str, tuple[str, ...]] = {}
    if not ts_field:
        unavailable["all"] = ("@timestamp",)
    if source_id == "authentication":
        if not user_field:
            unavailable["user"] = ("user.name", "winlog.event_data.TargetUserName")
        if not host_field:
            unavailable["host"] = ("host.name",)
        if not src_ip_field:
            unavailable["network"] = ("source.ip", "winlog.event_data.IpAddress")
        if not code_field and not outcome_field:
            unavailable["auth_failures"] = ("event.code", "event.outcome")
    elif source_id == "firewall":
        if not host_field:
            unavailable["host"] = ("host.name",)
        if not src_ip_field and not dst_ip_field:
            unavailable["network"] = ("source.ip", "destination.ip")
    elif source_id == "iis_access":
        if not src_ip_field and not host_field:
            unavailable["traffic_burst"] = ("source.ip", "host.name")
    elif source_id == "file_integrity":
        if not file_path_field:
            unavailable["file"] = ("file.path",)

    if source_id == "iis_access" and (http_method_field or url_path_field):
        profile = "http_request_rate"
    elif bytes_field and source_id in {"sysmon_windows", "linux_sysmon"}:
        profile = "network_flow_telemetry"
    elif source_id == "firewall":
        profile = "firewall_event_counts_only"
    else:
        profile = "standard"

    return FieldResolution(
        source_id=source_id,
        aggregatable_fields=frozenset(aggregatable),
        all_fields=frozenset(all_fields),
        resolved_roles={
            "timestamp": ts_field,
            "user": user_field,
            "subject_user": subject_user_field,
            "subject_domain": subject_domain_field,
            "host": host_field,
            "process": process_field,
            "process_executable": process_executable_field,
            "process_parent": process_parent_field,
            "process_command_line": process_cmdline_field,
            "event_category": event_category_field,
            "event_action": event_action_field,
            "file_path": file_path_field,
            "file_path_searchable": file_path_searchable_field,
            "file_size": file_size_field,
            "network_direction": network_direction_field,
            "source_ip": src_ip_field,
            "destination_ip": dst_ip_field,
            "destination_port": dst_port_field,
            "event_code": code_field,
            "event_outcome": outcome_field,
            "logon_type": logon_type_field,
            "http_method": http_method_field,
            "url_path": url_path_field,
            "bytes": bytes_field,
        },
        unavailable_dimensions=unavailable,
        telemetry_profile=profile,
    )


def _format_bucket_bounds(raw_key: Any, window_minutes: int) -> tuple[str, str]:
    """Parse an ES composite date_histogram key (epoch ms/s int/str or ISO-8601) into UTC bounds."""

    if isinstance(raw_key, (int, float)) and not isinstance(raw_key, bool):
        val = float(raw_key)
        epoch_s = val / 1000.0 if abs(val) > 1e11 else val
        dt = datetime.fromtimestamp(epoch_s, tz=timezone.utc)
    else:
        raw_str = str(raw_key).strip()
        if raw_str.lstrip("-").isdigit():
            val = float(raw_str)
            epoch_s = val / 1000.0 if abs(val) > 1e11 else val
            dt = datetime.fromtimestamp(epoch_s, tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(raw_str.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
    end_dt = dt + timedelta(minutes=window_minutes)
    return dt.isoformat(), end_dt.isoformat()


def _build_name_match_clause(field: str, names: frozenset[str] | tuple[str, ...] | set[str]) -> dict[str, Any]:
    """Build an ES bool/terms/wildcard clause matching bare basenames or full Windows/POSIX paths."""
    sorted_names = sorted({n.casefold() for n in names if n})
    is_path_field = any(tok in field.lower() for tok in ("image", "executable"))
    if not is_path_field:
        return {"terms": {field: sorted_names}}
    should_clauses: list[dict[str, Any]] = [{"terms": {field: sorted_names}}]
    for name in sorted_names:
        should_clauses.append({"wildcard": {field: {"value": f"*\\{name}", "case_insensitive": True}}})
        should_clauses.append({"wildcard": {field: {"value": f"*/{name}", "case_insensitive": True}}})
    return {"bool": {"should": should_clauses, "minimum_should_match": 1}}


def _build_sysmon_process_filter(roles: dict[str, Optional[str]]) -> dict[str, Any]:
    """Match EndpointFeatureExtractor.supports() scope for Sysmon Windows / Linux Sysmon."""
    proc_field = roles["process"]
    must_not: list[dict[str, Any]] = [
        {"terms": {"event.code": ["3", "11", "22", "26", "5152", "5156"]}},
    ]
    filter_clauses: list[dict[str, Any]] = [{"exists": {"field": proc_field}}]
    bool_body: dict[str, Any] = {
        "filter": filter_clauses,
        "must_not": must_not,
    }
    cat_field = roles.get("event_category")
    if cat_field:
        bool_body["should"] = [
            {"terms": {"event.code": ["1", "5", "4688", "4689"]}},
            {"term": {cat_field: "process"}},
            {"bool": {"must_not": [{"terms": {cat_field: ["network", "file", "dns"]}}]}},
        ]
        bool_body["minimum_should_match"] = 1
    return {"bool": bool_body}


def _build_sysmon_network_filter(roles: dict[str, Optional[str]]) -> dict[str, Any]:
    """Match NetworkFeatureExtractor.supports() scope for Sysmon Windows / Linux Sysmon."""
    should_clauses: list[dict[str, Any]] = [{"term": {"event.code": "3"}}]
    cat_field = roles.get("event_category")
    dst_ip_field = roles.get("destination_ip")
    src_ip_field = roles.get("source_ip")
    dst_port_field = roles.get("destination_port")
    if cat_field:
        should_clauses.append({"term": {cat_field: "network"}})
    if dst_ip_field:
        should_clauses.append({"exists": {"field": dst_ip_field}})
    if src_ip_field and dst_port_field:
        should_clauses.append({
            "bool": {
                "filter": [{"exists": {"field": src_ip_field}}, {"exists": {"field": dst_port_field}}]
            }
        })

    must_not_clauses: list[dict[str, Any]] = [{"terms": {"event.code": ["5152", "5156"]}}]
    if dst_ip_field:
        must_not_clauses.append({
            "bool": {
                "filter": [{"term": {"event.code": "22"}}],
                "must_not": [{"exists": {"field": dst_ip_field}}],
            }
        })
        if cat_field:
            must_not_clauses.append({
                "bool": {
                    "filter": [{"term": {cat_field: "dns"}}],
                    "must_not": [{"exists": {"field": dst_ip_field}}],
                }
            })
    else:
        must_not_clauses.append({"term": {"event.code": "22"}})
        if cat_field:
            must_not_clauses.append({"term": {cat_field: "dns"}})

    return {
        "bool": {
            "should": should_clauses,
            "minimum_should_match": 1,
            "must_not": must_not_clauses,
        }
    }


def _build_file_filter(roles: dict[str, Optional[str]], source_id: str) -> Optional[dict[str, Any]]:
    """Match FileFeatureExtractor.supports() scope cleanly for audit/FIM sources."""
    if source_id == "file_integrity":
        return {"match_all": {}}
    should_clauses: list[dict[str, Any]] = []
    if roles.get("event_category"):
        should_clauses.append({"term": {roles["event_category"]: "file"}})
    f_field = roles.get("file_path_searchable") or roles.get("file_path")
    if f_field:
        should_clauses.append({"exists": {"field": f_field}})
    if not should_clauses:
        return None
    return {"bool": {"should": should_clauses, "minimum_should_match": 1}}


def _build_sensitive_path_clause(f_field: str, is_aggregatable: bool) -> dict[str, Any]:
    """Build privacy-safe ES filter matching DEFAULT_SENSITIVE_PATH_MARKERS without storing raw paths."""
    should_clauses: list[dict[str, Any]] = []
    for marker in DEFAULT_SENSITIVE_PATH_MARKERS:
        if is_aggregatable:
            should_clauses.append({"wildcard": {f_field: {"value": f"*{marker}*", "case_insensitive": True}}})
        else:
            cleaned = marker.strip("\\/")
            if cleaned:
                should_clauses.append({"match_phrase": {f_field: cleaned}})
    return {"bool": {"should": should_clauses, "minimum_should_match": 1}}


def _build_file_sub_aggs(roles: dict[str, Optional[str]], source_id: str) -> dict[str, Any]:
    """Build privacy-safe FileFeatureExtractor sub-aggregations."""
    file_filter = _build_file_filter(roles, source_id)
    if file_filter is None:
        return {}
    is_fim_source = source_id == "file_integrity"
    sub: dict[str, Any] = {
        "file_events": {"filter": file_filter},
        "fim_events": {
            "filter": (
                file_filter
                if is_fim_source
                else {"bool": {"filter": [file_filter, {"terms": {"event.code": ["11", "26"]}}]}}
            )
        },
        "file_failures": {"filter": {"bool": {"filter": [file_filter, {"term": {"event.outcome": "failure"}}]}}},
    }
    act_field = roles.get("event_action")
    if act_field:
        sub["file_creates"] = {
            "filter": {
                "bool": {
                    "filter": [file_filter],
                    "should": [{"terms": {act_field: ["created", "create"]}}, {"term": {"event.code": "11"}}],
                    "minimum_should_match": 1,
                }
            }
        }
        sub["file_modifies"] = {
            "filter": {
                "bool": {
                    "filter": [
                        file_filter,
                        {
                            "terms": {
                                act_field: [
                                    "updated",
                                    "modified",
                                    "attributes_modified",
                                    "changed-file-ownership-of",
                                    "changed-file-permissions-of",
                                ]
                            }
                        },
                    ]
                }
            }
        }
        sub["file_deletes"] = {
            "filter": {
                "bool": {
                    "filter": [file_filter],
                    "should": [{"terms": {act_field: ["deleted", "delete"]}}, {"term": {"event.code": "26"}}],
                    "minimum_should_match": 1,
                }
            }
        }
        sub["file_renames"] = {
            "filter": {"bool": {"filter": [file_filter, {"terms": {act_field: ["moved", "renamed", "rename"]}}]}}
        }
    else:
        sub["file_creates"] = {"filter": {"bool": {"filter": [file_filter, {"term": {"event.code": "11"}}]}}}
        sub["file_deletes"] = {"filter": {"bool": {"filter": [file_filter, {"term": {"event.code": "26"}}]}}}

    if roles.get("file_path"):
        sub["peer_files"] = {
            "filter": file_filter,
            "aggs": {"terms_agg": {"terms": {"field": roles["file_path"], "size": 100}}},
        }
        sub["sensitive_touches"] = {
            "filter": {"bool": {"filter": [file_filter, _build_sensitive_path_clause(roles["file_path"], True)]}}
        }
    elif roles.get("file_path_searchable"):
        sub["sensitive_touches"] = {
            "filter": {
                "bool": {"filter": [file_filter, _build_sensitive_path_clause(roles["file_path_searchable"], False)]}
            }
        }

    if roles.get("file_size"):
        sub["total_file_bytes"] = {"filter": file_filter, "aggs": {"val": {"sum": {"field": roles["file_size"]}}}}
        sub["max_file_size"] = {"filter": file_filter, "aggs": {"val": {"max": {"field": roles["file_size"]}}}}
        sub["min_file_size"] = {"filter": file_filter, "aggs": {"val": {"min": {"field": roles["file_size"]}}}}

    return sub


_DISCOVERY_CMD_PHRASES: dict[str, tuple[str, ...]] = {
    "account_discovery": (
        "whoami", "whoami.exe",
        "net user", "net.exe user", "net1 user", "net1.exe user",
        "net users", "net.exe users", "net1 users", "net1.exe users",
        "net localgroup", "net.exe localgroup", "net1 localgroup", "net1.exe localgroup",
        "net accounts", "net.exe accounts", "net1 accounts", "net1.exe accounts",
        "get-localuser", "get-localgroup", "get-aduser", "dsquery user",
        "/etc/passwd", "/etc/group",
    ),
    "domain_discovery": (
        "nltest", "nltest.exe",
        "get-addomain", "get-adforest", "get-adgroup", "get-adtrust", "get-domainuser",
        "dsquery", "ldapsearch", "sharphound", "bloodhound", "adfind",
    ),
    "network_discovery": (
        "ipconfig", "ipconfig.exe", "ifconfig",
        "ip addr", "ip address", "ip route", "ip neigh", "ip link",
        "route print", "route.exe print",
        "netstat", "netstat.exe",
        "arp -a", "arp.exe -a", "arp -g", "arp.exe -g",
        "net share", "net.exe share", "net1 share", "net1.exe share",
        "net view", "net.exe view", "net1 view", "net1.exe view",
        "netsh wlan", "netsh.exe wlan", "netsh interface", "netsh.exe interface",
        "netsh advfirewall", "netsh.exe advfirewall",
        "nmap", "nmap.exe", "masscan",
        "nslookup", "nslookup.exe", "dig",
        "tracert", "tracert.exe", "traceroute", "smbclient",
        "test-netconnection", "get-netipaddress", "get-nettcpconnection",
    ),
    "host_discovery": (
        "systeminfo", "systeminfo.exe", "hostname", "hostname.exe", "hostnamectl", "uname",
        "wmic os", "wmic.exe os", "wmic computersystem", "wmic.exe computersystem",
        "wmic qfe", "wmic.exe qfe", "get-computerinfo", "lscpu", "lsblk", "dmidecode",
    ),
    "service_discovery": (
        "sc query", "sc.exe query",
        "net start", "net.exe start", "net1 start", "net1.exe start",
        "tasklist", "tasklist.exe",
        "systemctl list-units", "systemctl status", "service --status-all",
        "wmic service", "wmic.exe service", "wmic process", "wmic.exe process",
        "get-service", "get-process", "ps -ef", "ps -aux", "ps aux",
    ),
}


def _build_discovery_category_should_clauses(
    cat_name: str,
    cmd_field: Optional[str],
    proc_field: Optional[str],
) -> list[dict[str, Any]]:
    """Build privacy-safe ES filter clauses for one discovery category."""
    clauses: list[dict[str, Any]] = []
    if cmd_field:
        for ph in _DISCOVERY_CMD_PHRASES[cat_name]:
            clauses.append({"match_phrase": {cmd_field: ph}})
        if cat_name == "domain_discovery":
            # Match EndpointFeatureExtractor's requirement that `net group` specifies /domain or /do.
            clauses.append({
                "bool": {
                    "filter": [
                        {
                            "bool": {
                                "should": [
                                    {"match_phrase": {cmd_field: p}}
                                    for p in ("net group", "net.exe group", "net1 group", "net1.exe group")
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                        {
                            "bool": {
                                "should": [
                                    {"match_phrase": {cmd_field: "/domain"}},
                                    {"match_phrase": {cmd_field: "/do"}},
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                    ]
                }
            })
    if proc_field:
        exact_procs = frozenset(p for p, c in _DISCOVERY_PROC_EXACT.items() if c == cat_name)
        if exact_procs:
            clauses.append(_build_name_match_clause(proc_field, exact_procs))
    return clauses


def _extract_nested_terms_buckets(agg_obj: Any) -> list[dict[str, Any]]:
    if not isinstance(agg_obj, dict):
        return []
    if "terms_agg" in agg_obj and isinstance(agg_obj["terms_agg"], dict):
        return agg_obj["terms_agg"].get("buckets") or []
    return agg_obj.get("buckets") or []


def _unwrap_terms_block(agg_obj: Any) -> dict[str, Any]:
    if not isinstance(agg_obj, dict):
        return {}
    if "terms_agg" in agg_obj and isinstance(agg_obj["terms_agg"], dict):
        return agg_obj["terms_agg"]
    return agg_obj


_COMPLETENESS_RANK = {"complete": 0, "unknown": 1, "truncated": 2}


def evaluate_terms_completeness(
    terms_block: Any,
    configured_size: int,
    *,
    cardinality_value: Optional[int] = None,
    shard_failures: int = 0,
    timed_out: bool = False,
) -> dict[str, Any]:
    """
    Evaluate completeness of an Elasticsearch `terms` aggregation block.
    Distinguishes confirmed truncation (`sum_other_doc_count > 0` or cardinality
    exceeding returned buckets when overflow metadata is omitted), unverified
    completeness (`timed_out`, shard failures, `doc_count_error_upper_bound > 0`,
    or hitting `size` without overflow metadata), and verified completeness.
    """
    if timed_out or shard_failures > 0:
        return {
            "status": "unknown",
            "reason": "timed_out" if timed_out else f"shard_failures={shard_failures}",
            "buckets_returned": len((terms_block or {}).get("buckets") or []) if isinstance(terms_block, dict) else 0,
            "configured_size": int(configured_size),
            "sum_other_doc_count": None,
            "doc_count_error_upper_bound": None,
        }

    if not isinstance(terms_block, dict):
        return {
            "status": "unknown",
            "reason": "missing_terms_block",
            "buckets_returned": 0,
            "configured_size": int(configured_size),
            "sum_other_doc_count": None,
            "doc_count_error_upper_bound": None,
        }

    buckets = terms_block.get("buckets")
    buckets_returned = len(buckets) if isinstance(buckets, list) else 0
    raw_sum_other = terms_block.get("sum_other_doc_count")
    raw_doc_err = terms_block.get("doc_count_error_upper_bound")
    sum_other = int(raw_sum_other) if isinstance(raw_sum_other, (int, float)) and not isinstance(raw_sum_other, bool) else None
    doc_err = int(raw_doc_err) if isinstance(raw_doc_err, (int, float)) and not isinstance(raw_doc_err, bool) else None

    if sum_other is not None and sum_other > 0:
        return {
            "status": "truncated",
            "reason": f"sum_other_doc_count={sum_other}",
            "buckets_returned": buckets_returned,
            "configured_size": int(configured_size),
            "sum_other_doc_count": sum_other,
            "doc_count_error_upper_bound": doc_err,
        }

    if sum_other is None and cardinality_value is not None and int(cardinality_value) > buckets_returned:
        return {
            "status": "truncated",
            "reason": f"cardinality_exceeds_buckets({int(cardinality_value)}>{buckets_returned})",
            "buckets_returned": buckets_returned,
            "configured_size": int(configured_size),
            "sum_other_doc_count": None,
            "doc_count_error_upper_bound": doc_err,
        }

    if doc_err is not None and doc_err > 0:
        return {
            "status": "unknown",
            "reason": f"doc_count_error_upper_bound={doc_err}",
            "buckets_returned": buckets_returned,
            "configured_size": int(configured_size),
            "sum_other_doc_count": sum_other,
            "doc_count_error_upper_bound": doc_err,
        }

    if buckets_returned >= int(configured_size) and sum_other is None:
        return {
            "status": "unknown",
            "reason": "bucket_limit_without_overflow_metadata",
            "buckets_returned": buckets_returned,
            "configured_size": int(configured_size),
            "sum_other_doc_count": None,
            "doc_count_error_upper_bound": doc_err,
        }

    return {
        "status": "complete",
        "reason": "verified_exhaustive",
        "buckets_returned": buckets_returned,
        "configured_size": int(configured_size),
        "sum_other_doc_count": sum_other,
        "doc_count_error_upper_bound": doc_err,
    }


def _worse_completeness(a: str, b: str) -> str:
    return a if _COMPLETENESS_RANK.get(a, 1) >= _COMPLETENESS_RANK.get(b, 1) else b


def _extract_nested_card_value(agg_obj: Any) -> int:
    if not isinstance(agg_obj, dict):
        return 0
    if "cnt" in agg_obj and isinstance(agg_obj["cnt"], dict):
        return int(agg_obj["cnt"].get("value", 0) or 0)
    return int(agg_obj.get("value", 0) or 0)


class AggregationEngine:
    """
    Executes bounded `size: 0` composite aggregations against read-only Elasticsearch
    and persists deterministic window summaries without raw payload or per-event dedup bloat.
    """

    def __init__(
        self,
        es_client: Optional[Any],
        feature_store: FeatureStore,
        entity_registry: EntityRegistry,
        relationship_engine: Any,
        identity_vault: Optional[IdentityVault] = None,
        resolver: Optional[EntityResolver] = None,
        rule_config: Optional[RuleConfig] = None,
        composite_page_size: int = 1000,
        query_timeout_seconds: int = 30,
        max_concurrency: int = 2,
    ):
        self.es_client = es_client
        self.feature_store = feature_store
        self.entity_registry = entity_registry
        self.relationship_engine = relationship_engine
        self.identity_vault = identity_vault
        self.resolver = resolver if resolver is not None else EntityResolver()
        self.rule_config = rule_config if rule_config is not None else RuleConfig()
        self.composite_page_size = max(50, int(composite_page_size))
        self.query_timeout_seconds = max(5, int(query_timeout_seconds))
        self.max_concurrency = max(1, min(4, int(max_concurrency)))

    def _client(self) -> Any:
        return self.es_client if self.es_client is not None else get_es_client()

    def _execute_search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        client = self._client()
        kwargs: dict[str, Any] = {
            "index": index,
            "size": 0,
            "track_total_hits": body.get("track_total_hits", True),
            "query": body["query"],
            "timeout": f"{self.query_timeout_seconds}s",
            "request_timeout": self.query_timeout_seconds,
        }
        if "aggs" in body:
            kwargs["aggs"] = body["aggs"]
        raw_resp = client.search(**kwargs)
        return _unwrap_es_body(raw_resp) or dict(raw_resp)

    def _verify_exact_distinct_count(
        self,
        index: str,
        base_filters: list[dict[str, Any]],
        window_start: str,
        window_end: str,
        entity_field: str,
        entity_value: str,
        distinct_field: str,
        extra_filters: Optional[list[dict[str, Any]]] = None,
        limit: int = 100,
        meta_out: Optional[dict[str, Any]] = None,
    ) -> tuple[int, int]:
        """
        Verify exact distinct count for candidates near a rule threshold using bounded terms agg.
        Returns `(exact_count, es_query_count)` and optionally records completeness metadata.
        """

        filters = [
            *base_filters,
            {"range": {"@timestamp": {"gte": window_start, "lt": window_end}}},
            {"term": {entity_field: entity_value}},
        ]
        if extra_filters:
            filters.extend(extra_filters)

        resp = self._execute_search(
            index,
            {
                "query": {"bool": {"filter": filters}},
                "aggs": {
                    "exact_items": {
                        "terms": {"field": distinct_field, "size": limit}
                    }
                },
            },
        )
        shards = resp.get("_shards") or {}
        s_fail = int(shards.get("failed", 0)) if isinstance(shards, dict) else 0
        t_out = bool(resp.get("timed_out", False))
        exact_block = (resp.get("aggregations") or {}).get("exact_items", {})
        buckets = exact_block.get("buckets", []) if isinstance(exact_block, dict) else []
        if meta_out is not None:
            meta_out.update(
                evaluate_terms_completeness(
                    exact_block,
                    limit,
                    shard_failures=s_fail,
                    timed_out=t_out,
                )
            )
        return len(buckets), 1

    def _paginate_composite(
        self,
        index: str,
        base_filters: list[dict[str, Any]],
        sources_spec: list[dict[str, Any]],
        sub_aggs: dict[str, Any],
        cancel_check: Optional[Callable[[], bool]] = None,
        extra_filters: Optional[list[dict[str, Any]]] = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Paginate an ES composite aggregation cleanly without truncation."""

        query_filters = [*base_filters, *extra_filters] if extra_filters else base_filters
        all_buckets: list[dict[str, Any]] = []
        after_key: Optional[dict[str, Any]] = None
        es_queries = 0
        total_events = 0
        timed_out = False
        shard_failures = 0

        while True:
            if cancel_check is not None and cancel_check():
                raise RuntimeError("Cancelled during aggregation pagination.")

            comp: dict[str, Any] = {
                "size": self.composite_page_size,
                "sources": sources_spec,
            }
            if after_key is not None:
                comp["after"] = after_key

            resp = self._execute_search(
                index,
                {
                    "query": {"bool": {"filter": query_filters}},
                    "aggs": {
                        "buckets": {
                            "composite": comp,
                            "aggs": sub_aggs,
                        }
                    },
                },
            )
            es_queries += 1

            shards = resp.get("_shards") or {}
            if isinstance(shards, dict) and int(shards.get("failed", 0)) > 0:
                shard_failures = max(shard_failures, int(shards.get("failed", 0)))
            if bool(resp.get("timed_out", False)):
                timed_out = True

            if es_queries == 1:
                tot = (resp.get("hits") or {}).get("total") or {}
                total_events = int(tot.get("value", 0)) if isinstance(tot, dict) else int(tot or 0)

            bucket_block = (resp.get("aggregations") or {}).get("buckets", {})
            page_buckets = bucket_block.get("buckets", []) if isinstance(bucket_block, dict) else []
            if not page_buckets:
                break
            all_buckets.extend(page_buckets)

            next_after = bucket_block.get("after_key")
            if not next_after or next_after == after_key or len(page_buckets) < self.composite_page_size:
                # Note: some clusters still emit after_key on final page; stop if page < size or after_key omitted
                if not next_after or len(page_buckets) < self.composite_page_size:
                    break
            after_key = next_after

        return all_buckets, {
            "es_queries": es_queries,
            "total_events": total_events,
            "timed_out": timed_out,
            "shard_failures": shard_failures,
        }

    def run_slice_aggregations(
        self,
        source_id: str,
        slice_start: datetime,
        slice_end: datetime,
        window_minutes: int = 15,
        field_res: Optional[FieldResolution] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> SliceAggregationOutcome:
        """Execute aggregation-first summarization for one half-open slice `[slice_start, slice_end)`."""

        src = get_source(source_id)
        client = self._client()
        resolution = field_res if field_res is not None else inspect_source_fields(client, source_id)
        roles = resolution.resolved_roles

        s_iso = slice_start.astimezone(timezone.utc).isoformat()
        e_iso = slice_end.astimezone(timezone.utc).isoformat()

        outcome = SliceAggregationOutcome(
            source_id=source_id,
            slice_start=s_iso,
            slice_end=e_iso,
            telemetry_profile=resolution.telemetry_profile,
        )
        for dim, missing in resolution.unavailable_dimensions.items():
            outcome.unavailable_fields.extend(missing)
        outcome.unavailable_fields = sorted(set(outcome.unavailable_fields))

        if not roles.get("timestamp"):
            outcome.partial = True
            outcome.error_message = "Missing @timestamp field mapping."
            return outcome

        base_filters: list[dict[str, Any]] = [
            {"range": {"@timestamp": {"gte": s_iso, "lt": e_iso}}}
        ]
        if src.default_event_codes:
            base_filters.append({
                "terms": {"event.code": [str(c) for c in src.default_event_codes]}
            })

        # First verify slice hit volume & shard health cleanly in 1 cheap size=0 probe if no composite runs,
        # or collect from composite dimension runs directly.
        interval_str = f"{int(window_minutes)}m"
        dimension_tasks: list[tuple[str, str, list[dict[str, Any]], dict[str, Any], Optional[list[dict[str, Any]]], str]] = []

        if source_id == "authentication":
            auth_fail_filter = {
                "bool": {
                    "should": [
                        {"term": {"event.code": "4625"}},
                        {"term": {"event.outcome": "failure"}},
                    ],
                    "minimum_should_match": 1,
                }
            }
            auth_succ_filter = {
                "bool": {
                    "should": [
                        {"term": {"event.code": "4624"}},
                        {
                            "bool": {
                                "filter": [{"term": {"event.outcome": "success"}}],
                                "must_not": [{"exists": {"field": "event.code"}}],
                            }
                        },
                    ],
                    "minimum_should_match": 1,
                }
            }

            if roles.get("user"):
                user_sub = {
                    "succ": {"filter": auth_succ_filter},
                    "fail": {"filter": auth_fail_filter},
                    "kerb_preauth": {"filter": {"term": {"event.code": "4771"}}},
                    "explicit_cred": {"filter": {"term": {"event.code": "4648"}}},
                    "priv_logon": {"filter": {"term": {"event.code": "4672"}}},
                    "kerb_tgt": {"filter": {"term": {"event.code": "4768"}}},
                    "kerb_tgs": {"filter": {"term": {"event.code": "4769"}}},
                    "ntlm": {"filter": {"term": {"event.code": "4776"}}},
                }
                if roles.get("logon_type"):
                    user_sub["rdp"] = {
                        "filter": {
                            "bool": {
                                "filter": [auth_succ_filter, {"term": {roles["logon_type"]: "10"}}]
                            }
                        }
                    }
                    user_sub["net_logon"] = {
                        "filter": {
                            "bool": {
                                "filter": [auth_succ_filter, {"term": {roles["logon_type"]: "3"}}]
                            }
                        }
                    }
                if roles.get("host"):
                    user_sub["uniq_hosts"] = {"cardinality": {"field": roles["host"]}}
                    user_sub["peer_hosts"] = {"terms": {"field": roles["host"], "size": 100}}
                if roles.get("source_ip"):
                    user_sub["uniq_ips"] = {"cardinality": {"field": roles["source_ip"]}}
                    user_sub["peer_src_ips"] = {"terms": {"field": roles["source_ip"], "size": 50}}

                dimension_tasks.append((
                    "user",
                    roles["user"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["user"]}}},
                    ],
                    user_sub,
                    None,
                    "auth_user",
                ))

            # Windows event 4672 populates SubjectUserName rather than TargetUserName.
            if roles.get("subject_user") and roles["subject_user"] != roles.get("user"):
                subj_extra: list[dict[str, Any]] = [{"term": {"event.code": "4672"}}]
                if roles.get("user"):
                    subj_extra.append({"bool": {"must_not": [{"exists": {"field": roles["user"]}}]}})
                subj_sub: dict[str, Any] = {
                    "priv_logon": {"filter": {"term": {"event.code": "4672"}}},
                }
                if roles.get("host"):
                    subj_sub["uniq_hosts"] = {"cardinality": {"field": roles["host"]}}
                    subj_sub["peer_hosts"] = {"terms": {"field": roles["host"], "size": 100}}
                if roles.get("source_ip"):
                    subj_sub["uniq_ips"] = {"cardinality": {"field": roles["source_ip"]}}
                if roles.get("subject_domain"):
                    subj_sub["peer_domains"] = {"terms": {"field": roles["subject_domain"], "size": 5}}
                dimension_tasks.append((
                    "user",
                    roles["subject_user"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["subject_user"]}}},
                    ],
                    subj_sub,
                    subj_extra,
                    "auth_4672_subject",
                ))

            if roles.get("host"):
                host_sub = {
                    "succ": {"filter": auth_succ_filter},
                    "fail": {"filter": auth_fail_filter},
                    "kerb_preauth": {"filter": {"term": {"event.code": "4771"}}},
                }
                if roles.get("user"):
                    host_sub["uniq_users"] = {"cardinality": {"field": roles["user"]}}
                if roles.get("source_ip"):
                    host_sub["uniq_ips"] = {"cardinality": {"field": roles["source_ip"]}}
                    host_sub["peer_src_ips"] = {"terms": {"field": roles["source_ip"], "size": 50}}
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    host_sub,
                    None,
                    "auth_host",
                ))

            if roles.get("source_ip"):
                ip_sub = {
                    "succ": {"filter": auth_succ_filter},
                    "fail": {"filter": auth_fail_filter},
                }
                if roles.get("logon_type"):
                    ip_sub["rdp"] = {"filter": {"term": {roles["logon_type"]: "10"}}}
                if roles.get("user"):
                    ip_sub["uniq_failed_users"] = {
                        "filter": auth_fail_filter,
                        "aggs": {"cnt": {"cardinality": {"field": roles["user"]}}},
                    }
                    ip_sub["uniq_users"] = {"cardinality": {"field": roles["user"]}}
                if roles.get("host"):
                    ip_sub["uniq_hosts"] = {"cardinality": {"field": roles["host"]}}
                dimension_tasks.append((
                    "network",
                    roles["source_ip"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["source_ip"]}}},
                    ],
                    ip_sub,
                    None,
                    "auth_network",
                ))

        elif source_id == "firewall":
            fw_allow_filter = {
                "bool": {
                    "should": [{"term": {"event.code": "5156"}}, {"term": {"event.outcome": "success"}}],
                    "minimum_should_match": 1,
                }
            }
            fw_block_filter = {
                "bool": {
                    "should": [{"term": {"event.code": "5152"}}, {"term": {"event.outcome": "failure"}}],
                    "minimum_should_match": 1,
                }
            }
            if roles.get("host"):
                fw_host_sub: dict[str, Any] = {
                    "fw_allow": {"filter": fw_allow_filter},
                    "fw_block": {"filter": fw_block_filter},
                }
                if roles.get("destination_ip"):
                    fw_host_sub["uniq_dst_ips"] = {"cardinality": {"field": roles["destination_ip"]}}
                    fw_host_sub["peer_dst_ips"] = {"terms": {"field": roles["destination_ip"], "size": 50}}
                if roles.get("source_ip"):
                    fw_host_sub["peer_src_ips"] = {"terms": {"field": roles["source_ip"], "size": 50}}
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    fw_host_sub,
                    None,
                    "fw_host",
                ))
            if roles.get("source_ip"):
                fw_ip_sub: dict[str, Any] = {
                    "fw_allow": {"filter": fw_allow_filter},
                    "fw_block": {"filter": fw_block_filter},
                }
                if roles.get("destination_port"):
                    fw_ip_sub["uniq_ports"] = {"cardinality": {"field": roles["destination_port"]}}
                if roles.get("host"):
                    fw_ip_sub["uniq_hosts"] = {"cardinality": {"field": roles["host"]}}
                dimension_tasks.append((
                    "network",
                    roles["source_ip"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["source_ip"]}}},
                    ],
                    fw_ip_sub,
                    None,
                    "fw_network",
                ))

        elif source_id == "iis_access":
            if roles.get("source_ip"):
                iis_sub: dict[str, Any] = {}
                if roles.get("bytes"):
                    iis_sub["total_bytes"] = {"sum": {"field": roles["bytes"]}}
                if roles.get("host"):
                    iis_sub["uniq_hosts"] = {"cardinality": {"field": roles["host"]}}
                if roles.get("url_path"):
                    iis_sub["uniq_paths"] = {"cardinality": {"field": roles["url_path"]}}
                dimension_tasks.append((
                    "network",
                    roles["source_ip"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["source_ip"]}}},
                    ],
                    iis_sub,
                    None,
                    "iis_network",
                ))
            if roles.get("host"):
                iis_host_sub: dict[str, Any] = {}
                if roles.get("source_ip"):
                    iis_host_sub["uniq_ips"] = {"cardinality": {"field": roles["source_ip"]}}
                    iis_host_sub["peer_src_ips"] = {"terms": {"field": roles["source_ip"], "size": 50}}
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    iis_host_sub,
                    None,
                    "iis_host",
                ))

        elif source_id in {
            "sysmon_windows",
            "linux_sysmon",
            "powershell",
            "linux_audit",
            "linux_audit_manager",
            "file_integrity",
        }:
            is_ps_source = source_id == "powershell"
            is_fim_source = source_id == "file_integrity"
            is_audit_source = source_id in {"linux_audit", "linux_audit_manager"}
            net_filter = _build_sysmon_network_filter(roles) if not (is_ps_source or is_fim_source) else None
            proc_sub_aggs: dict[str, Any] = {}
            if net_filter is not None:
                proc_sub_aggs["net_events"] = {"filter": net_filter}
                proc_sub_aggs["net_failed"] = {
                    "filter": {"bool": {"filter": [net_filter, {"term": {"event.outcome": "failure"}}]}}
                }
                if roles.get("network_direction"):
                    proc_sub_aggs["net_outbound"] = {
                        "filter": {"bool": {"filter": [net_filter, {"term": {roles["network_direction"]: "outbound"}}]}}
                    }
                    proc_sub_aggs["net_inbound"] = {
                        "filter": {"bool": {"filter": [net_filter, {"term": {roles["network_direction"]: "inbound"}}]}}
                    }

            if is_fim_source or is_audit_source:
                proc_sub_aggs.update(_build_file_sub_aggs(roles, source_id))

            if is_audit_source and (roles.get("event_category") or roles.get("event_code")):
                auth_should: list[dict[str, Any]] = [
                    {"terms": {"event.code": ["4624", "4625", "4634", "4647", "4648", "4672", "4768", "4769", "4771", "4776"]}}
                ]
                if roles.get("event_category"):
                    auth_should.append({"term": {roles["event_category"]: "authentication"}})
                audit_auth_filter = {"bool": {"should": auth_should, "minimum_should_match": 1}}
                audit_auth_agg: dict[str, Any] = {"filter": audit_auth_filter}
                if roles.get("host"):
                    audit_auth_agg["aggs"] = {"peer_hosts": {"terms": {"field": roles["host"], "size": 50}}}
                proc_sub_aggs["audit_auth_events"] = audit_auth_agg
                proc_sub_aggs["audit_auth_succ"] = {
                    "filter": {
                        "bool": {
                            "filter": [audit_auth_filter],
                            "should": [
                                {"term": {"event.code": "4624"}},
                                {
                                    "bool": {
                                        "filter": [{"term": {"event.outcome": "success"}}],
                                        "must_not": [{"exists": {"field": "event.code"}}],
                                    }
                                },
                            ],
                            "minimum_should_match": 1,
                        }
                    }
                }
                proc_sub_aggs["audit_auth_fail"] = {
                    "filter": {
                        "bool": {
                            "filter": [audit_auth_filter],
                            "should": [
                                {"term": {"event.code": "4625"}},
                                {
                                    "bool": {
                                        "filter": [{"term": {"event.outcome": "failure"}}],
                                        "must_not": [{"exists": {"field": "event.code"}}],
                                    }
                                },
                            ],
                            "minimum_should_match": 1,
                        }
                    }
                }

            proc_field = roles.get("process")
            cmd_field = roles.get("process_command_line")
            if (proc_field or is_ps_source) and not is_fim_source:
                if is_ps_source:
                    # PowerShell Operational logs default to powershell.exe execution when process.name is omitted.
                    proc_filter = {
                        "bool": {
                            "must_not": [{"terms": {"event.code": ["3", "11", "22", "26", "5152", "5156"]}}]
                        }
                    }
                else:
                    proc_filter = _build_sysmon_process_filter(roles)
                term_should: list[dict[str, Any]] = [{"terms": {"event.code": ["5", "4689"]}}]
                if roles.get("event_action"):
                    term_should.append({"wildcard": {roles["event_action"]: {"value": "*exit*", "case_insensitive": True}}})
                term_match = {"bool": {"should": term_should, "minimum_should_match": 1}}
                proc_exec_filter = {
                    "bool": {
                        "filter": [proc_filter],
                        "must_not": [term_match],
                    }
                }
                proc_term_filter = {
                    "bool": {
                        "filter": [proc_filter, term_match],
                    }
                }
                proc_sub_aggs.update({
                    "proc_events": {"filter": proc_filter},
                    "proc_exec": {"filter": proc_exec_filter},
                    "proc_term": {"filter": proc_term_filter},
                    "ps_events": {
                        "filter": (
                            proc_filter
                            if is_ps_source
                            else {"terms": {"event.code": ["4103", "4104"]}}
                        )
                    },
                })
                if proc_field:
                    script_child_clause = _build_name_match_clause(proc_field, DEFAULT_SCRIPT_INTERPRETERS)
                    if is_ps_source:
                        script_child_clause = {
                            "bool": {
                                "should": [
                                    script_child_clause,
                                    {"bool": {"must_not": [{"exists": {"field": proc_field}}]}},
                                ],
                                "minimum_should_match": 1,
                            }
                        }
                    proc_sub_aggs.update({
                        "uniq_procs": {
                            "filter": proc_filter,
                            "aggs": {"cnt": {"cardinality": {"field": proc_field}}},
                        },
                        "peer_procs": {
                            "filter": proc_filter,
                            "aggs": {"terms_agg": {"terms": {"field": proc_field, "size": 100}}},
                        },
                        "peer_exec_procs": {
                            "filter": proc_exec_filter,
                            "aggs": {"terms_agg": {"terms": {"field": proc_field, "size": 100}}},
                        },
                        "script_exec": {
                            "filter": {
                                "bool": {
                                    "filter": [
                                        proc_exec_filter,
                                        script_child_clause,
                                    ]
                                }
                            }
                        },
                    })
                    if roles.get("process_parent"):
                        proc_sub_aggs["susp_chains"] = {
                            "filter": {
                                "bool": {
                                    "filter": [
                                        proc_exec_filter,
                                        _build_name_match_clause(roles["process_parent"], DEFAULT_SUSPICIOUS_PARENTS),
                                        script_child_clause,
                                    ]
                                }
                            }
                        }
                        parent_aggs: dict[str, Any] = {
                            "children": {
                                "terms": {"field": proc_field, "size": 25}
                            }
                        }
                        if is_ps_source:
                            parent_aggs["missing_child"] = {
                                "filter": {"bool": {"must_not": [{"exists": {"field": proc_field}}]}}
                            }
                        proc_sub_aggs["peer_parent_child"] = {
                            "filter": proc_filter,
                            "aggs": {
                                "parents": {
                                    "terms": {"field": roles["process_parent"], "size": 25},
                                    "aggs": parent_aggs,
                                }
                            },
                        }
                elif is_ps_source and roles.get("process_parent"):
                    # Without process_field, PowerShellAdapter defaults child to powershell.exe (a script interpreter).
                    proc_sub_aggs["susp_chains"] = {
                        "filter": {
                            "bool": {
                                "filter": [
                                    proc_exec_filter,
                                    _build_name_match_clause(roles["process_parent"], DEFAULT_SUSPICIOUS_PARENTS),
                                ]
                            }
                        }
                    }
                    proc_sub_aggs["peer_parents"] = {
                        "filter": proc_filter,
                        "aggs": {"terms_agg": {"terms": {"field": roles["process_parent"], "size": 25}}},
                    }

                if roles.get("process_executable"):
                    proc_sub_aggs["peer_exes"] = {
                        "filter": proc_filter,
                        "aggs": {"terms_agg": {"terms": {"field": roles["process_executable"], "size": 100}}},
                    }

                if proc_field or cmd_field:
                    any_cat_clauses: list[dict[str, Any]] = []
                    sub_key_map = (
                        ("account_discovery", "disc_account"),
                        ("domain_discovery", "disc_domain"),
                        ("network_discovery", "disc_network"),
                        ("host_discovery", "disc_host"),
                        ("service_discovery", "disc_service"),
                    )
                    for cat_name, sub_key in sub_key_map:
                        cat_should = _build_discovery_category_should_clauses(cat_name, cmd_field, proc_field)
                        if not cat_should:
                            continue
                        proc_sub_aggs[sub_key] = {
                            "filter": {
                                "bool": {
                                    "filter": [proc_exec_filter],
                                    "should": cat_should,
                                    "minimum_should_match": 1,
                                }
                            }
                        }
                        any_cat_clauses.extend(cat_should)
                    if any_cat_clauses:
                        proc_sub_aggs["disc_any"] = {
                            "filter": {
                                "bool": {
                                    "filter": [proc_exec_filter],
                                    "should": any_cat_clauses,
                                    "minimum_should_match": 1,
                                }
                            }
                        }

            if roles.get("host"):
                sys_host_sub: dict[str, Any] = dict(proc_sub_aggs)
                if net_filter is not None:
                    if roles.get("destination_ip"):
                        sys_host_sub["uniq_dst_ips"] = {
                            "filter": net_filter,
                            "aggs": {"cnt": {"cardinality": {"field": roles["destination_ip"]}}},
                        }
                        sys_host_sub["peer_dst_ips"] = {
                            "filter": net_filter,
                            "aggs": {"terms_agg": {"terms": {"field": roles["destination_ip"], "size": 100}}},
                        }
                    if roles.get("destination_port"):
                        sys_host_sub["uniq_ports"] = {
                            "filter": net_filter,
                            "aggs": {"cnt": {"cardinality": {"field": roles["destination_port"]}}},
                        }
                        sys_host_sub["peer_ports"] = {
                            "filter": net_filter,
                            "aggs": {"terms_agg": {"terms": {"field": roles["destination_port"], "size": 100}}},
                        }
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    sys_host_sub,
                    None,
                    "sysmon_host",
                ))
            if roles.get("user"):
                sys_user_sub: dict[str, Any] = dict(proc_sub_aggs)
                if roles.get("host"):
                    sys_user_sub["uniq_hosts"] = {"cardinality": {"field": roles["host"]}}
                    sys_user_sub["peer_hosts"] = {"terms": {"field": roles["host"], "size": 100}}
                if roles.get("source_ip"):
                    sys_user_sub["peer_src_ips"] = {"terms": {"field": roles["source_ip"], "size": 100}}
                if net_filter is not None:
                    if roles.get("destination_ip"):
                        sys_user_sub["uniq_dst_ips"] = {
                            "filter": net_filter,
                            "aggs": {"cnt": {"cardinality": {"field": roles["destination_ip"]}}},
                        }
                        sys_user_sub["peer_dst_ips"] = {
                            "filter": net_filter,
                            "aggs": {"terms_agg": {"terms": {"field": roles["destination_ip"], "size": 100}}},
                        }
                    if roles.get("destination_port"):
                        sys_user_sub["uniq_ports"] = {
                            "filter": net_filter,
                            "aggs": {"cnt": {"cardinality": {"field": roles["destination_port"]}}},
                        }
                        sys_user_sub["peer_ports"] = {
                            "filter": net_filter,
                            "aggs": {"terms_agg": {"terms": {"field": roles["destination_port"], "size": 100}}},
                        }
                dimension_tasks.append((
                    "user",
                    roles["user"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["user"]}}},
                    ],
                    sys_user_sub,
                    None,
                    "sysmon_user",
                ))
            if net_filter is not None and roles.get("source_ip"):
                sys_ip_sub: dict[str, Any] = {
                    "net_events": {"filter": net_filter},
                }
                if roles.get("destination_port"):
                    sys_ip_sub["uniq_ports"] = {
                        "filter": net_filter,
                        "aggs": {"cnt": {"cardinality": {"field": roles["destination_port"]}}},
                    }
                if roles.get("host"):
                    sys_ip_sub["uniq_hosts"] = {
                        "filter": net_filter,
                        "aggs": {"cnt": {"cardinality": {"field": roles["host"]}}},
                    }
                dimension_tasks.append((
                    "network",
                    roles["source_ip"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["source_ip"]}}},
                    ],
                    sys_ip_sub,
                    None,
                    "sysmon_network",
                ))

        if not dimension_tasks:
            # Verify empty / zero events probe cleanly
            probe = self._execute_search(src.data_stream, {"query": {"bool": {"filter": base_filters}}})
            outcome.es_queries += 1
            shards = probe.get("_shards") or {}
            if isinstance(shards, dict) and int(shards.get("failed", 0)) > 0:
                outcome.shard_failures = int(shards.get("failed", 0))
                outcome.partial = True
                outcome.completeness_status = "unknown"
            if bool(probe.get("timed_out", False)):
                outcome.timed_out = True
                outcome.partial = True
                outcome.completeness_status = "unknown"
            tot = (probe.get("hits") or {}).get("total") or {}
            outcome.events_matched = int(tot.get("value", 0)) if isinstance(tot, dict) else int(tot or 0)
            return outcome

        dim_results: list[tuple[str, str, str, list[dict[str, Any]], dict[str, Any]]] = []
        with ThreadPoolExecutor(max_workers=min(self.max_concurrency, len(dimension_tasks))) as pool:
            futs = {
                pool.submit(
                    self._paginate_composite,
                    src.data_stream,
                    base_filters,
                    src_spec,
                    sub_agg,
                    cancel_check,
                    extra_flts,
                ): (dim_type, field_name, task_tag)
                for dim_type, field_name, src_spec, sub_agg, extra_flts, task_tag in dimension_tasks
            }
            for fut in as_completed(futs):
                dim_type, field_name, task_tag = futs[fut]
                buckets, meta = fut.result()
                outcome.es_queries += meta["es_queries"]
                outcome.events_matched = max(outcome.events_matched, meta["total_events"])
                outcome.timed_out = outcome.timed_out or meta["timed_out"]
                outcome.shard_failures = max(outcome.shard_failures, meta["shard_failures"])
                dim_results.append((dim_type, field_name, task_tag, buckets, meta))

        if outcome.timed_out or outcome.shard_failures > 0:
            outcome.partial = True
            outcome.completeness_status = "unknown"
            outcome.error_message = (
                "Elasticsearch aggregation timed out"
                if outcome.timed_out
                else f"Elasticsearch shard failure ({outcome.shard_failures})"
            )
            outcome.incomplete_dimensions.append({
                "source_id": source_id,
                "aggregation_dimension": "slice_composite",
                "behavioral_dimension": "all",
                "sub_aggregation": "composite",
                "completeness": "unknown",
                "reason": "timed_out" if outcome.timed_out else f"shard_failures={outcome.shard_failures}",
                "window_start": s_iso,
                "window_end": e_iso,
                "entity_key_hash": None,
                "buckets_returned": 0,
                "configured_size": self.composite_page_size,
                "sum_other_doc_count": None,
                "doc_count_error_upper_bound": None,
            })
            logger.warning(
                "Elasticsearch aggregation completeness unknown for source=%s slice=[%s, %s): %s",
                source_id,
                s_iso,
                e_iso,
                outcome.error_message,
            )
            return outcome

        merged_windows: dict[tuple[str, str, str], dict[str, Any]] = {}
        entity_summary: dict[str, dict[str, Any]] = {}
        vault_items: list[tuple[str, str, str, dict[str, Any]]] = []
        bucketed_edges: list[dict[str, Any]] = []
        replaced_entity_types: set[str] = set()

        for dim_type, raw_field, task_tag, buckets, _ in dim_results:
            replaced_entity_types.add(dim_type)

            for b in buckets:
                key_obj = b.get("key") or {}
                raw_ts = key_obj.get("bucket")
                raw_entity = key_obj.get("entity")
                if not raw_ts or raw_entity is None:
                    continue
                raw_label = str(raw_entity).strip()
                if not raw_label or raw_label in {"-", "unknown"}:
                    continue

                if dim_type == "network":
                    norm_ip = normalize_ip(raw_label)
                    if not norm_ip:
                        continue
                    canonical_id = norm_ip
                    fine_type = "network_endpoint"
                    is_int = is_internal_ip(norm_ip)
                    attrs: dict[str, Any] = {"ip_scope": "internal" if is_int else "external"}
                    if is_int is not None:
                        attrs["is_internal"] = is_int
                elif dim_type == "user":
                    dom_hint: Optional[str] = None
                    if task_tag == "auth_4672_subject":
                        dom_buckets = ((b.get("peer_domains") or {}).get("buckets")) or []
                        valid_doms = [
                            str(db.get("key") or "").strip()
                            for db in dom_buckets
                            if str(db.get("key") or "").strip() and str(db.get("key") or "").strip().lower() not in {"-", "unknown"}
                        ]
                        if len(valid_doms) == 1:
                            dom_hint = valid_doms[0]
                    dom, uname = split_domain_user(raw_label, dom_hint)
                    canonical_id = f"{dom}\\{uname}" if dom else (uname or raw_label.lower())
                    fine_type = self.resolver.classify_user(uname or canonical_id, dom).value
                    attrs = {"has_domain": bool(dom)}
                else:
                    canonical_id = raw_label.lower()
                    fine_type = self.resolver.classify_host(canonical_id).value
                    attrs = {}

                ent_hash = self.feature_store.hash_identifier(canonical_id, "entity")
                win_start, win_end = _format_bucket_bounds(raw_ts, window_minutes)
                doc_count = int(b.get("doc_count", 0))

                counters: dict[str, float | int] = {}
                distinct_counts: dict[str, int] = {}
                distinct_sets: dict[str, list[str]] = {}
                extremes: dict[str, dict[str, float]] = {}
                ver_metas: list[tuple[str, tuple[str, ...], dict[str, Any]]] = []

                if source_id == "authentication":
                    succ = int((b.get("succ") or {}).get("doc_count", 0))
                    fail = int((b.get("fail") or {}).get("doc_count", 0))
                    rdp = int((b.get("rdp") or {}).get("doc_count", 0))
                    if dim_type == "network":
                        counters = {
                            "ip_events": doc_count,
                            "ip_as_source_events": doc_count,
                            "ip_auth_attempts": doc_count,
                            "ip_auth_success": succ,
                            "ip_auth_failures": fail,
                            "ip_rdp_logons": rdp,
                            "ip_external_peer": int(is_internal_ip(canonical_id) is False),
                        }
                        approx_failed_users = int(
                            (((b.get("uniq_failed_users") or {}).get("cnt")) or {}).get("value", 0)
                        )
                        spray_thr = self.rule_config.ip_password_spray_users_threshold
                        if roles.get("user") and fail >= spray_thr and (spray_thr - 2) <= approx_failed_users <= (spray_thr + 2):
                            vm_u: dict[str, Any] = {}
                            exact_u, q_cnt = self._verify_exact_distinct_count(
                                src.data_stream,
                                base_filters,
                                win_start,
                                win_end,
                                raw_field,
                                raw_label,
                                roles["user"],
                                extra_filters=[auth_fail_filter],
                                meta_out=vm_u,
                            )
                            outcome.verification_queries += q_cnt
                            outcome.es_queries += q_cnt
                            approx_failed_users = exact_u
                            if vm_u:
                                ver_metas.append(("verify_exact_failed_users", ("unique_failed_users",), vm_u))
                        if approx_failed_users > 0:
                            distinct_counts["unique_failed_users"] = approx_failed_users
                        u_cnt = int((b.get("uniq_users") or {}).get("value", 0))
                        h_cnt = int((b.get("uniq_hosts") or {}).get("value", 0))
                        if u_cnt > 0:
                            distinct_counts["unique_users"] = u_cnt
                        if h_cnt > 0:
                            distinct_counts["unique_hosts"] = h_cnt
                    else:
                        counters = {
                            "authentication_events": doc_count,
                            "successful_logons": succ,
                            "failed_logons": fail,
                            "remote_interactive_logons": rdp,
                            "network_logons": int((b.get("net_logon") or {}).get("doc_count", 0)),
                            "explicit_credential_logons": int((b.get("explicit_cred") or {}).get("doc_count", 0)),
                            "privileged_logons": int((b.get("priv_logon") or {}).get("doc_count", 0)),
                            "kerberos_tgt_requests": int((b.get("kerb_tgt") or {}).get("doc_count", 0)),
                            "kerberos_service_tickets": int((b.get("kerb_tgs") or {}).get("doc_count", 0)),
                            "kerberos_preauth_failures": int((b.get("kerb_preauth") or {}).get("doc_count", 0)),
                            "ntlm_validations": int((b.get("ntlm") or {}).get("doc_count", 0)),
                        }
                        approx_hosts = int((b.get("uniq_hosts") or {}).get("value", 0))
                        h_thr = self.rule_config.unique_hosts_burst_threshold
                        if dim_type == "user" and roles.get("host") and (h_thr - 2) <= approx_hosts <= (h_thr + 2):
                            vm_h: dict[str, Any] = {}
                            exact_h, q_cnt = self._verify_exact_distinct_count(
                                src.data_stream,
                                base_filters,
                                win_start,
                                win_end,
                                raw_field,
                                raw_label,
                                roles["host"],
                                meta_out=vm_h,
                            )
                            outcome.verification_queries += q_cnt
                            outcome.es_queries += q_cnt
                            approx_hosts = exact_h
                            if vm_h:
                                ver_metas.append(("verify_exact_hosts", ("unique_hosts", "user_host_relationships"), vm_h))
                        if approx_hosts > 0:
                            distinct_counts["unique_hosts"] = approx_hosts
                        ip_cnt = int((b.get("uniq_ips") or {}).get("value", 0))
                        if ip_cnt > 0:
                            distinct_counts["unique_source_ips"] = ip_cnt
                        usr_cnt = int((b.get("uniq_users") or {}).get("value", 0))
                        if usr_cnt > 0:
                            distinct_counts["unique_users"] = usr_cnt
                        if dim_type == "user":
                            peer_host_buckets = ((b.get("peer_hosts") or {}).get("buckets")) or []
                            seen_hosts: list[str] = []
                            for hb in peer_host_buckets:
                                raw_h = str(hb.get("key") or "").strip()
                                if not raw_h or raw_h.lower() in {"-", "unknown"}:
                                    continue
                                canon_host = raw_h.lower()
                                if canon_host not in seen_hosts:
                                    seen_hosts.append(canon_host)
                                bucketed_edges.append({
                                    "source_entity_type": fine_type,
                                    "source_entity_hash": ent_hash,
                                    "relation_type": "authenticated_on",
                                    "target_entity_type": self.resolver.classify_host(canon_host).value,
                                    "target_entity_hash": self.feature_store.hash_identifier(canon_host, "entity"),
                                    "source_id": source_id,
                                    "bucket_start": win_start,
                                    "confidence": "direct",
                                    "hit_count": max(1, int(hb.get("doc_count", 1))),
                                })
                            if seen_hosts:
                                distinct_sets["unique_hosts"] = seen_hosts
                                if distinct_counts.get("unique_hosts", 0) == 0:
                                    distinct_counts["unique_hosts"] = len(seen_hosts)
                            for ib in ((b.get("peer_src_ips") or {}).get("buckets")) or []:
                                norm_sip = normalize_ip(str(ib.get("key") or ""))
                                if not norm_sip:
                                    continue
                                bucketed_edges.append({
                                    "source_entity_type": fine_type,
                                    "source_entity_hash": ent_hash,
                                    "relation_type": "observed_from_ip",
                                    "target_entity_type": "network_endpoint",
                                    "target_entity_hash": self.feature_store.hash_identifier(norm_sip, "entity"),
                                    "source_id": source_id,
                                    "bucket_start": win_start,
                                    "confidence": "contextual",
                                    "hit_count": max(1, int(ib.get("doc_count", 1))),
                                })
                        elif dim_type == "host":
                            for ib in ((b.get("peer_src_ips") or {}).get("buckets")) or []:
                                norm_sip = normalize_ip(str(ib.get("key") or ""))
                                if not norm_sip:
                                    continue
                                bucketed_edges.append({
                                    "source_entity_type": fine_type,
                                    "source_entity_hash": ent_hash,
                                    "relation_type": "connected_to_ip",
                                    "target_entity_type": "network_endpoint",
                                    "target_entity_hash": self.feature_store.hash_identifier(norm_sip, "entity"),
                                    "source_id": source_id,
                                    "bucket_start": win_start,
                                    "confidence": "contextual",
                                    "hit_count": max(1, int(ib.get("doc_count", 1))),
                                })

                elif source_id == "firewall":
                    fw_allow = int((b.get("fw_allow") or {}).get("doc_count", 0))
                    fw_block = int((b.get("fw_block") or {}).get("doc_count", 0))
                    if dim_type == "network":
                        counters = {
                            "ip_events": doc_count,
                            "ip_firewall_allowed": fw_allow,
                            "ip_firewall_blocked": fw_block,
                            "ip_external_peer": int(is_internal_ip(canonical_id) is False),
                        }
                        approx_ports = int((b.get("uniq_ports") or {}).get("value", 0))
                        p_thr = self.rule_config.ip_scan_ports_threshold
                        if roles.get("destination_port") and (p_thr - 2) <= approx_ports <= (p_thr + 2):
                            vm_p: dict[str, Any] = {}
                            exact_p, q_cnt = self._verify_exact_distinct_count(
                                src.data_stream,
                                base_filters,
                                win_start,
                                win_end,
                                raw_field,
                                raw_label,
                                roles["destination_port"],
                                meta_out=vm_p,
                            )
                            outcome.verification_queries += q_cnt
                            outcome.es_queries += q_cnt
                            approx_ports = exact_p
                            if vm_p:
                                ver_metas.append(("verify_exact_ports", ("unique_destination_ports",), vm_p))
                        if approx_ports > 0:
                            distinct_counts["unique_destination_ports"] = approx_ports
                        h_cnt = int((b.get("uniq_hosts") or {}).get("value", 0))
                        if h_cnt > 0:
                            distinct_counts["unique_hosts"] = h_cnt
                    else:
                        counters = {
                            "firewall_events": doc_count,
                            "firewall_allowed": fw_allow,
                            "firewall_blocked": fw_block,
                        }
                        d_cnt = int((b.get("uniq_dst_ips") or {}).get("value", 0))
                        if d_cnt > 0:
                            distinct_counts["unique_destination_ips"] = d_cnt
                        if dim_type == "host":
                            seen_dst_ips: list[str] = []
                            for db in _extract_nested_terms_buckets(b.get("peer_dst_ips")):
                                norm_dip = normalize_ip(str(db.get("key") or ""))
                                if not norm_dip:
                                    continue
                                if norm_dip not in seen_dst_ips:
                                    seen_dst_ips.append(norm_dip)
                                bucketed_edges.append({
                                    "source_entity_type": fine_type,
                                    "source_entity_hash": ent_hash,
                                    "relation_type": "connected_to_ip",
                                    "target_entity_type": "network_endpoint",
                                    "target_entity_hash": self.feature_store.hash_identifier(norm_dip, "entity"),
                                    "source_id": source_id,
                                    "bucket_start": win_start,
                                    "confidence": "direct",
                                    "hit_count": max(1, int(db.get("doc_count", 1))),
                                })
                            if seen_dst_ips:
                                distinct_sets["unique_destination_ips"] = seen_dst_ips
                                if distinct_counts.get("unique_destination_ips", 0) == 0:
                                    distinct_counts["unique_destination_ips"] = len(seen_dst_ips)
                            for sb in _extract_nested_terms_buckets(b.get("peer_src_ips")):
                                norm_sip = normalize_ip(str(sb.get("key") or ""))
                                if not norm_sip:
                                    continue
                                bucketed_edges.append({
                                    "source_entity_type": fine_type,
                                    "source_entity_hash": ent_hash,
                                    "relation_type": "connected_to_ip",
                                    "target_entity_type": "network_endpoint",
                                    "target_entity_hash": self.feature_store.hash_identifier(norm_sip, "entity"),
                                    "source_id": source_id,
                                    "bucket_start": win_start,
                                    "confidence": "contextual",
                                    "hit_count": max(1, int(sb.get("doc_count", 1))),
                                })

                elif source_id == "iis_access":
                    total_bytes = float((b.get("total_bytes") or {}).get("value", 0.0) or 0.0)
                    counters = {
                        "http_requests": doc_count,
                        "network_bytes": int(total_bytes),
                    }
                    if dim_type == "network":
                        counters["ip_events"] = doc_count
                        counters["ip_external_peer"] = int(is_internal_ip(canonical_id) is False)
                    for m_key, out_key in (("uniq_hosts", "unique_hosts"), ("uniq_ips", "unique_source_ips"), ("uniq_paths", "unique_url_paths")):
                        val = int((b.get(m_key) or {}).get("value", 0))
                        if val > 0:
                            distinct_counts[out_key] = val
                    if dim_type == "host":
                        for ib in _extract_nested_terms_buckets(b.get("peer_src_ips")):
                            norm_sip = normalize_ip(str(ib.get("key") or ""))
                            if not norm_sip:
                                continue
                            bucketed_edges.append({
                                "source_entity_type": fine_type,
                                "source_entity_hash": ent_hash,
                                "relation_type": "connected_to_ip",
                                "target_entity_type": "network_endpoint",
                                "target_entity_hash": self.feature_store.hash_identifier(norm_sip, "entity"),
                                "source_id": source_id,
                                "bucket_start": win_start,
                                "confidence": "contextual",
                                "hit_count": max(1, int(ib.get("doc_count", 1))),
                            })

                else:
                    is_ps_source = source_id == "powershell"
                    is_fim_source = source_id == "file_integrity"
                    is_audit_source = source_id in {"linux_audit", "linux_audit_manager"}
                    counters = {}
                    has_net_sub = "net_events" in b
                    net_ev_cnt = int((b.get("net_events") or {}).get("doc_count", 0)) if has_net_sub else 0
                    has_proc_sub = any(k in b for k in ("proc_events", "proc_exec", "proc_term", "peer_procs"))
                    has_file_sub = "file_events" in b
                    if has_net_sub:
                        if net_ev_cnt > 0:
                            counters["network_connections"] = net_ev_cnt
                            counters["failed_connections"] = int((b.get("net_failed") or {}).get("doc_count", 0))
                            if "net_outbound" in b:
                                counters["outbound_connections"] = int((b.get("net_outbound") or {}).get("doc_count", 0))
                            if "net_inbound" in b:
                                counters["inbound_connections"] = int((b.get("net_inbound") or {}).get("doc_count", 0))
                    elif not has_proc_sub and not is_ps_source and not has_file_sub and not is_fim_source:
                        counters["network_connections"] = doc_count

                    if dim_type == "network":
                        ip_ev_cnt = net_ev_cnt if has_net_sub else doc_count
                        if ip_ev_cnt > 0:
                            counters["ip_events"] = ip_ev_cnt
                            counters["ip_external_peer"] = int(is_internal_ip(canonical_id) is False)

                    audit_auth_cnt = int((b.get("audit_auth_events") or {}).get("doc_count", 0))
                    if audit_auth_cnt > 0:
                        counters["authentication_events"] = audit_auth_cnt
                        counters["successful_logons"] = int((b.get("audit_auth_succ") or {}).get("doc_count", 0))
                        counters["failed_logons"] = int((b.get("audit_auth_fail") or {}).get("doc_count", 0))

                    for m_key, out_key in (
                        ("uniq_dst_ips", "unique_destination_ips"),
                        ("uniq_ports", "unique_destination_ports"),
                        ("uniq_hosts", "unique_hosts"),
                        ("uniq_procs", "unique_processes"),
                    ):
                        val = _extract_nested_card_value(b.get(m_key))
                        if val > 0:
                            distinct_counts[out_key] = val

                    for p_key, ds_key in (
                        ("peer_dst_ips", "unique_destination_ips"),
                        ("peer_ports", "unique_destination_ports"),
                    ):
                        seen_net_vals: list[str] = []
                        for nb in _extract_nested_terms_buckets(b.get(p_key)):
                            nv = str(nb.get("key") or "").strip().lower()
                            if not nv or nv in {"-", "unknown"}:
                                continue
                            if p_key == "peer_dst_ips" and dim_type == "host":
                                norm_dip = normalize_ip(nv)
                                if norm_dip:
                                    nv = norm_dip
                                    bucketed_edges.append({
                                        "source_entity_type": fine_type,
                                        "source_entity_hash": ent_hash,
                                        "relation_type": "connected_to_ip",
                                        "target_entity_type": "network_endpoint",
                                        "target_entity_hash": self.feature_store.hash_identifier(norm_dip, "entity"),
                                        "source_id": source_id,
                                        "bucket_start": win_start,
                                        "confidence": "direct",
                                        "hit_count": max(1, int(nb.get("doc_count", 1))),
                                    })
                            if nv not in seen_net_vals:
                                seen_net_vals.append(nv)
                        if seen_net_vals:
                            distinct_sets[ds_key] = seen_net_vals
                            if distinct_counts.get(ds_key, 0) == 0:
                                distinct_counts[ds_key] = len(seen_net_vals)

                    if dim_type in {"host", "user"}:
                        peer_host_buckets = ((b.get("peer_hosts") or {}).get("buckets")) or []
                        seen_hosts: list[str] = []
                        if dim_type == "user":
                            auth_host_counts: dict[str, int] = {}
                            if is_audit_source and audit_auth_cnt > 0:
                                for ahb in (((b.get("audit_auth_events") or {}).get("peer_hosts") or {}).get("buckets")) or []:
                                    ah_raw = str(ahb.get("key") or "").strip()
                                    if ah_raw and ah_raw.lower() not in {"-", "unknown"}:
                                        auth_host_counts[ah_raw.lower()] = (
                                            auth_host_counts.get(ah_raw.lower(), 0)
                                            + max(1, int(ahb.get("doc_count", 1)))
                                        )
                            for hb in peer_host_buckets:
                                raw_h = str(hb.get("key") or "").strip()
                                if not raw_h or raw_h.lower() in {"-", "unknown"}:
                                    continue
                                canon_host = raw_h.lower()
                                if canon_host not in seen_hosts:
                                    seen_hosts.append(canon_host)
                                total_host_hits = max(1, int(hb.get("doc_count", 1)))
                                target_host_type = self.resolver.classify_host(canon_host).value
                                target_host_hash = self.feature_store.hash_identifier(canon_host, "entity")
                                auth_hits = min(total_host_hits, auth_host_counts.get(canon_host, 0))
                                if auth_hits > 0:
                                    bucketed_edges.append({
                                        "source_entity_type": fine_type,
                                        "source_entity_hash": ent_hash,
                                        "relation_type": "authenticated_on",
                                        "target_entity_type": target_host_type,
                                        "target_entity_hash": target_host_hash,
                                        "source_id": source_id,
                                        "bucket_start": win_start,
                                        "confidence": "direct",
                                        "hit_count": auth_hits,
                                    })
                                non_auth_hits = total_host_hits - auth_hits
                                if non_auth_hits > 0:
                                    bucketed_edges.append({
                                        "source_entity_type": fine_type,
                                        "source_entity_hash": ent_hash,
                                        "relation_type": "active_on",
                                        "target_entity_type": target_host_type,
                                        "target_entity_hash": target_host_hash,
                                        "source_id": source_id,
                                        "bucket_start": win_start,
                                        "confidence": "direct",
                                        "hit_count": non_auth_hits,
                                    })
                            if seen_hosts:
                                distinct_sets["unique_hosts"] = seen_hosts
                                if distinct_counts.get("unique_hosts", 0) == 0:
                                    distinct_counts["unique_hosts"] = len(seen_hosts)
                            for ib in ((b.get("peer_src_ips") or {}).get("buckets")) or []:
                                norm_sip = normalize_ip(str(ib.get("key") or ""))
                                if not norm_sip:
                                    continue
                                bucketed_edges.append({
                                    "source_entity_type": fine_type,
                                    "source_entity_hash": ent_hash,
                                    "relation_type": "observed_from_ip",
                                    "target_entity_type": "network_endpoint",
                                    "target_entity_hash": self.feature_store.hash_identifier(norm_sip, "entity"),
                                    "source_id": source_id,
                                    "bucket_start": win_start,
                                    "confidence": "contextual",
                                    "hit_count": max(1, int(ib.get("doc_count", 1))),
                                })
                        elif dim_type == "host":
                            for ib in ((b.get("peer_src_ips") or {}).get("buckets")) or []:
                                norm_sip = normalize_ip(str(ib.get("key") or ""))
                                if not norm_sip:
                                    continue
                                bucketed_edges.append({
                                    "source_entity_type": fine_type,
                                    "source_entity_hash": ent_hash,
                                    "relation_type": "connected_to_ip",
                                    "target_entity_type": "network_endpoint",
                                    "target_entity_hash": self.feature_store.hash_identifier(norm_sip, "entity"),
                                    "source_id": source_id,
                                    "bucket_start": win_start,
                                    "confidence": "contextual",
                                    "hit_count": max(1, int(ib.get("doc_count", 1))),
                                })

                        file_ev_cnt = int((b.get("file_events") or {}).get("doc_count", 0))
                        if file_ev_cnt > 0:
                            fim_ev_cnt = int((b.get("fim_events") or {}).get("doc_count", 0))
                            if is_fim_source:
                                fim_ev_cnt = file_ev_cnt
                            counters["file_events"] = file_ev_cnt
                            counters["fim_events"] = fim_ev_cnt
                            counters["file_access_events"] = max(0, file_ev_cnt - fim_ev_cnt)
                            counters["file_creates"] = int((b.get("file_creates") or {}).get("doc_count", 0))
                            counters["file_modifies"] = int((b.get("file_modifies") or {}).get("doc_count", 0))
                            counters["file_deletes"] = int((b.get("file_deletes") or {}).get("doc_count", 0))
                            counters["file_renames"] = int((b.get("file_renames") or {}).get("doc_count", 0))
                            counters["file_access_failures"] = int((b.get("file_failures") or {}).get("doc_count", 0))
                            counters["sensitive_path_touches"] = int((b.get("sensitive_touches") or {}).get("doc_count", 0))

                            max_fsize_obj = (b.get("max_file_size") or {}).get("val") or b.get("max_file_size") or {}
                            min_fsize_obj = (b.get("min_file_size") or {}).get("val") or b.get("min_file_size") or {}
                            tot_fsize_obj = (b.get("total_file_bytes") or {}).get("val") or b.get("total_file_bytes") or {}
                            max_fsize = max_fsize_obj.get("value") if isinstance(max_fsize_obj, dict) else None
                            min_fsize = min_fsize_obj.get("value") if isinstance(min_fsize_obj, dict) else None
                            tot_fsize = tot_fsize_obj.get("value") if isinstance(tot_fsize_obj, dict) else None
                            if max_fsize is not None:
                                counters["total_file_bytes"] = int(tot_fsize or 0)
                                max_f = float(max_fsize)
                                min_f = float(min_fsize) if min_fsize is not None else max_f
                                extremes["max_file_size"] = {"min": min_f, "max": max_f}

                            seen_files: list[str] = []
                            seen_dirs: list[str] = []
                            file_edge_hits: dict[str, int] = {}
                            for fb in _extract_nested_terms_buckets(b.get("peer_files")):
                                raw_fp = str(fb.get("key") or "").strip()
                                if not raw_fp or raw_fp in {"-", "unknown"}:
                                    continue
                                fpath_l = raw_fp.casefold()
                                if fpath_l not in seen_files:
                                    seen_files.append(fpath_l)
                                pdir = FileFeatureExtractor._parent_dir(raw_fp)
                                if pdir and pdir not in seen_dirs:
                                    seen_dirs.append(pdir)
                                fh = max(1, int(fb.get("doc_count", 1)))
                                file_edge_hits[fpath_l] = file_edge_hits.get(fpath_l, 0) + fh
                            if seen_files:
                                distinct_sets["unique_file_paths"] = seen_files
                                distinct_counts["unique_file_paths"] = len(seen_files)
                            if seen_dirs:
                                distinct_sets["unique_file_directories"] = seen_dirs
                                distinct_counts["unique_file_directories"] = len(seen_dirs)
                            if dim_type == "user" and len(seen_hosts) == 1 and file_edge_hits:
                                host_scope = seen_hosts[0]
                                for fpath_l, fh in file_edge_hits.items():
                                    bucketed_edges.append({
                                        "source_entity_type": fine_type,
                                        "source_entity_hash": ent_hash,
                                        "relation_type": "touched_file",
                                        "target_entity_type": "file_resource",
                                        "target_entity_hash": self.feature_store.hash_identifier(f"{host_scope}:{fpath_l}", "entity"),
                                        "source_id": source_id,
                                        "bucket_start": win_start,
                                        "confidence": "direct",
                                        "hit_count": fh,
                                    })

                        peer_proc_buckets = _extract_nested_terms_buckets(b.get("peer_procs"))
                        peer_exec_buckets = _extract_nested_terms_buckets(b.get("peer_exec_procs"))
                        seen_procs: list[str] = []
                        proc_edge_hits: dict[str, int] = {}
                        for pb in peer_proc_buckets:
                            proc_name = extract_basename(pb.get("key"))
                            if not proc_name or proc_name in {"-", "unknown"}:
                                continue
                            if proc_name not in seen_procs:
                                seen_procs.append(proc_name)
                            p_hits = max(1, int(pb.get("doc_count", 1)))
                            proc_edge_hits[proc_name] = proc_edge_hits.get(proc_name, 0) + p_hits

                        if is_ps_source and doc_count > 0:
                            attributed = sum(proc_edge_hits.values())
                            if attributed < doc_count:
                                if "powershell.exe" not in seen_procs:
                                    seen_procs.append("powershell.exe")
                                proc_edge_hits["powershell.exe"] = (
                                    proc_edge_hits.get("powershell.exe", 0) + (doc_count - attributed)
                                )

                        proc_ev_cnt = int((b.get("proc_events") or {}).get("doc_count", 0))
                        proc_term_cnt = int((b.get("proc_term") or {}).get("doc_count", 0))
                        if "proc_exec" in b:
                            proc_exec_cnt = int((b.get("proc_exec") or {}).get("doc_count", 0))
                        else:
                            proc_exec_cnt = max(0, proc_ev_cnt - proc_term_cnt)

                        if proc_ev_cnt == 0 and "proc_events" not in b and proc_edge_hits:
                            proc_ev_cnt = sum(proc_edge_hits.values())
                            proc_exec_cnt = max(0, proc_ev_cnt - proc_term_cnt)

                        if proc_ev_cnt > 0:
                            counters["process_events"] = proc_ev_cnt
                            counters["process_executions"] = proc_exec_cnt
                        if proc_term_cnt > 0:
                            counters["process_terminations"] = proc_term_cnt

                        ps_ev_cnt = int((b.get("ps_events") or {}).get("doc_count", 0))
                        if is_ps_source and ps_ev_cnt == 0 and proc_ev_cnt > 0:
                            ps_ev_cnt = proc_ev_cnt
                        if ps_ev_cnt > 0:
                            counters["powershell_events"] = ps_ev_cnt

                        # Script interpreters, suspicious parent chains, executables & privacy-safe discovery
                        exec_source_buckets = (
                            peer_exec_buckets
                            if peer_exec_buckets
                            else (peer_proc_buckets if proc_exec_cnt > 0 and proc_term_cnt == 0 else [])
                        )
                        script_cnt = int((b.get("script_exec") or {}).get("doc_count", 0))
                        if proc_exec_cnt > 0 and exec_source_buckets:
                            script_from_terms = sum(
                                max(1, int(pb.get("doc_count", 1)))
                                for pb in exec_source_buckets
                                if (extract_basename(pb.get("key")) or "") in DEFAULT_SCRIPT_INTERPRETERS
                            )
                            script_cnt = max(script_cnt, script_from_terms)
                        if is_ps_source and "script_exec" not in b and proc_exec_cnt > 0:
                            ps_unattributed = max(
                                0,
                                proc_exec_cnt - sum(max(1, int(pb.get("doc_count", 1))) for pb in exec_source_buckets),
                            )
                            script_cnt = max(script_cnt, script_cnt + ps_unattributed if exec_source_buckets else proc_exec_cnt)
                        if script_cnt > 0:
                            counters["script_interpreter_executions"] = script_cnt

                        seen_chains: list[str] = []
                        fallback_susp_cnt = 0
                        parent_buckets = (
                            ((b.get("peer_parent_child") or {}).get("parents") or {}).get("buckets")
                            or []
                        )
                        for p_b in parent_buckets:
                            parent_name = extract_basename(p_b.get("key"))
                            if not parent_name or parent_name in {"-", "unknown"}:
                                continue
                            child_buckets = ((p_b.get("children") or {}).get("buckets")) or []
                            for c_b in child_buckets:
                                child_name = extract_basename(c_b.get("key"))
                                if not child_name or child_name in {"-", "unknown"}:
                                    continue
                                chain = f"{parent_name}->{child_name}"
                                if chain not in seen_chains:
                                    seen_chains.append(chain)
                                if (
                                    parent_name in DEFAULT_SUSPICIOUS_PARENTS
                                    and child_name in DEFAULT_SCRIPT_INTERPRETERS
                                ):
                                    fallback_susp_cnt += max(1, int(c_b.get("doc_count", 1)))
                            missing_child_cnt = int((p_b.get("missing_child") or {}).get("doc_count", 0))
                            if is_ps_source and missing_child_cnt > 0:
                                chain = f"{parent_name}->powershell.exe"
                                if chain not in seen_chains:
                                    seen_chains.append(chain)
                                if parent_name in DEFAULT_SUSPICIOUS_PARENTS:
                                    fallback_susp_cnt += missing_child_cnt

                        if is_ps_source and not parent_buckets:
                            for p_b in _extract_nested_terms_buckets(b.get("peer_parents")):
                                parent_name = extract_basename(p_b.get("key"))
                                if not parent_name or parent_name in {"-", "unknown"}:
                                    continue
                                chain = f"{parent_name}->powershell.exe"
                                if chain not in seen_chains:
                                    seen_chains.append(chain)
                                if parent_name in DEFAULT_SUSPICIOUS_PARENTS:
                                    fallback_susp_cnt += max(1, int(p_b.get("doc_count", 1)))

                        if seen_chains:
                            distinct_sets["unique_parent_child_chains"] = seen_chains
                            distinct_counts["unique_parent_child_chains"] = len(seen_chains)

                        susp_cnt = int((b.get("susp_chains") or {}).get("doc_count", 0))
                        if "susp_chains" not in b and proc_exec_cnt > 0 and proc_term_cnt == 0:
                            susp_cnt = fallback_susp_cnt
                        if susp_cnt > 0:
                            counters["suspicious_parent_child_chains"] = susp_cnt

                        if proc_ev_cnt > 0:
                            exe_buckets = _extract_nested_terms_buckets(b.get("peer_exes"))
                            seen_exes: list[str] = []
                            for eb in exe_buckets:
                                exe_val = str(eb.get("key") or "").strip().casefold()
                                if exe_val and exe_val not in {"-", "unknown"} and exe_val not in seen_exes:
                                    seen_exes.append(exe_val)
                            if seen_exes:
                                distinct_sets["unique_executables"] = seen_exes
                                if distinct_counts.get("unique_executables", 0) == 0:
                                    distinct_counts["unique_executables"] = len(seen_exes)

                        if proc_exec_cnt > 0:
                            disc_cats_found: list[str] = []
                            cat_key_map = (
                                ("disc_account", "account_discovery", "discovery_account_commands"),
                                ("disc_domain", "domain_discovery", "discovery_domain_commands"),
                                ("disc_network", "network_discovery", "discovery_network_commands"),
                                ("disc_host", "host_discovery", "discovery_host_commands"),
                                ("disc_service", "service_discovery", "discovery_service_commands"),
                            )
                            cat_counts: dict[str, int] = {}
                            for sub_k, cat_name, out_c in cat_key_map:
                                val = int((b.get(sub_k) or {}).get("doc_count", 0))
                                if val > 0:
                                    cat_counts[out_c] = val
                                    disc_cats_found.append(cat_name)
                            fallback_cat_counts: dict[str, int] = {}
                            for pb in exec_source_buckets:
                                pname = extract_basename(pb.get("key"))
                                if not pname:
                                    continue
                                hits_n = max(1, int(pb.get("doc_count", 1)))
                                for cat_name in classify_discovery_command(pname, None):
                                    out_c = f"discovery_{cat_name.split('_')[0]}_commands"
                                    fallback_cat_counts[out_c] = fallback_cat_counts.get(out_c, 0) + hits_n
                                    if cat_name not in disc_cats_found:
                                        disc_cats_found.append(cat_name)
                            for out_c, fb_val in fallback_cat_counts.items():
                                cat_counts[out_c] = max(cat_counts.get(out_c, 0), fb_val)
                            for out_c, val in cat_counts.items():
                                counters[out_c] = val
                            if "disc_any" in b:
                                disc_any_cnt = int((b.get("disc_any") or {}).get("doc_count", 0))
                            else:
                                disc_any_cnt = max(cat_counts.values()) if cat_counts else 0
                            if disc_any_cnt > 0:
                                counters["discovery_command_executions"] = disc_any_cnt
                            if disc_cats_found:
                                distinct_sets["unique_discovery_categories"] = disc_cats_found
                                distinct_counts["unique_discovery_categories"] = len(disc_cats_found)

                        if seen_procs and proc_ev_cnt > 0:
                            distinct_sets["unique_processes"] = seen_procs
                            if distinct_counts.get("unique_processes", 0) == 0:
                                distinct_counts["unique_processes"] = len(seen_procs)

                            if dim_type == "host":
                                for proc_name, p_hits in proc_edge_hits.items():
                                    proc_canon = f"{canonical_id}:{proc_name}"
                                    bucketed_edges.append({
                                        "source_entity_type": fine_type,
                                        "source_entity_hash": ent_hash,
                                        "relation_type": "ran_process",
                                        "target_entity_type": "process",
                                        "target_entity_hash": self.feature_store.hash_identifier(proc_canon, "entity"),
                                        "source_id": source_id,
                                        "bucket_start": win_start,
                                        "confidence": "direct",
                                        "hit_count": p_hits,
                                    })
                            elif dim_type == "user" and len(seen_hosts) == 1:
                                host_scope = seen_hosts[0]
                                for proc_name, p_hits in proc_edge_hits.items():
                                    proc_canon = f"{host_scope}:{proc_name}"
                                    bucketed_edges.append({
                                        "source_entity_type": fine_type,
                                        "source_entity_hash": ent_hash,
                                        "relation_type": "executed_process",
                                        "target_entity_type": "process",
                                        "target_entity_hash": self.feature_store.hash_identifier(proc_canon, "entity"),
                                        "source_id": source_id,
                                        "bucket_start": win_start,
                                        "confidence": "direct",
                                        "hit_count": p_hits,
                                    })
                        elif proc_ev_cnt == 0:
                            distinct_counts.pop("unique_processes", None)

                bucket_dim_completeness: dict[str, dict[str, Any]] = {}

                def _record_comp(
                    sub_name: str,
                    terms_block: Any,
                    cfg_size: int,
                    behav_dims: tuple[str, ...],
                    card_val: Optional[int] = None,
                    comp_override: Optional[dict[str, Any]] = None,
                ) -> None:
                    comp_res = (
                        comp_override
                        if comp_override is not None
                        else evaluate_terms_completeness(
                            terms_block,
                            cfg_size,
                            cardinality_value=card_val,
                            shard_failures=outcome.shard_failures,
                            timed_out=outcome.timed_out,
                        )
                    )
                    st = comp_res["status"]
                    if st == "complete":
                        return
                    outcome.completeness_status = _worse_completeness(outcome.completeness_status, st)
                    for bdim in behav_dims:
                        prev = bucket_dim_completeness.get(bdim)
                        if prev is None or _COMPLETENESS_RANK.get(st, 1) >= _COMPLETENESS_RANK.get(prev["status"], 1):
                            bucket_dim_completeness[bdim] = {
                                "status": st,
                                "sub_aggregation": sub_name,
                                "reason": comp_res["reason"],
                                "buckets_returned": comp_res["buckets_returned"],
                                "configured_size": comp_res["configured_size"],
                                "sum_other_doc_count": comp_res["sum_other_doc_count"],
                                "doc_count_error_upper_bound": comp_res["doc_count_error_upper_bound"],
                            }
                        outcome.incomplete_dimensions.append({
                            "source_id": source_id,
                            "aggregation_dimension": dim_type,
                            "behavioral_dimension": bdim,
                            "sub_aggregation": sub_name,
                            "completeness": st,
                            "reason": comp_res["reason"],
                            "window_start": win_start,
                            "window_end": win_end,
                            "entity_key_hash": ent_hash,
                            "buckets_returned": comp_res["buckets_returned"],
                            "configured_size": comp_res["configured_size"],
                            "sum_other_doc_count": comp_res["sum_other_doc_count"],
                            "doc_count_error_upper_bound": comp_res["doc_count_error_upper_bound"],
                        })

                for vm_name, vm_dims, vm_res in ver_metas:
                    _record_comp(vm_name, None, 100, vm_dims, comp_override=vm_res)

                terms_checks: list[tuple[str, Any, int, tuple[str, ...], Optional[int]]] = []
                if dim_type == "user" and "peer_hosts" in b:
                    terms_checks.append((
                        "peer_hosts",
                        b.get("peer_hosts"),
                        100,
                        ("unique_hosts", "user_host_relationships"),
                        distinct_counts.get("unique_hosts"),
                    ))
                if dim_type == "user" and task_tag == "auth_4672_subject" and "peer_domains" in b:
                    terms_checks.append(("peer_domains", b.get("peer_domains"), 5, ("peer_domains",), None))
                if "peer_src_ips" in b:
                    if dim_type == "user":
                        terms_checks.append(("peer_src_ips", b.get("peer_src_ips"), 50 if source_id == "authentication" else 100, ("observed_from_ip",), None))
                    elif dim_type == "host":
                        terms_checks.append(("peer_src_ips", b.get("peer_src_ips"), 50, ("connected_to_ip",), None))
                if "peer_dst_ips" in b:
                    dst_dims = ("unique_destination_ips", "connected_to_ip") if dim_type == "host" else ("unique_destination_ips",)
                    dst_sz = 50 if source_id == "firewall" else 100
                    terms_checks.append(("peer_dst_ips", b.get("peer_dst_ips"), dst_sz, dst_dims, distinct_counts.get("unique_destination_ips")))
                if "peer_ports" in b:
                    terms_checks.append(("peer_ports", b.get("peer_ports"), 100, ("unique_destination_ports",), distinct_counts.get("unique_destination_ports")))
                if "peer_files" in b and counters.get("file_events", 0) > 0:
                    f_dims = ("unique_file_paths", "unique_file_directories", "touched_file") if dim_type == "user" else ("unique_file_paths", "unique_file_directories")
                    terms_checks.append(("peer_files", b.get("peer_files"), 100, f_dims, None))
                if "peer_procs" in b and (counters.get("process_events", 0) > 0 or "uniq_procs" in b):
                    terms_checks.append(("peer_procs", b.get("peer_procs"), 100, ("unique_processes", "process_relationships"), distinct_counts.get("unique_processes")))
                if "peer_exes" in b and counters.get("process_events", 0) > 0:
                    terms_checks.append(("peer_exes", b.get("peer_exes"), 100, ("unique_executables",), None))
                if "peer_parents" in b:
                    terms_checks.append(("peer_parents", b.get("peer_parents"), 25, ("unique_parent_child_chains",), None))
                if "peer_exec_procs" in b and "disc_any" not in b and counters.get("process_executions", 0) > 0:
                    terms_checks.append(("peer_exec_procs", b.get("peer_exec_procs"), 100, ("discovery_commands",), None))

                for sub_k, sub_obj, cfg_sz, b_dims, c_val in terms_checks:
                    _record_comp(sub_k, _unwrap_terms_block(sub_obj), cfg_sz, b_dims, card_val=c_val)

                audit_auth_obj = b.get("audit_auth_events")
                if dim_type == "user" and isinstance(audit_auth_obj, dict) and "peer_hosts" in audit_auth_obj:
                    _record_comp(
                        "audit_auth_events.peer_hosts",
                        audit_auth_obj.get("peer_hosts"),
                        50,
                        ("unique_hosts", "user_host_relationships"),
                    )

                ppc_obj = b.get("peer_parent_child")
                if isinstance(ppc_obj, dict) and "parents" in ppc_obj:
                    parents_block = ppc_obj.get("parents")
                    _record_comp("peer_parent_child.parents", parents_block, 25, ("unique_parent_child_chains",))
                    if isinstance(parents_block, dict):
                        for p_b in parents_block.get("buckets") or []:
                            if isinstance(p_b, dict) and "children" in p_b:
                                _record_comp(
                                    "peer_parent_child.children",
                                    p_b.get("children"),
                                    25,
                                    ("unique_parent_child_chains",),
                                )

                win_completeness: dict[str, Any] = {
                    "overall": "incomplete" if bucket_dim_completeness else "complete",
                    "slice_partial": False,
                }
                if bucket_dim_completeness:
                    win_completeness["dimensions"] = bucket_dim_completeness

                mkey = (dim_type, ent_hash, win_start)
                existing_w = merged_windows.get(mkey)
                if existing_w is None:
                    merged_windows[mkey] = {
                        "entity_type": dim_type,
                        "entity_key_hash": ent_hash,
                        "window_start": win_start,
                        "window_end": win_end,
                        "event_count": doc_count,
                        "counters": counters,
                        "distinct_counts": distinct_counts,
                        "distinct_sets": distinct_sets,
                        "extremes": extremes,
                        "completeness": win_completeness,
                    }
                else:
                    existing_w["event_count"] += doc_count
                    for ck, cv in counters.items():
                        existing_w["counters"][ck] = existing_w["counters"].get(ck, 0) + cv
                    for dk, dvals in distinct_sets.items():
                        cur_list = existing_w["distinct_sets"].setdefault(dk, [])
                        for dv in dvals:
                            if dv not in cur_list:
                                cur_list.append(dv)
                    for ck, cv in distinct_counts.items():
                        existing_w["distinct_counts"][ck] = max(existing_w["distinct_counts"].get(ck, 0), cv)
                    for dk, dvals in existing_w["distinct_sets"].items():
                        existing_w["distinct_counts"][dk] = max(
                            existing_w["distinct_counts"].get(dk, 0), len(dvals)
                        )
                    for ek, ev in extremes.items():
                        prev_ext = existing_w["extremes"].get(ek)
                        if prev_ext is None:
                            existing_w["extremes"][ek] = dict(ev)
                        else:
                            prev_ext["min"] = min(prev_ext["min"], ev["min"])
                            prev_ext["max"] = max(prev_ext["max"], ev["max"])
                    prev_comp = existing_w.setdefault("completeness", {"overall": "complete", "slice_partial": False})
                    if win_completeness["overall"] != "complete":
                        prev_comp["overall"] = win_completeness["overall"]
                        prev_dims = prev_comp.setdefault("dimensions", {})
                        for bd, bi in (win_completeness.get("dimensions") or {}).items():
                            cur_bi = prev_dims.get(bd)
                            if cur_bi is None or _COMPLETENESS_RANK.get(bi["status"], 1) >= _COMPLETENESS_RANK.get(cur_bi["status"], 1):
                                prev_dims[bd] = dict(bi)

                outcome.touched_entities.add((dim_type, ent_hash))

                vault_items.append((canonical_id, fine_type, dim_type, attrs))
                esum = entity_summary.get(ent_hash)
                if esum is None:
                    entity_summary[ent_hash] = {
                        "entity_key_hash": ent_hash,
                        "entity_type": fine_type,
                        "coarse_type": dim_type,
                        "source_id": source_id,
                        "first_seen_at": win_start,
                        "last_seen_at": win_end,
                        "event_count": doc_count,
                    }
                else:
                    esum["first_seen_at"] = min(esum["first_seen_at"], win_start)
                    esum["last_seen_at"] = max(esum["last_seen_at"], win_end)
                    esum["event_count"] += doc_count

        windows_to_write = list(merged_windows.values())
        snapshot_entities = list(entity_summary.values())

        if vault_items and self.identity_vault is not None:
            self.identity_vault.record_labels_batch(vault_items)

        written = self.feature_store.upsert_aggregation_windows(
            source_id=source_id,
            window_minutes=window_minutes,
            rows=windows_to_write,
            slice_start=s_iso,
            slice_end=e_iso,
            replace_entity_types=tuple(sorted(replaced_entity_types)),
        )
        outcome.buckets_written = written

        if snapshot_entities:
            self.entity_registry.upsert_entity_snapshot_batch(
                snapshot_entities, window_minutes=window_minutes
            )

        if bucketed_edges and self.relationship_engine is not None:
            self.relationship_engine.upsert_bucketed_relationships(bucketed_edges)

        if outcome.incomplete_dimensions:
            affected_dims = sorted({d["behavioral_dimension"] for d in outcome.incomplete_dimensions})
            logger.warning(
                "Aggregation completeness=%s for source=%s slice=[%s, %s): affected_dimensions=%s entries=%d",
                outcome.completeness_status,
                source_id,
                s_iso,
                e_iso,
                ",".join(affected_dims),
                len(outcome.incomplete_dimensions),
            )

        return outcome


def fetch_finding_evidence(
    es_client: Optional[Any],
    source_id: str,
    entity_type: str,
    entity_label: Optional[str],
    window_start: str,
    window_end: str,
    page_size: int = 25,
    search_after_token: Optional[str] = None,
) -> dict[str, Any]:
    """
    Fetch a small, paginated, read-only set of matching Elasticsearch events using
    PIT + `search_after` for a single finding's source, entity, and time window.
    Projects only normalized investigation fields and persists nothing locally.
    """

    src = get_source(source_id)
    if not entity_label:
        return {
            "evidence_status": "entity_label_unavailable",
            "source_id": source_id,
            "window_start": window_start,
            "window_end": window_end,
            "timezone": "UTC",
            "page_size": page_size,
            "total_hits": 0,
            "next_search_after": None,
            "events": [],
        }

    start_dt = datetime.fromisoformat(window_start.replace("Z", "+00:00"))
    end_dt = datetime.fromisoformat(window_end.replace("Z", "+00:00"))
    if start_dt.tzinfo is None:
        start_dt = start_dt.replace(tzinfo=timezone.utc)
    if end_dt.tzinfo is None:
        end_dt = end_dt.replace(tzinfo=timezone.utc)

    extra_filters: list[dict[str, Any]] = []
    if entity_type == "network":
        extra_filters.append({
            "bool": {
                "should": [
                    {"term": {"source.ip": entity_label}},
                    {"term": {"destination.ip": entity_label}},
                    {"term": {"winlog.event_data.IpAddress": entity_label}},
                ],
                "minimum_should_match": 1,
            }
        })
    elif entity_type == "user":
        _, uname = split_domain_user(entity_label, None)
        short_name = uname or entity_label
        extra_filters.append({
            "bool": {
                "should": [
                    {"term": {"user.name": short_name}},
                    {"term": {"winlog.event_data.TargetUserName": short_name}},
                    {"term": {"winlog.event_data.SubjectUserName": short_name}},
                    {"term": {"winlog.event_data.TargetUserName": entity_label}},
                ],
                "minimum_should_match": 1,
            }
        })
    elif entity_type == "host":
        extra_filters.append({
            "bool": {
                "should": [
                    {"term": {"host.name": entity_label}},
                    {"term": {"host.hostname": entity_label}},
                    {"term": {"winlog.event_data.WorkstationName": entity_label}},
                ],
                "minimum_should_match": 1,
            }
        })

    includes = list(src.default_fields) if src.default_fields else [
        "@timestamp", "event.code", "event.category", "event.action", "event.outcome",
        "host.name", "user.name", "source.ip", "source.port", "destination.ip",
        "destination.port", "process.name", "http.request.method", "url.path",
        "http.response.status_code",
    ]
    query = build_source_query(
        source_id=source_id,
        start_time=start_dt,
        end_time=end_dt,
        event_codes=list(src.default_event_codes) if src.default_event_codes else None,
        extra_filters=extra_filters or None,
        source_includes=includes,
        size=page_size,
    )

    client = es_client if es_client is not None else get_es_client()
    if client is None:
        raise RuntimeError("Elasticsearch client is not configured.")

    parsed_after = None
    if search_after_token:
        try:
            decoded = json.loads(search_after_token)
            if isinstance(decoded, list):
                parsed_after = decoded
        except Exception as exc:
            raise ValueError("Invalid search_after cursor.") from exc

    batches = iter_search_batches_with_meta(
        index=src.data_stream,
        query=query,
        batch_size=page_size,
        keep_alive=settings.ingestion.pit_keep_alive,
        es_client=client,
        request_timeout=20,
        initial_search_after=parsed_after,
    )
    hits: list[dict[str, Any]] = []
    meta: dict[str, Any] = {}
    try:
        for page_hits, page_meta in batches:
            hits = page_hits
            meta = page_meta
            break
    finally:
        batches.close()

    projected: list[dict[str, Any]] = []
    for hit in hits:
        s = hit.get("_source") or {}
        ev = s.get("event") or {}
        usr = s.get("user") or {}
        ed = (s.get("winlog") or {}).get("event_data") or {}
        hst = s.get("host") or {}
        sip = s.get("source") or {}
        dip = s.get("destination") or {}
        proc = s.get("process") or {}
        http_blk = s.get("http") or {}
        url_blk = s.get("url") or {}
        projected.append({
            "timestamp": s.get("@timestamp"),
            "event_code": ev.get("code"),
            "event_action": ev.get("action"),
            "event_outcome": ev.get("outcome"),
            "user": ed.get("TargetUserName") or usr.get("name"),
            "host": hst.get("name") or hst.get("hostname"),
            "source_ip": sip.get("ip") or ed.get("IpAddress"),
            "source_port": sip.get("port"),
            "destination_ip": dip.get("ip"),
            "destination_port": dip.get("port"),
            "logon_type": ed.get("LogonType"),
            "process_name": proc.get("name"),
            "http_method": (http_blk.get("request") or {}).get("method"),
            "url_path": url_blk.get("path"),
            "http_status": (http_blk.get("response") or {}).get("status_code"),
        })

    next_cursor = None
    if hits and len(hits) >= page_size and hits[-1].get("sort"):
        next_cursor = json.dumps(hits[-1]["sort"])

    return {
        "evidence_status": "partial" if meta.get("timed_out") or meta.get("shard_failures", 0) > 0 else "ok",
        "source_id": source_id,
        "window_start": window_start,
        "window_end": window_end,
        "timezone": "UTC",
        "page_size": page_size,
        "total_hits": int(meta.get("total_hits", len(projected))),
        "next_search_after": next_cursor,
        "events": projected,
    }
