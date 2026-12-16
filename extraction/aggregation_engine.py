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
from normalization.validators import is_internal_ip, normalize_ip, split_domain_user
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
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "source.ip",
        "destination.ip",
        "destination.port",
        "network.bytes",
        "user.name",
        "winlog.event_data.SourceIp",
        "winlog.event_data.DestinationIp",
        "winlog.event_data.DestinationPort",
        "winlog.event_data.User",
    ),
    "linux_sysmon": (
        "@timestamp",
        "event.code",
        "event.outcome",
        "host.name",
        "host.name.keyword",
        "source.ip",
        "destination.ip",
        "destination.port",
        "network.bytes",
        "user.name",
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
        return fields_obj is not None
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
    all_fields: set[str] = set()
    for fname, type_info in fields_map.items():
        type_dict = _unwrap_es_body(type_info)
        if not type_dict:
            continue
        all_fields.add(fname)
        if any(
            bool((_unwrap_es_body(details) or {}).get("aggregatable"))
            for details in type_dict.values()
        ):
            aggregatable.add(fname)

    def _pick(*options: str) -> Optional[str]:
        for opt in options:
            if opt in aggregatable:
                return opt
        return None

    ts_field = _pick("@timestamp")
    user_field = _pick(
        "winlog.event_data.TargetUserName.keyword",
        "winlog.event_data.TargetUserName",
        "user.name.keyword",
        "user.name",
    )
    host_field = _pick(
        "host.name.keyword",
        "host.name",
        "host.hostname",
        "winlog.event_data.WorkstationName",
    )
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
            "host": host_field,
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
    ) -> tuple[int, int]:
        """
        Verify exact distinct count for candidates near a rule threshold using bounded terms agg.
        Returns `(exact_count, es_query_count)`.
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
        buckets = (
            (resp.get("aggregations") or {})
            .get("exact_items", {})
            .get("buckets", [])
        )
        return len(buckets), 1

    def _paginate_composite(
        self,
        index: str,
        base_filters: list[dict[str, Any]],
        sources_spec: list[dict[str, Any]],
        sub_aggs: dict[str, Any],
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Paginate an ES composite aggregation cleanly without truncation."""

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
                    "query": {"bool": {"filter": base_filters}},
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
        dimension_tasks: list[tuple[str, str, list[dict[str, Any]], dict[str, Any]]] = []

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
                        {"term": {"event.outcome": "success"}},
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
                if roles.get("source_ip"):
                    user_sub["uniq_ips"] = {"cardinality": {"field": roles["source_ip"]}}

                dimension_tasks.append((
                    "user",
                    roles["user"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["user"]}}},
                    ],
                    user_sub,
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
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    host_sub,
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
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    fw_host_sub,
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
                ))
            if roles.get("host"):
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    {"uniq_ips": {"cardinality": {"field": roles["source_ip"]}}} if roles.get("source_ip") else {},
                ))

        elif source_id in {"sysmon_windows", "linux_sysmon"}:
            if roles.get("host"):
                sys_host_sub: dict[str, Any] = {}
                if roles.get("destination_ip"):
                    sys_host_sub["uniq_dst_ips"] = {"cardinality": {"field": roles["destination_ip"]}}
                if roles.get("destination_port"):
                    sys_host_sub["uniq_ports"] = {"cardinality": {"field": roles["destination_port"]}}
                dimension_tasks.append((
                    "host",
                    roles["host"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["host"]}}},
                    ],
                    sys_host_sub,
                ))
            if roles.get("source_ip"):
                sys_ip_sub: dict[str, Any] = {}
                if roles.get("destination_port"):
                    sys_ip_sub["uniq_ports"] = {"cardinality": {"field": roles["destination_port"]}}
                if roles.get("host"):
                    sys_ip_sub["uniq_hosts"] = {"cardinality": {"field": roles["host"]}}
                dimension_tasks.append((
                    "network",
                    roles["source_ip"],
                    [
                        {"bucket": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval_str}}},
                        {"entity": {"terms": {"field": roles["source_ip"]}}},
                    ],
                    sys_ip_sub,
                ))

        if not dimension_tasks:
            # Verify empty / zero events probe cleanly
            probe = self._execute_search(src.data_stream, {"query": {"bool": {"filter": base_filters}}})
            outcome.es_queries += 1
            shards = probe.get("_shards") or {}
            if isinstance(shards, dict) and int(shards.get("failed", 0)) > 0:
                outcome.shard_failures = int(shards.get("failed", 0))
                outcome.partial = True
            if bool(probe.get("timed_out", False)):
                outcome.timed_out = True
                outcome.partial = True
            tot = (probe.get("hits") or {}).get("total") or {}
            outcome.events_matched = int(tot.get("value", 0)) if isinstance(tot, dict) else int(tot or 0)
            return outcome

        dim_results: list[tuple[str, str, list[dict[str, Any]], dict[str, Any]]] = []
        with ThreadPoolExecutor(max_workers=min(self.max_concurrency, len(dimension_tasks))) as pool:
            futs = {
                pool.submit(
                    self._paginate_composite,
                    src.data_stream,
                    base_filters,
                    src_spec,
                    sub_agg,
                    cancel_check,
                ): (dim_type, field_name)
                for dim_type, field_name, src_spec, sub_agg in dimension_tasks
            }
            for fut in as_completed(futs):
                dim_type, field_name = futs[fut]
                buckets, meta = fut.result()
                outcome.es_queries += meta["es_queries"]
                outcome.events_matched = max(outcome.events_matched, meta["total_events"])
                outcome.timed_out = outcome.timed_out or meta["timed_out"]
                outcome.shard_failures = max(outcome.shard_failures, meta["shard_failures"])
                dim_results.append((dim_type, field_name, buckets, meta))

        if outcome.timed_out or outcome.shard_failures > 0:
            outcome.partial = True
            outcome.error_message = (
                "Elasticsearch aggregation timed out"
                if outcome.timed_out
                else f"Elasticsearch shard failure ({outcome.shard_failures})"
            )
            return outcome

        windows_to_write: list[dict[str, Any]] = []
        snapshot_entities: list[dict[str, Any]] = []
        vault_items: list[tuple[str, str, str, dict[str, Any]]] = []
        replaced_entity_types: set[str] = set()

        for dim_type, raw_field, buckets, _ in dim_results:
            replaced_entity_types.add(dim_type)
            entity_summary: dict[str, dict[str, Any]] = {}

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
                    dom, uname = split_domain_user(raw_label, None)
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
                            exact_u, q_cnt = self._verify_exact_distinct_count(
                                src.data_stream,
                                base_filters,
                                win_start,
                                win_end,
                                raw_field,
                                raw_label,
                                roles["user"],
                                extra_filters=[auth_fail_filter],
                            )
                            outcome.verification_queries += q_cnt
                            outcome.es_queries += q_cnt
                            approx_failed_users = exact_u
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
                            exact_h, q_cnt = self._verify_exact_distinct_count(
                                src.data_stream,
                                base_filters,
                                win_start,
                                win_end,
                                raw_field,
                                raw_label,
                                roles["host"],
                            )
                            outcome.verification_queries += q_cnt
                            outcome.es_queries += q_cnt
                            approx_hosts = exact_h
                        if approx_hosts > 0:
                            distinct_counts["unique_hosts"] = approx_hosts
                        ip_cnt = int((b.get("uniq_ips") or {}).get("value", 0))
                        if ip_cnt > 0:
                            distinct_counts["unique_source_ips"] = ip_cnt
                        usr_cnt = int((b.get("uniq_users") or {}).get("value", 0))
                        if usr_cnt > 0:
                            distinct_counts["unique_users"] = usr_cnt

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
                            exact_p, q_cnt = self._verify_exact_distinct_count(
                                src.data_stream,
                                base_filters,
                                win_start,
                                win_end,
                                raw_field,
                                raw_label,
                                roles["destination_port"],
                            )
                            outcome.verification_queries += q_cnt
                            outcome.es_queries += q_cnt
                            approx_ports = exact_p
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

                else:
                    counters = {
                        "network_connections": doc_count,
                    }
                    if dim_type == "network":
                        counters["ip_events"] = doc_count
                        counters["ip_external_peer"] = int(is_internal_ip(canonical_id) is False)
                    for m_key, out_key in (
                        ("uniq_dst_ips", "unique_destination_ips"),
                        ("uniq_ports", "unique_destination_ports"),
                        ("uniq_hosts", "unique_hosts"),
                    ):
                        val = int((b.get(m_key) or {}).get("value", 0))
                        if val > 0:
                            distinct_counts[out_key] = val

                windows_to_write.append({
                    "entity_type": dim_type,
                    "entity_key_hash": ent_hash,
                    "window_start": win_start,
                    "window_end": win_end,
                    "event_count": doc_count,
                    "counters": counters,
                    "distinct_counts": distinct_counts,
                    "extremes": {},
                })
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

            snapshot_entities.extend(entity_summary.values())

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
