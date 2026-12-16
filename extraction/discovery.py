"""
UEBA-VELOX: Read-Only Elasticsearch Discovery and Log Source Inventory.

Inspects cluster metadata, data streams, indices, field capabilities,
and non-PII event category/code distributions without persisting or
printing user, host, or IP identifiers.
"""

from datetime import datetime, timezone
from typing import Any, Optional

from extraction.es_client import get_es_client
from extraction.source_registry import SOURCE_REGISTRY


# Behavioral ECS and Windows field groups checked via field_caps.
FIELD_GROUPS: dict[str, tuple[str, ...]] = {
    "timestamp": ("@timestamp",),
    "event": (
        "event.code",
        "event.category",
        "event.type",
        "event.action",
        "event.outcome",
        "event.dataset",
        "event.provider",
    ),
    "user": (
        "user.name",
        "user.domain",
        "user.id",
        "winlog.event_data.TargetUserName",
        "winlog.event_data.TargetDomainName",
        "winlog.event_data.TargetLogonId",
        "winlog.event_data.SubjectUserName",
        "winlog.event_data.SubjectDomainName",
        "winlog.event_data.SubjectLogonId",
    ),
    "host": (
        "host.name",
        "host.hostname",
        "host.id",
        "host.os.family",
        "host.os.platform",
        "winlog.event_data.WorkstationName",
    ),
    "network": (
        "source.ip",
        "source.port",
        "source.bytes",
        "destination.ip",
        "destination.port",
        "destination.domain",
        "destination.bytes",
        "network.protocol",
        "network.transport",
        "network.direction",
        "network.bytes",
        "winlog.event_data.IpAddress",
    ),
    "process": (
        "process.name",
        "process.pid",
        "process.executable",
        "process.command_line",
        "process.parent.name",
        "process.parent.pid",
        "process.parent.executable",
    ),
    "file": (
        "file.path",
        "file.name",
        "file.directory",
        "file.size",
    ),
    "dns": (
        "dns.question.name",
        "dns.question.type",
        "dns.response_code",
        "winlog.event_data.QueryName",
        "winlog.event_data.QueryStatus",
    ),
    "auth_detail": (
        "winlog.event_data.LogonType",
        "winlog.event_data.Status",
        "winlog.event_data.SubStatus",
        "winlog.event_data.AuthenticationPackageName",
    ),
    "firewall_rule": (
        "rule.name",
        "rule.id",
    ),
    "agent": (
        "agent.id",
        "agent.type",
    ),
}

ALL_CANDIDATE_FIELDS: list[str] = [
    field
    for fields in FIELD_GROUPS.values()
    for field in fields
]

CATEGORICAL_AGG_FIELDS: tuple[str, ...] = (
    "event.category",
    "event.code",
    "event.action",
    "event.outcome",
)


def _resolve_client(es_client: Optional[Any] = None) -> Any:
    return es_client if es_client is not None else get_es_client()


def get_cluster_summary(es_client: Optional[Any] = None) -> dict[str, Any]:
    """Retrieve safe, non-secret cluster metadata."""

    client = _resolve_client(es_client)
    info = client.info()

    return {
        "cluster_name": info.get("cluster_name", "unknown"),
        "node_name": info.get("name", "unknown"),
        "version": info.get("version", {}).get("number", "unknown"),
    }


def discover_data_streams(es_client: Optional[Any] = None) -> list[dict[str, Any]]:
    """List available Elasticsearch data streams via read-only API."""

    client = _resolve_client(es_client)
    response = client.indices.get_data_stream(name="*")
    streams = response.get("data_streams", [])

    results: list[dict[str, Any]] = []
    for stream in streams:
        name = stream.get("name", "")
        if not name or name.startswith("."):
            continue
        results.append({
            "name": name,
            "generation": stream.get("generation"),
            "backing_indices": len(stream.get("indices", [])),
            "status": stream.get("status", "unknown"),
            "template": stream.get("template"),
        })

    results.sort(key=lambda item: item["name"])
    return results


def discover_indices(
    include_hidden: bool = False,
    es_client: Optional[Any] = None,
) -> list[dict[str, Any]]:
    """List open Elasticsearch indices via read-only _cat/indices API."""

    client = _resolve_client(es_client)
    indices = client.cat.indices(format="json", expand_wildcards="open")

    results: list[dict[str, Any]] = []
    for idx in indices:
        name = idx.get("index", "")
        if not name:
            continue
        if not include_hidden and name.startswith("."):
            continue

        docs_raw = idx.get("docs.count")
        try:
            docs_count = int(docs_raw) if docs_raw is not None else None
        except (TypeError, ValueError):
            docs_count = None

        results.append({
            "index": name,
            "docs_count": docs_count,
            "store_size": idx.get("store.size", "unknown"),
            "health": idx.get("health", "unknown"),
        })

    results.sort(key=lambda item: item["index"])
    return results


def _extract_available_fields(field_caps_response: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Normalize field_caps response to {field_name: {types, searchable, aggregatable}}."""

    fields_data = field_caps_response.get("fields", {})
    available: dict[str, dict[str, Any]] = {}

    for field_name, type_map in fields_data.items():
        if not isinstance(type_map, dict) or not type_map:
            continue

        types = sorted(type_map.keys())
        searchable = any(bool(details.get("searchable")) for details in type_map.values())
        aggregatable = any(bool(details.get("aggregatable")) for details in type_map.values())

        available[field_name] = {
            "types": types,
            "searchable": searchable,
            "aggregatable": aggregatable,
        }

    return available


def inspect_source_capabilities(
    index_name: str,
    lookback_days: int = 90,
    es_client: Optional[Any] = None,
) -> dict[str, Any]:
    """
    Inspect field capabilities, document volume, time coverage, and
    non-PII event distributions for a data stream or index.
    """

    if lookback_days <= 0:
        raise ValueError("lookback_days must be positive.")

    client = _resolve_client(es_client)

    try:
        caps_resp = client.field_caps(
            index=index_name,
            fields=ALL_CANDIDATE_FIELDS,
        )
        available_fields = _extract_available_fields(caps_resp)

        has_timestamp = "@timestamp" in available_fields
        query: dict[str, Any] = (
            {"range": {"@timestamp": {"gte": f"now-{lookback_days}d", "lte": "now"}}}
            if has_timestamp
            else {"match_all": {}}
        )

        aggs: dict[str, Any] = {}
        if has_timestamp and available_fields["@timestamp"]["aggregatable"]:
            aggs["earliest_timestamp"] = {"min": {"field": "@timestamp"}}
            aggs["latest_timestamp"] = {"max": {"field": "@timestamp"}}

        for agg_field in CATEGORICAL_AGG_FIELDS:
            meta = available_fields.get(agg_field)
            if meta and meta["aggregatable"]:
                aggs[agg_field.replace(".", "_")] = {
                    "terms": {"field": agg_field, "size": 10}
                }

        search_resp = client.search(
            index=index_name,
            size=0,
            track_total_hits=True,
            query=query,
            aggs=aggs if aggs else None,
        )

        total_hits = search_resp.get("hits", {}).get("total", {})
        doc_count = int(total_hits.get("value", 0)) if isinstance(total_hits, dict) else 0
        agg_results = search_resp.get("aggregations", {}) or {}

        earliest_ts = None
        latest_ts = None
        if "earliest_timestamp" in agg_results:
            earliest_ts = agg_results["earliest_timestamp"].get("value_as_string")
        if "latest_timestamp" in agg_results:
            latest_ts = agg_results["latest_timestamp"].get("value_as_string")

        distributions: dict[str, list[dict[str, Any]]] = {}
        for agg_field in CATEGORICAL_AGG_FIELDS:
            key = agg_field.replace(".", "_")
            if key in agg_results:
                buckets = agg_results[key].get("buckets", [])
                distributions[agg_field] = [
                    {"key": str(bucket.get("key")), "count": int(bucket.get("doc_count", 0))}
                    for bucket in buckets
                ]

        fields_by_group = {
            group: [field for field in fields if field in available_fields]
            for group, fields in FIELD_GROUPS.items()
        }

        return {
            "index": index_name,
            "status": "active" if doc_count > 0 else "empty",
            "lookback_days": lookback_days,
            "doc_count": doc_count,
            "has_timestamp": has_timestamp,
            "earliest_timestamp": earliest_ts,
            "latest_timestamp": latest_ts,
            "available_fields": sorted(available_fields.keys()),
            "fields_by_group": fields_by_group,
            "distributions": distributions,
            "error": None,
        }

    except Exception as error:
        return {
            "index": index_name,
            "status": "error",
            "lookback_days": lookback_days,
            "doc_count": 0,
            "has_timestamp": False,
            "earliest_timestamp": None,
            "latest_timestamp": None,
            "available_fields": [],
            "fields_by_group": {},
            "distributions": {},
            "error": type(error).__name__,
        }


def _assess_readiness(source_id: Optional[str], profile: dict[str, Any]) -> tuple[str, str]:
    """Return (readiness_label, data_quality_note) for an inspected source."""

    if profile["status"] == "error":
        return ("UNAVAILABLE", f"Inspection error: {profile['error']}")

    if profile["doc_count"] == 0:
        return ("LOW_VOLUME_OR_EMPTY", "0 documents observed in lookback window.")

    if not profile["has_timestamp"]:
        return ("MISSING_TIMESTAMP", "No @timestamp field found; requires custom timestamp mapping.")

    groups = profile.get("fields_by_group", {})
    has_identity = bool(groups.get("user") or groups.get("host"))
    if not has_identity:
        return ("PARTIAL_ENTITY_MAPPING", "No standard user/host identity fields found.")

    if source_id == "authentication":
        return ("READY", "Active Windows Security telemetry; filter event.code for auth events.")

    if profile["doc_count"] < 100:
        return ("LIMITED_VOLUME", f"Only {profile['doc_count']} documents in lookback window.")

    return ("READY", "Timestamp and entity fields available for behavioral extraction.")


def build_log_inventory(
    lookback_days: int = 90,
    es_client: Optional[Any] = None,
    inspect_unregistered_streams: bool = True,
) -> dict[str, Any]:
    """Build a complete structured log source inventory from read-only ES queries."""

    client = _resolve_client(es_client)
    cluster = get_cluster_summary(client)
    data_streams = discover_data_streams(client)
    indices = discover_indices(include_hidden=False, es_client=client)

    registered_stream_names = {
        src.data_stream: source_id
        for source_id, src in SOURCE_REGISTRY.items()
    }

    registered_profiles: dict[str, dict[str, Any]] = {}
    for source_id, src in SOURCE_REGISTRY.items():
        profile = inspect_source_capabilities(
            src.data_stream,
            lookback_days=lookback_days,
            es_client=client,
        )
        readiness, quality_note = _assess_readiness(source_id, profile)
        profile["source_id"] = source_id
        profile["name"] = src.name
        profile["category"] = src.category
        profile["priority"] = src.priority
        profile["enabled"] = src.enabled
        profile["readiness"] = readiness
        profile["quality_note"] = src.coverage_note or quality_note
        registered_profiles[source_id] = profile

    unregistered_profiles: list[dict[str, Any]] = []
    if inspect_unregistered_streams:
        for stream in data_streams:
            stream_name = stream["name"]
            if stream_name in registered_stream_names:
                continue
            profile = inspect_source_capabilities(
                stream_name,
                lookback_days=lookback_days,
                es_client=client,
            )
            readiness, quality_note = _assess_readiness(None, profile)
            profile["readiness"] = readiness
            profile["quality_note"] = quality_note
            unregistered_profiles.append(profile)

    # Standalone indices not backing a discovered data stream (.ds-*)
    standalone_indices = [
        idx for idx in indices
        if not idx["index"].startswith(".ds-")
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "lookback_days": lookback_days,
        "cluster": cluster,
        "data_stream_count": len(data_streams),
        "data_streams": data_streams,
        "standalone_indices": standalone_indices,
        "registered_sources": registered_profiles,
        "unregistered_data_streams": unregistered_profiles,
    }


def render_inventory_markdown(inventory: dict[str, Any]) -> str:
    """Render a structured Markdown log inventory report without secrets or PII."""

    cluster = inventory.get("cluster", {})
    lines = [
        "# UEBA-VELOX Log Source Inventory",
        "",
        f"- **Generated (UTC):** {inventory.get('generated_at', 'unknown')}",
        f"- **Lookback Window:** {inventory.get('lookback_days', 90)} days",
        f"- **Cluster:** `{cluster.get('cluster_name', 'unknown')}` "
        f"(Elasticsearch `{cluster.get('version', 'unknown')}`, "
        f"node `{cluster.get('node_name', 'unknown')}`)",
        f"- **Discovered Non-System Data Streams:** {inventory.get('data_stream_count', 0)}",
        "",
        "> All metrics below were collected strictly via read-only metadata, `field_caps`, and `size=0` aggregations.",
        "",
        "## 1. Registered UEBA Sources",
        "",
        "| Source ID | Data Stream | Category | Priority | Docs (Window) | Earliest `@timestamp` | Latest `@timestamp` | Readiness |",
        "| :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- |",
    ]

    for source_id, prof in inventory.get("registered_sources", {}).items():
        earliest = prof.get("earliest_timestamp") or "-"
        latest = prof.get("latest_timestamp") or "-"
        lines.append(
            f"| `{source_id}` | `{prof.get('index', '')}` | `{prof.get('category', '')}` "
            f"| `{prof.get('priority', '')}` | {prof.get('doc_count', 0)} "
            f"| `{earliest}` | `{latest}` | `{prof.get('readiness', '')}` |"
        )

    lines.extend([
        "",
        "## 2. Field Mapping & Behavioral Coverage (Registered Sources)",
        "",
    ])

    for source_id, prof in inventory.get("registered_sources", {}).items():
        lines.append(f"### `{source_id}` (`{prof.get('index', '')}`)")
        lines.append(f"- **Readiness:** `{prof.get('readiness')}` — {prof.get('quality_note')}")
        groups = prof.get("fields_by_group", {})
        present_groups = [
            f"**{grp}**: {', '.join(f'`{f}`' for f in fields)}"
            for grp, fields in groups.items()
            if fields
        ]
        if present_groups:
            lines.append("- **Available Field Groups:**")
            for entry in present_groups:
                lines.append(f"  - {entry}")
        else:
            lines.append("- **Available Field Groups:** None detected.")

        distributions = prof.get("distributions", {})
        for field_name, buckets in distributions.items():
            if buckets:
                summary = ", ".join(f"`{b['key']}` ({b['count']})" for b in buckets[:6])
                lines.append(f"- **Top `{field_name}`:** {summary}")
        lines.append("")

    unreg = inventory.get("unregistered_data_streams", [])
    lines.extend([
        "## 3. Additional Discovered Data Streams (Unregistered)",
        "",
    ])
    if unreg:
        lines.extend([
            "| Data Stream | Docs (Window) | Earliest `@timestamp` | Latest `@timestamp` | Readiness | Key Fields |",
            "| :--- | ---: | :--- | :--- | :--- | :--- |",
        ])
        for prof in unreg:
            earliest = prof.get("earliest_timestamp") or "-"
            latest = prof.get("latest_timestamp") or "-"
            key_fields = ", ".join(f"`{f}`" for f in prof.get("available_fields", [])[:6]) or "-"
            lines.append(
                f"| `{prof.get('index', '')}` | {prof.get('doc_count', 0)} "
                f"| `{earliest}` | `{latest}` | `{prof.get('readiness', '')}` | {key_fields} |"
            )
    else:
        lines.append("No unregistered non-system data streams observed.")

    standalone = inventory.get("standalone_indices", [])
    lines.extend([
        "",
        "## 4. Standalone Open Indices",
        "",
    ])
    if standalone:
        lines.extend([
            "| Index | Document Count | Store Size | Health |",
            "| :--- | ---: | :--- | :--- |",
        ])
        for idx in standalone:
            docs = idx.get("docs_count")
            docs_str = str(docs) if docs is not None else "N/A"
            lines.append(
                f"| `{idx.get('index', '')}` | {docs_str} | `{idx.get('store_size', 'unknown')}` | `{idx.get('health', 'unknown')}` |"
            )
    else:
        lines.append("No standalone non-system indices observed.")

    lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    inv = build_log_inventory(lookback_days=90)
    print(render_inventory_markdown(inv))
