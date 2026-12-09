
"""
UEBA-VELOX: Dynamic Elasticsearch Query Builder.

Builds Elasticsearch Query DSL for registered log sources.
This module does not execute queries.
"""

from datetime import datetime, timedelta, timezone
import re
from typing import Optional

from extraction.source_registry import get_source
from config.settings import settings

_FIELD_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.*@-]+$")


# 1. BUILD TIME RANGE

def build_time_filter(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    lookback_days: Optional[int] = None
) -> dict:
    """
    Build a dynamic Elasticsearch timestamp filter.

    Either provide start_time and end_time together,
    or provide lookback_days.
    """

    if start_time is not None and end_time is not None:
        start = start_time
        end = end_time

    elif start_time is None and end_time is None:

        days = (
            lookback_days
            if lookback_days is not None
            else settings.analysis.default_lookback_days
        )

        if days <= 0:
            raise ValueError("Lookback days must be positive.")

        if days > settings.analysis.max_lookback_days:
            raise ValueError(
                "Requested analysis period exceeds "
                "the configured maximum."
            )

        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)

    else:
        raise ValueError(
            "Provide both start_time and end_time."
        )

    # Validate timezone information.
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError(
            "Datetime values must include timezone information."
        )

    # Validate chronological order.
    if start >= end:
        raise ValueError(
            "Start time must be earlier than end time."
        )

    # Validate maximum analysis duration.
    duration = end - start

    if duration > timedelta(
        days=settings.analysis.max_lookback_days
    ):
        raise ValueError(
            "Requested analysis period exceeds "
            "the configured maximum."
        )

    return {
        "range": {
            "@timestamp": {
                "gte": start.isoformat(),
                "lt": end.isoformat()
            }
        }
    }


# 2. BUILD SOURCE QUERY

def build_source_query(
    source_id: str,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    lookback_days: Optional[int] = None,
    event_codes: Optional[list[str]] = None,
    event_categories: Optional[list[str]] = None,
    event_outcomes: Optional[list[str]] = None,
    host_names: Optional[list[str]] = None,
    user_names: Optional[list[str]] = None,
    extra_filters: Optional[list[dict]] = None,
    source_includes: Optional[list[str]] = None,
    size: Optional[int] = None
) -> dict:
    """
    Build an Elasticsearch query for a registered source.

    Supports general extraction and targeted filtering.
    """

    source = get_source(source_id)

    if not source.enabled:
        raise ValueError(
            f"Source '{source_id}' is disabled."
        )

    # Validate requested page size.
    page_size = (
        size
        if size is not None
        else settings.extraction.default_page_size
    )

    if page_size < 0:
        raise ValueError("Query size cannot be negative.")

    if page_size > settings.extraction.max_page_size:
        raise ValueError(
            "Requested size exceeds configured maximum."
        )

    filters = [
        build_time_filter(
            start_time=start_time,
            end_time=end_time,
            lookback_days=lookback_days
        )
    ]

    # Event code filtering.
    if event_codes:
        filters.append({
            "terms": {
                "event.code": [str(code) for code in event_codes]
            }
        })

    # Event category filtering.
    if event_categories:
        filters.append({
            "terms": {
                "event.category": event_categories
            }
        })

    # Event outcome filtering.
    if event_outcomes:
        filters.append({
            "terms": {
                "event.outcome": event_outcomes
            }
        })

    # Host filtering.
    if host_names:
        filters.append({
            "terms": {
                "host.name": host_names
            }
        })

    # User filtering.
    if user_names:
        filters.append({
            "terms": {
                "user.name": user_names
            }
        })

    # Additional source-specific filters.
    if extra_filters:
        for item in extra_filters:

            if not isinstance(item, dict) or len(item) != 1:
                raise ValueError(
                    "Each extra filter must be a "
                    "single Elasticsearch query clause."
                )

            filters.append(item)

    query_doc = {
        "size": page_size,
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": filters
            }
        },
        "sort": [
            {
                "@timestamp": {
                    "order": "asc"
                }
            }
        ]
    }

    if source_includes is not None:
        if not isinstance(source_includes, (list, tuple)) or not source_includes:
            raise ValueError(
                "source_includes must be a non-empty list of field names."
            )

        validated_includes: list[str] = []
        for field in source_includes:
            if (
                not isinstance(field, str)
                or not field.strip()
                or not _FIELD_NAME_PATTERN.fullmatch(field.strip())
            ):
                raise ValueError(f"Invalid source_includes field: {field!r}")
            validated_includes.append(field.strip())

        query_doc["source_includes"] = validated_includes

    return query_doc


# 3. BUILD GENERAL EXTRACTION QUERY

def build_general_query(
    source_id: str,
    lookback_days: Optional[int] = None
) -> dict:
    """
    Build a general query for all events from a source
    within the requested time period.
    """

    return build_source_query(
        source_id=source_id,
        lookback_days=lookback_days
    )


# 4. BUILD TARGETED ANALYSIS QUERY

def build_targeted_query(
    source_id: str,
    event_codes: Optional[list[str]] = None,
    lookback_days: Optional[int] = None,
    host_names: Optional[list[str]] = None,
    user_names: Optional[list[str]] = None
) -> dict:
    """
    Build a query for selected event types and entities.
    """

    return build_source_query(
        source_id=source_id,
        event_codes=event_codes,
        lookback_days=lookback_days,
        host_names=host_names,
        user_names=user_names
    )


# 5. EXECUTION ENTRY POINT

if __name__ == "__main__":

    print("\nUEBA QUERY BUILDER TEST")
    print("=" * 60)

    query = build_targeted_query(
        source_id="authentication",
        event_codes=["4625"],
        lookback_days=7
    )

    print("\nSelected source: Authentication")
    print("Selected event: Failed logon (4625)")
    print("Analysis period: 7 days")

    print("\nGenerated Elasticsearch Query:")
    print(query)
