"""
UEBA-VELOX: Elasticsearch Pagination Engine.

Uses Point in Time (PIT) and search_after to retrieve
large Elasticsearch datasets in manageable batches.

This module performs read-only searches.
"""

from collections.abc import Mapping
import logging
from typing import Any, Iterator, Optional

from extraction.es_client import get_es_client
from config.settings import settings


logger = logging.getLogger(__name__)


# 1. VALIDATE PAGINATION SETTINGS

def validate_pagination(
    batch_size: int,
    keep_alive: str
) -> None:
    """
    Validate pagination parameters.
    """

    if not isinstance(batch_size, int) or isinstance(batch_size, bool):
        raise ValueError("Batch size must be an integer.")

    if batch_size <= 0:
        raise ValueError("Batch size must be positive.")

    if batch_size > settings.extraction.max_page_size:
        raise ValueError(
            "Batch size exceeds configured maximum."
        )

    if not isinstance(keep_alive, str) or not keep_alive.strip():
        raise ValueError("PIT keep_alive must be a non-empty string.")


# 2. ITERATE THROUGH ELASTICSEARCH BATCHES

def iter_search_batches_with_meta(
    index: str,
    query: dict,
    batch_size: int | None = None,
    keep_alive: str = "2m",
    es_client: Optional[Any] = None,
    request_timeout: Optional[int] = None,
    initial_search_after: Optional[list[Any]] = None,
) -> Iterator[tuple[list[dict], dict[str, Any]]]:
    """
    Retrieve Elasticsearch documents using PIT + search_after, yielding `(hits, meta)`
    per page where `meta` surfaces `timed_out`, `shard_failures`, and `shards_total`.
    Always closes the PIT context in `finally`.
    """

    client = es_client if es_client is not None else get_es_client()

    if client is None:
        raise RuntimeError(
            "Elasticsearch client is not initialized."
        )

    if not isinstance(index, str) or not index.strip():
        raise ValueError("A valid index or data stream is required.")

    if not isinstance(query, dict):
        raise ValueError("Query must be a dictionary.")

    page_size = (
        batch_size
        if batch_size is not None
        else settings.extraction.default_page_size
    )

    validate_pagination(page_size, keep_alive)

    search_query = query.copy()
    search_query.pop("size", None)
    search_query.pop("sort", None)
    search_query.pop("search_after", None)
    search_query.pop("pit", None)
    search_query.pop("from", None)

    sort_order = [
        {"@timestamp": {"order": "asc"}},
        {"_shard_doc": {"order": "asc"}}
    ]

    pit_id = None

    try:
        pit_response = client.open_point_in_time(
            index=index,
            keep_alive=keep_alive
        )
        pit_id = pit_response.get("id")
        if not pit_id:
            raise RuntimeError(
                "Elasticsearch did not return a PIT ID."
            )

        logger.info("PIT opened successfully for %s", index)

        search_after = initial_search_after
        batch_number = 0

        while True:
            pit = {
                "id": pit_id,
                "keep_alive": keep_alive
            }

            request = {
                **search_query,
                "size": page_size,
                "sort": sort_order,
                "pit": pit
            }
            if search_after is not None:
                request["search_after"] = search_after
            if request_timeout is not None:
                request["request_timeout"] = request_timeout

            response = client.search(**request)

            updated_pit_id = response.get("pit_id")
            if updated_pit_id:
                pit_id = updated_pit_id

            shards = response.get("_shards") or {}
            shard_failures = int(shards.get("failed", 0)) if isinstance(shards, Mapping) else 0
            shards_total = int(shards.get("total", 0)) if isinstance(shards, Mapping) else 0
            timed_out = bool(response.get("timed_out", False))
            hits_block = response.get("hits", {}) or {}
            hits = hits_block.get("hits", [])
            total_obj = hits_block.get("total", {})
            total_hits = int(total_obj.get("value", 0)) if isinstance(total_obj, Mapping) else int(total_obj or 0)

            meta = {
                "timed_out": timed_out,
                "shard_failures": shard_failures,
                "shards_total": shards_total,
                "total_hits": total_hits,
            }

            if not hits:
                if timed_out or shard_failures > 0:
                    yield ([], meta)
                logger.info("Pagination completed for %s", index)
                break

            batch_number += 1
            logger.info(
                "Batch %s retrieved: %s documents",
                batch_number,
                len(hits)
            )

            last_sort_values = hits[-1].get("sort")
            if not last_sort_values:
                raise RuntimeError(
                    "Last document does not contain sort values."
                )

            search_after = last_sort_values
            yield (hits, meta)

    finally:
        if pit_id:
            try:
                client.close_point_in_time(id=pit_id)
                logger.info("PIT closed successfully.")
            except Exception:
                logger.exception(
                    "Failed to close Elasticsearch PIT."
                )


def iter_search_batches(
    index: str,
    query: dict,
    batch_size: int | None = None,
    keep_alive: str = "2m",
    es_client: Optional[Any] = None
) -> Iterator[list[dict]]:
    """
    Retrieve Elasticsearch documents using PIT
    and search_after pagination.
    """

    batches = iter_search_batches_with_meta(
        index=index,
        query=query,
        batch_size=batch_size,
        keep_alive=keep_alive,
        es_client=es_client,
    )
    try:
        for hits, _meta in batches:
            if hits:
                yield hits
    finally:
        batches.close()
