"""
UEBA-VELOX: Elasticsearch Pagination Engine.

Uses Point in Time (PIT) and search_after to retrieve
large Elasticsearch datasets in manageable batches.

This module performs read-only searches.
"""

import logging
from typing import Iterator

from extraction.es_client import es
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

def iter_search_batches(
    index: str,
    query: dict,
    batch_size: int | None = None,
    keep_alive: str = "2m"
) -> Iterator[list[dict]]:
    """
    Retrieve Elasticsearch documents using PIT
    and search_after pagination.

    Yields:
        Lists of Elasticsearch hit dictionaries.

    Important:
        - Does not load all documents into memory.
        - Maintains a consistent PIT search context.
        - Uses _shard_doc as a unique PIT tie-breaker.
        - Closes PIT after completion or failure.
    """

    if es is None:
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

    # Create a separate query dictionary.
    # The original Query Builder output remains unchanged.
    search_query = query.copy()

    # Pagination controls these fields.
    search_query.pop("size", None)
    search_query.pop("sort", None)
    search_query.pop("search_after", None)
    search_query.pop("pit", None)
    search_query.pop("from", None)

    # Stable ordering inside the PIT.
    sort_order = [
        {"@timestamp": {"order": "asc"}},
        {"_shard_doc": {"order": "asc"}}
    ]

    pit_id = None

    try:

        # OPEN POINT IN TIME

        pit_response = es.open_point_in_time(
            index=index,
            keep_alive=keep_alive
        )

        pit_id = pit_response.get("id")

        if not pit_id:
            raise RuntimeError(
                "Elasticsearch did not return a PIT ID."
            )

        logger.info("PIT opened successfully for %s", index)

        # PAGINATION LOOP

        search_after = None
        batch_number = 0

        while True:

            # Always use the most recently returned PIT ID.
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

            response = es.search(**request)

            # Elasticsearch can return an updated PIT ID.
            updated_pit_id = response.get("pit_id")

            if updated_pit_id:
                pit_id = updated_pit_id

            hits = response.get("hits", {}).get("hits", [])

            # No more matching documents.
            if not hits:
                logger.info(
                    "Pagination completed for %s",
                    index
                )
                break

            batch_number += 1

            logger.info(
                "Batch %s retrieved: %s documents",
                batch_number,
                len(hits)
            )

            # Read cursor from the last document.
            last_sort_values = hits[-1].get("sort")

            if not last_sort_values:
                raise RuntimeError(
                    "Last document does not contain sort values."
                )

            search_after = last_sort_values

            # Yield current batch to the caller.
            yield hits

    finally:

        # CLOSE POINT IN TIME
        if pit_id:

            try:
                es.close_point_in_time(id=pit_id)

                logger.info("PIT closed successfully.")

            except Exception:
                logger.exception(
                    "Failed to close Elasticsearch PIT."
                )
