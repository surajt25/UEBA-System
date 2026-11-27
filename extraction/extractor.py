"""
UEBA-VELOX: Central Extraction Engine.

Coordinates:
1. Source Registry
2. Dynamic Query Builder
3. Elasticsearch Pagination Engine

Processes documents batch by batch without loading
the complete dataset into application memory.
"""

import logging
import time

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional

from extraction.source_registry import get_source
from extraction.query_builder import build_source_query
from extraction.pagination import iter_search_batches

from config.settings import settings
from contextlib import closing

logger = logging.getLogger(__name__)


# 1. EXTRACTION RESULT

@dataclass
class ExtractionResult:
    """Metadata describing a completed extraction."""

    source_id: str
    source_name: str
    data_stream: str

    started_at: datetime
    finished_at: datetime

    duration_seconds: float

    total_batches: int
    total_documents: int

    status: str


# 2. SINGLE-SOURCE EXTRACTION
def extract_source(
    source_id: str,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    lookback_days: Optional[int] = None,
    batch_size: Optional[int] = None,
    event_codes: Optional[list[str]] = None,
    event_categories: Optional[list[str]] = None,
    event_outcomes: Optional[list[str]] = None,
    host_names: Optional[list[str]] = None,
    user_names: Optional[list[str]] = None,
    batch_processor: Optional[Callable[[list[dict]], None]] = None
) -> ExtractionResult:
    """
    Extract events from one registered Elasticsearch source.

    Documents are retrieved in batches.

    If batch_processor is provided, each batch is passed
    to it immediately.

    Raw documents are not accumulated in memory.

    Raises:
        ValueError: Invalid source or extraction settings.
        Exception: Elasticsearch or batch processing failure.
    """

    # A. VALIDATE SOURCE
    source = get_source(source_id)

    if not source.enabled:
        raise ValueError(
            f"Source '{source_id}' is disabled."
        )

    # B. VALIDATE BATCH SIZE
    page_size = (
        batch_size
        if batch_size is not None
        else settings.extraction.default_page_size
    )

    if not isinstance(page_size, int) or isinstance(page_size, bool):
        raise ValueError("Batch size must be an integer.")

    if page_size <= 0:
        raise ValueError("Batch size must be positive.")

    if page_size > settings.extraction.max_page_size:
        raise ValueError(
            "Batch size exceeds configured maximum."
        )

    # C. BUILD ELASTICSEARCH QUERY
    query = build_source_query(
        source_id=source_id,
        start_time=start_time,
        end_time=end_time,
        lookback_days=lookback_days,
        event_codes=event_codes,
        event_categories=event_categories,
        event_outcomes=event_outcomes,
        host_names=host_names,
        user_names=user_names,
        size=page_size
    )

    # D. INITIALIZE EXTRACTION STATISTICS
    started_at = datetime.now(timezone.utc)
    start_clock = time.perf_counter()

    total_batches = 0
    total_documents = 0

    logger.info(
        "Starting extraction | Source: %s | Stream: %s",
        source.name,
        source.data_stream
    )

    try:
        # E. RETRIEVE AND PROCESS BATCHES
        batches = iter_search_batches(
            index=source.data_stream,
            query=query,
            batch_size=page_size
        )

        with closing(batches):
            for batch in batches:

                total_batches += 1
                batch_count = len(batch)

                # Process the current batch immediately.
                if batch_processor is not None:
                    batch_processor(batch)

                total_documents += batch_count

                logger.info(
                    "Source: %s | Batch: %s | Documents: %s",
                    source_id,
                    total_batches,
                    batch_count
                )

        # F. COMPLETE EXTRACTION
        finished_at = datetime.now(timezone.utc)

        duration = time.perf_counter() - start_clock

        result = ExtractionResult(
            source_id=source_id,
            source_name=source.name,
            data_stream=source.data_stream,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=round(duration, 3),
            total_batches=total_batches,
            total_documents=total_documents,
            status="success"
        )

        logger.info(
            "Extraction completed | Source: %s | "
            "Batches: %s | Documents: %s | Duration: %.3fs",
            source_id,
            total_batches,
            total_documents,
            duration
        )

        return result

    except Exception:

        logger.exception(
            "Extraction failed for source: %s",
            source_id
        )

        raise
