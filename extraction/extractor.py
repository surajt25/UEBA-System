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

from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from extraction.source_registry import get_source
from extraction.query_builder import build_source_query
from extraction.pagination import iter_search_batches_with_meta
from storage.checkpoint_manager import (
    CheckpointManager,
    get_checkpoint_manager,
)

from config.settings import settings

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
    checkpoint_timestamp: Optional[datetime] = None
    timed_out: bool = False
    shard_failures: int = 0
    partial: bool = False


def _parse_event_timestamp(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 @timestamp string into timezone-aware UTC datetime."""

    if isinstance(value, datetime):
        if value.tzinfo is None:
            return None
        return value.astimezone(timezone.utc)

    if not isinstance(value, str) or not value.strip():
        return None

    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)

    return parsed.astimezone(timezone.utc)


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
    extra_filters: Optional[list[dict]] = None,
    source_includes: Optional[list[str]] = None,
    use_default_fields: bool = False,
    batch_processor: Optional[Callable[[list[dict]], None]] = None,
    es_client: Optional[Any] = None,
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

    effective_includes = source_includes
    if (
        effective_includes is None
        and use_default_fields
        and source.default_fields
    ):
        effective_includes = list(source.default_fields)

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
        extra_filters=extra_filters,
        source_includes=effective_includes,
        size=page_size
    )

    # D. INITIALIZE EXTRACTION STATISTICS
    started_at = datetime.now(timezone.utc)
    start_clock = time.perf_counter()

    total_batches = 0
    total_documents = 0
    max_seen_timestamp: Optional[datetime] = None
    any_timed_out = False
    max_shard_failures = 0

    logger.info(
        "Starting extraction | Source: %s | Stream: %s",
        source.name,
        source.data_stream
    )

    try:
        # E. RETRIEVE AND PROCESS BATCHES
        batches = iter_search_batches_with_meta(
            index=source.data_stream,
            query=query,
            batch_size=page_size,
            keep_alive=settings.ingestion.pit_keep_alive,
            es_client=es_client,
        )

        with closing(batches):
            for batch, meta in batches:
                if meta.get("timed_out"):
                    any_timed_out = True
                if int(meta.get("shard_failures", 0)) > max_shard_failures:
                    max_shard_failures = int(meta.get("shard_failures", 0))

                if not batch:
                    continue

                total_batches += 1
                batch_count = len(batch)

                for hit in batch:
                    ts = _parse_event_timestamp(
                        hit.get("_source", {}).get("@timestamp")
                        if isinstance(hit, dict)
                        else None
                    )
                    if ts is not None and (
                        max_seen_timestamp is None or ts > max_seen_timestamp
                    ):
                        max_seen_timestamp = ts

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
        is_partial = bool(any_timed_out or max_shard_failures > 0)

        result = ExtractionResult(
            source_id=source_id,
            source_name=source.name,
            data_stream=source.data_stream,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=round(duration, 3),
            total_batches=total_batches,
            total_documents=total_documents,
            status="partial" if is_partial else "success",
            checkpoint_timestamp=max_seen_timestamp,
            timed_out=any_timed_out,
            shard_failures=max_shard_failures,
            partial=is_partial,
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


# 3. INCREMENTAL CHECKPOINTED EXTRACTION
def extract_source_incremental(
    source_id: str,
    end_time: Optional[datetime] = None,
    initial_lookback_days: Optional[int] = None,
    overlap_minutes: Optional[int] = None,
    batch_size: Optional[int] = None,
    event_codes: Optional[list[str]] = None,
    event_categories: Optional[list[str]] = None,
    event_outcomes: Optional[list[str]] = None,
    host_names: Optional[list[str]] = None,
    user_names: Optional[list[str]] = None,
    extra_filters: Optional[list[dict]] = None,
    source_includes: Optional[list[str]] = None,
    use_default_fields: bool = True,
    batch_processor: Optional[Callable[[list[dict]], None]] = None,
    checkpoint_mgr: Optional[CheckpointManager] = None,
    es_client: Optional[Any] = None,
    start_time: Optional[datetime] = None,
    slice_hours: Optional[int] = None,
    feature_version: str = "events:v1",
    use_coverage: bool = True,
) -> ExtractionResult:
    """
    Extract events incrementally using interval coverage + checkpoint cursor.

    Honors explicit `start_time` or `initial_lookback_days` even when a newer
    checkpoint exists (backfilling any uncovered historical intervals), and
    preserves cursor-only continuation when `initial_lookback_days` is omitted.
    """

    source = get_source(source_id)
    if not source.enabled:
        raise ValueError(f"Source '{source_id}' is disabled.")

    manager = checkpoint_mgr if checkpoint_mgr is not None else get_checkpoint_manager()
    effective_end = (
        end_time.astimezone(timezone.utc)
        if end_time is not None
        else datetime.now(timezone.utc)
    )
    if effective_end.tzinfo is None:
        raise ValueError("end_time must be timezone-aware.")

    overlap = (
        overlap_minutes
        if overlap_minutes is not None
        else settings.ingestion.overlap_minutes
    )
    if overlap < 0:
        raise ValueError("overlap_minutes cannot be negative.")

    lookback = (
        initial_lookback_days
        if initial_lookback_days is not None
        else settings.analysis.default_lookback_days
    )

    run_id = manager.start_run(source_id)
    run_started = datetime.now(timezone.utc)
    clock_start = time.perf_counter()

    try:
        checkpoint_row = manager.get_checkpoint(source_id)
        previous_checkpoint: Optional[datetime] = None
        if checkpoint_row and checkpoint_row.get("last_processed_timestamp"):
            previous_checkpoint = _parse_event_timestamp(
                checkpoint_row["last_processed_timestamp"]
            )

        max_window_start = effective_end - timedelta(
            days=settings.analysis.max_lookback_days
        )

        if start_time is not None:
            if start_time.tzinfo is None:
                raise ValueError("start_time must be timezone-aware.")
            requested_start = max(start_time.astimezone(timezone.utc), max_window_start)
            cursor_only = False
        elif initial_lookback_days is not None:
            requested_start = max(
                effective_end - timedelta(days=lookback),
                max_window_start,
            )
            cursor_only = False
        elif previous_checkpoint is not None:
            requested_start = max(
                previous_checkpoint - timedelta(minutes=overlap),
                max_window_start,
            )
            cursor_only = True
        else:
            requested_start = max(
                effective_end - timedelta(days=lookback),
                max_window_start,
            )
            cursor_only = True

        if requested_start >= effective_end:
            now = datetime.now(timezone.utc)
            manager.complete_run(
                run_id=run_id,
                documents_processed=0,
                batches_processed=0,
            )
            return ExtractionResult(
                source_id=source_id,
                source_name=source.name,
                data_stream=source.data_stream,
                started_at=now,
                finished_at=now,
                duration_seconds=0.0,
                total_batches=0,
                total_documents=0,
                status="success",
                checkpoint_timestamp=previous_checkpoint,
            )

        if cursor_only:
            pending_slices = [{
                "slice_start": requested_start.isoformat(),
                "slice_end": effective_end.isoformat(),
                "reason": "cursor",
            }]
        else:
            plan = manager.plan_slices(
                source_id=source_id,
                feature_version=feature_version,
                detector_id="events",
                range_start=requested_start,
                range_end=effective_end,
                slice_hours=slice_hours,
                overlap_minutes=overlap,
                use_existing_coverage=use_coverage,
            )
            pending_slices = plan["pending_slices"]

        total_batches = 0
        total_documents = 0
        max_seen = previous_checkpoint
        any_partial = False
        any_timed_out = False
        max_shard_failures = 0

        for s_item in pending_slices:
            s_dt = _parse_event_timestamp(s_item["slice_start"])
            e_dt = _parse_event_timestamp(s_item["slice_end"])
            assert s_dt is not None and e_dt is not None
            try:
                res = extract_source(
                    source_id=source_id,
                    start_time=s_dt,
                    end_time=e_dt,
                    batch_size=batch_size,
                    event_codes=event_codes,
                    event_categories=event_categories,
                    event_outcomes=event_outcomes,
                    host_names=host_names,
                    user_names=user_names,
                    extra_filters=extra_filters,
                    source_includes=source_includes,
                    use_default_fields=use_default_fields,
                    batch_processor=batch_processor,
                    es_client=es_client,
                )
            except Exception as slice_err:
                manager.record_coverage(
                    source_id=source_id,
                    feature_version=feature_version,
                    detector_id="events",
                    slice_start=s_dt,
                    slice_end=e_dt,
                    status="incomplete",
                    last_error=f"{type(slice_err).__name__}: {str(slice_err)[:200]}",
                )
                raise

            total_batches += res.total_batches
            total_documents += res.total_documents
            if res.checkpoint_timestamp is not None and (
                max_seen is None or res.checkpoint_timestamp > max_seen
            ):
                max_seen = res.checkpoint_timestamp

            if res.partial or res.timed_out or res.shard_failures > 0:
                any_partial = True
                any_timed_out = any_timed_out or res.timed_out
                max_shard_failures = max(max_shard_failures, res.shard_failures)
                manager.record_coverage(
                    source_id=source_id,
                    feature_version=feature_version,
                    detector_id="events",
                    slice_start=s_dt,
                    slice_end=e_dt,
                    status="partial",
                    events_matched=res.total_documents,
                    last_error=(
                        "Elasticsearch timed_out" if res.timed_out else f"{res.shard_failures} shard failure(s)"
                    ),
                )
            else:
                slice_status = "completed" if res.total_documents > 0 else "empty_verified"
                manager.record_coverage(
                    source_id=source_id,
                    feature_version=feature_version,
                    detector_id="events",
                    slice_start=s_dt,
                    slice_end=e_dt,
                    status=slice_status,
                    events_matched=res.total_documents,
                )

        if not any_partial and max_seen is not None and (
            previous_checkpoint is None or max_seen > previous_checkpoint
        ):
            manager.update_checkpoint(source_id, max_seen)

        if any_partial:
            manager.fail_run(
                run_id,
                f"Partial ES response (timed_out={any_timed_out}, shard_failures={max_shard_failures})",
            )
        else:
            manager.complete_run(
                run_id=run_id,
                documents_processed=total_documents,
                batches_processed=total_batches,
            )

        finished_at = datetime.now(timezone.utc)
        return ExtractionResult(
            source_id=source_id,
            source_name=source.name,
            data_stream=source.data_stream,
            started_at=run_started,
            finished_at=finished_at,
            duration_seconds=round(time.perf_counter() - clock_start, 3),
            total_batches=total_batches,
            total_documents=total_documents,
            status="partial" if any_partial else "success",
            checkpoint_timestamp=max_seen,
            timed_out=any_timed_out,
            shard_failures=max_shard_failures,
            partial=any_partial,
        )

    except Exception as error:
        manager.fail_run(run_id, f"{type(error).__name__}: {error}")
        raise
