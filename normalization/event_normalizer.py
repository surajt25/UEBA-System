"""
UEBA-VELOX: Event Normalizer.

Validates Elasticsearch hits, routes them through source-specific adapters,
and safely isolates per-event normalization failures without exposing raw secrets.
"""

import logging
from dataclasses import dataclass
from typing import Any, Optional

from extraction.source_registry import get_source
from normalization.ecs_mapper import NormalizedEvent, get_adapter
from normalization.validators import normalize_text


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class NormalizationFailure:
    """Safe diagnostic record for an event that failed normalization."""

    source_id: str
    document_id: Optional[str]
    error_type: str
    error_message: str


@dataclass(frozen=True)
class NormalizationBatchResult:
    """Output of normalizing a batch of raw Elasticsearch hits."""

    source_id: str
    received_events: int
    normalized_events: list[NormalizedEvent]
    failures: list[NormalizationFailure]


class EventNormalizer:
    """Normalizes batches of raw Elasticsearch hits into NormalizedEvent objects."""

    def normalize_hit(
        self,
        source_id: str,
        hit: dict[str, Any],
        data_stream: Optional[str] = None,
    ) -> NormalizedEvent:
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("source_id cannot be empty.")

        clean_source_id = source_id.strip()
        resolved_stream = data_stream
        if resolved_stream is None:
            resolved_stream = get_source(clean_source_id).data_stream

        if not isinstance(hit, dict):
            raise ValueError("Elasticsearch hit must be a dictionary.")

        document_id = normalize_text(hit.get("_id"))
        if document_id is None:
            raise ValueError("Elasticsearch hit is missing _id.")

        raw_source = hit.get("_source")
        if not isinstance(raw_source, dict):
            raise ValueError("Elasticsearch hit is missing a valid _source dictionary.")

        adapter = get_adapter(clean_source_id)
        return adapter.map_event(
            source_id=clean_source_id,
            data_stream=resolved_stream,
            document_id=document_id,
            raw_source=raw_source,
        )

    def normalize_batch(
        self,
        source_id: str,
        hits: list[dict[str, Any]],
        data_stream: Optional[str] = None,
    ) -> NormalizationBatchResult:
        if not isinstance(hits, list):
            raise ValueError("hits must be provided as a list.")

        clean_source_id = source_id.strip() if isinstance(source_id, str) else ""
        if not clean_source_id:
            raise ValueError("source_id cannot be empty.")

        resolved_stream = data_stream or get_source(clean_source_id).data_stream

        normalized: list[NormalizedEvent] = []
        failures: list[NormalizationFailure] = []

        for hit in hits:
            doc_id = normalize_text(hit.get("_id")) if isinstance(hit, dict) else None
            try:
                event = self.normalize_hit(
                    source_id=clean_source_id,
                    hit=hit,
                    data_stream=resolved_stream,
                )
                normalized.append(event)
            except Exception as exc:
                failures.append(
                    NormalizationFailure(
                        source_id=clean_source_id,
                        document_id=doc_id,
                        error_type=type(exc).__name__,
                        error_message=str(exc)[:300],
                    )
                )

        if failures:
            logger.warning(
                "Normalization completed with %d failures for source %s",
                len(failures),
                clean_source_id,
            )

        return NormalizationBatchResult(
            source_id=clean_source_id,
            received_events=len(hits),
            normalized_events=normalized,
            failures=failures,
        )
