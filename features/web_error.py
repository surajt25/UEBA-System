"""
UEBA-VELOX: IIS Error Log Behavioral Feature Extractor.

Extracts sanitized HTTP error counters and distinct error/path/IP sets from
normalized `iis_error` events without retaining raw error messages or tokens.
"""

from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from normalization.ecs_mapper import NormalizedEvent


class WebErrorFeatureExtractor(BaseBehavioralExtractor):
    """Extracts host-scoped behavioral features from `iis_error` events."""

    category_name = "web_error"

    def supports(self, event: NormalizedEvent) -> bool:
        return event.source_id == "iis_error"

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        status = event.http_status_code
        is_4xx = status is not None and 400 <= status < 500
        is_5xx = status is not None and 500 <= status < 600
        has_substatus = (
            event.http_substatus_code is not None and event.http_substatus_code > 0
        )

        counters: dict[str, int | float] = {
            "iis_error_events": 1,
            "http_4xx_errors": int(is_4xx),
            "http_5xx_errors": int(is_5xx),
            "http_substatus_errors": int(has_substatus),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if event.error_code:
            distinct_sets["unique_error_codes"] = (event.error_code,)
        if event.url_path:
            distinct_sets["unique_url_paths"] = (event.url_path,)
        if event.source_ip:
            distinct_sets["unique_source_ips"] = (event.source_ip,)

        observations: list[EntityFeatureObservation] = []
        if event.host_name:
            observations.append(
                EntityFeatureObservation(
                    entity_type="host",
                    entity_id=event.host_name,
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                )
            )
        return observations
