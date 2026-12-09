"""
UEBA-VELOX: DNS Behavioral Feature Extractor.

Extracts DNS query volume, NXDOMAIN rates, domain diversity, and
domain-length indicators without assuming DNS resolution implies
a successful network or web connection.
"""

from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from normalization.ecs_mapper import NormalizedEvent


class DNSFeatureExtractor(BaseBehavioralExtractor):
    """Extracts DNS query behavioral features per host, user, and process."""

    category_name = "dns"

    _NXDOMAIN_CODES = frozenset({"nxdomain", "3", "9003"})
    _SUCCESS_CODES = frozenset({"noerror", "0"})

    def __init__(self, long_domain_threshold: int = 50):
        if long_domain_threshold <= 0:
            raise ValueError("long_domain_threshold must be positive.")
        self.long_domain_threshold = long_domain_threshold

    def supports(self, event: NormalizedEvent) -> bool:
        return bool(
            "dns" in event.event_category
            or event.source_id == "dns_server"
            or event.dns_question_name
        )

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        rcode = (event.dns_response_code or "").strip().casefold()
        is_nxdomain = rcode in self._NXDOMAIN_CODES
        is_failed = bool(rcode and rcode not in self._SUCCESS_CODES) or (
            event.event_outcome == "failure"
        )
        is_long_domain = bool(
            event.dns_question_name
            and len(event.dns_question_name) >= self.long_domain_threshold
        )

        counters = {
            "dns_queries": 1,
            "dns_nxdomain_responses": int(is_nxdomain),
            "dns_failed_queries": int(is_failed),
            "dns_long_domain_queries": int(is_long_domain),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if event.dns_question_name:
            distinct_sets["unique_queried_domains"] = (event.dns_question_name,)
        if event.dns_question_type:
            distinct_sets["unique_query_types"] = (event.dns_question_type,)
        if rcode:
            distinct_sets["unique_response_codes"] = (rcode,)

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
        if event.qualified_user:
            observations.append(
                EntityFeatureObservation(
                    entity_type="user",
                    entity_id=event.qualified_user,
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                )
            )
        if event.process_name and event.host_name:
            observations.append(
                EntityFeatureObservation(
                    entity_type="process",
                    entity_id=f"{event.host_name}:{event.process_name}",
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                )
            )

        return observations
