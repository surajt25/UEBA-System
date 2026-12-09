"""
UEBA-VELOX: Network Behavioral Feature Extractor.

Extracts host, user, and process network connection behaviors from normalized
events (e.g., Sysmon Event ID 3, Linux Sysmon, Auditd Manager network events)
while keeping firewall policy/drop events separate in firewall.py.
"""

from typing import Iterable, Optional

from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from normalization.ecs_mapper import NormalizedEvent
from normalization.validators import is_internal_ip

DEFAULT_COMMON_PORTS = frozenset({
    22, 53, 80, 88, 123, 135, 137, 138, 139, 389, 443, 445, 636, 3389, 5985, 5986,
})


class NetworkFeatureExtractor(BaseBehavioralExtractor):
    """Extracts network behavioral counters and distinct destination sets."""

    category_name = "network"

    def __init__(self, common_ports: Optional[Iterable[int]] = None):
        self.common_ports = (
            frozenset(common_ports) if common_ports is not None else DEFAULT_COMMON_PORTS
        )

    def supports(self, event: NormalizedEvent) -> bool:
        # Firewall WFP / policy events are handled separately by FirewallFeatureExtractor.
        if event.source_id == "firewall" or event.event_code in {"5152", "5156"}:
            return False
        if "dns" in event.event_category and not event.destination_ip:
            return False
        return bool(
            "network" in event.event_category
            or event.destination_ip
            or (event.source_ip and event.destination_port is not None)
        )

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        is_failed = event.event_outcome == "failure"
        is_outbound = event.network_direction == "outbound"
        is_inbound = event.network_direction == "inbound"

        dst_internal = is_internal_ip(event.destination_ip)
        is_external_dst = dst_internal is False
        is_internal_dst = dst_internal is True

        unusual_port = (
            event.destination_port is not None
            and event.destination_port not in self.common_ports
        )

        # Do not assume attempted/failed connections succeeded.
        counters = {
            "network_connections": 1,
            "outbound_connections": int(is_outbound),
            "inbound_connections": int(is_inbound),
            "internal_connections": int(is_internal_dst),
            "external_connections": int(is_external_dst),
            "failed_connections": int(is_failed),
            "unusual_port_connections": int(unusual_port),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if event.destination_ip:
            distinct_sets["unique_destination_ips"] = (event.destination_ip,)
            if is_external_dst:
                distinct_sets["unique_external_ips"] = (event.destination_ip,)
            elif is_internal_dst:
                distinct_sets["unique_internal_destinations"] = (event.destination_ip,)
        if event.destination_port is not None:
            distinct_sets["unique_destination_ports"] = (str(event.destination_port),)
        if event.network_protocol:
            distinct_sets["unique_protocols"] = (event.network_protocol,)
        if event.destination_domain:
            distinct_sets["unique_destination_domains"] = (event.destination_domain,)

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
