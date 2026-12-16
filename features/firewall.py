"""
UEBA-VELOX: Firewall Behavioral Feature Extractor.

Extracts allow/deny ratios, blocked destination diversity, and firewall policy
changes cleanly separated from generic network connection telemetry.
"""

from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from normalization.ecs_mapper import NormalizedEvent


class FirewallFeatureExtractor(BaseBehavioralExtractor):
    """Extracts host and network firewall behavioral features."""

    category_name = "firewall"

    _FIREWALL_POLICY_CODES = frozenset({"2003", "2006", "2010", "2052", "2097", "2099"})

    def supports(self, event: NormalizedEvent) -> bool:
        return bool(
            event.source_id == "firewall"
            or event.event_code in {"5152", "5156"}
            or (
                event.event_action in {
                    "windows-firewall-connection",
                    "windows-firewall-packet-drop",
                }
            )
        )

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        is_policy_change = (
            event.source_id == "firewall"
            and event.event_code in self._FIREWALL_POLICY_CODES
        )

        allowed = (
            event.event_code == "5156"
            or (not is_policy_change and event.event_outcome == "success")
        )
        blocked = (
            event.event_code == "5152"
            or (not is_policy_change and event.event_outcome == "failure")
        )

        is_outbound = event.network_direction == "outbound"
        is_inbound = event.network_direction == "inbound"

        counters = {
            "firewall_events": 1,
            "firewall_allowed": int(allowed),
            "firewall_blocked": int(blocked),
            "firewall_outbound_allowed": int(allowed and is_outbound),
            "firewall_outbound_blocked": int(blocked and is_outbound),
            "firewall_inbound_blocked": int(blocked and is_inbound),
            "firewall_policy_changes": int(is_policy_change),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if event.destination_ip:
            if blocked:
                distinct_sets["unique_blocked_destination_ips"] = (event.destination_ip,)
            elif allowed:
                distinct_sets["unique_allowed_destination_ips"] = (event.destination_ip,)
        if event.source_ip:
            distinct_sets["unique_source_ips"] = (event.source_ip,)
        if event.destination_port is not None and blocked:
            distinct_sets["unique_blocked_ports"] = (str(event.destination_port),)
        if event.network_protocol:
            distinct_sets["unique_protocols"] = (event.network_protocol,)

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

        return observations
