"""
UEBA-VELOX: Per-IP (Network Endpoint) Behavioral Feature Extractor.

Extracts IP-centric behavioral signals across authentication, firewall,
network, and DNS events (auth attempts/failures, password spraying breadth,
firewall deny behavior, port/host fan-out, and external communications).
"""

from typing import Iterable, Optional

from features.authentication import SUPPORTED_EVENT_CODES as AUTH_EVENT_CODES
from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from features.network import DEFAULT_COMMON_PORTS
from normalization.ecs_mapper import NormalizedEvent
from normalization.validators import is_internal_ip


class NetworkEndpointFeatureExtractor(BaseBehavioralExtractor):
    """Extracts per-IP behavioral counters and distinct peer sets."""

    category_name = "network_endpoint"

    def __init__(self, common_ports: Optional[Iterable[int]] = None):
        self.common_ports = (
            frozenset(common_ports) if common_ports is not None else DEFAULT_COMMON_PORTS
        )

    def supports(self, event: NormalizedEvent) -> bool:
        return bool(event.source_ip or event.destination_ip)

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        is_auth = bool(
            event.source_id == "authentication"
            or (event.event_code and event.event_code in AUTH_EVENT_CODES)
        )
        is_fw_allow = bool(
            event.event_code == "5156"
            or (event.source_id == "firewall" and event.event_outcome == "success")
        )
        is_fw_block = bool(
            event.event_code == "5152"
            or (event.source_id == "firewall" and event.event_outcome == "failure")
        )
        is_dns = bool("dns" in event.event_category or event.dns_question_name)
        is_nxdomain = bool(
            is_dns and (event.dns_response_code or "").upper() == "NXDOMAIN"
        )
        unusual_port = (
            event.destination_port is not None
            and event.destination_port not in self.common_ports
        )

        per_ip: dict[str, dict[str, object]] = {}

        def _bucket(ip: str) -> dict[str, object]:
            entry = per_ip.get(ip)
            if entry is None:
                entry = {
                    "counters": {
                        "ip_events": 0,
                        "ip_as_source_events": 0,
                        "ip_as_destination_events": 0,
                        "ip_auth_attempts": 0,
                        "ip_auth_success": 0,
                        "ip_auth_failures": 0,
                        "ip_rdp_logons": 0,
                        "ip_firewall_allowed": 0,
                        "ip_firewall_blocked": 0,
                        "ip_outbound_connections": 0,
                        "ip_inbound_connections": 0,
                        "ip_unusual_port_connections": 0,
                        "ip_dns_queries": 0,
                        "ip_dns_nxdomain": 0,
                        "ip_external_peer": int(is_internal_ip(ip) is False),
                    },
                    "distinct_sets": {},
                }
                per_ip[ip] = entry
            return entry

        def _add_distinct(entry: dict[str, object], key: str, val: Optional[str]) -> None:
            if not val:
                return
            dsets = entry["distinct_sets"]
            assert isinstance(dsets, dict)
            vals = dsets.setdefault(key, [])
            if val not in vals:
                vals.append(val)

        if event.source_ip:
            b = _bucket(event.source_ip)
            c = b["counters"]
            assert isinstance(c, dict)
            c["ip_events"] += 1
            c["ip_as_source_events"] += 1
            if is_auth:
                c["ip_auth_attempts"] += 1
                if event.event_outcome == "success":
                    c["ip_auth_success"] += 1
                elif event.event_outcome == "failure":
                    c["ip_auth_failures"] += 1
                if event.logon_type in {10, 11}:
                    c["ip_rdp_logons"] += 1
            c["ip_firewall_allowed"] += int(is_fw_allow)
            c["ip_firewall_blocked"] += int(is_fw_block)
            c["ip_outbound_connections"] += int(event.network_direction == "outbound")
            c["ip_inbound_connections"] += int(event.network_direction == "inbound")
            c["ip_unusual_port_connections"] += int(unusual_port)
            c["ip_dns_queries"] += int(is_dns)
            c["ip_dns_nxdomain"] += int(is_nxdomain)

            _add_distinct(b, "unique_users", event.qualified_user)
            if is_auth and event.event_outcome == "failure":
                _add_distinct(b, "unique_failed_users", event.qualified_user)
            _add_distinct(b, "unique_hosts", event.host_name)
            if event.destination_ip and event.destination_ip != event.source_ip:
                _add_distinct(b, "unique_destination_ips", event.destination_ip)
            if event.destination_port is not None:
                _add_distinct(b, "unique_destination_ports", str(event.destination_port))
            _add_distinct(b, "unique_processes", event.process_name)

        if event.destination_ip:
            b = _bucket(event.destination_ip)
            c = b["counters"]
            assert isinstance(c, dict)
            if event.destination_ip != event.source_ip:
                c["ip_events"] += 1
                c["ip_firewall_allowed"] += int(is_fw_allow)
                c["ip_firewall_blocked"] += int(is_fw_block)
                c["ip_outbound_connections"] += int(event.network_direction == "outbound")
                c["ip_inbound_connections"] += int(event.network_direction == "inbound")
                c["ip_unusual_port_connections"] += int(unusual_port)
            c["ip_as_destination_events"] += 1

            _add_distinct(b, "unique_users", event.qualified_user)
            _add_distinct(b, "unique_hosts", event.host_name)
            if event.source_ip and event.source_ip != event.destination_ip:
                _add_distinct(b, "unique_source_ips", event.source_ip)
            if event.destination_port is not None:
                _add_distinct(b, "unique_destination_ports", str(event.destination_port))
            _add_distinct(b, "unique_processes", event.process_name)

        observations: list[EntityFeatureObservation] = []
        for ip, payload in per_ip.items():
            dsets = payload["distinct_sets"]
            assert isinstance(dsets, dict)
            observations.append(
                EntityFeatureObservation(
                    entity_type="network",
                    entity_id=ip,
                    counters=dict(payload["counters"]),  # type: ignore[arg-type]
                    distinct_sets={k: tuple(v) for k, v in dsets.items()},
                )
            )
        return observations
