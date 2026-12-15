"""
UEBA-VELOX: Generic Syslog Behavioral Feature Extractor.

Extracts facility, severity, and application behavioral features from
normalized `generic_syslog` events without retaining raw syslog messages.
"""

from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from normalization.ecs_mapper import NormalizedEvent

_ERROR_SEVERITIES = frozenset({
    "emerg", "emergency", "alert", "crit", "critical", "err", "error",
})
_WARNING_SEVERITIES = frozenset({"warn", "warning"})
_AUTH_FACILITIES = frozenset({"auth", "authpriv", "security"})
_KERNEL_FACILITIES = frozenset({"kern", "kernel"})


class SyslogFeatureExtractor(BaseBehavioralExtractor):
    """Extracts host-scoped behavioral features from `generic_syslog` events."""

    category_name = "syslog"

    def supports(self, event: NormalizedEvent) -> bool:
        return event.source_id == "generic_syslog"

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        sev_name = (event.syslog_severity or "").strip().lower()
        sev_code = event.syslog_severity_code
        fac_name = (event.syslog_facility or "").strip().lower()
        fac_code = event.syslog_facility_code

        is_error = (sev_code is not None and 0 <= sev_code <= 3) or (
            sev_name in _ERROR_SEVERITIES
        )
        is_warning = (sev_code == 4) or (sev_name in _WARNING_SEVERITIES)
        is_auth_fac = (fac_code in {4, 10}) or (fac_name in _AUTH_FACILITIES)
        is_kernel_fac = (fac_code == 0) or (fac_name in _KERNEL_FACILITIES)

        counters: dict[str, int | float] = {
            "syslog_events": 1,
            "syslog_error_events": int(is_error),
            "syslog_warning_events": int(is_warning),
            "syslog_auth_facility_events": int(is_auth_fac),
            "syslog_kernel_facility_events": int(is_kernel_fac),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if event.process_name:
            distinct_sets["unique_syslog_apps"] = (event.process_name,)
        fac_label = fac_name or (f"facility_{fac_code}" if fac_code is not None else "")
        if fac_label:
            distinct_sets["unique_syslog_facilities"] = (fac_label,)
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
