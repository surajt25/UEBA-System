"""
UEBA-VELOX: Detection Check Catalog & Source Compatibility Registry.

Maps analyst-selectable detection checks to compatible log sources,
required telemetry dimensions, and underlying rule/statistical/ML checks.
"""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class DetectionCheckSpec:
    check_id: str
    name: str
    description: str
    compatible_sources: tuple[str, ...]
    detector_kinds: tuple[str, ...]
    required_dimensions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "name": self.name,
            "description": self.description,
            "compatible_sources": list(self.compatible_sources),
            "detector_kinds": list(self.detector_kinds),
            "required_dimensions": list(self.required_dimensions),
        }


DETECTION_CHECKS: dict[str, DetectionCheckSpec] = {
    "auth_failures": DetectionCheckSpec(
        check_id="auth_failures",
        name="Authentication Failures & Brute Force",
        description=(
            "Detects repeated logon failures, high failed-auth ratios, Kerberos "
            "pre-auth failures, failure-to-success sequences, and brute-force source IPs."
        ),
        compatible_sources=("authentication",),
        detector_kinds=("rule",),
        required_dimensions=("timestamp", "outcome_or_code", "user_or_ip"),
    ),
    "ip_behavior": DetectionCheckSpec(
        check_id="ip_behavior",
        name="IP Intelligence & Password Spraying",
        description=(
            "Detects IP brute force, password spraying across distinct accounts, "
            "port/host scanning, firewall deny spikes, and external C2 indicators."
        ),
        compatible_sources=(
            "authentication",
            "firewall",
            "sysmon_windows",
            "linux_sysmon",
            "dns_server",
        ),
        detector_kinds=("rule", "statistical"),
        required_dimensions=("timestamp", "ip"),
    ),
    "behavioral_deviation": DetectionCheckSpec(
        check_id="behavioral_deviation",
        name="Statistical & ML Behavioral Baselines",
        description=(
            "Compares each window against strictly prior individual, peer-group, "
            "and organization baselines (Robust Z-score, IQR, Isolation Forest) "
            "plus configured working schedules and learned off-shift activity."
        ),
        compatible_sources=(
            "authentication",
            "active_directory",
            "firewall",
            "sysmon_windows",
            "linux_sysmon",
            "dns_server",
            "powershell",
            "file_integrity",
            "linux_audit",
            "linux_audit_manager",
            "windows_defender",
            "iis_access",
            "iis_error",
            "generic_syslog",
        ),
        detector_kinds=("statistical", "ml"),
        required_dimensions=("timestamp",),
    ),
    "traffic_burst": DetectionCheckSpec(
        check_id="traffic_burst",
        name="Suspected Traffic Flood / Firewall Burst",
        description=(
            "Detects HTTP request floods (IIS Access), network flow spikes (Sysmon), "
            "or Windows Firewall event bursts when only firewall counts are available."
        ),
        compatible_sources=(
            "iis_access",
            "firewall",
            "sysmon_windows",
            "linux_sysmon",
        ),
        detector_kinds=("rule", "statistical"),
        required_dimensions=("timestamp", "traffic_telemetry"),
    ),
    "lateral_and_endpoint": DetectionCheckSpec(
        check_id="lateral_and_endpoint",
        name="Lateral Movement, Process, DNS & File Rules",
        description=(
            "Detects unusual RDP logons, first-time host access, newly discovered "
            "hosts, host/destination fan-out, first-seen processes, endpoint discovery "
            "commands, suspicious process chains, DNS NXDOMAIN bursts, bulk file writes, "
            "and sensitive path access."
        ),
        compatible_sources=(
            "authentication",
            "sysmon_windows",
            "linux_sysmon",
            "powershell",
            "file_integrity",
            "dns_server",
            "linux_audit",
            "linux_audit_manager",
            "windows_defender",
        ),
        detector_kinds=("rule",),
        required_dimensions=("timestamp",),
    ),
}

ALL_CHECK_IDS: tuple[str, ...] = tuple(DETECTION_CHECKS.keys())

ANOMALY_TYPE_TO_CHECK_ID: dict[str, str] = {
    "repeated_failed_authentication": "auth_failures",
    "kerberos_preauth_failures": "auth_failures",
    "failed_then_success_authentication": "auth_failures",
    "ip_brute_force_source": "ip_behavior",
    "ip_password_spraying": "ip_behavior",
    "ip_network_scanning": "ip_behavior",
    "ip_firewall_block_spike": "ip_behavior",
    "ip_unusual_external_c2": "ip_behavior",
    "suspected_traffic_flood": "traffic_burst",
    "firewall_event_burst": "traffic_burst",
    "unusual_login_hour": "behavioral_deviation",
    "off_shift_activity": "behavioral_deviation",
    "statistical_behavioral_deviation": "behavioral_deviation",
    "ml_isolation_forest_outlier": "behavioral_deviation",
    "unusual_remote_logon": "lateral_and_endpoint",
    "unusual_host_fanout": "lateral_and_endpoint",
    "unusual_destination_fanout": "lateral_and_endpoint",
    "abnormal_firewall_denies": "lateral_and_endpoint",
    "suspicious_process_execution": "lateral_and_endpoint",
    "new_process_execution": "lateral_and_endpoint",
    "new_host_access": "lateral_and_endpoint",
    "newly_discovered_host": "lateral_and_endpoint",
    "endpoint_reconnaissance_command": "lateral_and_endpoint",
    "unusual_bulk_file_activity": "lateral_and_endpoint",
    "sensitive_file_path_access": "lateral_and_endpoint",
    "dns_nxdomain_burst": "lateral_and_endpoint",
}


def validate_checks(check_ids: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    if not check_ids:
        return ALL_CHECK_IDS
    cleaned: list[str] = []
    for cid in check_ids:
        norm = str(cid).strip()
        if norm not in DETECTION_CHECKS:
            raise ValueError(f"Unknown detection check: {norm}")
        if norm not in cleaned:
            cleaned.append(norm)
    return tuple(cleaned)


def list_detection_checks() -> list[dict[str, Any]]:
    return [spec.to_dict() for spec in DETECTION_CHECKS.values()]


def check_supports_source(check_id: str, source_id: str) -> bool:
    spec = DETECTION_CHECKS.get(check_id)
    if spec is None:
        return False
    return source_id in spec.compatible_sources
