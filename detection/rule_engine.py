"""
UEBA-VELOX: Contextual Rule-Based Anomaly Detection Engine.

Evaluates configurable behavioral rules over feature windows with optional
baseline context to avoid rigid one-size-fits-all static alerting.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

from baselines.baseline_engine import EntityBaseline
from detection.anomaly_explainer import AnomalyFinding, extract_feature_vector
from detection.detector_registry import ANOMALY_TYPE_TO_CHECK_ID


@dataclass(frozen=True)
class RuleConfig:
    """Configurable thresholds for behavioral detection rules."""

    failed_logons_threshold: int = 5
    failed_auth_ratio_threshold: float = 0.6
    kerberos_preauth_failure_threshold: int = 5
    unusual_hour_max_prob: float = 0.02
    remote_logon_threshold: int = 2
    unique_hosts_burst_threshold: int = 5
    unique_destinations_burst_threshold: int = 20
    firewall_blocked_threshold: int = 15
    firewall_deny_ratio_threshold: float = 0.5
    bulk_file_events_threshold: int = 100
    sensitive_path_touch_threshold: int = 1
    suspicious_process_chain_threshold: int = 1
    dns_nxdomain_threshold: int = 10
    dns_nxdomain_ratio_threshold: float = 0.4
    ip_brute_force_failures_threshold: int = 5
    ip_password_spray_users_threshold: int = 3
    ip_scan_ports_threshold: int = 10
    ip_scan_hosts_threshold: int = 5
    ip_firewall_blocked_threshold: int = 15
    traffic_http_requests_threshold: int = 250
    traffic_flow_events_threshold: int = 300
    firewall_event_burst_threshold: int = 250


MITRE_ATTACK_MAP: dict[str, dict[str, str]] = {
    "repeated_failed_authentication": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
    },
    "kerberos_preauth_failures": {
        "tactic": "Credential Access",
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
    },
    "unusual_login_hour": {
        "tactic": "Initial Access",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
    },
    "unusual_remote_logon": {
        "tactic": "Lateral Movement",
        "technique_id": "T1021.001",
        "technique_name": "Remote Desktop Protocol",
    },
    "unusual_host_fanout": {
        "tactic": "Lateral Movement",
        "technique_id": "T1021",
        "technique_name": "Remote Services",
    },
    "unusual_destination_fanout": {
        "tactic": "Discovery",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
    },
    "abnormal_firewall_denies": {
        "tactic": "Command and Control",
        "technique_id": "T1095",
        "technique_name": "Non-Application Layer Protocol",
    },
    "suspicious_process_execution": {
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
    },
    "unusual_bulk_file_activity": {
        "tactic": "Collection",
        "technique_id": "T1005",
        "technique_name": "Data from Local System",
    },
    "sensitive_file_path_access": {
        "tactic": "Credential Access",
        "technique_id": "T1552",
        "technique_name": "Unsecured Credentials",
    },
    "dns_nxdomain_burst": {
        "tactic": "Command and Control",
        "technique_id": "T1568.002",
        "technique_name": "Domain Generation Algorithms",
    },
    "ip_brute_force_source": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
    },
    "ip_password_spraying": {
        "tactic": "Credential Access",
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
    },
    "ip_network_scanning": {
        "tactic": "Discovery",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
    },
    "ip_firewall_block_spike": {
        "tactic": "Command and Control",
        "technique_id": "T1095",
        "technique_name": "Non-Application Layer Protocol",
    },
    "ip_unusual_external_c2": {
        "tactic": "Command and Control",
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol",
    },
    "suspected_traffic_flood": {
        "tactic": "Impact",
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
    },
    "firewall_event_burst": {
        "tactic": "Impact",
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
    },
}


class RuleEngine:
    """Evaluates contextual behavioral rules against entity feature windows."""

    def __init__(self, config: Optional[RuleConfig] = None):
        self.config = config if config is not None else RuleConfig()

    def evaluate_window(
        self,
        window: dict[str, Any],
        baseline: Optional[EntityBaseline] = None,
        enabled_checks: Optional[frozenset[str]] = None,
    ) -> list[AnomalyFinding]:
        features = extract_feature_vector(window)
        source_id = str(window["source_id"])
        entity_type = str(window["entity_type"])
        entity_hash = str(window["entity_key_hash"])
        win_start = str(window["window_start"])
        win_end = str(window["window_end"])

        baseline_conf = baseline.confidence.score if baseline is not None else 0.5
        findings: list[AnomalyFinding] = []

        def _add(
            anomaly_type: str,
            score: float,
            reason: str,
            deviations: dict[str, dict[str, Any]],
            conf: float = baseline_conf,
            extra_baseline_meta: Optional[dict[str, Any]] = None,
        ) -> None:
            if enabled_checks is not None:
                check_id = ANOMALY_TYPE_TO_CHECK_ID.get(anomaly_type)
                if check_id and check_id not in enabled_checks:
                    return
            bc: dict[str, Any] = {
                "baseline_version": baseline.version if baseline else None,
                "learning_status": baseline.confidence.learning_status if baseline else "none",
                "mitre_attack": MITRE_ATTACK_MAP.get(anomaly_type),
            }
            if extra_baseline_meta:
                bc.update(extra_baseline_meta)
            findings.append(
                AnomalyFinding.create(
                    detector_type="rule",
                    anomaly_type=anomaly_type,
                    source_id=source_id,
                    entity_type=entity_type,
                    entity_key_hash=entity_hash,
                    window_start=win_start,
                    window_end=win_end,
                    score=score,
                    confidence=conf,
                    reason=reason,
                    feature_deviations=deviations,
                    baseline_comparison=bc,
                )
            )

        # 1. Repeated failed authentication attempts
        failed_logons = features.get("failed_logons", 0.0)
        failed_ratio = features.get("failed_auth_ratio", 0.0)
        kerb_preauth = features.get("kerberos_preauth_failures", 0.0)
        if failed_logons >= self.config.failed_logons_threshold or (
            failed_logons >= 3 and failed_ratio >= self.config.failed_auth_ratio_threshold
        ):
            base_p95 = (
                baseline.feature_stats["failed_logons"].p95
                if baseline and "failed_logons" in baseline.feature_stats
                else 0.0
            )
            if failed_logons > base_p95:
                score = min(1.0, 0.45 + 0.05 * (failed_logons - self.config.failed_logons_threshold + 1))
                _add(
                    "repeated_failed_authentication",
                    score,
                    f"Elevated failed logons ({int(failed_logons)}) above threshold/baseline p95 ({base_p95:.1f}).",
                    {"failed_logons": {"observed": failed_logons, "baseline_p95": base_p95}},
                    conf=max(0.6, baseline_conf),
                )

        if kerb_preauth >= self.config.kerberos_preauth_failure_threshold:
            _add(
                "kerberos_preauth_failures",
                min(1.0, 0.55 + 0.04 * kerb_preauth),
                f"Repeated Kerberos pre-authentication failures ({int(kerb_preauth)}).",
                {"kerberos_preauth_failures": {"observed": kerb_preauth}},
                conf=max(0.6, baseline_conf),
            )

        # 2. Authentication at unusual UTC hour (requires established baseline)
        auth_events = features.get("authentication_events", 0.0)
        if (
            auth_events > 0
            and baseline is not None
            and baseline.confidence.learning_status == "established"
            and baseline.temporal_distribution.sample_count > 0
        ):
            dt = datetime.fromisoformat(win_start.replace("Z", "+00:00"))
            hour_prob = baseline.temporal_distribution.hour_probability(dt.hour)
            if hour_prob <= self.config.unusual_hour_max_prob:
                _add(
                    "unusual_login_hour",
                    0.55,
                    f"Authentication activity at UTC hour {dt.hour:02d} (historical share {hour_prob:.3f}).",
                    {"utc_hour_probability": {"observed": hour_prob, "utc_hour": dt.hour}},
                    conf=baseline.confidence.score,
                )

        # 3. Unusual remote interactive (RDP) logon
        rdp_logons = features.get("remote_interactive_logons", 0.0)
        if rdp_logons >= self.config.remote_logon_threshold:
            base_rdp_p95 = (
                baseline.feature_stats["remote_interactive_logons"].p95
                if baseline and "remote_interactive_logons" in baseline.feature_stats
                else 0.0
            )
            if baseline is None or rdp_logons > max(base_rdp_p95, 0.0):
                _add(
                    "unusual_remote_logon",
                    0.65,
                    f"Remote interactive (RDP) logons ({int(rdp_logons)}) exceed normal baseline (p95={base_rdp_p95:.1f}).",
                    {"remote_interactive_logons": {"observed": rdp_logons, "baseline_p95": base_rdp_p95}},
                )

        # 4. Unusual host/destination fan-out
        unique_hosts = features.get("unique_hosts", 0.0)
        if unique_hosts >= self.config.unique_hosts_burst_threshold:
            _add(
                "unusual_host_fanout",
                min(1.0, 0.50 + 0.05 * (unique_hosts - self.config.unique_hosts_burst_threshold + 1)),
                f"Entity accessed {int(unique_hosts)} distinct hosts within one window.",
                {"unique_hosts": {"observed": unique_hosts, "threshold": self.config.unique_hosts_burst_threshold}},
            )

        unique_dsts = features.get("unique_destination_ips", 0.0)
        if unique_dsts >= self.config.unique_destinations_burst_threshold:
            _add(
                "unusual_destination_fanout",
                min(1.0, 0.50 + 0.015 * (unique_dsts - self.config.unique_destinations_burst_threshold + 1)),
                f"Entity contacted {int(unique_dsts)} distinct destination IPs within one window.",
                {"unique_destination_ips": {"observed": unique_dsts, "threshold": self.config.unique_destinations_burst_threshold}},
            )

        # 5. Abnormal firewall deny activity
        fw_blocked = features.get("firewall_blocked", 0.0)
        fw_deny_ratio = features.get("firewall_deny_ratio", 0.0)
        if fw_blocked >= self.config.firewall_blocked_threshold and (
            fw_deny_ratio >= self.config.firewall_deny_ratio_threshold
        ):
            _add(
                "abnormal_firewall_denies",
                min(1.0, 0.55 + 0.01 * fw_blocked),
                f"High firewall block count ({int(fw_blocked)}, deny ratio {fw_deny_ratio:.2f}).",
                {"firewall_blocked": {"observed": fw_blocked}, "firewall_deny_ratio": {"observed": fw_deny_ratio}},
            )

        # 6. Suspicious parent-child process execution
        susp_chains = features.get("suspicious_parent_child_chains", 0.0)
        if susp_chains >= self.config.suspicious_process_chain_threshold:
            _add(
                "suspicious_process_execution",
                min(1.0, 0.72 + 0.05 * susp_chains),
                f"Detected {int(susp_chains)} unusual parent-to-script/shell execution chain(s).",
                {"suspicious_parent_child_chains": {"observed": susp_chains}},
                conf=max(0.7, baseline_conf),
            )

        # 7. Bulk file activity or sensitive path access
        file_events = features.get("file_events", 0.0)
        sens_paths = features.get("sensitive_path_touches", 0.0)
        if file_events >= self.config.bulk_file_events_threshold:
            _add(
                "unusual_bulk_file_activity",
                min(1.0, 0.55 + 0.002 * (file_events - self.config.bulk_file_events_threshold)),
                f"Bulk file activity ({int(file_events)} events in one window).",
                {"file_events": {"observed": file_events, "threshold": self.config.bulk_file_events_threshold}},
            )
        if sens_paths >= self.config.sensitive_path_touch_threshold:
            _add(
                "sensitive_file_path_access",
                0.70,
                f"Activity observed on {int(sens_paths)} sensitive file path(s).",
                {"sensitive_path_touches": {"observed": sens_paths}},
                conf=max(0.65, baseline_conf),
            )

        # 8. DNS NXDOMAIN burst
        nxdomain = features.get("dns_nxdomain_responses", 0.0)
        nx_ratio = features.get("nxdomain_ratio", 0.0)
        if nxdomain >= self.config.dns_nxdomain_threshold and nx_ratio >= self.config.dns_nxdomain_ratio_threshold:
            _add(
                "dns_nxdomain_burst",
                min(1.0, 0.55 + 0.02 * nxdomain),
                f"Elevated DNS NXDOMAIN responses ({int(nxdomain)}, ratio {nx_ratio:.2f}).",
                {"dns_nxdomain_responses": {"observed": nxdomain}, "nxdomain_ratio": {"observed": nx_ratio}},
            )

        # 9. IP-centric behavioral UEBA detections
        if entity_type == "network":
            ip_fail = features.get("ip_auth_failures", 0.0)
            ip_fail_ratio = features.get("ip_failed_auth_ratio", 0.0)
            if ip_fail >= self.config.ip_brute_force_failures_threshold and ip_fail_ratio >= 0.5:
                _add(
                    "ip_brute_force_source",
                    min(1.0, 0.50 + 0.04 * (ip_fail - self.config.ip_brute_force_failures_threshold + 1)),
                    f"Source IP generated {int(ip_fail)} failed authentication attempts (failure ratio {ip_fail_ratio:.2f}).",
                    {"ip_auth_failures": {"observed": ip_fail}, "ip_failed_auth_ratio": {"observed": ip_fail_ratio}},
                    conf=max(0.65, baseline_conf),
                )

            failed_users = features.get("unique_failed_users", 0.0)
            if ip_fail >= self.config.ip_password_spray_users_threshold and failed_users >= self.config.ip_password_spray_users_threshold:
                _add(
                    "ip_password_spraying",
                    min(1.0, 0.60 + 0.06 * (failed_users - self.config.ip_password_spray_users_threshold + 1)),
                    f"Source IP targeted {int(failed_users)} distinct user accounts with failed logons.",
                    {"unique_failed_users": {"observed": failed_users}, "ip_auth_failures": {"observed": ip_fail}},
                    conf=max(0.7, baseline_conf),
                )

            ip_ports = features.get("unique_destination_ports", 0.0)
            ip_hosts = features.get("unique_hosts", 0.0)
            ip_fw_blk = features.get("ip_firewall_blocked", 0.0)
            ip_fw_deny_ratio = features.get("ip_firewall_deny_ratio", 0.0)
            if ip_ports >= self.config.ip_scan_ports_threshold or (
                ip_hosts >= self.config.ip_scan_hosts_threshold and ip_fw_blk >= 5
            ):
                _add(
                    "ip_network_scanning",
                    min(1.0, 0.55 + 0.02 * max(ip_ports, ip_hosts)),
                    f"IP contacted {int(ip_ports)} distinct ports across {int(ip_hosts)} hosts ({int(ip_fw_blk)} blocked).",
                    {"unique_destination_ports": {"observed": ip_ports}, "unique_hosts": {"observed": ip_hosts}, "ip_firewall_blocked": {"observed": ip_fw_blk}},
                )

            if ip_fw_blk >= self.config.ip_firewall_blocked_threshold and ip_fw_deny_ratio >= 0.5:
                _add(
                    "ip_firewall_block_spike",
                    min(1.0, 0.50 + 0.015 * ip_fw_blk),
                    f"IP triggered {int(ip_fw_blk)} firewall blocks (deny ratio {ip_fw_deny_ratio:.2f}).",
                    {"ip_firewall_blocked": {"observed": ip_fw_blk}, "ip_firewall_deny_ratio": {"observed": ip_fw_deny_ratio}},
                )

            ext_peer = features.get("ip_external_peer", 0.0)
            ip_unusual_ports = features.get("ip_unusual_port_connections", 0.0)
            ip_nx = features.get("ip_dns_nxdomain", 0.0)
            if ext_peer >= 1.0 and (ip_unusual_ports >= 3 or ip_nx >= 5):
                _add(
                    "ip_unusual_external_c2",
                    min(1.0, 0.58 + 0.03 * (ip_unusual_ports + ip_nx)),
                    f"External IP showed {int(ip_unusual_ports)} unusual-port connections and {int(ip_nx)} DNS NXDOMAIN events.",
                    {"ip_unusual_port_connections": {"observed": ip_unusual_ports}, "ip_dns_nxdomain": {"observed": ip_nx}},
                )

        # 10. Suspected traffic flood (HTTP / flow telemetry) or Firewall event burst
        http_reqs = features.get("http_requests", 0.0)
        flow_events = features.get("network_connections", 0.0)
        if http_reqs >= self.config.traffic_http_requests_threshold:
            base_http_p95 = (
                baseline.feature_stats["http_requests"].p95
                if baseline and "http_requests" in baseline.feature_stats
                else 0.0
            )
            if http_reqs > base_http_p95:
                _add(
                    "suspected_traffic_flood",
                    min(1.0, 0.58 + 0.001 * (http_reqs - self.config.traffic_http_requests_threshold)),
                    f"Suspected traffic flood: {int(http_reqs)} HTTP requests in one window (baseline p95={base_http_p95:.1f}).",
                    {"http_requests": {"observed": http_reqs, "baseline_p95": base_http_p95, "threshold": self.config.traffic_http_requests_threshold}},
                    extra_baseline_meta={"telemetry_basis": "http_request_rate"},
                )
        elif source_id != "firewall" and flow_events >= self.config.traffic_flow_events_threshold:
            base_flow_p95 = (
                baseline.feature_stats["network_connections"].p95
                if baseline and "network_connections" in baseline.feature_stats
                else 0.0
            )
            if flow_events > base_flow_p95:
                _add(
                    "suspected_traffic_flood",
                    min(1.0, 0.55 + 0.001 * (flow_events - self.config.traffic_flow_events_threshold)),
                    f"Suspected traffic flood: {int(flow_events)} network flow connections in one window (baseline p95={base_flow_p95:.1f}).",
                    {"network_connections": {"observed": flow_events, "baseline_p95": base_flow_p95, "threshold": self.config.traffic_flow_events_threshold}},
                    extra_baseline_meta={"telemetry_basis": "network_flow_counts"},
                )
        elif source_id == "firewall":
            fw_total = max(
                features.get("firewall_events", 0.0),
                features.get("ip_events", 0.0),
            )
            if fw_total >= self.config.firewall_event_burst_threshold:
                fw_key = "firewall_events" if "firewall_events" in features else "ip_events"
                base_fw_p95 = (
                    baseline.feature_stats[fw_key].p95
                    if baseline and fw_key in baseline.feature_stats
                    else 0.0
                )
                if fw_total > base_fw_p95:
                    _add(
                        "firewall_event_burst",
                        min(1.0, 0.55 + 0.001 * (fw_total - self.config.firewall_event_burst_threshold)),
                        f"Firewall event burst: {int(fw_total)} Windows Firewall events in one window (firewall counts only; baseline p95={base_fw_p95:.1f}).",
                        {fw_key: {"observed": fw_total, "baseline_p95": base_fw_p95, "threshold": self.config.firewall_event_burst_threshold}},
                        extra_baseline_meta={"telemetry_basis": "firewall_event_counts_only"},
                    )

        return findings
