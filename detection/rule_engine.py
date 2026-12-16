"""
UEBA-VELOX: Contextual Rule-Based Anomaly Detection Engine.

Evaluates configurable behavioral rules over feature windows with optional
baseline context to avoid rigid one-size-fits-all static alerting.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional
from zoneinfo import ZoneInfo

from baselines.adaptive_updater import parse_utc_datetime
from baselines.baseline_engine import EntityBaseline
import config.settings as _settings_module
from config.settings import WorkScheduleConfig, validate_work_schedule_config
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
    min_prior_process_windows: int = 5
    min_prior_host_access_windows: int = 5
    min_org_prior_windows_for_new_host: int = 12
    min_org_prior_days_for_new_host: float = 2.0
    min_org_prior_hosts_for_new_host: int = 2
    auth_sequence_fail_threshold: int = 3
    auth_sequence_lookback_minutes: int = 60
    discovery_commands_threshold: int = 3
    discovery_categories_threshold: int = 2
    off_shift_rare_prob_threshold: float = 0.02
    off_shift_learned_override_prob: float = 0.08


@dataclass(frozen=True)
class BehavioralRuleContext:
    """Strictly causal historical context supplied for point-in-time rule evaluation."""

    entity_subtype: Optional[str] = None
    work_schedule: Optional[WorkScheduleConfig] = None
    novel_process_count: int = 0
    prior_process_count: int = 0
    prior_process_windows: int = 0
    novel_host_access_count: int = 0
    prior_host_access_count: int = 0
    prior_host_access_windows: int = 0
    is_newly_discovered_host: bool = False
    org_prior_windows_before: int = 0
    org_prior_days_before: float = 0.0
    org_prior_hosts_before: int = 0
    prior_failed_logons_in_sequence_window: float = 0.0
    sequence_lookback_minutes: int = 60
    process_history_complete: bool = True
    process_history_status: str = "complete"
    current_process_completeness: str = "complete"
    host_access_history_complete: bool = True
    host_access_history_status: str = "complete"
    current_host_access_completeness: str = "complete"
    org_host_history_complete: bool = True
    org_host_history_status: str = "complete"
    discovery_completeness: str = "complete"


def evaluate_work_schedule(
    timestamp: datetime | str,
    schedule: WorkScheduleConfig,
) -> dict[str, Any]:
    """
    Evaluate whether a UTC timestamp falls within a configured local IANA timezone
    working schedule, supporting both daytime and overnight shifts.
    """
    validated = validate_work_schedule_config(schedule)
    dt_utc = parse_utc_datetime(timestamp)
    if dt_utc is None:
        dt_utc = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    tz = ZoneInfo(validated.timezone_name)
    local_dt = dt_utc.astimezone(tz)
    weekday = local_dt.weekday()
    cur_mins = local_dt.hour * 60 + local_dt.minute
    start_mins = validated.shift_start_hour * 60 + validated.shift_start_minute
    end_mins = validated.shift_end_hour * 60 + validated.shift_end_minute
    is_overnight = start_mins > end_mins
    work_days_set = set(validated.work_days)

    if not validated.enabled:
        in_shift = True
    elif not is_overnight:
        in_shift = (weekday in work_days_set) and (start_mins <= cur_mins < end_mins)
    else:
        if cur_mins >= start_mins:
            in_shift = weekday in work_days_set
        elif cur_mins < end_mins:
            prev_day = (weekday - 1) % 7
            in_shift = prev_day in work_days_set
        else:
            in_shift = False

    return {
        "enabled": validated.enabled,
        "in_shift": in_shift,
        "is_overnight": is_overnight,
        "timezone": validated.timezone_name,
        "local_timestamp": local_dt.isoformat(),
        "local_hour": local_dt.hour,
        "local_minute": local_dt.minute,
        "local_weekday": weekday,
        "work_days": list(validated.work_days),
        "shift_start": f"{validated.shift_start_hour:02d}:{validated.shift_start_minute:02d}",
        "shift_end": f"{validated.shift_end_hour:02d}:{validated.shift_end_minute:02d}",
    }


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
    "new_process_execution": {
        "tactic": "Execution",
        "technique_id": "T1204",
        "technique_name": "User Execution (New Process)",
    },
    "new_host_access": {
        "tactic": "Lateral Movement",
        "technique_id": "T1021",
        "technique_name": "Remote Services (First-Time Host Access)",
    },
    "newly_discovered_host": {
        "tactic": "Discovery",
        "technique_id": "T1018",
        "technique_name": "Remote System Discovery (New Host)",
    },
    "off_shift_activity": {
        "tactic": "Initial Access",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts (Off-Shift Activity)",
    },
    "failed_then_success_authentication": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force (Failure-to-Success Sequence)",
    },
    "endpoint_reconnaissance_command": {
        "tactic": "Discovery",
        "technique_id": "T1087",
        "technique_name": "Account and System Discovery",
    },
}


class RuleEngine:
    """Evaluates contextual behavioral rules against entity feature windows."""

    def __init__(
        self,
        config: Optional[RuleConfig] = None,
        work_schedule: Optional[WorkScheduleConfig] = None,
    ):
        self.config = config if config is not None else RuleConfig()
        self.work_schedule = (
            validate_work_schedule_config(work_schedule)
            if work_schedule is not None
            else validate_work_schedule_config(_settings_module.settings.work_schedule)
        )

    def evaluate_window(
        self,
        window: dict[str, Any],
        baseline: Optional[EntityBaseline] = None,
        enabled_checks: Optional[frozenset[str]] = None,
        context: Optional[BehavioralRuleContext] = None,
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

        # 11. Failed authentication followed by successful logon (user or IP only)
        # Note: Cross-window history enforces strict fail_window.end <= success_window.start
        # causality, whereas co-occurring failures and successes inside the same 15-minute
        # counter bucket cannot establish exact sub-bucket ordering. Host entities are
        # excluded so unrelated users sharing a host are never correlated together.
        if entity_type in {"user", "human_user", "service_account", "privileged_account", "network"}:
            prior_seq_fails = context.prior_failed_logons_in_sequence_window if context else 0.0
            seq_lookback = context.sequence_lookback_minutes if context else self.config.auth_sequence_lookback_minutes
            if entity_type == "network":
                cur_seq_succ = features.get("ip_auth_success", 0.0)
                cur_seq_fail = features.get("ip_auth_failures", 0.0)
            else:
                cur_seq_succ = features.get("successful_logons", 0.0)
                cur_seq_fail = failed_logons
            total_seq_fails = cur_seq_fail + prior_seq_fails
            if cur_seq_succ >= 1.0 and total_seq_fails >= self.config.auth_sequence_fail_threshold:
                seq_score = min(
                    1.0,
                    0.62 + 0.03 * max(0.0, total_seq_fails - self.config.auth_sequence_fail_threshold),
                )
                _add(
                    "failed_then_success_authentication",
                    seq_score,
                    (
                        f"Successful authentication ({int(cur_seq_succ)}) following or co-occurring with "
                        f"{int(total_seq_fails)} failed attempts within {int(seq_lookback)}m "
                        f"(exact intra-window sub-bucket order unavailable in 15m aggregates)."
                    ),
                    {
                        "failed_attempts": {"observed": total_seq_fails, "threshold": self.config.auth_sequence_fail_threshold},
                        "successful_logons": {"observed": cur_seq_succ},
                    },
                    conf=max(0.70, baseline_conf),
                    extra_baseline_meta={
                        "sequence_lookback_minutes": int(seq_lookback),
                        "ordering_granularity": "cross_window_causal_or_intra_window_15m_cooccurrence",
                        "prior_window_failures": float(prior_seq_fails),
                        "same_window_failures": float(cur_seq_fail),
                        "cross_window_order_established": bool(prior_seq_fails >= self.config.auth_sequence_fail_threshold),
                    },
                )

        # 12. Endpoint reconnaissance command indicators (counts & category hashes only; zero raw cmdlines)
        disc_cmds = features.get("discovery_command_executions", 0.0)
        disc_cats = features.get("unique_discovery_categories", 0.0)
        disc_domain = features.get("discovery_domain_commands", 0.0)
        if disc_cmds > 0 and (
            disc_cmds >= self.config.discovery_commands_threshold
            or disc_cats >= self.config.discovery_categories_threshold
            or disc_domain >= 1.0
        ):
            base_disc_p95 = (
                baseline.feature_stats["discovery_command_executions"].p95
                if baseline and "discovery_command_executions" in baseline.feature_stats
                else 0.0
            )
            if disc_cmds > base_disc_p95:
                disc_score = min(1.0, 0.56 + 0.05 * disc_cmds + 0.06 * max(0.0, disc_cats - 1.0))
                disc_devs: dict[str, dict[str, Any]] = {
                    "discovery_command_executions": {"observed": disc_cmds, "baseline_p95": base_disc_p95},
                    "unique_discovery_categories": {"observed": disc_cats},
                }
                for cat_key in (
                    "discovery_account_commands",
                    "discovery_domain_commands",
                    "discovery_network_commands",
                    "discovery_host_commands",
                    "discovery_service_commands",
                ):
                    if features.get(cat_key, 0.0) > 0:
                        disc_devs[cat_key] = {"observed": features[cat_key]}
                disc_conf = max(0.65, baseline_conf)
                disc_meta: Optional[dict[str, Any]] = None
                disc_comp = context.discovery_completeness if context is not None else "complete"
                if disc_comp != "complete":
                    disc_conf = min(disc_conf, 0.58)
                    disc_meta = {
                        "aggregation_completeness": {
                            "status": disc_comp,
                            "impacted_dimension": "discovery_commands",
                        }
                    }
                _add(
                    "endpoint_reconnaissance_command",
                    disc_score,
                    f"Endpoint discovery command indicators ({int(disc_cmds)} executions across {int(max(disc_cats, 1))} categories).",
                    disc_devs,
                    conf=disc_conf,
                    extra_baseline_meta=disc_meta,
                )

        # 13. Off-shift activity (configured IANA schedule + learned temporal distribution)
        if entity_type in {"user", "human_user", "privileged_account", "service_account"}:
            subtype = (
                (context.entity_subtype if context and context.entity_subtype else None)
                or str(window.get("entity_subtype") or entity_type)
            ).strip().lower()
            total_activity = (
                auth_events
                + features.get("process_events", 0.0)
                + features.get("file_events", 0.0)
                + features.get("network_connections", 0.0)
                + float(window.get("event_count", 0) or 0)
            )
            active_sched = (
                validate_work_schedule_config(context.work_schedule)
                if context and context.work_schedule is not None
                else self.work_schedule
            )
            if total_activity > 0 and not (
                subtype == "service_account" and active_sched.exempt_service_accounts
            ):
                sched_eval = evaluate_work_schedule(win_start, active_sched)
                win_dt = parse_utc_datetime(win_start) or datetime.fromisoformat(
                    win_start.replace("Z", "+00:00")
                )
                has_est_temporal = bool(
                    baseline is not None
                    and baseline.confidence.learning_status == "established"
                    and baseline.temporal_distribution.sample_count > 0
                )
                hour_prob = (
                    baseline.temporal_distribution.hour_probability(win_dt.hour)
                    if has_est_temporal and baseline is not None
                    else None
                )
                day_prob = (
                    baseline.temporal_distribution.day_probability(win_dt.weekday())
                    if has_est_temporal and baseline is not None
                    else None
                )
                off_schedule = bool(sched_eval["enabled"] and not sched_eval["in_shift"])
                habitual_override = bool(
                    has_est_temporal
                    and hour_prob is not None
                    and day_prob is not None
                    and hour_prob > self.config.off_shift_learned_override_prob
                    and day_prob > self.config.off_shift_learned_override_prob
                )
                learned_rare_day = bool(
                    has_est_temporal
                    and day_prob is not None
                    and day_prob <= self.config.off_shift_rare_prob_threshold
                )
                learned_rare_non_auth_hour = bool(
                    has_est_temporal
                    and hour_prob is not None
                    and hour_prob <= self.config.off_shift_rare_prob_threshold
                    and auth_events == 0.0
                )

                should_trigger_off_shift = (off_schedule and not habitual_override) or (
                    not off_schedule and (learned_rare_day or learned_rare_non_auth_hour)
                )
                if should_trigger_off_shift:
                    elevated_ops = bool(
                        rdp_logons >= 1.0
                        or failed_logons >= 1.0
                        or features.get("process_executions", 0.0) >= 1.0
                        or disc_cmds >= 1.0
                    )
                    if has_est_temporal and (
                        (hour_prob is not None and hour_prob <= self.config.off_shift_rare_prob_threshold)
                        or (day_prob is not None and day_prob <= self.config.off_shift_rare_prob_threshold)
                    ):
                        off_score = 0.68 if off_schedule else 0.55
                        off_conf = max(0.65, baseline.confidence.score if baseline else 0.65)
                        basis = "configured_schedule_and_learned_temporal" if off_schedule else "learned_temporal_distribution"
                    elif has_est_temporal:
                        off_score = 0.55
                        off_conf = max(0.60, baseline.confidence.score if baseline else 0.60)
                        basis = "configured_schedule_with_low_temporal_history"
                    else:
                        off_score = 0.52 if elevated_ops else 0.40
                        off_conf = 0.55 if elevated_ops else 0.45
                        basis = "configured_schedule_only"

                    off_devs: dict[str, dict[str, Any]] = {
                        "off_shift": {
                            "observed": 1.0,
                            "local_hour": sched_eval["local_hour"],
                            "local_weekday": sched_eval["local_weekday"],
                            "timezone": sched_eval["timezone"],
                        }
                    }
                    if hour_prob is not None:
                        off_devs["utc_hour_probability"] = {"observed": round(hour_prob, 4)}
                    if day_prob is not None:
                        off_devs["utc_day_probability"] = {"observed": round(day_prob, 4)}
                    _add(
                        "off_shift_activity",
                        off_score,
                        f"User activity outside expected working schedule ({sched_eval['local_timestamp']} in {sched_eval['timezone']}; basis={basis}).",
                        off_devs,
                        conf=off_conf,
                        extra_baseline_meta={"off_shift_basis": basis, "schedule": sched_eval},
                    )

        # 14. First-seen process execution (user or host entities; strictly causal prior history + cold-start + completeness guard)
        if (
            entity_type in {"user", "host"}
            and context is not None
            and context.process_history_complete
            and context.novel_process_count > 0
            and context.prior_process_windows >= self.config.min_prior_process_windows
            and context.prior_process_count >= 1
        ):
            has_script = features.get("script_interpreter_executions", 0.0) > 0
            proc_score = min(
                1.0,
                (0.62 if has_script else 0.52) + 0.04 * max(0, context.novel_process_count - 1),
            )
            proc_conf = max(0.62, baseline_conf)
            proc_meta: Optional[dict[str, Any]] = None
            if context.current_process_completeness != "complete":
                proc_conf = min(proc_conf, 0.60)
                proc_meta = {
                    "aggregation_completeness": {
                        "prior_history_status": context.process_history_status,
                        "current_window_status": context.current_process_completeness,
                        "impacted_dimension": "unique_processes",
                    }
                }
            _add(
                "new_process_execution",
                proc_score,
                f"First-seen execution of {context.novel_process_count} process(es) relative to {context.prior_process_count} historically observed processes.",
                {
                    "novel_processes": {
                        "observed": float(context.novel_process_count),
                        "prior_distinct_processes": float(context.prior_process_count),
                        "prior_windows": float(context.prior_process_windows),
                    }
                },
                conf=proc_conf,
                extra_baseline_meta=proc_meta,
            )

        # 15. First-time user-to-host access (strictly causal prior history + cold-start + completeness guard)
        if (
            entity_type == "user"
            and context is not None
            and context.host_access_history_complete
            and context.novel_host_access_count > 0
            and context.prior_host_access_windows >= self.config.min_prior_host_access_windows
            and context.prior_host_access_count >= 1
        ):
            is_remote_or_explicit = bool(
                rdp_logons > 0 or features.get("explicit_credential_logons", 0.0) > 0
            )
            host_score = min(
                1.0,
                (0.72 if is_remote_or_explicit else 0.58)
                + 0.04 * max(0, context.novel_host_access_count - 1),
            )
            host_conf = max(0.62, baseline_conf)
            host_meta: Optional[dict[str, Any]] = None
            if context.current_host_access_completeness != "complete":
                host_conf = min(host_conf, 0.60)
                host_meta = {
                    "aggregation_completeness": {
                        "prior_history_status": context.host_access_history_status,
                        "current_window_status": context.current_host_access_completeness,
                        "impacted_dimension": "unique_hosts",
                    }
                }
            _add(
                "new_host_access",
                host_score,
                f"User accessed {context.novel_host_access_count} previously unseen host(s) relative to {context.prior_host_access_count} historically accessed hosts.",
                {
                    "novel_hosts": {
                        "observed": float(context.novel_host_access_count),
                        "prior_distinct_hosts": float(context.prior_host_access_count),
                        "prior_windows": float(context.prior_host_access_windows),
                    }
                },
                conf=host_conf,
                extra_baseline_meta=host_meta,
            )

        # 16. Newly discovered host endpoint (strictly causal org history + cold-start + completeness guard)
        if (
            entity_type == "host"
            and context is not None
            and context.org_host_history_complete
            and context.is_newly_discovered_host
            and context.org_prior_windows_before >= self.config.min_org_prior_windows_for_new_host
            and context.org_prior_days_before >= self.config.min_org_prior_days_for_new_host
            and context.org_prior_hosts_before >= self.config.min_org_prior_hosts_for_new_host
        ):
            _add(
                "newly_discovered_host",
                0.52,
                f"Newly discovered host observed after {context.org_prior_hosts_before} prior hosts across {context.org_prior_days_before:.1f} days of history.",
                {
                    "newly_discovered_host": {
                        "observed": 1.0,
                        "org_prior_hosts": float(context.org_prior_hosts_before),
                        "org_prior_windows": float(context.org_prior_windows_before),
                    }
                },
                conf=0.65,
            )

        return findings
