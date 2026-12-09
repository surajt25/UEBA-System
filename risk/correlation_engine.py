"""
UEBA-VELOX: Cross-Source Behavioral Correlation Engine.

Correlates related anomalies and feature windows into investigative scenarios
without claiming proof of confirmed malicious activity.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Optional
import uuid

from detection.anomaly_explainer import AnomalyFinding, extract_feature_vector
from risk.risk_scorer import RiskScorer, risk_level_from_score


@dataclass(frozen=True)
class CorrelatedFinding:
    """Explainable multi-signal behavioral finding requiring analyst investigation."""

    finding_id: str
    scenario: str
    title: str
    entity_type: str
    entity_key_hash: str
    time_range_start: str
    time_range_end: str
    related_anomaly_ids: tuple[str, ...]
    related_sources: tuple[str, ...]
    detection_reasons: tuple[str, ...]
    feature_deviations: dict[str, Any]
    baseline_comparison: dict[str, Any]
    risk_score: float
    severity: str
    confidence: float
    recommended_investigation_steps: tuple[str, ...]
    is_confirmed_malicious: bool = False  # Correlation is an investigative signal, never proof.

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "scenario": self.scenario,
            "title": self.title,
            "entity_type": self.entity_type,
            "entity_key_hash": self.entity_key_hash,
            "time_range_start": self.time_range_start,
            "time_range_end": self.time_range_end,
            "related_anomaly_ids": list(self.related_anomaly_ids),
            "related_sources": list(self.related_sources),
            "detection_reasons": list(self.detection_reasons),
            "feature_deviations": self.feature_deviations,
            "baseline_comparison": self.baseline_comparison,
            "risk_score": self.risk_score,
            "severity": self.severity,
            "confidence": self.confidence,
            "recommended_investigation_steps": list(self.recommended_investigation_steps),
            "is_confirmed_malicious": self.is_confirmed_malicious,
        }


class CorrelationEngine:
    """Identifies multi-signal behavioral attack-pattern indicators across sources."""

    def __init__(
        self,
        risk_scorer: Optional[RiskScorer] = None,
        time_proximity_minutes: int = 60,
    ):
        if time_proximity_minutes <= 0:
            raise ValueError("time_proximity_minutes must be positive.")
        self.risk_scorer = risk_scorer if risk_scorer is not None else RiskScorer()
        self.time_proximity = timedelta(minutes=time_proximity_minutes)

    @staticmethod
    def _parse_iso(ts: str) -> datetime:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))

    def _within_proximity(self, items: list[AnomalyFinding]) -> bool:
        if len(items) <= 1:
            return True
        times = sorted(self._parse_iso(a.window_start) for a in items)
        return (times[-1] - times[0]) <= self.time_proximity

    def correlate_entity(
        self,
        entity_type: str,
        entity_key_hash: str,
        anomalies: list[AnomalyFinding],
        windows: Optional[list[dict[str, Any]]] = None,
        entity_subtype: Optional[str] = None,
    ) -> list[CorrelatedFinding]:
        entity_anomalies = [a for a in anomalies if a.entity_key_hash == entity_key_hash]
        entity_windows = [
            w for w in (windows or []) if w.get("entity_key_hash") == entity_key_hash
        ]
        if not entity_anomalies:
            return []

        by_type: dict[str, list[AnomalyFinding]] = {}
        for anom in entity_anomalies:
            by_type.setdefault(anom.anomaly_type, []).append(anom)

        # Aggregate summary feature counts across provided windows
        window_totals: dict[str, float] = {}
        for win in entity_windows:
            for k, v in extract_feature_vector(win).items():
                window_totals[k] = window_totals.get(k, 0.0) + v

        findings: list[CorrelatedFinding] = []

        def _build_finding(
            scenario: str,
            title: str,
            matched: list[AnomalyFinding],
            steps: list[str],
            scenario_boost: float = 0.0,
        ) -> CorrelatedFinding:
            assessment = self.risk_scorer.score_entity(
                entity_type=entity_type,
                entity_key_hash=entity_key_hash,
                anomalies=matched,
                entity_subtype=entity_subtype,
                persist=False,
            )
            score = round(min(100.0, assessment.risk_score + scenario_boost), 2)
            severity = risk_level_from_score(score, self.risk_scorer.config)
            starts = [a.window_start for a in matched]
            ends = [a.window_end for a in matched]
            merged_devs = {}
            for a in matched:
                merged_devs.update(a.feature_deviations)

            return CorrelatedFinding(
                finding_id=str(uuid.uuid4()),
                scenario=scenario,
                title=title,
                entity_type=entity_type,
                entity_key_hash=entity_key_hash,
                time_range_start=min(starts),
                time_range_end=max(ends),
                related_anomaly_ids=tuple(a.anomaly_id for a in matched),
                related_sources=tuple(sorted({a.source_id for a in matched})),
                detection_reasons=tuple(a.reason for a in matched),
                feature_deviations=merged_devs,
                baseline_comparison={
                    "distinct_sources": sorted({a.source_id for a in matched}),
                    "anomaly_count": len(matched),
                },
                risk_score=score,
                severity=severity,
                confidence=assessment.confidence,
                recommended_investigation_steps=tuple(steps),
            )

        # 1. Possible brute-force activity: repeated auth failures + successful logon
        auth_fail_anoms = (
            by_type.get("repeated_failed_authentication", [])
            + by_type.get("kerberos_preauth_failures", [])
        )
        if auth_fail_anoms and window_totals.get("successful_logons", 0.0) > 0:
            if self._within_proximity(auth_fail_anoms):
                findings.append(
                    _build_finding(
                        scenario="possible_brute_force_activity",
                        title="Possible brute-force authentication followed by successful logon",
                        matched=auth_fail_anoms,
                        steps=[
                            "Verify whether the subsequent successful logon originated from an expected source IP and workstation.",
                            "Confirm with the account owner if failed attempts reflect password expiry/misconfiguration vs unauthorized guessing.",
                            "Review authentication session duration and any processes launched immediately after logon.",
                        ],
                        scenario_boost=12.0,
                    )
                )

        # 2. Possible compromised account: unusual hour + unfamiliar host/remote logon + downstream deviation
        unusual_hour = by_type.get("unusual_login_hour", [])
        remote_or_fanout = (
            by_type.get("unusual_remote_logon", [])
            + by_type.get("unusual_host_fanout", [])
        )
        downstream = (
            by_type.get("suspicious_process_execution", [])
            + by_type.get("sensitive_file_path_access", [])
            + by_type.get("unusual_destination_fanout", [])
            + by_type.get("statistical_behavioral_deviation", [])
        )
        if unusual_hour and remote_or_fanout:
            matched = unusual_hour + remote_or_fanout + downstream[:2]
            if self._within_proximity(matched):
                findings.append(
                    _build_finding(
                        scenario="possible_compromised_account",
                        title="Possible compromised account activity across unusual time and host access",
                        matched=matched,
                        steps=[
                            "Inspect authentication logon types, source IPs, and target hosts for the anomalous time window.",
                            "Check whether MFA or VPN logs corroborate legitimate user travel or off-hours work.",
                            "Review child processes and network connections created during the corresponding logon session.",
                        ],
                        scenario_boost=10.0,
                    )
                )

        # 3. Possible lateral movement: auth/remote/host fan-out + network/firewall + process execution
        net_or_fw = (
            by_type.get("unusual_destination_fanout", [])
            + by_type.get("abnormal_firewall_denies", [])
        )
        proc_anoms = by_type.get("suspicious_process_execution", [])
        if remote_or_fanout and (net_or_fw or proc_anoms):
            matched = remote_or_fanout + net_or_fw + proc_anoms
            if self._within_proximity(matched):
                findings.append(
                    _build_finding(
                        scenario="possible_lateral_movement",
                        title="Possible lateral movement across authentication, network, and process telemetry",
                        matched=matched,
                        steps=[
                            "Trace target hosts accessed via Network (Type 3) or RDP (Type 10) logons and explicit credentials (4648).",
                            "Correlate Windows Security 5156/5152 and Sysmon Event 3 destination ports (e.g., 445, 5985, 3389).",
                            "Inspect parent-child process trees on destination hosts for administrative/script execution.",
                        ],
                        scenario_boost=14.0,
                    )
                )

        # 4. Possible data exfiltration: file anomalies + outbound network/DNS anomalies
        file_anoms = (
            by_type.get("unusual_bulk_file_activity", [])
            + by_type.get("sensitive_file_path_access", [])
        )
        exfil_net = (
            by_type.get("unusual_destination_fanout", [])
            + by_type.get("dns_nxdomain_burst", [])
            + by_type.get("ml_isolation_forest_outlier", [])
        )
        if file_anoms and exfil_net:
            matched = file_anoms + exfil_net
            if self._within_proximity(matched):
                findings.append(
                    _build_finding(
                        scenario="possible_data_exfiltration",
                        title="Possible unusual file activity correlated with outbound network or DNS anomalies",
                        matched=matched,
                        steps=[
                            "Determine whether file activity came from FIM maintenance/patching or interactive user access.",
                            "Inspect external destination IPs, ports, and queried domains for authorized cloud/backup destinations.",
                            "Check proxy or firewall logs for actual outbound byte volume before escalating.",
                        ],
                        scenario_boost=14.0,
                    )
                )

        # 5. Possible privilege abuse: privileged account or 4672 outside baseline
        is_priv = entity_subtype == "privileged_account" or window_totals.get("privileged_logons", 0.0) > 0
        if is_priv and (unusual_hour or proc_anoms or by_type.get("sensitive_file_path_access", [])):
            matched = unusual_hour + proc_anoms + by_type.get("sensitive_file_path_access", [])
            if self._within_proximity(matched):
                findings.append(
                    _build_finding(
                        scenario="possible_privilege_abuse",
                        title="Possible privileged account activity outside normal behavioral baseline",
                        matched=matched,
                        steps=[
                            "Verify whether an approved change ticket or scheduled administrative maintenance window explains the activity.",
                            "Review Windows Security 4672/4648 and PowerShell operational logs for privileged commands executed.",
                        ],
                        scenario_boost=10.0,
                    )
                )

        # 6. IP-level attack pattern: brute force / password spray + successful access or scanning
        ip_auth_anoms = (
            by_type.get("ip_brute_force_source", [])
            + by_type.get("ip_password_spraying", [])
        )
        ip_net_anoms = (
            by_type.get("ip_network_scanning", [])
            + by_type.get("ip_firewall_block_spike", [])
            + by_type.get("ip_unusual_external_c2", [])
        )
        if entity_type == "network" and (
            (ip_auth_anoms and window_totals.get("ip_auth_success", 0.0) > 0)
            or (ip_auth_anoms and ip_net_anoms)
        ):
            matched = ip_auth_anoms + ip_net_anoms
            if self._within_proximity(matched):
                findings.append(
                    _build_finding(
                        scenario="suspicious_ip_multi_stage_activity",
                        title="Suspicious IP activity across authentication failures and network probing",
                        matched=matched,
                        steps=[
                            "Inspect all user accounts and host systems contacted by this IP in Entity Relationships.",
                            "Determine whether the IP is an authorized scanner, jump host, or external threat source.",
                            "Verify whether any targeted account had a successful logon following failed attempts.",
                        ],
                        scenario_boost=12.0,
                    )
                )

        return findings
