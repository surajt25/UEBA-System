"""
UEBA-VELOX: Cross-Source Behavioral Correlation Engine.

Correlates related anomalies and feature windows into investigative scenarios
without claiming proof of confirmed malicious activity.
"""

from bisect import bisect_left
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
from typing import Any, Callable, Optional
import uuid

from baselines.adaptive_updater import parse_utc_datetime
from detection.anomaly_explainer import AnomalyFinding, extract_feature_vector
from risk.risk_scorer import RiskScorer, risk_level_from_score

logger = logging.getLogger(__name__)

DEFAULT_MAX_CLUSTERS_PER_SCENARIO = 100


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
        max_clusters_per_scenario: int = DEFAULT_MAX_CLUSTERS_PER_SCENARIO,
    ):
        if time_proximity_minutes <= 0:
            raise ValueError("time_proximity_minutes must be positive.")
        if max_clusters_per_scenario <= 0:
            raise ValueError("max_clusters_per_scenario must be positive.")
        self.risk_scorer = risk_scorer if risk_scorer is not None else RiskScorer()
        self.time_proximity = timedelta(minutes=time_proximity_minutes)
        self.max_clusters_per_scenario = int(max_clusters_per_scenario)
        self.last_truncation_warnings: dict[str, int] = {}
        self.last_run_metrics: dict[str, Any] = {}

    @staticmethod
    def _parse_iso(ts: str) -> datetime:
        parsed = parse_utc_datetime(ts)
        if parsed is not None:
            return parsed
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def _within_proximity(self, items: list[AnomalyFinding]) -> bool:
        if len(items) <= 1:
            return True
        times = sorted(self._parse_iso(a.window_start) for a in items)
        return (times[-1] - times[0]) <= self.time_proximity

    @staticmethod
    def _build_window_counter_index(
        entity_windows: list[dict[str, Any]],
        counter_names: tuple[str, ...],
    ) -> tuple[dict[str, float], dict[str, tuple[list[datetime], list[datetime]]]]:
        """
        Split entity feature windows into:
          - untimed fallback totals (for synthetic fixtures omitting window timestamps)
          - `(sorted_starts, prefix_max_ends)` per counter name for strict O(log W) overlap checks
        """
        untimed_totals: dict[str, float] = {}
        raw_intervals: dict[str, list[tuple[datetime, datetime]]] = {c: [] for c in counter_names}

        for win in entity_windows:
            vec = extract_feature_vector(win)
            ws_raw = win.get("window_start")
            we_raw = win.get("window_end")
            ws_dt = parse_utc_datetime(ws_raw) if ws_raw is not None else None
            we_dt = parse_utc_datetime(we_raw) if we_raw is not None else None
            if ws_dt is None:
                for cname in counter_names:
                    val = vec.get(cname, 0.0)
                    if val > 0.0:
                        untimed_totals[cname] = untimed_totals.get(cname, 0.0) + val
                continue
            eff_we = we_dt if (we_dt is not None and we_dt >= ws_dt) else ws_dt
            for cname in counter_names:
                if vec.get(cname, 0.0) > 0.0:
                    raw_intervals[cname].append((ws_dt, eff_we))

        indexed: dict[str, tuple[list[datetime], list[datetime]]] = {}
        for cname in counter_names:
            pairs = sorted(raw_intervals[cname], key=lambda pair: (pair[0], pair[1]))
            starts = [p[0] for p in pairs]
            prefix_max_ends: list[datetime] = []
            cur_max: Optional[datetime] = None
            for _ws, we in pairs:
                if cur_max is None or we > cur_max:
                    cur_max = we
                prefix_max_ends.append(cur_max)
            indexed[cname] = (starts, prefix_max_ends)

        return untimed_totals, indexed

    @staticmethod
    def _has_counter_overlap(
        counter_index: tuple[list[datetime], list[datetime]],
        start_dt: datetime,
        end_dt: datetime,
    ) -> bool:
        """Check in O(log W) whether any indexed interval `[ws, we]` overlaps `[start_dt, end_dt]`."""
        starts, prefix_max_ends = counter_index
        if not starts:
            return False
        right_idx = bisect_left(starts, end_dt + timedelta(microseconds=1)) - 1
        if right_idx < 0:
            return False
        return prefix_max_ends[right_idx] >= start_dt

    def correlate_entity(
        self,
        entity_type: str,
        entity_key_hash: str,
        anomalies: list[AnomalyFinding],
        windows: Optional[list[dict[str, Any]]] = None,
        entity_subtype: Optional[str] = None,
    ) -> list[CorrelatedFinding]:
        self.last_truncation_warnings = {}
        self.last_run_metrics = {
            "input_anomalies": len(anomalies),
            "deduplicated_anomalies": 0,
            "two_pointer_steps": 0,
            "candidate_windows_evaluated": 0,
            "emitted_clusters": 0,
            "truncated_clusters": 0,
        }

        entity_anomalies_raw = [a for a in anomalies if a.entity_key_hash == entity_key_hash]
        entity_windows = [
            w for w in (windows or []) if w.get("entity_key_hash") == entity_key_hash
        ]
        if not entity_anomalies_raw:
            return []

        # 1. Canonical finding_key deduplication (parsed UTC start/end) & deterministic ordering.
        deduped_by_key: dict[str, tuple[datetime, datetime, AnomalyFinding]] = {}
        for anom in entity_anomalies_raw:
            ws_dt = parse_utc_datetime(anom.window_start)
            we_dt = parse_utc_datetime(anom.window_end)
            if ws_dt is None or we_dt is None or we_dt < ws_dt:
                continue
            fkey = AnomalyFinding.compute_finding_key(
                anom.detector_type,
                anom.anomaly_type,
                anom.source_id,
                anom.entity_type,
                anom.entity_key_hash,
                ws_dt.isoformat(),
                we_dt.isoformat(),
            )
            prev = deduped_by_key.get(fkey)
            if prev is None or (anom.score, anom.confidence, anom.anomaly_id) > (
                prev[2].score,
                prev[2].confidence,
                prev[2].anomaly_id,
            ):
                deduped_by_key[fkey] = (ws_dt, we_dt, anom)

        if not deduped_by_key:
            return []

        sorted_entries = sorted(
            deduped_by_key.values(),
            key=lambda entry: (entry[0], entry[2].source_id, entry[2].anomaly_type, entry[2].anomaly_id),
        )
        self.last_run_metrics["deduplicated_anomalies"] = len(sorted_entries)

        untimed_totals, timed_counter_intervals = self._build_window_counter_index(
            entity_windows,
            ("successful_logons", "privileged_logons", "ip_auth_success"),
        )

        def _has_local_counter(counter_name: str, cluster_start: datetime, cluster_end: datetime) -> bool:
            if untimed_totals.get(counter_name, 0.0) > 0.0:
                return True
            support_end = max(cluster_end, cluster_start + self.time_proximity)
            return self._has_counter_overlap(
                timed_counter_intervals.get(counter_name, ([], [])),
                cluster_start,
                support_end,
            )

        def _build_finding(
            scenario: str,
            title: str,
            matched_entries: list[tuple[datetime, datetime, AnomalyFinding]],
            steps: list[str],
            scenario_boost: float = 0.0,
        ) -> CorrelatedFinding:
            matched = [entry[2] for entry in matched_entries]
            assessment = self.risk_scorer.score_entity(
                entity_type=entity_type,
                entity_key_hash=entity_key_hash,
                anomalies=matched,
                entity_subtype=entity_subtype,
                persist=False,
            )
            score = round(min(100.0, assessment.risk_score + scenario_boost), 2)
            severity = risk_level_from_score(score, self.risk_scorer.config)
            min_entry = min(matched_entries, key=lambda entry: entry[0])
            max_entry = max(matched_entries, key=lambda entry: entry[1])
            merged_devs: dict[str, Any] = {}
            for a in matched:
                merged_devs.update(a.feature_deviations)

            canonical_ids = tuple(a.anomaly_id for a in matched)
            corr_key = f"corr|{scenario}|{entity_type}|{entity_key_hash}|{','.join(canonical_ids)}"
            finding_id = str(uuid.uuid5(uuid.NAMESPACE_URL, corr_key))

            return CorrelatedFinding(
                finding_id=finding_id,
                scenario=scenario,
                title=title,
                entity_type=entity_type,
                entity_key_hash=entity_key_hash,
                time_range_start=min_entry[2].window_start,
                time_range_end=max_entry[2].window_end,
                related_anomaly_ids=canonical_ids,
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

        def _find_scenario_clusters(
            scenario: str,
            title: str,
            role_types: dict[str, set[str]],
            predicate: Callable[[dict[str, int], datetime, datetime], bool],
            steps: list[str],
            scenario_boost: float,
        ) -> list[CorrelatedFinding]:
            type_to_roles: dict[str, list[str]] = {}
            for rname, atypes in role_types.items():
                for at in atypes:
                    type_to_roles.setdefault(at, []).append(rname)

            s_entries = [entry for entry in sorted_entries if entry[2].anomaly_type in type_to_roles]
            m = len(s_entries)
            if m == 0:
                return []

            # Precompute O(M) inclusive right boundaries using two pointers.
            timestamps = [entry[0] for entry in s_entries]
            right_bound = [0] * m
            r = 0
            tp_steps = 0
            for l_idx in range(m):
                limit_dt = timestamps[l_idx] + self.time_proximity
                while r < m and timestamps[r] <= limit_dt:
                    r += 1
                    tp_steps += 1
                right_bound[l_idx] = r - 1
            self.last_run_metrics["two_pointer_steps"] += tp_steps

            # Precompute O(M * num_roles) prefix counts.
            prefix: dict[str, list[int]] = {rname: [0] * (m + 1) for rname in role_types}
            for idx, (_ws, _we, anom) in enumerate(s_entries):
                matched_roles = set(type_to_roles[anom.anomaly_type])
                for rname in role_types:
                    prefix[rname][idx + 1] = prefix[rname][idx] + (1 if rname in matched_roles else 0)

            role_names = tuple(role_types.keys())
            seen_memberships: set[frozenset[str]] = set()
            accepted_spans: list[tuple[int, int]] = []
            max_accepted_r = -1
            truncated_count = 0

            for l_idx in range(m):
                r_idx = right_bound[l_idx]
                self.last_run_metrics["candidate_windows_evaluated"] += 1

                # Strict subset suppression: if an already accepted valid cluster reaches >= r_idx,
                # [l_idx, r_idx] is strictly contained within [prev_accepted_l, max_accepted_r].
                if r_idx <= max_accepted_r:
                    continue

                role_counts = {
                    rname: prefix[rname][r_idx + 1] - prefix[rname][l_idx]
                    for rname in role_names
                }
                cluster_start = s_entries[l_idx][0]
                cluster_end = s_entries[r_idx][0]
                if not predicate(role_counts, cluster_start, cluster_end):
                    continue

                max_accepted_r = r_idx
                if len(accepted_spans) < self.max_clusters_per_scenario:
                    member_ids = frozenset(s_entries[k][2].anomaly_id for k in range(l_idx, r_idx + 1))
                    if member_ids in seen_memberships:
                        continue
                    seen_memberships.add(member_ids)
                    accepted_spans.append((l_idx, r_idx))
                else:
                    truncated_count += 1

            emitted: list[CorrelatedFinding] = []
            for l_idx, r_idx in accepted_spans:
                emitted.append(
                    _build_finding(
                        scenario=scenario,
                        title=title,
                        matched_entries=s_entries[l_idx : r_idx + 1],
                        steps=steps,
                        scenario_boost=scenario_boost,
                    )
                )

            if truncated_count > 0:
                self.last_truncation_warnings[scenario] = truncated_count
                self.last_run_metrics["truncated_clusters"] += truncated_count
                logger.warning(
                    "Correlation scenario %s for %s:%s truncated %d additional cluster(s) at limit=%d",
                    scenario,
                    entity_type,
                    entity_key_hash,
                    truncated_count,
                    self.max_clusters_per_scenario,
                )
                for idx, finding in enumerate(emitted):
                    updated_bc = dict(finding.baseline_comparison)
                    updated_bc["cluster_limit"] = self.max_clusters_per_scenario
                    updated_bc["clusters_truncated"] = truncated_count
                    updated_bc["truncation_warning"] = (
                        f"Scenario reached cluster limit ({self.max_clusters_per_scenario}); "
                        f"{truncated_count} additional valid cluster(s) omitted."
                    )
                    emitted[idx] = CorrelatedFinding(
                        finding_id=finding.finding_id,
                        scenario=finding.scenario,
                        title=finding.title,
                        entity_type=finding.entity_type,
                        entity_key_hash=finding.entity_key_hash,
                        time_range_start=finding.time_range_start,
                        time_range_end=finding.time_range_end,
                        related_anomaly_ids=finding.related_anomaly_ids,
                        related_sources=finding.related_sources,
                        detection_reasons=finding.detection_reasons,
                        feature_deviations=finding.feature_deviations,
                        baseline_comparison=updated_bc,
                        risk_score=finding.risk_score,
                        severity=finding.severity,
                        confidence=finding.confidence,
                        recommended_investigation_steps=finding.recommended_investigation_steps,
                        is_confirmed_malicious=finding.is_confirmed_malicious,
                    )

            self.last_run_metrics["emitted_clusters"] += len(emitted)
            return emitted

        findings: list[CorrelatedFinding] = []

        # 1. Possible brute-force activity: repeated auth failures + cluster-local successful logon
        findings.extend(
            _find_scenario_clusters(
                scenario="possible_brute_force_activity",
                title="Possible brute-force authentication followed by successful logon",
                role_types={
                    "auth_fail": {"repeated_failed_authentication", "kerberos_preauth_failures"},
                },
                predicate=lambda counts, cs, ce: (
                    counts["auth_fail"] >= 1 and _has_local_counter("successful_logons", cs, ce)
                ),
                steps=[
                    "Verify whether the subsequent successful logon originated from an expected source IP and workstation.",
                    "Confirm with the account owner if failed attempts reflect password expiry/misconfiguration vs unauthorized guessing.",
                    "Review authentication session duration and any processes launched immediately after logon.",
                ],
                scenario_boost=12.0,
            )
        )

        # 2. Possible compromised account: unusual hour + unfamiliar host/remote logon (+ downstream context)
        findings.extend(
            _find_scenario_clusters(
                scenario="possible_compromised_account",
                title="Possible compromised account activity across unusual time and host access",
                role_types={
                    "unusual_hour": {"unusual_login_hour"},
                    "remote_or_fanout": {"unusual_remote_logon", "unusual_host_fanout"},
                    "downstream": {
                        "suspicious_process_execution",
                        "sensitive_file_path_access",
                        "unusual_destination_fanout",
                        "statistical_behavioral_deviation",
                    },
                },
                predicate=lambda counts, _cs, _ce: (
                    counts["unusual_hour"] >= 1 and counts["remote_or_fanout"] >= 1
                ),
                steps=[
                    "Inspect authentication logon types, source IPs, and target hosts for the anomalous time window.",
                    "Check whether MFA or VPN logs corroborate legitimate user travel or off-hours work.",
                    "Review child processes and network connections created during the corresponding logon session.",
                ],
                scenario_boost=10.0,
            )
        )

        # 3. Possible lateral movement: remote/host fan-out + network/firewall + process execution
        findings.extend(
            _find_scenario_clusters(
                scenario="possible_lateral_movement",
                title="Possible lateral movement across authentication, network, and process telemetry",
                role_types={
                    "remote_or_fanout": {"unusual_remote_logon", "unusual_host_fanout"},
                    "net_or_fw": {"unusual_destination_fanout", "abnormal_firewall_denies"},
                    "proc": {"suspicious_process_execution"},
                },
                predicate=lambda counts, _cs, _ce: (
                    counts["remote_or_fanout"] >= 1
                    and (counts["net_or_fw"] >= 1 or counts["proc"] >= 1)
                ),
                steps=[
                    "Trace target hosts accessed via Network (Type 3) or RDP (Type 10) logons and explicit credentials (4648).",
                    "Correlate Windows Security 5156/5152 and Sysmon Event 3 destination ports (e.g., 445, 5985, 3389).",
                    "Inspect parent-child process trees on destination hosts for administrative/script execution.",
                ],
                scenario_boost=14.0,
            )
        )

        # 4. Possible data exfiltration: file anomalies + outbound network/DNS anomalies
        findings.extend(
            _find_scenario_clusters(
                scenario="possible_data_exfiltration",
                title="Possible unusual file activity correlated with outbound network or DNS anomalies",
                role_types={
                    "file": {"unusual_bulk_file_activity", "sensitive_file_path_access"},
                    "exfil_net": {
                        "unusual_destination_fanout",
                        "dns_nxdomain_burst",
                        "ml_isolation_forest_outlier",
                    },
                },
                predicate=lambda counts, _cs, _ce: (
                    counts["file"] >= 1 and counts["exfil_net"] >= 1
                ),
                steps=[
                    "Determine whether file activity came from FIM maintenance/patching or interactive user access.",
                    "Inspect external destination IPs, ports, and queried domains for authorized cloud/backup destinations.",
                    "Check proxy or firewall logs for actual outbound byte volume before escalating.",
                ],
                scenario_boost=14.0,
            )
        )

        # 5. Possible privilege abuse: privileged account or cluster-local 4672 outside baseline
        findings.extend(
            _find_scenario_clusters(
                scenario="possible_privilege_abuse",
                title="Possible privileged account activity outside normal behavioral baseline",
                role_types={
                    "priv_signal": {
                        "unusual_login_hour",
                        "suspicious_process_execution",
                        "sensitive_file_path_access",
                    },
                },
                predicate=lambda counts, cs, ce: (
                    counts["priv_signal"] >= 1
                    and (
                        entity_subtype == "privileged_account"
                        or _has_local_counter("privileged_logons", cs, ce)
                    )
                ),
                steps=[
                    "Verify whether an approved change ticket or scheduled administrative maintenance window explains the activity.",
                    "Review Windows Security 4672/4648 and PowerShell operational logs for privileged commands executed.",
                ],
                scenario_boost=10.0,
            )
        )

        # 6. IP-level attack pattern: brute force / password spray + cluster-local successful access or scanning
        if entity_type == "network":
            findings.extend(
                _find_scenario_clusters(
                    scenario="suspicious_ip_multi_stage_activity",
                    title="Suspicious IP activity across authentication failures and network probing",
                    role_types={
                        "ip_auth": {"ip_brute_force_source", "ip_password_spraying"},
                        "ip_net": {
                            "ip_network_scanning",
                            "ip_firewall_block_spike",
                            "ip_unusual_external_c2",
                        },
                    },
                    predicate=lambda counts, cs, ce: (
                        counts["ip_auth"] >= 1
                        and (
                            _has_local_counter("ip_auth_success", cs, ce)
                            or counts["ip_net"] >= 1
                        )
                    ),
                    steps=[
                        "Inspect all user accounts and host systems contacted by this IP in Entity Relationships.",
                        "Determine whether the IP is an authorized scanner, jump host, or external threat source.",
                        "Verify whether any targeted account had a successful logon following failed attempts.",
                    ],
                    scenario_boost=12.0,
                )
            )

        return findings
