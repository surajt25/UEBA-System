"""
UEBA-VELOX: Cross-Source Behavioral Correlation Engine.

Correlates related anomalies and feature windows into investigative scenarios
without claiming proof of confirmed malicious activity.
"""

from bisect import bisect_left
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from typing import Any, Callable, Iterable, Optional
import uuid

from baselines.adaptive_updater import parse_utc_datetime
from detection.anomaly_explainer import AnomalyFinding, extract_feature_vector
from risk.risk_scorer import RiskScorer, risk_level_from_score

logger = logging.getLogger(__name__)

DEFAULT_MAX_CLUSTERS_PER_SCENARIO = 100

_USER_AUTH_ANOMALY_TYPES = frozenset({
    "repeated_failed_authentication",
    "kerberos_preauth_failures",
    "unusual_login_hour",
    "unusual_remote_logon",
    "unusual_host_fanout",
})


def _normalize_coarse_entity_type(entity_type: str) -> str:
    norm = str(entity_type or "").strip().lower()
    if norm in {"user", "human_user", "service_account", "privileged_account"}:
        return "user"
    if norm in {"host", "workstation", "server"}:
        return "host"
    if norm in {"network", "network_endpoint", "ip", "external_ip"}:
        return "network"
    return norm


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
    involved_entities: tuple[dict[str, str], ...] = ()
    relationship_type: Optional[str] = None
    relationship_confidence: Optional[str] = None
    escalate_incident: bool = True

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
            "involved_entities": [dict(e) for e in self.involved_entities],
            "relationship_type": self.relationship_type,
            "relationship_confidence": self.relationship_confidence,
            "escalate_incident": self.escalate_incident,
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

    def correlate_cross_entity(
        self,
        anomalies: list[AnomalyFinding],
        *,
        relationship_engine: Optional[Any] = None,
        relationships: Optional[Iterable[Any]] = None,
        authentication_sessions: Optional[Iterable[dict[str, Any]]] = None,
        relationship_validity_minutes: Optional[int] = None,
        max_users_per_contextual_ip: int = 1,
        max_hosts_per_contextual_ip: int = 4,
    ) -> list[CorrelatedFinding]:
        """
        Correlate related multi-entity activity across users, hosts, and network endpoints
        using time-bounded relationship buckets and authentication sessions.

        Safeguards:
          - Never merges unrelated entities or correlates distinct users sharing a host.
          - Never infers user identity from an IP address alone.
          - Rejects expired, missing, DHCP-reassigned, and ambiguous shared NAT IP links.
          - Emits findings with `escalate_incident=False` (no automatic incident creation).
        """
        if max_users_per_contextual_ip <= 0:
            raise ValueError("max_users_per_contextual_ip must be positive.")
        if max_hosts_per_contextual_ip <= 0:
            raise ValueError("max_hosts_per_contextual_ip must be positive.")

        validity = (
            timedelta(minutes=int(relationship_validity_minutes))
            if relationship_validity_minutes is not None
            else self.time_proximity
        )
        if validity <= timedelta(0):
            raise ValueError("relationship_validity_minutes must be positive.")

        # 1. Canonical anomaly deduplication across all entities
        deduped_anoms: dict[str, tuple[datetime, datetime, str, AnomalyFinding]] = {}
        for anom in anomalies:
            ws_dt = parse_utc_datetime(anom.window_start)
            we_dt = parse_utc_datetime(anom.window_end)
            if ws_dt is None or we_dt is None or we_dt < ws_dt:
                continue
            coarse = _normalize_coarse_entity_type(anom.entity_type)
            fkey = AnomalyFinding.compute_finding_key(
                anom.detector_type,
                anom.anomaly_type,
                anom.source_id,
                anom.entity_type,
                anom.entity_key_hash,
                ws_dt.isoformat(),
                we_dt.isoformat(),
            )
            prev = deduped_anoms.get(fkey)
            if prev is None or (anom.score, anom.confidence, anom.anomaly_id) > (
                prev[3].score,
                prev[3].confidence,
                prev[3].anomaly_id,
            ):
                deduped_anoms[fkey] = (ws_dt, we_dt, coarse, anom)

        if not deduped_anoms:
            return []

        all_entries = sorted(
            deduped_anoms.values(),
            key=lambda e: (e[0], e[2], e[3].entity_key_hash, e[3].source_id, e[3].anomaly_type, e[3].anomaly_id),
        )
        anoms_by_entity: dict[tuple[str, str], list[tuple[datetime, datetime, str, AnomalyFinding]]] = {}
        for entry in all_entries:
            ekey = (entry[2], entry[3].entity_key_hash)
            anoms_by_entity.setdefault(ekey, []).append(entry)

        global_min_dt = all_entries[0][0] - validity
        global_max_dt = max(e[1] for e in all_entries) + validity

        # 2. Gather time-bounded relationship intervals and authentication sessions
        rel_bucket_limit = 10000
        auth_session_limit = 5000
        raw_rel_records: list[Any] = []
        if relationships is not None:
            raw_rel_records.extend(relationships)
        if relationship_engine is not None:
            if hasattr(relationship_engine, "query_relationship_buckets"):
                queried_buckets = relationship_engine.query_relationship_buckets(
                    global_min_dt,
                    global_max_dt,
                    limit=rel_bucket_limit,
                )
                if len(queried_buckets) >= rel_bucket_limit:
                    logger.warning(
                        "Cross-entity relationship bucket query reached limit=%d for [%s, %s]; results may be truncated.",
                        rel_bucket_limit,
                        global_min_dt.isoformat(),
                        global_max_dt.isoformat(),
                    )
                    self.last_truncation_warnings["cross_entity_relationship_buckets"] = len(queried_buckets)
                else:
                    self.last_truncation_warnings.pop("cross_entity_relationship_buckets", None)
                raw_rel_records.extend(queried_buckets)

        raw_sessions: list[dict[str, Any]] = []
        if authentication_sessions is not None:
            raw_sessions.extend(authentication_sessions)
        elif relationship_engine is not None and hasattr(relationship_engine, "query_authentication_sessions"):
            queried_sessions = relationship_engine.query_authentication_sessions(
                global_min_dt,
                global_max_dt,
                limit=auth_session_limit,
            )
            if len(queried_sessions) >= auth_session_limit:
                logger.warning(
                    "Cross-entity authentication session query reached limit=%d for [%s, %s]; results may be truncated.",
                    auth_session_limit,
                    global_min_dt.isoformat(),
                    global_max_dt.isoformat(),
                )
                self.last_truncation_warnings["cross_entity_authentication_sessions"] = len(queried_sessions)
            else:
                self.last_truncation_warnings.pop("cross_entity_authentication_sessions", None)
            raw_sessions.extend(queried_sessions)

        # Normalized relation intervals:
        # tuple(ent_a, ent_b, relation_type, confidence, start_dt, end_dt, occurrence_count, source_id)
        EdgeKey = tuple[str, str]
        RelInterval = tuple[EdgeKey, EdgeKey, str, str, datetime, datetime, int, str]
        edges_by_pair: dict[tuple[EdgeKey, EdgeKey], list[RelInterval]] = {}
        ip_user_links: dict[str, list[tuple[str, str, datetime, datetime]]] = {}
        ip_host_links: dict[str, list[tuple[str, str, datetime, datetime]]] = {}

        def _register_interval(
            ent1: EdgeKey,
            ent2: EdgeKey,
            rel_type: str,
            conf: str,
            iv_start: datetime,
            iv_end: datetime,
            occ: int,
            src_id: str,
        ) -> None:
            pair_key = tuple(sorted((ent1, ent2)))
            rec: RelInterval = (pair_key[0], pair_key[1], rel_type, conf, iv_start, iv_end, max(1, occ), src_id)
            edges_by_pair.setdefault(pair_key, []).append(rec)
            types_pair = {ent1[0], ent2[0]}
            if types_pair == {"user", "network"}:
                u_hash = ent1[1] if ent1[0] == "user" else ent2[1]
                p_hash = ent1[1] if ent1[0] == "network" else ent2[1]
                ip_user_links.setdefault(p_hash, []).append((u_hash, conf, iv_start, iv_end))
            elif types_pair == {"host", "network"}:
                h_hash = ent1[1] if ent1[0] == "host" else ent2[1]
                p_hash = ent1[1] if ent1[0] == "network" else ent2[1]
                ip_host_links.setdefault(p_hash, []).append((h_hash, conf, iv_start, iv_end))

        for rel in raw_rel_records:
            if isinstance(rel, dict):
                s_type = _normalize_coarse_entity_type(rel.get("source_entity_type", ""))
                t_type = _normalize_coarse_entity_type(rel.get("target_entity_type", ""))
                s_hash = str(rel.get("source_entity_hash", "")).strip()
                t_hash = str(rel.get("target_entity_hash", "")).strip()
                rel_type = str(rel.get("relation_type", "")).strip()
                conf = str(rel.get("confidence", "contextual")).strip().lower()
                src_id = str(rel.get("source_id", "unknown")).strip()
                if rel.get("bucket_start") is not None:
                    b_dt = parse_utc_datetime(rel.get("bucket_start"))
                    if b_dt is None:
                        continue
                    iv_start, iv_end = b_dt, b_dt + timedelta(minutes=15)
                    occ = int(rel.get("hit_count", rel.get("occurrence_count", 1)))
                elif rel.get("observed_at") is not None:
                    o_dt = parse_utc_datetime(rel.get("observed_at"))
                    if o_dt is None:
                        continue
                    iv_start, iv_end = o_dt, o_dt
                    occ = int(rel.get("occurrence_count", 1))
                else:
                    f_dt = parse_utc_datetime(rel.get("first_seen_at"))
                    l_dt = parse_utc_datetime(rel.get("last_seen_at"))
                    if f_dt is None or l_dt is None or l_dt < f_dt:
                        continue
                    iv_start, iv_end = f_dt, l_dt
                    occ = int(rel.get("occurrence_count", 1))
            else:
                s_type = _normalize_coarse_entity_type(getattr(rel, "source_entity_type", ""))
                t_type = _normalize_coarse_entity_type(getattr(rel, "target_entity_type", ""))
                s_hash = str(getattr(rel, "source_entity_hash", "")).strip()
                t_hash = str(getattr(rel, "target_entity_hash", "")).strip()
                rel_type = str(getattr(rel, "relation_type", "")).strip()
                conf = str(getattr(rel, "confidence", "contextual")).strip().lower()
                src_id = str(getattr(rel, "source_id", "unknown")).strip()
                o_dt = parse_utc_datetime(getattr(rel, "observed_at", None))
                if o_dt is None:
                    continue
                iv_start, iv_end = o_dt, o_dt
                occ = 1

            if not s_hash or not t_hash or not s_type or not t_type or not rel_type:
                continue
            conf_norm = "direct" if conf == "direct" else "contextual"
            _register_interval(
                (s_type, s_hash),
                (t_type, t_hash),
                rel_type,
                conf_norm,
                iv_start,
                iv_end,
                occ,
                src_id,
            )

        for sess in raw_sessions:
            u_hash = str(sess.get("user_key_hash", "")).strip()
            h_hash = str(sess.get("host_key_hash", "")).strip()
            if not u_hash or not h_hash:
                continue
            s_dt = parse_utc_datetime(sess.get("started_at"))
            if s_dt is None:
                continue
            e_raw = sess.get("ended_at")
            if e_raw is None:
                # Active unclosed session remains valid through the correlation horizon
                if str(sess.get("status", "active")).strip().lower() != "active":
                    continue
                e_dt = global_max_dt
            else:
                e_dt = parse_utc_datetime(e_raw)
                if e_dt is None or e_dt < s_dt:
                    continue
            _register_interval(
                ("user", u_hash),
                ("host", h_hash),
                "authentication_session",
                "direct",
                s_dt,
                e_dt,
                1,
                str(sess.get("source_id", "authentication")).strip() or "authentication",
            )

        if not edges_by_pair:
            return []

        def _ip_is_ambiguous_for_contextual(
            ip_hash: str,
            win_start: datetime,
            win_end: datetime,
            *,
            check_host_fanout: bool = False,
        ) -> bool:
            users_in_window = {
                u_h
                for u_h, _c, iv_s, iv_e in ip_user_links.get(ip_hash, ())
                if iv_e >= win_start and iv_s <= win_end
            }
            if len(users_in_window) > max_users_per_contextual_ip:
                return True
            if check_host_fanout:
                hosts_in_window = {
                    h_h
                    for h_h, c, iv_s, iv_e in ip_host_links.get(ip_hash, ())
                    if c == "contextual" and iv_e >= win_start and iv_s <= win_end
                }
                if len(hosts_in_window) > max_hosts_per_contextual_ip:
                    return True
            return False

        def _is_user_auth_anomaly(entry: tuple[datetime, datetime, str, AnomalyFinding]) -> bool:
            anom = entry[3]
            return (
                anom.anomaly_type in _USER_AUTH_ANOMALY_TYPES
                or anom.source_id in {"authentication", "active_directory"}
            )

        def _pair_clusters(
            ent_a: EdgeKey,
            ent_b: EdgeKey,
            *,
            filter_a: Optional[Callable[[tuple[datetime, datetime, str, AnomalyFinding]], bool]] = None,
            filter_b: Optional[Callable[[tuple[datetime, datetime, str, AnomalyFinding]], bool]] = None,
        ) -> list[list[tuple[datetime, datetime, str, AnomalyFinding]]]:
            list_a = [e for e in anoms_by_entity.get(ent_a, ()) if filter_a is None or filter_a(e)]
            list_b = [e for e in anoms_by_entity.get(ent_b, ()) if filter_b is None or filter_b(e)]
            if not list_a or not list_b:
                return []

            tagged = sorted(
                [(0, e) for e in list_a] + [(1, e) for e in list_b],
                key=lambda item: (
                    item[1][0],
                    item[0],
                    item[1][3].source_id,
                    item[1][3].anomaly_type,
                    item[1][3].anomaly_id,
                ),
            )
            m = len(tagged)
            ts = [item[1][0] for item in tagged]
            pref0 = [0] * (m + 1)
            pref1 = [0] * (m + 1)
            for idx, (tag, _e) in enumerate(tagged):
                pref0[idx + 1] = pref0[idx] + (1 if tag == 0 else 0)
                pref1[idx + 1] = pref1[idx] + (1 if tag == 1 else 0)

            right_bound = [0] * m
            r = 0
            for l_idx in range(m):
                lim = ts[l_idx] + self.time_proximity
                while r < m and ts[r] <= lim:
                    r += 1
                right_bound[l_idx] = r - 1

            clusters: list[list[tuple[datetime, datetime, str, AnomalyFinding]]] = []
            max_accepted_r = -1
            for l_idx in range(m):
                r_idx = right_bound[l_idx]
                if r_idx <= max_accepted_r:
                    continue
                cnt0 = pref0[r_idx + 1] - pref0[l_idx]
                cnt1 = pref1[r_idx + 1] - pref1[l_idx]
                if cnt0 >= 1 and cnt1 >= 1:
                    max_accepted_r = r_idx
                    clusters.append([tagged[k][1] for k in range(l_idx, r_idx + 1)])
            return clusters

        def _build_cross_finding(
            scenario: str,
            title: str,
            primary_ent: EdgeKey,
            partner_ent: EdgeKey,
            cluster_entries: list[tuple[datetime, datetime, str, AnomalyFinding]],
            valid_edges: list[RelInterval],
            rel_confidence: str,
            steps: list[str],
            scenario_boost: float,
        ) -> CorrelatedFinding:
            matched_a = [e[3] for e in cluster_entries if (e[2], e[3].entity_key_hash) == primary_ent]
            matched_b = [e[3] for e in cluster_entries if (e[2], e[3].entity_key_hash) == partner_ent]
            matched_all = sorted(
                matched_a + matched_b,
                key=lambda a: (parse_utc_datetime(a.window_start) or datetime.min.replace(tzinfo=timezone.utc), a.entity_key_hash, a.anomaly_id),
            )
            ass_a = self.risk_scorer.score_entity(
                entity_type=primary_ent[0],
                entity_key_hash=primary_ent[1],
                anomalies=matched_a,
                persist=False,
            )
            ass_b = self.risk_scorer.score_entity(
                entity_type=partner_ent[0],
                entity_key_hash=partner_ent[1],
                anomalies=matched_b,
                persist=False,
            )
            joint_base = (
                1.0
                - (1.0 - min(0.95, ass_a.risk_score / 100.0))
                * (1.0 - min(0.95, ass_b.risk_score / 100.0))
            ) * 85.0
            conf_mult = 1.0 if rel_confidence == "direct" else 0.90
            score = round(min(100.0, max(0.0, (joint_base + scenario_boost) * conf_mult)), 2)
            severity = risk_level_from_score(score, self.risk_scorer.config)
            avg_conf = round(sum(a.confidence for a in matched_all) / len(matched_all), 4)

            involved = tuple(
                sorted(
                    (
                        {"entity_type": primary_ent[0], "entity_key_hash": primary_ent[1]},
                        {"entity_type": partner_ent[0], "entity_key_hash": partner_ent[1]},
                    ),
                    key=lambda item: (item["entity_type"], item["entity_key_hash"]),
                )
            )
            best_edge = max(
                valid_edges,
                key=lambda rec: (1 if rec[3] == "direct" else 0, rec[6], rec[2]),
            )
            primary_rel_type = best_edge[2]

            min_entry = min(cluster_entries, key=lambda e: e[0])
            max_entry = max(cluster_entries, key=lambda e: e[1])
            merged_devs: dict[str, Any] = {}
            for a in matched_all:
                merged_devs.update(a.feature_deviations)

            canonical_ids = tuple(a.anomaly_id for a in matched_all)
            inv_key = "|".join(f"{e['entity_type']}:{e['entity_key_hash']}" for e in involved)
            corr_key = f"cross_corr|{scenario}|{inv_key}|{','.join(canonical_ids)}"
            finding_id = str(uuid.uuid5(uuid.NAMESPACE_URL, corr_key))

            supporting_rels = [
                {
                    "relation_type": rec[2],
                    "confidence": rec[3],
                    "occurrence_count": rec[6],
                    "source_id": rec[7],
                    "first_seen_at": rec[4].isoformat(),
                    "last_seen_at": rec[5].isoformat(),
                }
                for rec in sorted(valid_edges, key=lambda r: (r[4], r[2], r[7]))
            ]

            return CorrelatedFinding(
                finding_id=finding_id,
                scenario=scenario,
                title=title,
                entity_type=primary_ent[0],
                entity_key_hash=primary_ent[1],
                time_range_start=min_entry[3].window_start,
                time_range_end=max_entry[3].window_end,
                related_anomaly_ids=canonical_ids,
                related_sources=tuple(sorted({a.source_id for a in matched_all})),
                detection_reasons=tuple(a.reason for a in matched_all),
                feature_deviations=merged_devs,
                baseline_comparison={
                    "distinct_sources": sorted({a.source_id for a in matched_all}),
                    "anomaly_count": len(matched_all),
                    "involved_entities": [dict(e) for e in involved],
                    "relationship_type": primary_rel_type,
                    "relationship_confidence": rel_confidence,
                    "supporting_relationships": supporting_rels,
                    "escalate_incident": False,
                },
                risk_score=score,
                severity=severity,
                confidence=avg_conf,
                recommended_investigation_steps=tuple(steps),
                is_confirmed_malicious=False,
                involved_entities=involved,
                relationship_type=primary_rel_type,
                relationship_confidence=rel_confidence,
                escalate_incident=False,
            )

        findings: list[CorrelatedFinding] = []
        seen_finding_ids: set[str] = set()

        for pair_key in sorted(edges_by_pair.keys()):
            ent_a, ent_b = pair_key
            types_set = {ent_a[0], ent_b[0]}
            pair_edges = edges_by_pair[pair_key]

            # Scenario 1: User <-> Host compromise (requires direct User<->Host relationship or auth session)
            if types_set == {"user", "host"}:
                u_ent = ent_a if ent_a[0] == "user" else ent_b
                h_ent = ent_a if ent_a[0] == "host" else ent_b
                if u_ent not in anoms_by_entity or h_ent not in anoms_by_entity:
                    continue
                for cluster in _pair_clusters(u_ent, h_ent):
                    c_min_ws = min(e[0] for e in cluster)
                    c_max_ws = max(e[0] for e in cluster)
                    val_start = c_max_ws - validity
                    val_end = c_min_ws + validity
                    direct_edges = [
                        rec
                        for rec in pair_edges
                        if rec[3] == "direct" and rec[5] >= val_start and rec[4] <= val_end
                    ]
                    if not direct_edges:
                        continue
                    finding = _build_cross_finding(
                        scenario="cross_entity_user_host_compromise",
                        title="Cross-entity suspicious user and host activity via direct relationship",
                        primary_ent=u_ent,
                        partner_ent=h_ent,
                        cluster_entries=cluster,
                        valid_edges=direct_edges,
                        rel_confidence="direct",
                        steps=[
                            "Inspect authentication sessions linking the user account to the host during this window.",
                            "Verify process execution, privileged logons, and file activity on the target host.",
                            "Confirm with the user or change management whether remote/administrative activity was authorized.",
                        ],
                        scenario_boost=12.0,
                    )
                    if finding.finding_id not in seen_finding_ids:
                        seen_finding_ids.add(finding.finding_id)
                        findings.append(finding)

            # Scenario 2: User <-> IP activity (user auth/behavioral anomaly + IP anomaly with non-NAT IP check)
            elif types_set == {"user", "network"}:
                u_ent = ent_a if ent_a[0] == "user" else ent_b
                p_ent = ent_a if ent_a[0] == "network" else ent_b
                if u_ent not in anoms_by_entity or p_ent not in anoms_by_entity:
                    continue
                for cluster in _pair_clusters(u_ent, p_ent, filter_a=_is_user_auth_anomaly):
                    c_min_ws = min(e[0] for e in cluster)
                    c_max_ws = max(e[0] for e in cluster)
                    val_start = c_max_ws - validity
                    val_end = c_min_ws + validity
                    valid_edges = [
                        rec
                        for rec in pair_edges
                        if rec[5] >= val_start and rec[4] <= val_end
                    ]
                    if not valid_edges:
                        continue
                    rel_conf = "direct" if any(r[3] == "direct" for r in valid_edges) else "contextual"
                    if rel_conf == "contextual" and _ip_is_ambiguous_for_contextual(
                        p_ent[1], val_start, val_end, check_host_fanout=False
                    ):
                        continue
                    finding = _build_cross_finding(
                        scenario="cross_entity_user_ip_activity",
                        title="Cross-entity suspicious user authentication and network IP activity",
                        primary_ent=u_ent,
                        partner_ent=p_ent,
                        cluster_entries=cluster,
                        valid_edges=valid_edges,
                        rel_confidence=rel_conf,
                        steps=[
                            "Verify whether the source IP was exclusively assigned to this user (check DHCP/VPN/NAT logs).",
                            "Correlate failed and successful authentication attempts from this IP across targeted accounts.",
                            "Confirm whether firewall or network probing telemetry aligns with expected user traffic.",
                        ],
                        scenario_boost=10.0 if rel_conf == "direct" else 6.0,
                    )
                    if finding.finding_id not in seen_finding_ids:
                        seen_finding_ids.add(finding.finding_id)
                        findings.append(finding)

            # Scenario 3: Host <-> Network activity (direct outbound or unambiguous contextual host<->IP link)
            elif types_set == {"host", "network"}:
                h_ent = ent_a if ent_a[0] == "host" else ent_b
                p_ent = ent_a if ent_a[0] == "network" else ent_b
                if h_ent not in anoms_by_entity or p_ent not in anoms_by_entity:
                    continue
                for cluster in _pair_clusters(h_ent, p_ent):
                    c_min_ws = min(e[0] for e in cluster)
                    c_max_ws = max(e[0] for e in cluster)
                    val_start = c_max_ws - validity
                    val_end = c_min_ws + validity
                    valid_edges = [
                        rec
                        for rec in pair_edges
                        if rec[5] >= val_start and rec[4] <= val_end
                    ]
                    if not valid_edges:
                        continue
                    rel_conf = "direct" if any(r[3] == "direct" for r in valid_edges) else "contextual"
                    if rel_conf == "contextual" and _ip_is_ambiguous_for_contextual(
                        p_ent[1], val_start, val_end, check_host_fanout=True
                    ):
                        continue
                    finding = _build_cross_finding(
                        scenario="cross_entity_host_network_activity",
                        title="Cross-entity suspicious host behavior and network IP activity",
                        primary_ent=h_ent,
                        partner_ent=p_ent,
                        cluster_entries=cluster,
                        valid_edges=valid_edges,
                        rel_confidence=rel_conf,
                        steps=[
                            "Inspect process network connections (Sysmon Event 3) and DNS queries on the affected host.",
                            "Check whether the remote or peer IP is an approved internal infrastructure service or NAT egress.",
                            "Review firewall permit/deny logs between this host and IP around the correlated window.",
                        ],
                        scenario_boost=11.0 if rel_conf == "direct" else 6.0,
                    )
                    if finding.finding_id not in seen_finding_ids:
                        seen_finding_ids.add(finding.finding_id)
                        findings.append(finding)

        findings.sort(
            key=lambda f: (
                parse_utc_datetime(f.time_range_start) or datetime.min.replace(tzinfo=timezone.utc),
                f.scenario,
                f.entity_type,
                f.entity_key_hash,
                f.finding_id,
            )
        )
        return findings
