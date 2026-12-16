"""
UEBA-VELOX: Multi-Window Behavioral Feature Aggregator.

Coordinates normalized authentication, network, firewall, DNS, file,
and endpoint extractors over configurable time windows (5m, 15m, 1h, 24h, 7d)
and persists derived behavioral vectors in the local Feature Store.
"""

from dataclasses import dataclass
from typing import Optional

from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from entities.identity_vault import IdentityVault
from features.authentication import (
    EXPLICIT_CRED_EVENT_CODE,
    FAILURE_EVENT_CODE,
    KERBEROS_PREAUTH_FAIL_CODE,
    KERBEROS_TGT_EVENT_CODE,
    KERBEROS_TGS_EVENT_CODE,
    LOGOFF_EVENT_CODE,
    NTLM_VALIDATION_EVENT_CODE,
    SPECIAL_PRIV_EVENT_CODE,
    SUCCESS_EVENT_CODE,
    SUPPORTED_EVENT_CODES as AUTH_SUPPORTED_CODES,
    USER_LOGOFF_EVENT_CODE,
)
from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from features.dns import DNSFeatureExtractor
from features.endpoint import EndpointFeatureExtractor
from features.file_access import FileFeatureExtractor
from features.firewall import FirewallFeatureExtractor
from features.network import NetworkFeatureExtractor
from features.network_endpoint import NetworkEndpointFeatureExtractor
from features.syslog import SyslogFeatureExtractor
from features.web_error import WebErrorFeatureExtractor
from normalization.ecs_mapper import NormalizedEvent
from storage.feature_store import BehavioralBatchResult, FeatureStore
from storage.schema import DEFAULT_WINDOW_CONFIGS_MINUTES


FEATURE_SET_VERSION = "v1"


class AuthenticationNormalizedExtractor(BaseBehavioralExtractor):
    """NormalizedEvent extractor for Windows/ECS authentication telemetry."""

    category_name = "authentication"

    def supports(self, event: NormalizedEvent) -> bool:
        return bool(
            event.event_code in AUTH_SUPPORTED_CODES
            or "authentication" in event.event_category
        )

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        code = event.event_code or ""
        outcome = event.event_outcome or ""
        is_success = outcome == "success"
        is_failure = outcome == "failure"

        is_logon = code == SUCCESS_EVENT_CODE or (
            "authentication" in event.event_category and code == "" and is_success
        )
        is_failed_logon = code == FAILURE_EVENT_CODE or (
            "authentication" in event.event_category and code == "" and is_failure
        )
        is_logoff = code in {LOGOFF_EVENT_CODE, USER_LOGOFF_EVENT_CODE}
        is_remote_rdp = is_logon and event.logon_type == "10"
        is_network_logon = is_logon and event.logon_type == "3"
        is_interactive_logon = is_logon and event.logon_type == "2"

        counters: dict[str, int | float] = {
            "authentication_events": 1,
            "successful_logons": int(is_logon),
            "failed_logons": int(is_failed_logon),
            "logoff_events": int(is_logoff),
            "interactive_logons": int(is_interactive_logon),
            "network_logons": int(is_network_logon),
            "remote_interactive_logons": int(is_remote_rdp),
            "explicit_credential_logons": int(code == EXPLICIT_CRED_EVENT_CODE),
            "privileged_logons": int(code == SPECIAL_PRIV_EVENT_CODE),
            "kerberos_tgt_requests": int(code == KERBEROS_TGT_EVENT_CODE),
            "kerberos_service_tickets": int(code == KERBEROS_TGS_EVENT_CODE),
            "kerberos_preauth_failures": int(code == KERBEROS_PREAUTH_FAIL_CODE),
            "ntlm_validations": int(code == NTLM_VALIDATION_EVENT_CODE),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if event.source_ip:
            distinct_sets["unique_source_ips"] = (event.source_ip,)
        if event.host_name:
            distinct_sets["unique_hosts"] = (event.host_name,)
        if event.logon_type:
            distinct_sets["unique_logon_types"] = (event.logon_type,)

        observations: list[EntityFeatureObservation] = []
        if event.qualified_user:
            observations.append(
                EntityFeatureObservation(
                    entity_type="user",
                    entity_id=event.qualified_user,
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                )
            )
        if event.host_name:
            host_distinct = {
                k: v for k, v in distinct_sets.items() if k != "unique_hosts"
            }
            if event.qualified_user:
                host_distinct["unique_users"] = (event.qualified_user,)
            observations.append(
                EntityFeatureObservation(
                    entity_type="host",
                    entity_id=event.host_name,
                    counters=dict(counters),
                    distinct_sets=host_distinct,
                )
            )

        return observations


@dataclass(frozen=True)
class AggregatedFeatureResult:
    """Summary of feature aggregation and persistence for one batch."""

    received_events: int
    events_with_features: int
    new_events: int
    duplicate_events: int
    window_rows_updated: int
    distinct_items_recorded: int


class FeatureAggregator:
    """Runs modular feature extractors and writes multi-window records to FeatureStore."""

    def __init__(
        self,
        feature_store: FeatureStore,
        window_configs_minutes: tuple[int, ...] = DEFAULT_WINDOW_CONFIGS_MINUTES,
        extractors: Optional[list[BaseBehavioralExtractor]] = None,
        entity_resolver: Optional[EntityResolver] = None,
        entity_registry: Optional[EntityRegistry] = None,
        relationship_engine: Optional[EntityRelationshipEngine] = None,
        identity_vault: Optional[IdentityVault] = None,
        include_network_endpoint: bool = False,
    ):
        self.feature_store = feature_store
        self.window_configs_minutes = window_configs_minutes
        if extractors is not None:
            self.extractors = extractors
        else:
            self.extractors = [
                AuthenticationNormalizedExtractor(),
                FirewallFeatureExtractor(),
                NetworkFeatureExtractor(),
                DNSFeatureExtractor(),
                FileFeatureExtractor(),
                EndpointFeatureExtractor(),
                WebErrorFeatureExtractor(),
                SyslogFeatureExtractor(),
            ]
            if include_network_endpoint:
                self.extractors.append(NetworkEndpointFeatureExtractor())
        self.entity_resolver = entity_resolver
        self.entity_registry = entity_registry
        self.relationship_engine = relationship_engine
        self.identity_vault = identity_vault

    def process_normalized_events(
        self,
        events: list[NormalizedEvent],
    ) -> AggregatedFeatureResult:
        """Extract features across all matching extractors and persist atomically."""

        if not isinstance(events, list):
            raise ValueError("events must be provided as a list.")

        batch_payloads: list[dict] = []
        ip_payloads_by_source: dict[str, list[dict]] = {}
        vault_items: list[tuple[str, str, str, dict]] = []
        events_without_primary_payload: dict[str, list[tuple[str, object]]] = {}
        resolved_by_doc: list[tuple[str, list, str, object]] = []
        rels_by_doc: list[tuple[str, str, object, list]] = []

        for event in events:
            merged_by_entity: dict[tuple[str, str], dict] = {}
            ip_obs_list: list[dict] = []

            for extractor in self.extractors:
                if not extractor.supports(event):
                    continue
                is_ip_ext = isinstance(extractor, NetworkEndpointFeatureExtractor)
                for obs in extractor.extract_event(event):
                    if is_ip_ext:
                        ip_obs_list.append({
                            "entity_type": obs.entity_type,
                            "entity_id": obs.entity_id,
                            "counters": dict(obs.counters),
                            "distinct_sets": {k: list(v) for k, v in obs.distinct_sets.items()},
                            "extremes": dict(obs.extremes),
                        })
                        continue
                    key = (obs.entity_type, obs.entity_id)
                    bucket = merged_by_entity.get(key)
                    if bucket is None:
                        merged_by_entity[key] = {
                            "entity_type": obs.entity_type,
                            "entity_id": obs.entity_id,
                            "counters": dict(obs.counters),
                            "distinct_sets": {k: list(v) for k, v in obs.distinct_sets.items()},
                            "extremes": dict(obs.extremes),
                        }
                    else:
                        for name, val in obs.counters.items():
                            bucket["counters"][name] = bucket["counters"].get(name, 0) + val
                        for metric, vals in obs.distinct_sets.items():
                            existing_vals = bucket["distinct_sets"].setdefault(metric, [])
                            for v in vals:
                                if v not in existing_vals:
                                    existing_vals.append(v)
                        for metric, val in obs.extremes.items():
                            if metric not in bucket["extremes"] or val > bucket["extremes"][metric]:
                                bucket["extremes"][metric] = val

            if merged_by_entity:
                batch_payloads.append({
                    "source_id": event.source_id,
                    "document_id": event.document_id,
                    "event_timestamp": event.timestamp.isoformat(),
                    "entity_observations": list(merged_by_entity.values()),
                })
            elif (
                (self.entity_resolver is not None and self.entity_registry is not None)
                or self.relationship_engine is not None
            ):
                events_without_primary_payload.setdefault(event.source_id, []).append(
                    (event.document_id, event.timestamp)
                )

            if ip_obs_list:
                ip_payloads_by_source.setdefault(event.source_id, []).append({
                    "source_id": event.source_id,
                    "document_id": event.document_id,
                    "event_timestamp": event.timestamp.isoformat(),
                    "entity_observations": ip_obs_list,
                })

            if self.entity_resolver is not None and (
                self.entity_registry is not None or self.identity_vault is not None
            ):
                resolved = self.entity_resolver.resolve(event)
                if resolved:
                    if self.entity_registry is not None:
                        resolved_by_doc.append(
                            (event.document_id, resolved, event.source_id, event.timestamp)
                        )
                    if self.identity_vault is not None:
                        for ent in resolved:
                            vault_items.append((
                                ent.canonical_id,
                                ent.entity_type.value,
                                ent.coarse_type,
                                dict(ent.attributes),
                            ))

            if self.relationship_engine is not None:
                rels = self.relationship_engine.extract_relationships(event)
                if rels:
                    rels_by_doc.append((event.source_id, event.document_id, event.timestamp, rels))

        # 1. IdentityVault label upsert is strictly idempotent (never increments counters).
        if vault_items and self.identity_vault is not None:
            self.identity_vault.record_labels_batch(vault_items)

        # 2. Deduplicate and persist feature windows BEFORE additive registry/relationship updates.
        store_result = BehavioralBatchResult(
            received_events=len(events),
            new_events=0,
            duplicate_events=0,
            window_rows_updated=0,
            distinct_items_recorded=0,
        )
        new_primary_doc_ids: set[str] = set()
        if batch_payloads:
            store_result = self.feature_store.process_behavioral_batch(
                batch_payloads,
                window_configs_minutes=self.window_configs_minutes,
            )
            new_primary_doc_ids.update(store_result.new_document_ids)

        for sid, extra_docs in events_without_primary_payload.items():
            claimed = self.feature_store.claim_new_document_ids(
                f"{sid}:behavioral", extra_docs
            )
            new_primary_doc_ids.update(claimed)

        extra_ip_windows = 0
        extra_ip_distinct = 0
        new_ip_doc_ids: set[str] = set()
        for sid, ip_payloads in ip_payloads_by_source.items():
            ip_res = self.feature_store.process_behavioral_batch(
                ip_payloads,
                window_configs_minutes=self.window_configs_minutes,
                dedup_namespace=f"{sid}:network_endpoint",
            )
            extra_ip_windows += ip_res.window_rows_updated
            extra_ip_distinct += ip_res.distinct_items_recorded
            new_ip_doc_ids.update(ip_res.new_document_ids)

        # 3. Record entity registry & relationships only for events not previously deduplicated.
        if resolved_by_doc and self.entity_registry is not None:
            filtered_entity_items: list[tuple[list, str, object]] = []
            for doc_id, resolved, sid, ts in resolved_by_doc:
                if doc_id in new_primary_doc_ids:
                    filtered_entity_items.append((resolved, sid, ts))
                elif doc_id in new_ip_doc_ids:
                    net_only = [e for e in resolved if e.coarse_type == "network"]
                    if net_only:
                        filtered_entity_items.append((net_only, sid, ts))
            if filtered_entity_items:
                self.entity_registry.record_entities_batch(filtered_entity_items)

        if rels_by_doc and self.relationship_engine is not None:
            if hasattr(self.relationship_engine, "record_event_relationships"):
                self.relationship_engine.record_event_relationships(rels_by_doc)
            else:
                filtered_rels = [
                    rel
                    for _sid, doc_id, _ts, rels in rels_by_doc
                    if doc_id in new_primary_doc_ids
                    for rel in rels
                ]
                if filtered_rels:
                    self.relationship_engine.record_relationships(filtered_rels)

        if not batch_payloads and not ip_payloads_by_source:
            return AggregatedFeatureResult(
                received_events=len(events),
                events_with_features=0,
                new_events=0,
                duplicate_events=0,
                window_rows_updated=0,
                distinct_items_recorded=0,
            )

        return AggregatedFeatureResult(
            received_events=len(events),
            events_with_features=len(batch_payloads),
            new_events=store_result.new_events,
            duplicate_events=store_result.duplicate_events,
            window_rows_updated=store_result.window_rows_updated + extra_ip_windows,
            distinct_items_recorded=store_result.distinct_items_recorded + extra_ip_distinct,
        )

    @staticmethod
    def enrich_derived_metrics(window_record: dict) -> dict:
        """Compute non-additive behavioral ratios and combined feature vector."""

        counters = window_record.get("counters", {})
        distinct = window_record.get("distinct_counts", {})
        derived: dict[str, float] = {}

        fw_allowed = counters.get("firewall_allowed", 0)
        fw_blocked = counters.get("firewall_blocked", 0)
        if fw_allowed + fw_blocked > 0:
            derived["firewall_allow_ratio"] = round(fw_allowed / (fw_allowed + fw_blocked), 4)
            derived["firewall_deny_ratio"] = round(fw_blocked / (fw_allowed + fw_blocked), 4)

        succ_auth = counters.get("successful_logons", 0)
        fail_auth = counters.get("failed_logons", 0)
        if succ_auth + fail_auth > 0:
            derived["failed_auth_ratio"] = round(fail_auth / (succ_auth + fail_auth), 4)

        dns_total = counters.get("dns_queries", 0)
        dns_nx = counters.get("dns_nxdomain_responses", 0)
        if dns_total > 0:
            derived["nxdomain_ratio"] = round(dns_nx / dns_total, 4)

        net_total = counters.get("network_connections", 0)
        net_ext = counters.get("external_connections", 0)
        if net_total > 0:
            derived["external_connection_ratio"] = round(net_ext / net_total, 4)

        ip_succ = counters.get("ip_auth_success", 0)
        ip_fail = counters.get("ip_auth_failures", 0)
        if ip_succ + ip_fail > 0:
            derived["ip_failed_auth_ratio"] = round(ip_fail / (ip_succ + ip_fail), 4)

        ip_fw_allow = counters.get("ip_firewall_allowed", 0)
        ip_fw_block = counters.get("ip_firewall_blocked", 0)
        if ip_fw_allow + ip_fw_block > 0:
            derived["ip_firewall_deny_ratio"] = round(ip_fw_block / (ip_fw_allow + ip_fw_block), 4)

        merged_features: dict[str, float] = {}
        for k, v in counters.items():
            merged_features[k] = float(v)
        for k, v in distinct.items():
            merged_features[k] = float(v)
        for k, v in derived.items():
            merged_features[k] = float(v)

        enriched = dict(window_record)
        enriched["derived_metrics"] = derived
        enriched["feature_vector"] = merged_features
        return enriched

    def get_entity_feature_vectors(
        self,
        source_id: str,
        entity_type: str,
        entity_id: Optional[str] = None,
        entity_key_hash: Optional[str] = None,
        window_minutes: int = 15,
    ) -> list[dict]:
        """Retrieve multi-window feature vectors enriched with distinct counts and ratios."""

        windows = self.feature_store.get_behavioral_windows(
            source_id=source_id,
            entity_type=entity_type,
            entity_id=entity_id,
            entity_key_hash=entity_key_hash,
            window_minutes=window_minutes,
        )
        return [self.enrich_derived_metrics(w) for w in windows]
