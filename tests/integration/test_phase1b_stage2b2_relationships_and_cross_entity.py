"""
Phase 1B (ARCH-06) Stage 2B-2 Integration Regression Suite:
- Event-level relationship bucket idempotency across overlapping retries
- Crash recovery between FeatureStore `processed_events` and relationship persistence
- Cross-entity correlation scenarios:
  1. `cross_entity_user_host_compromise` (direct relationship & authentication_sessions)
  2. `cross_entity_user_ip_activity` (verified IP link with DHCP & NAT rejection)
  3. `cross_entity_host_network_activity` (time-valid host/IP link with NAT fan-out safeguard)
- Shared-host unrelated-user isolation & zero automatic incident escalation (`escalate_incident=False`)
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import random
import sqlite3
import tempfile
import unittest
import uuid

from detection.anomaly_explainer import AnomalyFinding
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationship, EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from features.authentication_sessions import AuthenticationSessionManager
from features.feature_aggregator import FeatureAggregator
from normalization.ecs_mapper import NormalizedEvent
from risk.correlation_engine import CorrelationEngine
from storage.feature_store import FeatureStore
from storage.retention import RetentionPolicy, RetentionManager

TEST_HMAC_KEY = "ueba-velox-phase1b-stage2b2-hmac-key-32!"


def _anom(
    *,
    anomaly_type: str,
    source_id: str,
    entity_type: str,
    entity_hash: str,
    window_start: datetime,
    window_end: datetime,
    score: float = 0.82,
    confidence: float = 0.90,
) -> AnomalyFinding:
    return AnomalyFinding.create(
        detector_type="rule",
        anomaly_type=anomaly_type,
        source_id=source_id,
        entity_type=entity_type,
        entity_key_hash=entity_hash,
        window_start=window_start.isoformat(),
        window_end=window_end.isoformat(),
        score=score,
        confidence=confidence,
        reason=f"Synthetic {anomaly_type}",
    )


class TestStage2B2RelationshipsAndCrossEntity(unittest.TestCase):

    def test_idempotency_overlapping_slices_and_crash_recovery(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "analytics.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            resolver = EntityResolver()
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            rel_eng = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, resolver=resolver, db_path=db_path)
            agg = FeatureAggregator(
                feature_store=fs,
                entity_resolver=resolver,
                entity_registry=reg,
                relationship_engine=rel_eng,
            )

            e1 = NormalizedEvent(
                source_id="authentication",
                data_stream="logs-windows.security-default",
                document_id="doc-rel-1",
                timestamp=datetime(2026, 12, 1, 9, 5, tzinfo=timezone.utc),
                event_code="4624",
                event_category=("authentication",),
                event_outcome="success",
                user_name="alice",
                user_domain="velox",
                host_name="ws-alpha",
                source_ip="10.50.1.10",
            )
            e2 = NormalizedEvent(
                source_id="authentication",
                data_stream="logs-windows.security-default",
                document_id="doc-rel-2",
                timestamp=datetime(2026, 12, 1, 9, 10, tzinfo=timezone.utc),
                event_code="4625",
                event_category=("authentication",),
                event_outcome="failure",
                user_name="alice",
                user_domain="velox",
                host_name="ws-alpha",
                source_ip="10.50.1.10",
            )
            e3 = NormalizedEvent(
                source_id="authentication",
                data_stream="logs-windows.security-default",
                document_id="doc-rel-3",
                timestamp=datetime(2026, 12, 1, 9, 20, tzinfo=timezone.utc),
                event_code="4624",
                event_category=("authentication",),
                event_outcome="success",
                user_name="alice",
                user_domain="velox",
                host_name="ws-alpha",
                source_ip="10.50.1.10",
            )

            # Simulate crash right after FeatureStore committed `processed_events` BEFORE relationship engine persisted:
            agg.relationship_engine = None
            res_crash = agg.process_normalized_events([e1, e2])
            self.assertEqual(res_crash.new_events, 2)
            self.assertEqual(
                rel_eng.query_relationships("2026-12-01T09:00:00Z", "2026-12-01T09:30:00Z"),
                [],
            )

            # Retry overlapping slice [e1, e2, e3] with relationship_engine restored:
            # 1. `processed_events` prevents feature window inflation for e1/e2 (only e3 is new in FeatureStore)
            # 2. `processed_relationship_events` admits e1, e2, AND e3 cleanly (recovering crashed e1, e2!)
            agg.relationship_engine = rel_eng
            res_retry = agg.process_normalized_events([e1, e2, e3])
            self.assertEqual(res_retry.duplicate_events, 2)
            self.assertEqual(res_retry.new_events, 1)

            # Reprocess full slice [e1, e2, e3] again -> strict zero inflation on buckets & cumulative counts!
            res_dup = agg.process_normalized_events([e1, e2, e3])
            self.assertEqual(res_dup.new_events, 0)

            b_900 = rel_eng.query_relationship_buckets(
                "2026-12-01T09:00:00Z",
                "2026-12-01T09:15:00Z",
                canonical_id="velox\\alice",
                relation_types=["authenticated_on"],
            )
            b_915 = rel_eng.query_relationship_buckets(
                "2026-12-01T09:15:00Z",
                "2026-12-01T09:30:00Z",
                canonical_id="velox\\alice",
                relation_types=["authenticated_on"],
            )
            self.assertEqual(len(b_900), 1)
            self.assertEqual(b_900[0]["hit_count"], 2)
            self.assertEqual(len(b_915), 1)
            self.assertEqual(b_915[0]["hit_count"], 1)

            cum_rows = rel_eng.get_relationships_for_entity("human_user", "velox\\alice")
            auth_on = [r for r in cum_rows if r["relation_type"] == "authenticated_on"][0]
            self.assertEqual(auth_on["occurrence_count"], 3)

            # Ensure zero raw PII leaked into processed_relationship_events or buckets
            with closing(sqlite3.connect(db_path)) as conn:
                dump = " ".join(
                    str(r)
                    for tbl in ("processed_relationship_events", "entity_relationship_buckets", "entity_relationships")
                    for r in conn.execute(f"SELECT * FROM {tbl}").fetchall()
                )
            for secret in ("doc-rel-1", "alice", "ws-alpha", "10.50.1.10"):
                self.assertNotIn(secret, dump)

            # Retention cleans expired processed_relationship_events alongside processed_events
            ret = RetentionManager(db_path=db_path)
            ret.apply_retention(
                policy=RetentionPolicy(
                    processed_events_days=1,
                    feature_windows_days=1,
                    distinct_sets_days=1,
                    completed_sessions_days=1,
                    entity_registry_days=1,
                ),
                reference_time=datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc),
            )
            with closing(sqlite3.connect(db_path)) as conn:
                cnt_proc = conn.execute("SELECT COUNT(*) FROM processed_relationship_events").fetchone()[0]
            self.assertEqual(cnt_proc, 0)

    def test_cross_entity_scenarios_safeguards_and_determinism(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cross_entity.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            resolver = EntityResolver()
            rel_eng = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, resolver=resolver, db_path=db_path)
            sess_mgr = AuthenticationSessionManager("authentication", feature_store=fs)
            corr = CorrelationEngine(time_proximity_minutes=60)

            t0 = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)
            u1_hash = rel_eng._hash_entity("velox\\u1")
            u2_hash = rel_eng._hash_entity("velox\\u2")
            u3_hash = rel_eng._hash_entity("velox\\u3")
            h1_hash = rel_eng._hash_entity("ws-host-1")
            ip_clean_hash = rel_eng._hash_entity("198.51.100.25")
            ip_nat_hash = rel_eng._hash_entity("203.0.113.99")
            ip_dhcp_hash = rel_eng._hash_entity("10.10.44.88")

            # Seed an active Windows 4624 session for u1 <-> h1 (direct session evidence!)
            sess_res = sess_mgr.process_batch([
                {
                    "_id": "sess-u1-h1",
                    "_source": {
                        "@timestamp": (t0 - timedelta(minutes=45)).isoformat(),
                        "event": {"code": "4624", "outcome": "success", "category": ["authentication"]},
                        "host": {"name": "ws-host-1"},
                        "winlog": {
                            "event_data": {
                                "TargetUserName": "u1",
                                "TargetDomainName": "velox",
                                "TargetLogonId": "0x1111",
                                "LogonType": "10",
                            }
                        },
                    },
                }
            ])
            self.assertEqual(sess_res.sessions_created, 1)

            # Seed time-bounded relationship buckets:
            # - u2 <-> h1: active_on (direct) at t0 -> Note BOTH u1 and u2 use h1! Shared host must stay isolated!
            # - u1 <-> ip_clean: observed_from_ip (contextual, ONLY u1 uses ip_clean -> unambiguous!)
            # - h1 <-> ip_clean: connected_to_ip (direct) at t0
            # - u1, u2, u3 <-> ip_nat: shared NAT egress IP at t0 -> MUST reject NAT fan-out!
            # - u2 <-> ip_dhcp at t0 - 5h (EXPIRED & reassigned to u3 at t0)
            rel_eng.record_relationships([
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u2_hash,
                    relation_type="authenticated_on",
                    target_entity_type="workstation",
                    target_entity_hash=h1_hash,
                    source_id="authentication",
                    observed_at=t0.isoformat(),
                    confidence="direct",
                ),
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u1_hash,
                    relation_type="observed_from_ip",
                    target_entity_type="network_endpoint",
                    target_entity_hash=ip_clean_hash,
                    source_id="authentication",
                    observed_at=(t0 + timedelta(minutes=5)).isoformat(),
                    confidence="contextual",
                ),
                EntityRelationship(
                    source_entity_type="workstation",
                    source_entity_hash=h1_hash,
                    relation_type="connected_to_ip",
                    target_entity_type="network_endpoint",
                    target_entity_hash=ip_clean_hash,
                    source_id="sysmon_windows",
                    observed_at=(t0 + timedelta(minutes=12)).isoformat(),
                    confidence="direct",
                ),
                # Shared NAT IP used by 3 users at t0
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u1_hash,
                    relation_type="observed_from_ip",
                    target_entity_type="network_endpoint",
                    target_entity_hash=ip_nat_hash,
                    source_id="authentication",
                    observed_at=(t0 + timedelta(minutes=3)).isoformat(),
                    confidence="contextual",
                ),
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u2_hash,
                    relation_type="observed_from_ip",
                    target_entity_type="network_endpoint",
                    target_entity_hash=ip_nat_hash,
                    source_id="authentication",
                    observed_at=(t0 + timedelta(minutes=4)).isoformat(),
                    confidence="contextual",
                ),
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u3_hash,
                    relation_type="observed_from_ip",
                    target_entity_type="network_endpoint",
                    target_entity_hash=ip_nat_hash,
                    source_id="authentication",
                    observed_at=(t0 + timedelta(minutes=5)).isoformat(),
                    confidence="contextual",
                ),
                EntityRelationship(
                    source_entity_type="network_endpoint",
                    source_entity_hash=ip_nat_hash,
                    relation_type="contacted_host",
                    target_entity_type="workstation",
                    target_entity_hash=h1_hash,
                    source_id="firewall",
                    observed_at=(t0 + timedelta(minutes=6)).isoformat(),
                    confidence="contextual",
                ),
                # DHCP reassignment: u2 held ip_dhcp 5 hours ago; u3 holds it at t0
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u2_hash,
                    relation_type="observed_from_ip",
                    target_entity_type="network_endpoint",
                    target_entity_hash=ip_dhcp_hash,
                    source_id="authentication",
                    observed_at=(t0 - timedelta(hours=5)).isoformat(),
                    confidence="contextual",
                ),
                EntityRelationship(
                    source_entity_type="human_user",
                    source_entity_hash=u3_hash,
                    relation_type="observed_from_ip",
                    target_entity_type="network_endpoint",
                    target_entity_hash=ip_dhcp_hash,
                    source_id="authentication",
                    observed_at=t0.isoformat(),
                    confidence="contextual",
                ),
            ])

            anoms = [
                _anom(
                    anomaly_type="unusual_login_hour",
                    source_id="authentication",
                    entity_type="user",
                    entity_hash=u1_hash,
                    window_start=t0,
                    window_end=t0 + timedelta(minutes=15),
                ),
                # Unrelated u2 anomaly on another aspect (shared host h1 must NOT leak into u1<->h1!)
                _anom(
                    anomaly_type="repeated_failed_authentication",
                    source_id="authentication",
                    entity_type="user",
                    entity_hash=u2_hash,
                    window_start=t0 + timedelta(minutes=2),
                    window_end=t0 + timedelta(minutes=17),
                ),
                _anom(
                    anomaly_type="suspicious_process_execution",
                    source_id="sysmon_windows",
                    entity_type="host",
                    entity_hash=h1_hash,
                    window_start=t0 + timedelta(minutes=10),
                    window_end=t0 + timedelta(minutes=25),
                ),
                _anom(
                    anomaly_type="ip_network_scanning",
                    source_id="firewall",
                    entity_type="network",
                    entity_hash=ip_clean_hash,
                    window_start=t0 + timedelta(minutes=12),
                    window_end=t0 + timedelta(minutes=27),
                ),
                _anom(
                    anomaly_type="ip_firewall_block_spike",
                    source_id="firewall",
                    entity_type="network",
                    entity_hash=ip_nat_hash,
                    window_start=t0 + timedelta(minutes=6),
                    window_end=t0 + timedelta(minutes=21),
                ),
                _anom(
                    anomaly_type="ip_unusual_external_c2",
                    source_id="firewall",
                    entity_type="network",
                    entity_hash=ip_dhcp_hash,
                    window_start=t0 + timedelta(minutes=8),
                    window_end=t0 + timedelta(minutes=23),
                ),
            ]

            findings = corr.correlate_cross_entity(anoms, relationship_engine=rel_eng)
            scenarios_found = {(f.scenario, tuple((e["entity_type"], e["entity_key_hash"]) for e in f.involved_entities)): f for f in findings}

            # 1. User u1 <-> Host h1 via authentication_session (direct)
            uh_u1 = scenarios_found.get(
                ("cross_entity_user_host_compromise", (("host", h1_hash), ("user", u1_hash)))
            )
            self.assertIsNotNone(uh_u1)
            self.assertEqual(uh_u1.relationship_confidence, "direct")
            self.assertEqual(uh_u1.relationship_type, "authentication_session")
            self.assertFalse(uh_u1.escalate_incident)
            # Shared-host unrelated-user isolation: u2's anomaly is NOT in u1<->h1!
            self.assertNotIn(anoms[1].anomaly_id, uh_u1.related_anomaly_ids)

            # u2 <-> h1 also stays isolated to ONLY {u2, h1}
            uh_u2 = scenarios_found.get(
                ("cross_entity_user_host_compromise", (("host", h1_hash), ("user", u2_hash)))
            )
            self.assertIsNotNone(uh_u2)
            self.assertNotIn(anoms[0].anomaly_id, uh_u2.related_anomaly_ids)

            # 2. User u1 <-> ip_clean via verified contextual edge
            u_ip = scenarios_found.get(
                ("cross_entity_user_ip_activity", (("network", ip_clean_hash), ("user", u1_hash)))
            )
            self.assertIsNotNone(u_ip)
            self.assertEqual(u_ip.relationship_confidence, "contextual")
            self.assertFalse(u_ip.escalate_incident)

            # 3. Host h1 <-> ip_clean via direct connected_to_ip
            h_ip = scenarios_found.get(
                ("cross_entity_host_network_activity", (("host", h1_hash), ("network", ip_clean_hash)))
            )
            self.assertIsNotNone(h_ip)
            self.assertEqual(h_ip.relationship_confidence, "direct")
            self.assertEqual(h_ip.relationship_type, "connected_to_ip")
            self.assertFalse(h_ip.escalate_incident)

            # Safeguards: Shared NAT IP (ip_nat) & DHCP reassignment (u2 <-> ip_dhcp) MUST BE REJECTED!
            for f in findings:
                self.assertFalse(f.escalate_incident)
                self.assertEqual(uuid.UUID(f.finding_id).version, 5)
                in_hashes = {e["entity_key_hash"] for e in f.involved_entities}
                self.assertNotIn(ip_nat_hash, in_hashes)
                if ip_dhcp_hash in in_hashes:
                    self.assertNotIn(u2_hash, in_hashes)

            # Input-order determinism & UUID5 stability
            shuffled = list(anoms)
            random.Random(99).shuffle(shuffled)
            findings_shuffled = corr.correlate_cross_entity(shuffled, relationship_engine=rel_eng)
            self.assertEqual([f.to_dict() for f in findings], [f.to_dict() for f in findings_shuffled])

            # Contextual-only User <-> Host must NOT produce cross_entity_user_host_compromise; missing rel returns []
            self.assertEqual(corr.correlate_cross_entity(anoms), [])
            contextual_uh_only = corr.correlate_cross_entity(
                [anoms[0], anoms[2]],
                relationships=[
                    EntityRelationship(
                        source_entity_type="human_user",
                        source_entity_hash=u1_hash,
                        relation_type="active_on",
                        target_entity_type="workstation",
                        target_entity_hash=h1_hash,
                        source_id="authentication",
                        observed_at=t0.isoformat(),
                        confidence="contextual",
                    )
                ],
            )
            self.assertEqual(contextual_uh_only, [])

            # Expired relationship (3 hours earlier) is rejected
            expired_uh = corr.correlate_cross_entity(
                [anoms[0], anoms[2]],
                relationships=[
                    EntityRelationship(
                        source_entity_type="human_user",
                        source_entity_hash=u1_hash,
                        relation_type="authenticated_on",
                        target_entity_type="workstation",
                        target_entity_hash=h1_hash,
                        source_id="authentication",
                        observed_at=(t0 - timedelta(hours=3)).isoformat(),
                        confidence="direct",
                    )
                ],
            )
            self.assertEqual(expired_uh, [])

            # IP-only anomaly + observed_from_ip link without a user anomaly never creates a user correlation
            ip_only_no_user = corr.correlate_cross_entity(
                [anoms[3]],
                relationships=[
                    EntityRelationship(
                        source_entity_type="human_user",
                        source_entity_hash=u1_hash,
                        relation_type="observed_from_ip",
                        target_entity_type="network_endpoint",
                        target_entity_hash=ip_clean_hash,
                        source_id="authentication",
                        observed_at=t0.isoformat(),
                        confidence="contextual",
                    )
                ],
            )
            self.assertEqual(ip_only_no_user, [])

            # Two users sharing an IP (even without 3+ NAT) also rejects contextual User<->IP attribution
            two_users_shared_ip = corr.correlate_cross_entity(
                [anoms[0], anoms[3]],
                relationships=[
                    EntityRelationship(
                        source_entity_type="human_user",
                        source_entity_hash=u1_hash,
                        relation_type="observed_from_ip",
                        target_entity_type="network_endpoint",
                        target_entity_hash=ip_clean_hash,
                        source_id="authentication",
                        observed_at=t0.isoformat(),
                        confidence="contextual",
                    ),
                    EntityRelationship(
                        source_entity_type="human_user",
                        source_entity_hash=u2_hash,
                        relation_type="observed_from_ip",
                        target_entity_type="network_endpoint",
                        target_entity_hash=ip_clean_hash,
                        source_id="authentication",
                        observed_at=(t0 + timedelta(minutes=2)).isoformat(),
                        confidence="contextual",
                    ),
                ],
            )
            self.assertEqual(two_users_shared_ip, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
