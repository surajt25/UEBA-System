"""
Regression & integration tests for P0: Aggregation-First Relationship Persistence.

Validates:
1. Firewall host -> IP (`connected_to_ip`) relationship persistence (destination & source IPs).
2. Missing-field safety: no fabricated relationships when IP fields are absent or invalid.
3. Authentication host -> IP (`connected_to_ip`) and user -> IP (`observed_from_ip`) persistence.
4. IIS Access host -> IP (`connected_to_ip`) persistence.
5. Idempotency across overlapping historical slice runs (15m UTC buckets, no double-counting).
6. Cross-entity correlation consumption & truncation diagnostics.
7. Coverage is NOT marked completed when relationship persistence raises an error.
"""

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from detection.anomaly_explainer import AnomalyFinding
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from extraction.aggregation_engine import AggregationEngine
from risk.correlation_engine import CorrelationEngine
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-p0-aggregation-relationship-hmac-32!"


class _StubESClient:
    """Minimal synthetic ES client returning configurable field_caps and composite buckets."""

    def __init__(self, fields_map: dict, buckets_by_tag: dict[str, list[dict]]):
        self._fields_map = fields_map
        self._buckets_by_tag = buckets_by_tag
        self.indices = self

    def field_caps(self, index: str, fields: list[str], **kwargs):
        return {"fields": self._fields_map}

    def search(self, index: str, **kwargs):
        body = kwargs.get("body") or {}
        aggs = kwargs.get("aggs") or body.get("aggs") or {}
        comp_agg = aggs.get("buckets") or {}
        comp_sources = ((comp_agg.get("composite") or {}).get("sources")) or []
        entity_field = ""
        if len(comp_sources) >= 2:
            ent_src = comp_sources[1].get("entity") or {}
            entity_field = ((ent_src.get("terms") or {}).get("field")) or ""

        after_present = "after" in (comp_agg.get("composite") or {})
        if after_present:
            return {"timed_out": False, "_shards": {"failed": 0}, "aggregations": {"buckets": {"buckets": []}}}

        sub_keys = set((comp_agg.get("aggs") or {}).keys())
        # Match buckets by task signature
        if "fw_allow" in sub_keys and "host" in entity_field:
            buckets = self._buckets_by_tag.get("fw_host", [])
        elif "fw_allow" in sub_keys:
            buckets = self._buckets_by_tag.get("fw_network", [])
        elif "succ" in sub_keys and "host" in entity_field:
            buckets = self._buckets_by_tag.get("auth_host", [])
        elif "succ" in sub_keys and "user" in entity_field:
            buckets = self._buckets_by_tag.get("auth_user", [])
        elif "succ" in sub_keys:
            buckets = self._buckets_by_tag.get("auth_network", [])
        elif "host" in entity_field:
            buckets = self._buckets_by_tag.get("iis_host", [])
        else:
            buckets = self._buckets_by_tag.get("iis_network", [])

        return {
            "timed_out": False,
            "_shards": {"failed": 0},
            "aggregations": {"buckets": {"buckets": buckets}},
        }


class TestAggregationRelationshipPersistenceP0(unittest.TestCase):

    def _build_engine(self, tmp: Path, es_client: _StubESClient):
        db_path = tmp / "analytics.db"
        fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
        reg = EntityRegistry(db_path=db_path, hmac_key=TEST_HMAC_KEY)
        rel = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=db_path)
        eng = AggregationEngine(
            es_client=es_client,
            feature_store=fs,
            entity_registry=reg,
            relationship_engine=rel,
        )
        return db_path, fs, reg, rel, eng

    def test_firewall_relationships_and_idempotency(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            win_start = "2026-12-01T10:00:00+00:00"
            fields_map = {
                "@timestamp": {"date": {"aggregatable": True}},
                "host.name": {"keyword": {"aggregatable": True}},
                "source.ip": {"ip": {"aggregatable": True}},
                "destination.ip": {"ip": {"aggregatable": True}},
            }
            buckets = {
                "fw_host": [
                    {
                        "key": {"bucket": win_start, "entity": "web-srv-01"},
                        "doc_count": 12,
                        "fw_allow": {"doc_count": 10},
                        "fw_block": {"doc_count": 2},
                        "uniq_dst_ips": {"value": 1},
                        "peer_dst_ips": {"buckets": [{"key": "203.0.113.10", "doc_count": 7}, {"key": "invalid-ip", "doc_count": 1}]},
                        "peer_src_ips": {"buckets": [{"key": "10.10.1.50", "doc_count": 5}]},
                    }
                ],
                "fw_network": [],
            }
            es = _StubESClient(fields_map, buckets)
            db_path, fs, _reg, rel, eng = self._build_engine(tmp, es)

            s_dt = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
            e_dt = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)
            eng.run_slice_aggregations("firewall", s_dt, e_dt, window_minutes=15)
            # Re-run overlapping slice to verify idempotency
            eng.run_slice_aggregations("firewall", s_dt, e_dt, window_minutes=15)

            host_hash = fs.hash_identifier("web-srv-01", "entity")
            dst_hash = fs.hash_identifier("203.0.113.10", "entity")
            src_hash = fs.hash_identifier("10.10.1.50", "entity")

            rows = rel.query_relationship_buckets(s_dt, e_dt)
            self.assertEqual(len(rows), 2)
            by_target = {r["target_entity_hash"]: r for r in rows}
            self.assertEqual(by_target[dst_hash]["relation_type"], "connected_to_ip")
            self.assertEqual(by_target[dst_hash]["confidence"], "direct")
            self.assertEqual(by_target[dst_hash]["hit_count"], 7)
            self.assertEqual(by_target[src_hash]["relation_type"], "connected_to_ip")
            self.assertEqual(by_target[src_hash]["confidence"], "contextual")
            self.assertEqual(by_target[src_hash]["hit_count"], 5)
            self.assertTrue(all(r["source_entity_hash"] == host_hash for r in rows))

            # Verify no duplicate aggregate occurrence_count
            with closing(sqlite3.connect(str(db_path))) as conn:
                occ = conn.execute(
                    "SELECT occurrence_count FROM entity_relationships WHERE target_entity_hash = ?",
                    (dst_hash,),
                ).fetchone()[0]
                self.assertEqual(occ, 7)

    def test_firewall_missing_ip_fields_fabricates_zero_relationships(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            win_start = "2026-12-01T10:00:00+00:00"
            fields_map = {
                "@timestamp": {"date": {"aggregatable": True}},
                "host.name": {"keyword": {"aggregatable": True}},
            }
            buckets = {
                "fw_host": [
                    {
                        "key": {"bucket": win_start, "entity": "web-srv-01"},
                        "doc_count": 5,
                        "fw_allow": {"doc_count": 5},
                        "fw_block": {"doc_count": 0},
                    }
                ],
            }
            es = _StubESClient(fields_map, buckets)
            _db, _fs, _reg, rel, eng = self._build_engine(tmp, es)

            s_dt = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
            e_dt = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)
            eng.run_slice_aggregations("firewall", s_dt, e_dt, window_minutes=15)
            self.assertEqual(rel.query_relationship_buckets(s_dt, e_dt), [])

    def test_auth_host_ip_and_iis_host_ip_and_cross_entity_correlation(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            win_start = "2026-12-01T10:00:00+00:00"
            fields_map = {
                "@timestamp": {"date": {"aggregatable": True}},
                "host.name": {"keyword": {"aggregatable": True}},
                "user.name": {"keyword": {"aggregatable": True}},
                "source.ip": {"ip": {"aggregatable": True}},
            }
            buckets = {
                "auth_user": [
                    {
                        "key": {"bucket": win_start, "entity": "alice"},
                        "doc_count": 4,
                        "succ": {"doc_count": 3},
                        "fail": {"doc_count": 1},
                        "peer_hosts": {"buckets": [{"key": "dc-01", "doc_count": 4}]},
                        "peer_src_ips": {"buckets": [{"key": "198.51.100.22", "doc_count": 4}]},
                    }
                ],
                "auth_host": [
                    {
                        "key": {"bucket": win_start, "entity": "dc-01"},
                        "doc_count": 4,
                        "succ": {"doc_count": 3},
                        "fail": {"doc_count": 1},
                        "peer_src_ips": {"buckets": [{"key": "198.51.100.22", "doc_count": 4}]},
                    }
                ],
                "auth_network": [],
                "iis_host": [
                    {
                        "key": {"bucket": win_start, "entity": "iis-01"},
                        "doc_count": 9,
                        "uniq_ips": {"value": 1},
                        "peer_src_ips": {"buckets": [{"key": "203.0.113.77", "doc_count": 9}]},
                    }
                ],
                "iis_network": [],
            }
            es = _StubESClient(fields_map, buckets)
            _db, fs, _reg, rel, eng = self._build_engine(tmp, es)

            s_dt = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
            e_dt = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)
            eng.run_slice_aggregations("authentication", s_dt, e_dt, window_minutes=15)
            eng.run_slice_aggregations("iis_access", s_dt, e_dt, window_minutes=15)

            stored = rel.query_relationship_buckets(s_dt, e_dt)
            rel_triples = {(r["source_id"], r["relation_type"], r["confidence"]) for r in stored}
            self.assertIn(("authentication", "authenticated_on", "direct"), rel_triples)
            self.assertIn(("authentication", "observed_from_ip", "contextual"), rel_triples)
            self.assertIn(("authentication", "connected_to_ip", "contextual"), rel_triples)
            self.assertIn(("iis_access", "connected_to_ip", "contextual"), rel_triples)

            # Verify CorrelationEngine consumes these persisted buckets
            host_hash = fs.hash_identifier("dc-01", "entity")
            ip_hash = fs.hash_identifier("198.51.100.22", "entity")
            a_host = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="suspicious_process_execution",
                source_id="sysmon_windows",
                entity_type="host",
                entity_key_hash=host_hash,
                window_start=win_start,
                window_end="2026-12-01T10:15:00+00:00",
                score=0.8,
                confidence=0.9,
                reason="Host anomaly",
            )
            a_ip = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="ip_brute_force_source",
                source_id="authentication",
                entity_type="network_endpoint",
                entity_key_hash=ip_hash,
                window_start=win_start,
                window_end="2026-12-01T10:15:00+00:00",
                score=0.85,
                confidence=0.9,
                reason="IP anomaly",
            )
            corr = CorrelationEngine()
            cross = corr.correlate_cross_entity([a_host, a_ip], relationship_engine=rel)
            self.assertTrue(any(f.scenario == "cross_entity_host_network_activity" for f in cross))

    def test_cross_entity_truncation_diagnostics(self):
        class _TruncatedRelEngine:
            def query_relationship_buckets(self, *args, **kwargs):
                limit = int(kwargs.get("limit", 10000))
                return [
                    {
                        "source_entity_type": "host",
                        "source_entity_hash": f"h{i}",
                        "relation_type": "connected_to_ip",
                        "target_entity_type": "network_endpoint",
                        "target_entity_hash": f"ip{i}",
                        "source_id": "firewall",
                        "bucket_start": "2026-12-01T10:00:00+00:00",
                        "confidence": "direct",
                        "hit_count": 1,
                    }
                    for i in range(limit)
                ]

        a1 = AnomalyFinding.create(
            detector_type="rule",
            anomaly_type="suspicious_process_execution",
            source_id="sysmon_windows",
            entity_type="host",
            entity_key_hash="h0",
            window_start="2026-12-01T10:00:00+00:00",
            window_end="2026-12-01T10:15:00+00:00",
            score=0.8,
            confidence=0.9,
            reason="Host anomaly",
        )
        corr = CorrelationEngine()
        corr.correlate_cross_entity([a1], relationship_engine=_TruncatedRelEngine())
        self.assertEqual(corr.last_truncation_warnings.get("cross_entity_relationship_buckets"), 10000)

    def test_coverage_not_marked_completed_when_relationship_persistence_fails(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            win_start = "2026-12-01T10:00:00+00:00"
            fields_map = {
                "@timestamp": {"date": {"aggregatable": True}},
                "host.name": {"keyword": {"aggregatable": True}},
                "destination.ip": {"ip": {"aggregatable": True}},
            }
            buckets = {
                "fw_host": [
                    {
                        "key": {"bucket": win_start, "entity": "web-srv-01"},
                        "doc_count": 4,
                        "fw_allow": {"doc_count": 4},
                        "fw_block": {"doc_count": 0},
                        "peer_dst_ips": {"buckets": [{"key": "203.0.113.10", "doc_count": 4}]},
                    }
                ],
            }
            es = _StubESClient(fields_map, buckets)
            runner = AnalysisRunner(
                analytics_db_path=tmp / "analytics.db",
                checkpoint_db_path=tmp / "ingestion.db",
                hmac_key=TEST_HMAC_KEY,
                es_client=es,
                _skip_vault_missing_warning=True,
            )
            scope = AnalysisScope(
                source_ids=("firewall",),
                start_time=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
                end_time=datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc),
                query_strategy="aggregation_first",
                slice_hours=24,
            )
            with patch.object(
                EntityRelationshipEngine,
                "upsert_bucketed_relationships",
                side_effect=RuntimeError("Simulated relationship persistence failure"),
            ):
                job = runner.start_job(scope, background=False)

            self.assertEqual(job["status"], "failed")
            with closing(sqlite3.connect(str(tmp / "ingestion.db"))) as conn:
                statuses = [
                    r[0]
                    for r in conn.execute(
                        "SELECT status FROM analysis_coverage WHERE source_id = 'firewall'"
                    ).fetchall()
                ]
            self.assertTrue(statuses)
            self.assertNotIn("completed", statuses)
            self.assertIn("incomplete", statuses)


if __name__ == "__main__":
    unittest.main()
