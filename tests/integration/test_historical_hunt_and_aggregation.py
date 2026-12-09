"""
Phase 4 Regression & Integration Test Suite for UEBA-VELOX:
- 1-day recent run followed by 60-day historical hunt backfill (detects older findings even when latest window is quiet)
- Point-in-time strict < window_start baselines & causal ML (changing future data cannot alter prior baselines/scores)
- Idempotent replay across overlapping windows (no inflation of features, entity counts, relationships, findings, or alerts)
- Late-arriving event updates bucket cleanly and triggers rescoring
- Cancellation, timeout, and partial shard failures preserve completed slices and leave incomplete slices eligible for retry
- Distinguishes empty_verified vs missing/unsupported telemetry & insufficient_history
- Aggregation-first size=0 queries, candidate threshold verification, zero raw payloads, zero per-event dedup rows, RBAC evidence drilldown
- RetentionManager dedup consistency
"""

from collections.abc import Mapping
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from api.main import create_app
from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from config import settings as settings_module
from config.settings import AppConfig, FeatureStoreConfig, IdentityVaultConfig
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from extraction.extractor import extract_source_incremental
from features.feature_aggregator import FeatureAggregator
from normalization.ecs_mapper import NormalizedEvent
from storage.checkpoint_manager import CheckpointManager
from storage.feature_store import FeatureStore
from storage.retention import RetentionManager, RetentionPolicy

TEST_HMAC_KEY = "ueba-velox-phase4-regression-key-32bytes!"
ADMIN_TOK = "admin-phase4-token-123456"
ANALYST_TOK = "analyst-phase4-token-123456"
VIEWER_TOK = "viewer-phase4-token-123456"


class SyntheticAggregationES:
    """In-memory read-only Elasticsearch simulator supporting field_caps, size=0 composite aggs, and PIT evidence."""

    def __init__(self, events_by_source: dict[str, list[dict]], available_fields_by_source: dict[str, list[str]]):
        self.events_by_source = events_by_source
        self.available_fields_by_source = available_fields_by_source
        self.calls: list[dict] = []
        self.fail_slice_ranges: set[tuple[str, str]] = set()
        self.timeout_slice_ranges: set[tuple[str, str]] = set()
        self.shard_fail_slice_ranges: set[tuple[str, str]] = set()
        self.cancel_after_search_calls: int | None = None
        self.cancel_callback = None

    def field_caps(self, index: str, fields: list[str], **_kwargs):
        sid = self._source_for_index(index)
        avail = set(self.available_fields_by_source.get(sid, []))
        return {
            "fields": {
                f: {"keyword": {"type": "keyword", "searchable": True, "aggregatable": True}}
                for f in fields
                if f in avail
            }
        }

    @staticmethod
    def _source_for_index(index: str) -> str:
        mapping = {
            "logs-system.security-default": "authentication",
            "logs-windows.firewall-default": "firewall",
            "logs-iis.access-default": "iis_access",
            "logs-windows.sysmon_operational-default": "sysmon_windows",
            "logs-windows.powershell_operational-default": "powershell",
        }
        return mapping.get(index, "authentication")

    def open_point_in_time(self, index: str, keep_alive: str = "2m"):
        return {"id": f"pit-{index}"}

    def close_point_in_time(self, id: str):
        return {"succeeded": True, "num_freed": 1}

    def search(self, **kwargs):
        self.calls.append({"size": kwargs.get("size"), "index": kwargs.get("index"), "has_aggs": "aggs" in kwargs})
        if self.cancel_after_search_calls is not None and len(self.calls) >= self.cancel_after_search_calls:
            if self.cancel_callback is not None:
                self.cancel_callback()

        index = kwargs.get("index")
        if not index:
            pit_id = str((kwargs.get("pit") or {}).get("id", ""))
            index = pit_id[4:] if pit_id.startswith("pit-") else ""
        sid = self._source_for_index(index)
        events = list(self.events_by_source.get(sid, []))
        filters = (kwargs.get("query") or {}).get("bool", {}).get("filter", [])

        rng = next((f["range"]["@timestamp"] for f in filters if isinstance(f, dict) and "range" in f), None)
        s_iso = rng["gte"] if rng else None
        e_iso = rng["lt"] if rng else None

        if s_iso and e_iso:
            if (s_iso, e_iso) in self.fail_slice_ranges:
                raise RuntimeError("Simulated ES slice error")
            if (s_iso, e_iso) in self.timeout_slice_ranges:
                return {"timed_out": True, "_shards": {"total": 5, "successful": 3, "failed": 0}, "hits": {"total": {"value": 0}}, "aggregations": {"buckets": {"buckets": []}}}
            if (s_iso, e_iso) in self.shard_fail_slice_ranges:
                return {"timed_out": False, "_shards": {"total": 5, "successful": 4, "failed": 1}, "hits": {"total": {"value": 0}}, "aggregations": {"buckets": {"buckets": []}}}

        # Filter events matching range & term/terms/should filters
        matched = []
        for ev in events:
            ts = ev["@timestamp"]
            if s_iso and ts < s_iso:
                continue
            if e_iso and ts >= e_iso:
                continue
            ok = True
            for flt in filters:
                if "terms" in flt:
                    field, vals = next(iter(flt["terms"].items()))
                    if str(ev.get(field, "")) not in [str(v) for v in vals]:
                        ok = False
                        break
                elif "term" in flt:
                    field, val = next(iter(flt["term"].items()))
                    if str(ev.get(field, "")) != str(val):
                        ok = False
                        break
                elif "bool" in flt and "should" in flt["bool"]:
                    any_hit = False
                    for cl in flt["bool"]["should"]:
                        if "term" in cl:
                            f2, v2 = next(iter(cl["term"].items()))
                            if str(ev.get(f2, "")) == str(v2):
                                any_hit = True
                                break
                    if not any_hit:
                        ok = False
                        break
            if ok:
                matched.append(ev)

        size = kwargs.get("size", 10)
        if size == 0 and "aggs" in kwargs:
            aggs = kwargs["aggs"]
            if "exact_items" in aggs:
                dfield = aggs["exact_items"]["terms"]["field"]
                distinct = sorted({str(ev.get(dfield)) for ev in matched if ev.get(dfield)})
                return {
                    "timed_out": False,
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "hits": {"total": {"value": len(matched)}},
                    "aggregations": {"exact_items": {"buckets": [{"key": k, "doc_count": 1} for k in distinct]}},
                }
            if "buckets" in aggs:
                comp = aggs["buckets"]["composite"]
                page_sz = comp.get("size", 1000)
                entity_field = comp["sources"][1]["entity"]["terms"]["field"]
                sub = aggs["buckets"].get("aggs", {})

                grouped: dict[tuple[str, str], list[dict]] = {}
                for ev in matched:
                    ent_val = ev.get(entity_field)
                    if not ent_val:
                        continue
                    dt = datetime.fromisoformat(ev["@timestamp"].replace("Z", "+00:00"))
                    sec = int(dt.timestamp()) // (15 * 60) * (15 * 60)
                    b_iso = datetime.fromtimestamp(sec, tz=timezone.utc).isoformat()
                    grouped.setdefault((b_iso, str(ent_val)), []).append(ev)

                sorted_keys = sorted(grouped.keys())
                after = comp.get("after")
                if after:
                    ak = (after["bucket"], after["entity"])
                    sorted_keys = [k for k in sorted_keys if k > ak]

                page_keys = sorted_keys[:page_sz]
                buckets = []
                for b_iso, ent_val in page_keys:
                    items = grouped[(b_iso, ent_val)]
                    b_doc: dict = {
                        "key": {"bucket": b_iso, "entity": ent_val},
                        "doc_count": len(items),
                    }
                    if "succ" in sub:
                        b_doc["succ"] = {"doc_count": sum(1 for x in items if x.get("event.code") == "4624" or x.get("event.outcome") == "success")}
                    if "fail" in sub:
                        b_doc["fail"] = {"doc_count": sum(1 for x in items if x.get("event.code") == "4625" or x.get("event.outcome") == "failure")}
                    if "rdp" in sub:
                        b_doc["rdp"] = {"doc_count": sum(1 for x in items if str(x.get("winlog.event_data.LogonType")) == "10")}
                    if "fw_allow" in sub:
                        b_doc["fw_allow"] = {"doc_count": sum(1 for x in items if x.get("event.code") == "5156" or x.get("event.outcome") == "success")}
                    if "fw_block" in sub:
                        b_doc["fw_block"] = {"doc_count": sum(1 for x in items if x.get("event.code") == "5152" or x.get("event.outcome") == "failure")}
                    if "uniq_failed_users" in sub:
                        f_users = {x.get("winlog.event_data.TargetUserName") or x.get("user.name") for x in items if x.get("event.code") == "4625" or x.get("event.outcome") == "failure"}
                        f_users.discard(None)
                        b_doc["uniq_failed_users"] = {"doc_count": len(f_users), "cnt": {"value": len(f_users)}}
                    if "uniq_hosts" in sub:
                        hs = {x.get("host.name") for x in items if x.get("host.name")}
                        b_doc["uniq_hosts"] = {"value": len(hs)}
                    if "uniq_users" in sub:
                        us = {x.get("winlog.event_data.TargetUserName") or x.get("user.name") for x in items}
                        us.discard(None)
                        b_doc["uniq_users"] = {"value": len(us)}
                    if "uniq_ips" in sub:
                        ips = {x.get("source.ip") or x.get("winlog.event_data.IpAddress") for x in items}
                        ips.discard(None)
                        b_doc["uniq_ips"] = {"value": len(ips)}
                    if "total_bytes" in sub:
                        b_doc["total_bytes"] = {"value": sum(int(x.get("network.bytes", 0)) for x in items)}
                    buckets.append(b_doc)

                after_out = {"bucket": page_keys[-1][0], "entity": page_keys[-1][1]} if len(sorted_keys) > page_sz else None
                return {
                    "timed_out": False,
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "hits": {"total": {"value": len(matched)}},
                    "aggregations": {"buckets": {"buckets": buckets, **({"after_key": after_out} if after_out else {})}},
                }
            return {
                "timed_out": False,
                "_shards": {"total": 1, "successful": 1, "failed": 0},
                "hits": {"total": {"value": len(matched)}},
                "aggregations": {},
            }

        # Evidence PIT/search_after response
        matched_sorted = sorted(matched, key=lambda x: x["@timestamp"])
        sa = kwargs.get("search_after")
        start_idx = int(sa[0]) + 1 if sa else 0
        page = matched_sorted[start_idx : start_idx + size]
        hits = []
        for offset, item in enumerate(page):
            idx_num = start_idx + offset
            hits.append({
                "_id": item.get("_id", f"doc-{idx_num}"),
                "sort": [idx_num, 0],
                "_source": {
                    "@timestamp": item["@timestamp"],
                    "event": {"code": item.get("event.code"), "outcome": item.get("event.outcome"), "action": item.get("event.action")},
                    "host": {"name": item.get("host.name")},
                    "user": {"name": item.get("user.name")},
                    "source": {"ip": item.get("source.ip")},
                    "destination": {"ip": item.get("destination.ip"), "port": item.get("destination.port")},
                    "winlog": {"event_data": {
                        "TargetUserName": item.get("winlog.event_data.TargetUserName"),
                        "IpAddress": item.get("winlog.event_data.IpAddress") or item.get("source.ip"),
                        "LogonType": item.get("winlog.event_data.LogonType"),
                    }},
                },
            })
        return {
            "pit_id": kwargs.get("pit", {}).get("id", "pit-ev"),
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "failed": 0},
            "hits": {"total": {"value": len(matched)}, "hits": hits},
        }


def _auth_ev(ev_id: str, ts: datetime, user: str, host: str, ip: str, code: str = "4624", outcome: str = "success", logon_type: str = "2") -> dict:
    return {
        "_id": ev_id,
        "@timestamp": ts.astimezone(timezone.utc).isoformat(),
        "event.code": code,
        "event.outcome": outcome,
        "event.category": "authentication",
        "winlog.event_data.TargetUserName": user,
        "user.name": user,
        "host.name": host,
        "source.ip": ip,
        "winlog.event_data.IpAddress": ip,
        "winlog.event_data.LogonType": logon_type,
    }


class TestHistoricalHuntAndAggregation(unittest.TestCase):

    def test_one_day_then_sixty_day_hunt_backfills_and_detects_older_finding_when_latest_quiet(self):
        end_ref = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        events = []
        # Days 10..34: benign daily activity for bob on ws-01
        for d in range(10, 35):
            events.append(_auth_ev(f"ok-{d}", end_ref - timedelta(days=60 - d) + timedelta(hours=9), "bob", "ws-01", "10.0.0.10"))
        # Day 35 (older historical window): brute-force burst of 8 failed logons from external IP
        burst_ts = end_ref - timedelta(days=25) + timedelta(hours=3)
        for i in range(8):
            events.append(_auth_ev(f"bf-{i}", burst_ts + timedelta(seconds=i * 20), "bob", "ws-01", "93.184.216.55", code="4625", outcome="failure", logon_type="3"))
        # Day 60 (latest 24h): completely quiet benign logon!
        events.append(_auth_ev("quiet-last", end_ref - timedelta(hours=6), "bob", "ws-01", "10.0.0.10"))

        es = SyntheticAggregationES(
            {"authentication": events},
            {"authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "source.ip", "winlog.event_data.LogonType"]},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "analytics.db"
            cp = Path(tmpdir) / "checkpoints.db"
            runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=es)

            # 1. Run 1-day Recent analysis first
            day1_start = end_ref - timedelta(days=1)
            j1 = runner.start_job(
                AnalysisScope(source_ids=("authentication",), mode="recent", start_time=day1_start, end_time=end_ref, incremental=True),
                background=False,
            )
            self.assertEqual(j1["status"], "completed")
            self.assertEqual(j1["anomalies_detected"], 0)
            calls_after_1d = len(es.calls)
            self.assertGreater(calls_after_1d, 0)

            # 2. Now run 60-day Historical Hunt across [end_ref - 60d, end_ref)
            hunt_start = end_ref - timedelta(days=60)
            j60 = runner.start_job(
                AnalysisScope(source_ids=("authentication",), mode="historical_hunt", start_time=hunt_start, end_time=end_ref, incremental=True),
                background=False,
            )
            self.assertEqual(j60["status"], "completed")
            # Day 59..60 coverage was reused!
            self.assertGreaterEqual(j60["progress"]["reused_slices"], 1)
            # Older Day-35 finding WAS detected even though Day 60 (windows[-1]) is quiet!
            self.assertGreaterEqual(j60["anomalies_detected"], 1)

            with closing(sqlite3.connect(db)) as conn:
                anom_rows = conn.execute("SELECT anomaly_type, window_start, detector_type FROM anomalies").fetchall()
                proc_cnt = conn.execute("SELECT COUNT(*) FROM processed_events").fetchone()[0]
            self.assertEqual(proc_cnt, 0)  # Aggregation path never adds per-event dedup rows!
            self.assertTrue(any(r[0] == "repeated_failed_authentication" and r[1].startswith("2026-11-06T03:00") for r in anom_rows))
            self.assertTrue(any(r[0] == "ip_brute_force_source" and r[1].startswith("2026-11-06T03:00") for r in anom_rows))

            # Verify extract_source_incremental also respects wider lookback after 1d checkpoint exists
            mock_inc_es = MagicMock()
            mock_inc_es.open_point_in_time.return_value = {"id": "p1"}
            mock_inc_es.search.side_effect = [{"pit_id": "p1", "hits": {"hits": [{"_id": "x1", "_source": {"@timestamp": (end_ref - timedelta(hours=2)).isoformat()}, "sort": [1, 0]}]}}, {"pit_id": "p1", "hits": {"hits": []}}]
            cm2 = CheckpointManager(db_path=Path(tmpdir) / "cp2.db")
            extract_source_incremental("authentication", end_time=end_ref, initial_lookback_days=1, checkpoint_mgr=cm2, es_client=mock_inc_es)

            mock_inc_es2 = MagicMock()
            mock_inc_es2.open_point_in_time.return_value = {"id": "p2"}
            mock_inc_es2.search.return_value = {"pit_id": "p2", "hits": {"hits": []}}
            extract_source_incremental("authentication", end_time=end_ref, initial_lookback_days=60, checkpoint_mgr=cm2, es_client=mock_inc_es2)
            # Must have queried historical slices starting 60 days back, NOT skipped due to 1d checkpoint!
            first_gte = mock_inc_es2.search.call_args_list[0].kwargs["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"]
            self.assertEqual(first_gte, (end_ref - timedelta(days=60)).isoformat())

    def test_changing_future_data_after_scored_window_does_not_alter_baseline_or_score(self):
        base = datetime(2026, 11, 1, 9, 0, tzinfo=timezone.utc)
        target_ts = datetime(2026, 11, 22, 3, 0, tzinfo=timezone.utc)

        common_events = []
        for d in range(20):
            common_events.append(_auth_ev(f"h-{d}", base + timedelta(days=d), "alice", "ws-1", "10.0.0.5"))
        for i in range(6):
            common_events.append(_auth_ev(f"t-{i}", target_ts + timedelta(seconds=i * 15), "alice", "ws-1", "93.184.216.99", code="4625", outcome="failure", logon_type="3"))

        quiet_future = [_auth_ev("f-q", datetime(2026, 11, 24, 9, 0, tzinfo=timezone.utc), "alice", "ws-1", "10.0.0.5")]
        extreme_future = [
            _auth_ev(f"f-x-{i}", datetime(2026, 11, 24, 14, 0, tzinfo=timezone.utc) + timedelta(seconds=i), "alice", "ws-1", "93.184.216.120", code="4625", outcome="failure", logon_type="3")
            for i in range(40)
        ]

        def _run_scenario(future_evts: list[dict]):
            es = SyntheticAggregationES(
                {"authentication": common_events + future_evts},
                {"authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "source.ip", "winlog.event_data.LogonType"]},
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                db = Path(tmpdir) / "a.db"
                cp = Path(tmpdir) / "c.db"
                runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=es)
                runner.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="historical_hunt",
                        start_time=datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc),
                        end_time=datetime(2026, 11, 26, 0, 0, tzinfo=timezone.utc),
                    ),
                    background=False,
                )
                with closing(sqlite3.connect(db)) as conn:
                    rows = conn.execute(
                        "SELECT anomaly_type, detector_type, score, confidence, baseline_comparison_json FROM anomalies WHERE window_start = ? ORDER BY anomaly_type, detector_type",
                        (target_ts.isoformat(),),
                    ).fetchall()
                return rows

        res_quiet = _run_scenario(quiet_future)
        res_extreme = _run_scenario(extreme_future)
        self.assertGreater(len(res_quiet), 0)
        self.assertEqual(res_quiet, res_extreme)

    def test_replay_and_overlapping_windows_idempotency(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "idemp.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY, window_configs_minutes=(15,))
            resolver = EntityResolver()
            registry = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            rel_engine = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, resolver=resolver, db_path=db_path)
            agg = FeatureAggregator(feature_store=fs, entity_resolver=resolver, entity_registry=registry, relationship_engine=rel_engine, include_network_endpoint=True, window_configs_minutes=(15,))

            ev = NormalizedEvent(
                source_id="authentication",
                data_stream="logs-system.security-default",
                document_id="doc-replay-1",
                timestamp=datetime(2026, 12, 1, 10, 5, tzinfo=timezone.utc),
                event_code="4625",
                event_category=("authentication",),
                event_outcome="failure",
                user_name="charlie",
                user_domain="velox",
                host_name="ws-c1",
                source_ip="10.0.0.44",
            )
            agg.process_normalized_events([ev])
            agg.process_normalized_events([ev])  # exact replay!

            with closing(sqlite3.connect(db_path)) as conn:
                win_cnt = conn.execute("SELECT event_count FROM entity_behavioral_windows WHERE entity_type='user'").fetchone()[0]
                reg_cnt = conn.execute("SELECT event_count FROM entity_registry WHERE coarse_type='user'").fetchone()[0]
                rel_cnt = conn.execute("SELECT occurrence_count FROM entity_relationships WHERE relation_type='authenticated_on'").fetchone()[0]
            self.assertEqual(win_cnt, 1)
            self.assertEqual(reg_cnt, 1)
            self.assertEqual(rel_cnt, 1)

        # Also test full runner replay across anomalies, alerts, and incidents
        ts = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        burst = [_auth_ev(f"r-{i}", ts + timedelta(seconds=i * 10), "dave", "ws-d1", "93.184.216.77", code="4625", outcome="failure", logon_type="10") for i in range(6)]
        burst.append(_auth_ev("r-ok", ts + timedelta(minutes=2), "dave", "ws-d1", "93.184.216.77", code="4624", outcome="success", logon_type="10"))
        es = SyntheticAggregationES({"authentication": burst}, {"authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "source.ip", "winlog.event_data.LogonType"]})
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "a.db"
            cp = Path(tmpdir) / "c.db"
            runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=es)
            scope = AnalysisScope(source_ids=("authentication",), mode="historical_hunt", start_time=ts - timedelta(hours=1), end_time=ts + timedelta(hours=1), incremental=False)
            runner.start_job(scope, background=False)
            with closing(sqlite3.connect(db)) as conn:
                snap1 = (
                    conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0],
                    conn.execute("SELECT COUNT(*), COALESCE(SUM(occurrence_count), 0) FROM alerts").fetchone(),
                    conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
                )
            runner.start_job(scope, background=False)
            with closing(sqlite3.connect(db)) as conn:
                snap2 = (
                    conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0],
                    conn.execute("SELECT COUNT(*), COALESCE(SUM(occurrence_count), 0) FROM alerts").fetchone(),
                    conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
                )
            self.assertGreater(snap1[0], 0)
            self.assertEqual(snap1, snap2)

    def test_late_arriving_event_updates_bucket_and_triggers_rescoring(self):
        t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        ev_list = [_auth_ev(f"late-{i}", t0 + timedelta(seconds=i * 10), "eve", "ws-e1", "93.184.216.66", code="4625", outcome="failure", logon_type="3") for i in range(2)]
        es = SyntheticAggregationES({"authentication": ev_list}, {"authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "source.ip", "winlog.event_data.LogonType"]})
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "late.db"
            cp = Path(tmpdir) / "cp.db"
            runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=es)
            runner.start_job(AnalysisScope(source_ids=("authentication",), mode="recent", start_time=t0 - timedelta(hours=1), end_time=t0 + timedelta(minutes=15), incremental=True), background=False)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0], 0)

            # Late events land inside t0 (now 7 failures total); next run extends end by 5m and triggers 15m overlap!
            for i in range(2, 7):
                ev_list.append(_auth_ev(f"late-{i}", t0 + timedelta(seconds=i * 10), "eve", "ws-e1", "93.184.216.66", code="4625", outcome="failure", logon_type="3"))
            j2 = runner.start_job(AnalysisScope(source_ids=("authentication",), mode="recent", start_time=t0 - timedelta(hours=1), end_time=t0 + timedelta(minutes=20), overlap_minutes=15, incremental=True), background=False)
            self.assertEqual(j2["status"], "completed")
            with closing(sqlite3.connect(db)) as conn:
                cnt_win = conn.execute("SELECT event_count FROM entity_behavioral_windows WHERE entity_type='user' AND window_start = ?", (t0.isoformat(),)).fetchone()[0]
                anom_cnt = conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0]
            self.assertEqual(cnt_win, 7)  # replaced cleanly (7, not 3+7=10!)
            self.assertGreaterEqual(anom_cnt, 1)

    def test_cancellation_timeout_and_partial_shard_preserve_progress_and_retry(self):
        d1 = datetime(2026, 11, 28, 0, 0, tzinfo=timezone.utc)
        d2 = datetime(2026, 11, 29, 0, 0, tzinfo=timezone.utc)
        d3 = datetime(2026, 11, 30, 0, 0, tzinfo=timezone.utc)
        d4 = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        events = [
            _auth_ev("d1-ok", d1 + timedelta(hours=10), "frank", "ws-1", "10.0.0.1"),
            _auth_ev("d2-ok", d2 + timedelta(hours=10), "frank", "ws-1", "10.0.0.1"),
            _auth_ev("d3-ok", d3 + timedelta(hours=10), "frank", "ws-1", "10.0.0.1"),
        ]
        es = SyntheticAggregationES({"authentication": events}, {"authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "source.ip", "winlog.event_data.LogonType"]})
        # Simulate timeout on Day 2 and shard failure on Day 3
        es.timeout_slice_ranges.add((d2.isoformat(), d3.isoformat()))
        es.shard_fail_slice_ranges.add((d3.isoformat(), d4.isoformat()))

        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "partial.db"
            cp = Path(tmpdir) / "cp.db"
            runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=es)
            j1 = runner.start_job(
                AnalysisScope(source_ids=("authentication",), mode="historical_hunt", start_time=d1, end_time=d4, slice_hours=24, incremental=True),
                background=False,
            )
            self.assertEqual(j1["progress"]["completed_slices"], 1)
            self.assertEqual(j1["progress"]["partial_slices"], 2)
            self.assertIsNotNone(j1["error_summary"])

            # Clear ES faults and retry: Day 1 core is reused, overlap + Day 2 & Day 3 are retried and completed!
            es.timeout_slice_ranges.clear()
            es.shard_fail_slice_ranges.clear()
            j2 = runner.start_job(
                AnalysisScope(source_ids=("authentication",), mode="historical_hunt", start_time=d1, end_time=d4, slice_hours=24, incremental=True),
                background=False,
            )
            self.assertEqual(j2["progress"]["reused_slices"], 1)
            self.assertEqual(j2["progress"]["completed_slices"], 3)
            self.assertEqual(j2["progress"]["partial_slices"], 0)
            self.assertIsNone(j2["error_summary"])

            # Verify mid-job cancellation leaves uncompleted future slice uncovered while keeping completed slice
            es.calls.clear()
            runner_cancel = AnalysisRunner(
                analytics_db_path=Path(tmpdir) / "cancel_a.db",
                checkpoint_db_path=Path(tmpdir) / "cancel_cp.db",
                hmac_key=TEST_HMAC_KEY,
                es_client=es,
            )
            cancel_flag = {"done": False}
            def _cancel_after_d1():
                if not cancel_flag["done"] and len(es.calls) >= 4:
                    cancel_flag["done"] = True
                    for aid in list(runner_cancel._cancel_events.keys()):
                        runner_cancel.cancel_job(aid)
            es.cancel_after_search_calls = 4
            es.cancel_callback = _cancel_after_d1
            jc = runner_cancel.start_job(
                AnalysisScope(source_ids=("authentication",), mode="historical_hunt", start_time=d1, end_time=d4, slice_hours=24, incremental=True),
                background=False,
            )
            self.assertEqual(jc["status"], "cancelled")
            self.assertGreaterEqual(jc["progress"]["completed_slices"], 1)
            es.cancel_after_search_calls = None
            es.cancel_callback = None
            j_resume = runner_cancel.start_job(
                AnalysisScope(source_ids=("authentication",), mode="historical_hunt", start_time=d1, end_time=d4, slice_hours=24, incremental=True),
                background=False,
            )
            self.assertEqual(j_resume["status"], "completed")
            self.assertGreaterEqual(j_resume["progress"]["reused_slices"], 1)

    def test_empty_verified_vs_missing_fields_vs_traffic_burst_and_evidence_rbac(self):
        t0 = datetime(2026, 12, 1, 15, 0, tzinfo=timezone.utc)
        iis_events = [
            {
                "_id": f"iis-{i}",
                "@timestamp": (t0 + timedelta(seconds=i * 2)).isoformat(),
                "source.ip": "93.184.216.200",
                "host.name": "web-01",
                "http.request.method": "GET",
                "url.path": "/login",
                "network.bytes": 512,
            }
            for i in range(260)
        ]
        fw_events = [
            {
                "_id": f"fw-{i}",
                "@timestamp": (t0 + timedelta(seconds=i * 2)).isoformat(),
                "event.code": "5156",
                "event.outcome": "success",
                "host.name": "fw-01",
                "source.ip": "10.0.0.88",
            }
            for i in range(260)
        ]
        es = SyntheticAggregationES(
            {"iis_access": iis_events, "firewall": fw_events, "powershell": [], "sysmon_windows": []},
            {
                "iis_access": ["@timestamp", "source.ip", "host.name", "http.request.method", "url.path", "network.bytes"],
                "firewall": ["@timestamp", "event.code", "event.outcome", "host.name", "source.ip"],
                "powershell": ["@timestamp", "event.code"],
                "sysmon_windows": ["@timestamp", "host.name"],
            },
        )
        cfg = AppConfig(
            environment="development",
            feature_store=FeatureStoreConfig(hmac_key=TEST_HMAC_KEY),
            identity_vault=IdentityVaultConfig(
                enabled=True,
                encryption_key=hashlib.sha256(b"ueba-hist-hunt-test-vault-enc-key").digest().hex(),
                active_key_id="hist-hunt-key-01",
            ),
        )
        with tempfile.TemporaryDirectory() as tmpdir, patch.object(settings_module, "settings", cfg):
            db = Path(tmpdir) / "multi.db"
            cp = Path(tmpdir) / "mcp.db"
            app = create_app(
                analytics_db_path=db,
                checkpoint_db_path=cp,
                hmac_key=TEST_HMAC_KEY,
                viewer_token=VIEWER_TOK,
                analyst_token=ANALYST_TOK,
                admin_token=ADMIN_TOK,
                es_client=es,
            )
            client = TestClient(app)
            adm_h = {"Authorization": f"Bearer {ADMIN_TOK}"}
            ana_h = {"Authorization": f"Bearer {ANALYST_TOK}"}
            view_h = {"Authorization": f"Bearer {VIEWER_TOK}"}

            res = client.post(
                "/api/v1/analysis/run",
                json={
                    "source_ids": ["iis_access", "firewall", "powershell", "sysmon_windows"],
                    "mode": "historical_hunt",
                    "checks": ["traffic_burst"],
                    "start_time": (t0 - timedelta(minutes=15)).isoformat(),
                    "end_time": (t0 + timedelta(minutes=30)).isoformat(),
                },
                headers=adm_h,
            )
            self.assertEqual(res.status_code, 202)
            job = app.state.analysis_runner.get_job(res.json()["analysis_id"])
            # Wait briefly if background
            import time
            for _ in range(40):
                job = client.get(f"/api/v1/analysis/{res.json()['analysis_id']}", headers=ana_h).json()
                if job["status"] in {"completed", "failed"}:
                    break
                time.sleep(0.05)

            self.assertEqual(job["status"], "completed")
            # powershell is unsupported by traffic_burst; sysmon_windows has 0 docs -> empty_verified
            self.assertEqual(job["source_summaries"]["powershell"]["status"], "unsupported_by_source")
            self.assertEqual(job["source_summaries"]["sysmon_windows"]["status"], "empty_verified")

            anoms = client.get("/api/v1/anomalies", headers=ana_h).json()["anomalies"]
            types = {a["anomaly_type"]: a for a in anoms}
            self.assertIn("suspected_traffic_flood", types)
            self.assertIn("firewall_event_burst", types)

            # RBAC: viewer denied on evidence, analyst receives paginated evidence without storing raw logs locally
            flood_id = types["suspected_traffic_flood"]["anomaly_id"]
            self.assertEqual(client.get(f"/api/v1/anomalies/{flood_id}/evidence", headers=view_h).status_code, 403)
            ev_page1 = client.get(f"/api/v1/anomalies/{flood_id}/evidence?page_size=5", headers=ana_h)
            self.assertEqual(ev_page1.status_code, 200)
            body1 = ev_page1.json()
            self.assertEqual(len(body1["events"]), 5)
            self.assertIsNotNone(body1["next_search_after"])

            ev_page2 = client.get(
                f"/api/v1/anomalies/{flood_id}/evidence",
                params={"page_size": 5, "search_after": body1["next_search_after"]},
                headers=ana_h,
            )
            self.assertEqual(len(ev_page2.json()["events"]), 5)

    def test_retention_keeps_dedup_consistent_with_feature_windows(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "ret.db"
            fs = FeatureStore(db_path=db, hmac_key=TEST_HMAC_KEY, window_configs_minutes=(15,))
            agg = FeatureAggregator(feature_store=fs, window_configs_minutes=(15,))
            now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
            mid_old = now - timedelta(days=120)
            agg.process_normalized_events([
                NormalizedEvent(
                    source_id="authentication",
                    data_stream="logs-system.security-default",
                    document_id="doc-120d",
                    timestamp=mid_old,
                    event_code="4625",
                    event_category=("authentication",),
                    event_outcome="failure",
                    user_name="u1",
                    host_name="h1",
                )
            ])
            ret = RetentionManager(db)
            summary = ret.apply_retention(
                policy=RetentionPolicy(processed_events_days=30, feature_windows_days=180, distinct_sets_days=90),
                reference_time=now,
                keep_dedup_consistent=True,
            )
            # processed_events must NOT expire at 30d when feature_windows_days=180!
            self.assertEqual(summary.deleted_processed_events, 0)
            self.assertEqual(summary.deleted_behavioral_windows, 0)

    def test_missing_ip_dimension_skips_ip_only_and_never_persists_raw_payloads(self):
        t0 = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
        ev_list = []
        for i in range(6):
            ev = _auth_ev(f"nop-{i}", t0 + timedelta(seconds=i * 15), "grace", "ws-g1", "93.184.216.10", code="4625", outcome="failure", logon_type="3")
            ev["raw_secret_payload"] = f"SUPER_SECRET_RAW_PAYLOAD_{i}"
            ev_list.append(ev)

        # field_caps omits source.ip & winlog.event_data.IpAddress -> ip dimension unavailable, user/host still run!
        es = SyntheticAggregationES(
            {"authentication": ev_list},
            {"authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "winlog.event_data.LogonType"]},
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "noip.db"
            cp = Path(tmpdir) / "cp.db"
            runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=es)
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="historical_hunt",
                    checks=("auth_failures", "ip_behavior"),
                    start_time=t0 - timedelta(minutes=15),
                    end_time=t0 + timedelta(minutes=30),
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")
            auth_sum = job["source_summaries"]["authentication"]
            self.assertIn("source.ip", auth_sum["unavailable_fields"])
            self.assertEqual(auth_sum["check_statuses"]["ip_behavior"], "unsupported_by_source")
            self.assertEqual(auth_sum["check_statuses"]["auth_failures"], "evaluated")

            with closing(sqlite3.connect(db)) as conn:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                dump = " ".join(str(row) for t in tables for row in conn.execute(f"SELECT * FROM {t}").fetchall())
            self.assertNotIn("SUPER_SECRET_RAW_PAYLOAD", dump)

    def test_object_api_response_mapping_triggers_aggregation_and_isolates_failed_source(self):
        class _ElasticRespWrapper(Mapping):
            def __init__(self, body: dict):
                self.body = body
            def __getitem__(self, k):
                return self.body[k]
            def __iter__(self):
                return iter(self.body)
            def __len__(self):
                return len(self.body)

        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        auth_evts = [
            _auth_ev(f"o-{i}", t0 + timedelta(seconds=i * 15), "helen", "ws-h1", "93.184.216.33", code="4625", outcome="failure", logon_type="3")
            for i in range(6)
        ]

        inner_es = SyntheticAggregationES(
            {"authentication": auth_evts, "sysmon_windows": []},
            {
                "authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "source.ip", "winlog.event_data.LogonType"],
                "sysmon_windows": ["@timestamp", "host.name", "source.ip"],
            },
        )
        class _WrappedES:
            def field_caps(self, **kwargs):
                return _ElasticRespWrapper(inner_es.field_caps(**kwargs))
            def search(self, **kwargs):
                if kwargs.get("index") == "logs-windows.sysmon_operational-default":
                    raise RuntimeError("Simulated Sysmon ES timeout")
                return _ElasticRespWrapper(inner_es.search(**kwargs))
            def open_point_in_time(self, **kwargs):
                return _ElasticRespWrapper(inner_es.open_point_in_time(**kwargs))
            def close_point_in_time(self, **kwargs):
                return _ElasticRespWrapper(inner_es.close_point_in_time(**kwargs))

        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "wrap.db"
            cp = Path(tmpdir) / "cp.db"
            runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=_WrappedES())
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="historical_hunt",
                    start_time=t0 - timedelta(hours=1),
                    end_time=t0 + timedelta(hours=1),
                ),
                background=False,
            )
            self.assertEqual(job["source_summaries"]["authentication"]["mode_used"], "es_aggregation")
            self.assertEqual(job["source_summaries"]["authentication"]["status"], "completed")
            self.assertEqual(job["source_summaries"]["sysmon_windows"]["status"], "partial")
            self.assertEqual(job["status"], "completed")
            self.assertGreaterEqual(job["anomalies_detected"], 1)
            self.assertIn("sysmon_windows", job["error_summary"])

    def test_epoch_ms_composite_buckets_and_firewall_address_fallback(self):
        from extraction.aggregation_engine import _format_bucket_bounds

        self.assertEqual(
            _format_bucket_bounds(1794456900000, 15),
            ("2026-11-12T04:15:00+00:00", "2026-11-12T04:30:00+00:00"),
        )
        self.assertEqual(
            _format_bucket_bounds("1794456900000", 15),
            ("2026-11-12T04:15:00+00:00", "2026-11-12T04:30:00+00:00"),
        )

        t0 = datetime(2026, 11, 12, 4, 15, tzinfo=timezone.utc)
        auth_evts = [
            _auth_ev(
                f"epoch-auth-{i}",
                t0 + timedelta(minutes=i),
                f"emp-{i % 2}",
                "ws-01",
                "198.51.100.77",
                "4625",
                "failure",
            )
            for i in range(6)
        ]
        fw_evts = [
            {
                "@timestamp": (t0 + timedelta(minutes=i)).isoformat(),
                "event.code": "5152",
                "event.outcome": "failure",
                "host.name": "fw-edge-01",
                "winlog.event_data.SourceAddress": "203.0.113.55",
                "winlog.event_data.DestAddress": f"10.10.1.{i + 1}",
                "winlog.event_data.DestPort": 445,
            }
            for i in range(4)
        ]

        class _EpochMsCompositeES(SyntheticAggregationES):
            def search(self, index: str, body: dict | None = None, size: int | None = None, **_kwargs):
                res = super().search(index=index, body=body, size=size, **_kwargs)
                aggs = (body or {}).get("aggs") or {}
                if "buckets" in aggs:
                    agg_buckets = res.get("aggregations", {}).get("buckets", {})
                    for b in agg_buckets.get("buckets", []):
                        b_iso = b["key"]["bucket"]
                        if isinstance(b_iso, str):
                            b["key"]["bucket"] = int(datetime.fromisoformat(b_iso).timestamp() * 1000)
                    if isinstance(agg_buckets.get("after_key"), dict) and isinstance(agg_buckets["after_key"].get("bucket"), str):
                        agg_buckets["after_key"]["bucket"] = int(
                            datetime.fromisoformat(agg_buckets["after_key"]["bucket"]).timestamp() * 1000
                        )
                return res

        es = _EpochMsCompositeES(
            {"authentication": auth_evts, "firewall": fw_evts},
            {
                "authentication": [
                    "@timestamp",
                    "event.code",
                    "event.outcome",
                    "winlog.event_data.TargetUserName",
                    "host.name",
                    "source.ip",
                    "winlog.event_data.LogonType",
                ],
                "firewall": [
                    "@timestamp",
                    "event.code",
                    "event.outcome",
                    "host.name",
                    "winlog.event_data.SourceAddress",
                    "winlog.event_data.DestAddress",
                    "winlog.event_data.DestPort",
                ],
            },
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "epoch.db"
            cp = Path(tmpdir) / "cp.db"
            runner = AnalysisRunner(analytics_db_path=db, checkpoint_db_path=cp, hmac_key=TEST_HMAC_KEY, es_client=es)
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "firewall"),
                    mode="historical_hunt",
                    start_time=t0 - timedelta(minutes=15),
                    end_time=t0 + timedelta(minutes=30),
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["progress"]["partial_slices"], 0)
            self.assertIsNone(job["error_summary"])
            self.assertGreater(job["events_processed"], 0)
            self.assertGreater(job["entities_processed"], 0)
            self.assertEqual(job["source_summaries"]["authentication"]["status"], "completed")
            self.assertEqual(job["source_summaries"]["firewall"]["status"], "completed")
            self.assertEqual(job["source_summaries"]["firewall"]["unavailable_fields"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
