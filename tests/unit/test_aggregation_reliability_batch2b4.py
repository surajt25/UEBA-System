"""
Regression and integration tests for Sprint 2 Batch 2B.4:
Aggregation Reliability & Completeness.

Validates:
1. Complete vs truncated vs unverified/unknown ES terms responses (`evaluate_terms_completeness`).
2. Bounded distinct-set truncation tracking without SQLite schema changes.
3. Parent-child (25 x 25) and user-host relationship truncation detection while preserving valid edges.
4. Detection safety for `new_process_execution`, `new_host_access`, `newly_discovered_host`,
   and `endpoint_reconnaissance_command`.
5. Sanitized diagnostics & zero raw payload / command-line / path leakage.
6. Backward compatibility with legacy FeatureStore rows (`events` and legacy `es_aggregation`).
7. Real high-cardinality `events_pit` vs `es_aggregation` behavior via `AnalysisRunner`.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from api.services.analytics_queries import AnalyticsQueryService
from detection.rule_engine import BehavioralRuleContext, RuleEngine
from extraction.aggregation_engine import (
    AggregationEngine,
    evaluate_terms_completeness,
)
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2b4-aggregation-completeness-hmac-32!"


def _es_get(doc: dict, dotted: str):
    if dotted in doc:
        return doc[dotted]
    cur = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _es_match(doc: dict, clause: dict) -> bool:
    if not isinstance(clause, dict) or "match_all" in clause:
        return True
    if "bool" in clause:
        b = clause["bool"]
        for flt in b.get("filter") or []:
            if not _es_match(doc, flt):
                return False
        for must in b.get("must") or []:
            if not _es_match(doc, must):
                return False
        for mn in b.get("must_not") or []:
            if _es_match(doc, mn):
                return False
        shoulds = b.get("should") or []
        if shoulds:
            min_match = int(b.get("minimum_should_match", 1))
            if sum(1 for s in shoulds if _es_match(doc, s)) < min_match:
                return False
        return True
    if "range" in clause:
        field, cond = next(iter(clause["range"].items()))
        val = _es_get(doc, field)
        if val is None:
            return False
        if "gte" in cond and str(val) < str(cond["gte"]):
            return False
        if "lt" in cond and str(val) >= str(cond["lt"]):
            return False
        return True
    if "term" in clause:
        field, expected = next(iter(clause["term"].items()))
        val = _es_get(doc, field)
        if isinstance(val, (list, tuple, set)):
            return str(expected) in [str(x) for x in val]
        return val is not None and str(val) == str(expected)
    if "terms" in clause:
        field, expected_vals = next(iter(clause["terms"].items()))
        val = _es_get(doc, field)
        exp_set = {str(x) for x in expected_vals}
        if isinstance(val, (list, tuple, set)):
            return any(str(x) in exp_set for x in val)
        return val is not None and str(val) in exp_set
    if "exists" in clause:
        val = _es_get(doc, clause["exists"]["field"])
        if val is None:
            return False
        return not (isinstance(val, str) and not val.strip())
    if "match_phrase" in clause:
        field, phrase = next(iter(clause["match_phrase"].items()))
        val = _es_get(doc, field)
        return isinstance(val, str) and str(phrase).casefold() in val.casefold()
    if "wildcard" in clause:
        field, spec = next(iter(clause["wildcard"].items()))
        pattern = str(spec["value"] if isinstance(spec, dict) else spec).casefold()
        val = _es_get(doc, field)
        if not isinstance(val, str):
            return False
        val_l = val.casefold()
        if pattern.startswith("*") and pattern.endswith("*") and len(pattern) >= 2:
            return pattern[1:-1] in val_l
        if pattern.startswith("*"):
            return val_l.endswith(pattern[1:])
        return val_l == pattern
    return True


def _eval_agg(items: list[dict], spec: dict, *, omit_overflow_meta: bool = False) -> dict:
    if "filter" in spec:
        sub_items = [x for x in items if _es_match(x, spec["filter"])]
        out: dict = {"doc_count": len(sub_items)}
        for k, v in (spec.get("aggs") or {}).items():
            out[k] = _eval_agg(sub_items, v, omit_overflow_meta=omit_overflow_meta)
        return out
    if "cardinality" in spec:
        field = spec["cardinality"]["field"]
        vals = {_es_get(x, field) for x in items}
        vals.discard(None)
        return {"value": len(vals)}
    if "terms" in spec:
        field = spec["terms"]["field"]
        size = int(spec["terms"].get("size", 100))
        grouped: dict[str, list[dict]] = {}
        for x in items:
            v = _es_get(x, field)
            if v is not None and str(v).strip():
                grouped.setdefault(str(v), []).append(x)
        ordered = sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        kept = ordered[:size]
        dropped = ordered[size:]
        sum_other = sum(len(v) for _, v in dropped)
        child_aggs = spec.get("aggs") or {}
        buckets = []
        for k, sub_items in kept:
            bdoc: dict = {"key": k, "doc_count": len(sub_items)}
            for ck, cspec in child_aggs.items():
                bdoc[ck] = _eval_agg(sub_items, cspec, omit_overflow_meta=omit_overflow_meta)
            buckets.append(bdoc)
        res: dict = {"buckets": buckets}
        if not omit_overflow_meta:
            res["doc_count_error_upper_bound"] = 0
            res["sum_other_doc_count"] = sum_other
        return res
    return {}


class _ReliableESSimulator:
    """In-memory ES simulator emitting authentic ES terms overflow metadata + PIT."""

    def __init__(
        self,
        events_by_source: dict[str, list[dict]],
        fields_by_source: dict[str, list[str]],
        *,
        omit_overflow_meta: bool = False,
        fail_slices: dict[str, set[str]] | None = None,
    ):
        self.events_by_source = events_by_source
        self.fields_by_source = fields_by_source
        self.omit_overflow_meta = omit_overflow_meta
        self.fail_slices = fail_slices or {}

    @staticmethod
    def _sid(index: str) -> str:
        mapping = {
            "logs-windows.sysmon_operational-default": "sysmon_windows",
            "logs-system.security-default": "authentication",
            "logs-windows.powershell_operational-default": "powershell",
        }
        return mapping.get(index, "sysmon_windows")

    def field_caps(self, index: str, fields: list[str], **_kwargs):
        avail = set(self.fields_by_source.get(self._sid(index), []))
        return {
            "fields": {
                f: {"keyword": {"type": "keyword", "searchable": True, "aggregatable": True}}
                for f in fields
                if f in avail
            }
        }

    def open_point_in_time(self, index: str, keep_alive: str = "2m"):
        return {"id": f"pit-{index}"}

    def close_point_in_time(self, id: str):
        return {"succeeded": True, "num_freed": 1}

    def search(self, **kwargs):
        index = kwargs.get("index")
        if not index:
            pit_id = str((kwargs.get("pit") or {}).get("id", ""))
            index = pit_id[4:] if pit_id.startswith("pit-") else ""
        sid = self._sid(index)
        query = kwargs.get("query") or {}

        # Trigger simulated partial failure for targeted slice tests if requested
        fail_tokens = self.fail_slices.get(sid, set())
        q_str = json.dumps(query)
        for tok in fail_tokens:
            if tok in q_str:
                return {
                    "timed_out": True,
                    "_shards": {"total": 1, "successful": 0, "failed": 1},
                    "hits": {"total": {"value": 0}, "hits": []},
                    "aggregations": {},
                }

        matched = [ev for ev in self.events_by_source.get(sid, []) if _es_match(ev, query)]
        size = kwargs.get("size", 10)
        if size == 0 and "aggs" in kwargs:
            aggs = kwargs["aggs"] or {}
            if "buckets" not in aggs:
                return {
                    "timed_out": False,
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "hits": {"total": {"value": len(matched)}},
                    "aggregations": {
                        k: _eval_agg(matched, v, omit_overflow_meta=self.omit_overflow_meta)
                        for k, v in aggs.items()
                    },
                }
            comp = aggs["buckets"]["composite"]
            entity_field = comp["sources"][1]["entity"]["terms"]["field"]
            sub = aggs["buckets"].get("aggs") or {}
            grouped: dict[tuple[str, str], list[dict]] = {}
            for ev in matched:
                eval_v = _es_get(ev, entity_field)
                if eval_v is None or not str(eval_v).strip():
                    continue
                dt = datetime.fromisoformat(str(ev["@timestamp"]).replace("Z", "+00:00"))
                b_iso = datetime.fromtimestamp((int(dt.timestamp()) // 900) * 900, tz=timezone.utc).isoformat()
                grouped.setdefault((b_iso, str(eval_v)), []).append(ev)
            buckets = []
            for b_iso, ent_v in sorted(grouped.keys()):
                items = grouped[(b_iso, ent_v)]
                doc: dict = {"key": {"bucket": b_iso, "entity": ent_v}, "doc_count": len(items)}
                for sub_name, sub_spec in sub.items():
                    doc[sub_name] = _eval_agg(items, sub_spec, omit_overflow_meta=self.omit_overflow_meta)
                buckets.append(doc)
            return {
                "timed_out": False,
                "_shards": {"total": 1, "successful": 1, "failed": 0},
                "hits": {"total": {"value": len(matched)}},
                "aggregations": {"buckets": {"buckets": buckets}},
            }

        matched_sorted = sorted(matched, key=lambda x: x["@timestamp"])
        sa = kwargs.get("search_after")
        start_idx = int(sa[0]) + 1 if sa else 0
        page = matched_sorted[start_idx : start_idx + size]
        return {
            "pit_id": (kwargs.get("pit") or {}).get("id", "pit"),
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "failed": 0},
            "hits": {
                "total": {"value": len(matched)},
                "hits": [
                    {"_id": item["_id"], "sort": [start_idx + idx, 0], "_source": item}
                    for idx, item in enumerate(page)
                ],
            },
        }


class TestBatch2B4AggregationReliability(unittest.TestCase):

    def test_1_and_2_evaluate_terms_completeness_states(self):
        # 1. Under cap without overflow -> complete
        self.assertEqual(
            evaluate_terms_completeness(
                {"buckets": [{"key": "a", "doc_count": 1}], "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0},
                100,
            )["status"],
            "complete",
        )
        # At configured cap (100) WITH explicit sum_other_doc_count == 0 -> STILL complete (not false positive!)
        at_cap_exact = evaluate_terms_completeness(
            {"buckets": [{"key": f"k{i}", "doc_count": 1} for i in range(100)], "sum_other_doc_count": 0, "doc_count_error_upper_bound": 0},
            100,
        )
        self.assertEqual(at_cap_exact["status"], "complete")

        # 2. At cap (100) WITHOUT sum_other_doc_count -> completeness unknown (NEVER claim complete!)
        at_cap_unverified = evaluate_terms_completeness(
            {"buckets": [{"key": f"k{i}", "doc_count": 1} for i in range(100)]},
            100,
        )
        self.assertEqual(at_cap_unverified["status"], "unknown")
        self.assertEqual(at_cap_unverified["reason"], "bucket_limit_without_overflow_metadata")

        # Confirmed truncation via sum_other_doc_count > 0
        trunc = evaluate_terms_completeness(
            {"buckets": [{"key": "k0", "doc_count": 5}], "sum_other_doc_count": 12, "doc_count_error_upper_bound": 0},
            100,
        )
        self.assertEqual(trunc["status"], "truncated")
        self.assertEqual(trunc["sum_other_doc_count"], 12)

        # Confirmed truncation via cardinality > returned buckets when overflow metadata omitted
        card_trunc = evaluate_terms_completeness(
            {"buckets": [{"key": f"k{i}", "doc_count": 1} for i in range(100)]},
            100,
            cardinality_value=142,
        )
        self.assertEqual(card_trunc["status"], "truncated")

        # Shard failure / timeout / doc_count_error_upper_bound -> unknown
        self.assertEqual(evaluate_terms_completeness({"buckets": []}, 100, timed_out=True)["status"], "unknown")
        self.assertEqual(evaluate_terms_completeness({"buckets": []}, 100, shard_failures=1)["status"], "unknown")
        self.assertEqual(
            evaluate_terms_completeness(
                {"buckets": [{"key": "a", "doc_count": 2}], "sum_other_doc_count": 0, "doc_count_error_upper_bound": 3},
                100,
            )["status"],
            "unknown",
        )

    def test_3_and_8_distinct_set_truncation_privacy_and_sanitized_diagnostics(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        secret_cmd = "SECRET_HIGH_CARD_CMDLINE_001"
        docs = []
        # Create 105 distinct processes for alice in ONE 15m window -> peer_procs (size 100) truncates!
        for i in range(105):
            docs.append({
                "_id": f"p-{i}",
                "@timestamp": (t0 + timedelta(seconds=10 + i)).isoformat(),
                "event": {"code": "1"},
                "host": {"name": "ws-build-01"},
                "winlog": {
                    "event_data": {
                        "User": r"velox\alice_builder",
                        "Image": rf"C:\tools\proc_{i:03d}.exe",
                        "CommandLine": f"proc_{i:03d}.exe --secret {secret_cmd}",
                    }
                },
            })
        es = _ReliableESSimulator(
            {"sysmon_windows": docs},
            {
                "sysmon_windows": [
                    "@timestamp", "event.code", "host.name",
                    "winlog.event_data.User", "winlog.event_data.Image", "winlog.event_data.CommandLine",
                ]
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "dist_trunc.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            rel = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            agg = AggregationEngine(es_client=es, feature_store=fs, entity_registry=reg, relationship_engine=rel)

            with self.assertLogs("extraction.aggregation_engine", level="WARNING") as logs:
                out = agg.run_slice_aggregations("sysmon_windows", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30))

            self.assertEqual(out.completeness_status, "truncated")
            self.assertFalse(out.partial)
            self.assertTrue(any(d["behavioral_dimension"] == "unique_processes" and d["completeness"] == "truncated" for d in out.incomplete_dimensions))
            # Sanitized diagnostic logs & dict NEVER expose raw user, host, process name, or cmdline
            joined_logs = "\n".join(logs.output)
            self.assertIn("source=sysmon_windows", joined_logs)
            self.assertIn("unique_processes", joined_logs)
            self.assertNotIn("alice_builder", joined_logs)
            self.assertNotIn("ws-build-01", joined_logs)
            self.assertNotIn(secret_cmd, joined_logs)
            self.assertNotIn("proc_001.exe", str(out.incomplete_dimensions))

            wins = fs.get_behavioral_windows("sysmon_windows", "user", entity_id=r"velox\alice_builder")
            self.assertEqual(len(wins), 1)
            comp = wins[0]["aggregation_completeness"]
            self.assertEqual(comp["overall"], "incomplete")
            self.assertEqual(comp["dimensions"]["unique_processes"]["status"], "truncated")
            self.assertEqual(comp["dimensions"]["unique_processes"]["sum_other_doc_count"], 5)
            self.assertEqual(wins[0]["distinct_counts"]["unique_processes"], 105)

            # Bounded distinct set stores 100 hashes, and zero raw cmdlines/schema violations in SQLite
            with closing(sqlite3.connect(db_path)) as conn:
                cnt = conn.execute("SELECT COUNT(*) FROM entity_window_distinct_sets WHERE metric_name='unique_processes' AND entity_type='user'").fetchone()[0]
                self.assertEqual(cnt, 100)
                dump = str(conn.execute("SELECT agg_distinct_counts_json FROM entity_behavioral_windows").fetchall())
            self.assertNotIn(secret_cmd, dump)
            self.assertNotIn("proc_001.exe", dump)

    def test_4_parent_child_25x25_truncation_preserves_valid_chains_and_marks_incomplete(self):
        t0 = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)
        docs = []
        # 26 distinct parent executables + 1 suspicious outlook->powershell chain (sorted last or mid)
        for i in range(26):
            docs.append({
                "_id": f"pc-{i}",
                "@timestamp": (t0 + timedelta(seconds=i + 1)).isoformat(),
                "event": {"code": "1"},
                "host": {"name": "ws-pc-01"},
                "winlog": {
                    "event_data": {
                        "User": r"velox\pc_user",
                        "ParentImage": rf"C:\app\parent_{i:02d}.exe",
                        "Image": rf"C:\app\child_{i:02d}.exe",
                    }
                },
            })
        docs.append({
            "_id": "pc-susp",
            "@timestamp": (t0 + timedelta(seconds=30)).isoformat(),
            "event": {"code": "1"},
            "host": {"name": "ws-pc-01"},
            "winlog": {
                "event_data": {
                    "User": r"velox\pc_user",
                    "ParentImage": r"C:\Office\OUTLOOK.EXE",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                }
            },
        })
        # Make suspicious pair occur twice so top-25 parent agg keeps it while still overflowing 27 -> 25
        docs.append({
            "_id": "pc-susp-2",
            "@timestamp": (t0 + timedelta(seconds=31)).isoformat(),
            "event": {"code": "1"},
            "host": {"name": "ws-pc-01"},
            "winlog": {
                "event_data": {
                    "User": r"velox\pc_user",
                    "ParentImage": r"C:\Office\OUTLOOK.EXE",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                }
            },
        })
        es = _ReliableESSimulator(
            {"sysmon_windows": docs},
            {
                "sysmon_windows": [
                    "@timestamp", "event.code", "host.name",
                    "winlog.event_data.User", "winlog.event_data.Image", "winlog.event_data.ParentImage",
                ]
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "pc_trunc.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            rel = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            out = AggregationEngine(es_client=es, feature_store=fs, entity_registry=reg, relationship_engine=rel).run_slice_aggregations(
                "sysmon_windows", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )

            self.assertEqual(out.completeness_status, "truncated")
            self.assertTrue(
                any(
                    d["sub_aggregation"] == "peer_parent_child.parents" and d["behavioral_dimension"] == "unique_parent_child_chains"
                    for d in out.incomplete_dimensions
                )
            )
            wins = fs.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-pc-01")
            self.assertEqual(len(wins), 1)
            # Suspicious parent-child chain count from exact ES filter agg IS preserved!
            self.assertEqual(wins[0]["counters"]["suspicious_parent_child_chains"], 2)
            # And valid returned chains were still stored alongside incomplete metadata
            self.assertEqual(wins[0]["distinct_counts"]["unique_parent_child_chains"], 25)
            self.assertEqual(wins[0]["aggregation_completeness"]["dimensions"]["unique_parent_child_chains"]["status"], "truncated")
            # Process list (< 100) remained complete, so unique_processes was NOT falsely flagged incomplete!
            self.assertNotIn("unique_processes", wins[0]["aggregation_completeness"]["dimensions"])

    def test_5_to_7_and_10_novelty_safety_incomplete_history_vs_events_pit_and_rule_behaviors(self):
        t_start = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)
        sys_docs = []
        auth_docs = []

        # Build 6 complete prior 15m windows [08:00 .. 09:30) for alice, bob_trunc, carol_host_trunc, and dave_clean
        for w in range(6):
            wt = t_start + timedelta(minutes=15 * w + 1)
            for u, h in (
                (r"velox\alice_clean", "ws-alice"),
                (r"velox\bob_proc_trunc", "ws-bob"),
                (r"velox\carol_host_trunc", "ws-carol-01"),
            ):
                sys_docs.append({
                    "_id": f"base-{w}-{u}",
                    "@timestamp": wt.isoformat(),
                    "event": {"code": "1"},
                    "host": {"name": h},
                    "winlog": {"event_data": {"User": u, "Image": r"C:\Windows\System32\notepad.exe"}},
                })
                auth_docs.append({
                    "_id": f"auth-base-{w}-{u}",
                    "@timestamp": wt.isoformat(),
                    "event": {"code": "4624", "category": ["authentication"], "outcome": "success"},
                    "host": {"name": h},
                    "winlog": {"event_data": {"TargetUserName": u, "LogonType": "2"}},
                    "source": {"ip": "10.1.1.10"},
                })

        # Window 6 [09:30, 09:45):
        # - bob_proc_trunc executes 105 distinct processes (truncated at 100! top 100 have doc_count=2, 5 tail procs incl. omitted_tool.exe have doc_count=1)
        # - carol_host_trunc logs on to 105 distinct hosts (truncated at 100! tail host host-103 omitted by top 100)
        w6 = t_start + timedelta(minutes=15 * 6 + 1)
        for i in range(105):
            copies = 2 if i < 100 else 1
            pname = rf"C:\apps\proc_{i:03d}.exe" if i != 103 else r"C:\apps\omitted_tool.exe"
            for c in range(copies):
                sys_docs.append({
                    "_id": f"bob-trunc-{i}-{c}",
                    "@timestamp": (w6 + timedelta(seconds=i + c * 0.1)).isoformat(),
                    "event": {"code": "1"},
                    "host": {"name": "ws-bob"},
                    "winlog": {"event_data": {"User": r"velox\bob_proc_trunc", "Image": pname}},
                })
            hname = f"srv-{i:03d}" if i != 103 else "srv-omitted-103"
            for c in range(copies):
                auth_docs.append({
                    "_id": f"carol-trunc-{i}-{c}",
                    "@timestamp": (w6 + timedelta(seconds=i + c * 0.1)).isoformat(),
                    "event": {"code": "4624", "category": ["authentication"], "outcome": "success"},
                    "host": {"name": hname},
                    "winlog": {"event_data": {"TargetUserName": r"velox\carol_host_trunc", "LogonType": "3"}},
                    "source": {"ip": "10.1.1.20"},
                })

        # Window 7 [10:00, 10:15):
        # - alice_clean runs brand-new genuinely unseen `powershell.exe` -> MUST still trigger new_process_execution!
        # - bob_proc_trunc runs `omitted_tool.exe` (which ACTUALLY already ran in w6, truncated!) -> MUST NOT fire false new_process_execution in es_aggregation!
        # - bob_proc_trunc accesses brand-new host `ws-new-for-bob` -> his HOST history was complete -> SHOULD trigger new_host_access!
        # - carol_host_trunc accesses `srv-omitted-103` (which ACTUALLY already saw in w6, truncated!) -> MUST NOT fire false new_host_access!
        w7 = t_start + timedelta(minutes=15 * 8 + 1)
        sys_docs.append({
            "_id": "alice-new-proc",
            "@timestamp": w7.isoformat(),
            "event": {"code": "1"},
            "host": {"name": "ws-alice"},
            "winlog": {"event_data": {"User": r"velox\alice_clean", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"}},
        })
        sys_docs.append({
            "_id": "bob-reexec-omitted",
            "@timestamp": w7.isoformat(),
            "event": {"code": "1"},
            "host": {"name": "ws-bob"},
            "winlog": {"event_data": {"User": r"velox\bob_proc_trunc", "Image": r"C:\apps\omitted_tool.exe"}},
        })
        auth_docs.append({
            "_id": "bob-new-host",
            "@timestamp": w7.isoformat(),
            "event": {"code": "4624", "category": ["authentication"], "outcome": "success"},
            "host": {"name": "ws-new-for-bob"},
            "winlog": {"event_data": {"TargetUserName": r"velox\bob_proc_trunc", "LogonType": "10"}},
            "source": {"ip": "10.1.1.10"},
        })
        auth_docs.append({
            "_id": "carol-reaccess-omitted",
            "@timestamp": w7.isoformat(),
            "event": {"code": "4624", "category": ["authentication"], "outcome": "success"},
            "host": {"name": "srv-omitted-103"},
            "winlog": {"event_data": {"TargetUserName": r"velox\carol_host_trunc", "LogonType": "3"}},
            "source": {"ip": "10.1.1.20"},
        })

        es = _ReliableESSimulator(
            {"sysmon_windows": sys_docs, "authentication": auth_docs},
            {
                "sysmon_windows": ["@timestamp", "event.code", "host.name", "winlog.event_data.User", "winlog.event_data.Image"],
                "authentication": ["@timestamp", "event.code", "event.outcome", "host.name", "winlog.event_data.TargetUserName", "winlog.event_data.LogonType", "source.ip"],
            },
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            agg_db, agg_cp = tmp_path / "agg.db", tmp_path / "agg_cp.db"
            pit_db, pit_cp = tmp_path / "pit.db", tmp_path / "pit_cp.db"

            scope_common = dict(
                source_ids=("sysmon_windows", "authentication"),
                mode="historical_hunt",
                checks=("lateral_and_endpoint", "auth_failures"),
                start_time=t_start - timedelta(minutes=15),
                end_time=w7 + timedelta(minutes=15),
                incremental=False,
            )

            job_agg = AnalysisRunner(
                analytics_db_path=agg_db,
                checkpoint_db_path=agg_cp,
                hmac_key=TEST_HMAC_KEY,
                es_client=es,
            ).start_job(AnalysisScope(**scope_common, query_strategy="auto"), background=False)

            job_pit = AnalysisRunner(
                analytics_db_path=pit_db,
                checkpoint_db_path=pit_cp,
                hmac_key=TEST_HMAC_KEY,
                es_client=es,
            ).start_job(AnalysisScope(**scope_common, query_strategy="events_pit"), background=False)

            self.assertEqual(job_agg["status"], "completed")
            self.assertEqual(job_pit["status"], "completed")
            self.assertEqual(job_agg["source_summaries"]["sysmon_windows"]["aggregation_completeness"]["status"], "truncated")
            self.assertEqual(job_agg["source_summaries"]["authentication"]["aggregation_completeness"]["status"], "truncated")
            self.assertGreaterEqual(job_agg["novelty_suppressed_due_to_incomplete_history"]["new_process_execution"], 1)
            self.assertGreaterEqual(job_agg["novelty_suppressed_due_to_incomplete_history"]["new_host_access"], 1)

            fs_agg = FeatureStore(db_path=agg_db, hmac_key=TEST_HMAC_KEY)
            alice_h = fs_agg.hash_identifier(r"velox\alice_clean", "entity")
            bob_h = fs_agg.hash_identifier(r"velox\bob_proc_trunc", "entity")
            carol_h = fs_agg.hash_identifier(r"velox\carol_host_trunc", "entity")

            def _anoms(dbp: Path, ehash: str, atype: str) -> list[str]:
                with closing(sqlite3.connect(dbp)) as conn:
                    return [
                        r[0]
                        for r in conn.execute(
                            "SELECT window_start FROM anomalies WHERE entity_key_hash = ? AND anomaly_type = ?",
                            (ehash, atype),
                        ).fetchall()
                    ]

            w7_start_iso = (t_start + timedelta(minutes=15 * 8)).isoformat()
            # Alice's history was completely clean -> triggers new_process_execution in BOTH es_aggregation and events_pit!
            self.assertIn(w7_start_iso, _anoms(agg_db, alice_h, "new_process_execution"))
            self.assertIn(w7_start_iso, _anoms(pit_db, alice_h, "new_process_execution"))

            # Bob's truncated prior process history -> NO false new_process_execution in w7 in EITHER strategy!
            self.assertNotIn(w7_start_iso, _anoms(agg_db, bob_h, "new_process_execution"))
            self.assertNotIn(w7_start_iso, _anoms(pit_db, bob_h, "new_process_execution"))

            # Bob's HOST history was complete -> unrelated new_host_access on ws-new-for-bob STILL fires!
            self.assertIn(w7_start_iso, _anoms(agg_db, bob_h, "new_host_access"))

            # Carol's truncated prior host history -> NO false new_host_access in w7 in EITHER strategy!
            self.assertNotIn(w7_start_iso, _anoms(agg_db, carol_h, "new_host_access"))
            self.assertNotIn(w7_start_iso, _anoms(pit_db, carol_h, "new_host_access"))

    def test_7b_newly_discovered_host_suppressed_when_org_history_incomplete_and_endpoint_recon_uncertainty(self):
        # Verify RuleEngine + AnalysisRunner handling of incomplete org host history & degraded discovery completeness
        t_start = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        # Span 3 days cleanly so newly_discovered_host cold-start thresholds (12 windows, 2 days, 2 hosts) are met
        auth_docs = []
        for day_off, hname in ((0, "org-h1"), (1, "org-h2"), (2, "org-h3")):
            for step in range(6):
                ts = t_start + timedelta(days=day_off, minutes=15 * step + 1)
                auth_docs.append({
                    "_id": f"org-{day_off}-{step}",
                    "@timestamp": ts.isoformat(),
                    "event": {"code": "4624", "category": ["authentication"], "outcome": "success"},
                    "host": {"name": hname},
                    "winlog": {"event_data": {"TargetUserName": r"velox\orguser", "LogonType": "2"}},
                    "source": {"ip": "10.2.2.2"},
                })
        # New host on Day 3
        new_ts = t_start + timedelta(days=3, minutes=1)
        auth_docs.append({
            "_id": "org-new-host",
            "@timestamp": new_ts.isoformat(),
            "event": {"code": "4624", "category": ["authentication"], "outcome": "success"},
            "host": {"name": "brand-new-host-99"},
            "winlog": {"event_data": {"TargetUserName": r"velox\orguser", "LogonType": "2"}},
            "source": {"ip": "10.2.2.2"},
        })
        # Simulate ES timeout on Day 1 slice [2026-12-02, 2026-12-03) while Day 0, Day 2, Day 3 succeed
        es = _ReliableESSimulator(
            {"authentication": auth_docs},
            {"authentication": ["@timestamp", "event.code", "event.outcome", "host.name", "winlog.event_data.TargetUserName", "winlog.event_data.LogonType", "source.ip"]},
            fail_slices={"authentication": {'"gte": "2026-12-02T00:00:00+00:00"'}},
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_p = Path(tmp) / "org_inc.db"
            cp_p = Path(tmp) / "org_inc_cp.db"
            runner = AnalysisRunner(
                analytics_db_path=db_p,
                checkpoint_db_path=cp_p,
                hmac_key=TEST_HMAC_KEY,
                es_client=es,
            )
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="historical_hunt",
                    checks=("lateral_and_endpoint",),
                    start_time=t_start,
                    end_time=t_start + timedelta(days=3, hours=1),
                    incremental=False,
                    query_strategy="auto",
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["source_summaries"]["authentication"]["status"], "partial")
            self.assertEqual(job["source_summaries"]["authentication"]["partial_slices"], 1)
            self.assertGreaterEqual(job["novelty_suppressed_due_to_incomplete_history"]["newly_discovered_host"], 1)
            with closing(sqlite3.connect(db_p)) as conn:
                ndh = conn.execute("SELECT COUNT(*) FROM anomalies WHERE anomaly_type='newly_discovered_host'").fetchone()[0]
            self.assertEqual(ndh, 0)

        # Direct RuleEngine verification for endpoint_reconnaissance_command with incomplete discovery context
        re_engine = RuleEngine()
        sample_win = {
            "source_id": "sysmon_windows",
            "entity_type": "user",
            "entity_key_hash": "a" * 64,
            "window_start": "2026-12-01T10:00:00+00:00",
            "window_end": "2026-12-01T10:15:00+00:00",
            "event_count": 5,
            "counters": {"discovery_command_executions": 4, "discovery_account_commands": 2, "discovery_network_commands": 2},
            "distinct_counts": {"unique_discovery_categories": 2},
        }
        hits = re_engine.evaluate_window(
            sample_win,
            context=BehavioralRuleContext(discovery_completeness="truncated"),
        )
        recon_hits = [h for h in hits if h.anomaly_type == "endpoint_reconnaissance_command"]
        self.assertEqual(len(recon_hits), 1)
        self.assertLessEqual(recon_hits[0].confidence, 0.58)
        self.assertEqual(recon_hits[0].baseline_comparison["aggregation_completeness"]["status"], "truncated")

    def test_9_backward_compatibility_with_legacy_feature_store_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            u_hash = fs.hash_identifier("legacy_user", "entity")
            now_iso = "2026-12-01T10:00:00+00:00"
            end_iso = "2026-12-01T10:15:00+00:00"

            # Insert legacy 'events' row (no __completeness__) and legacy 'es_aggregation' row (no __completeness__)
            with fs.db_session() as conn:
                conn.execute("""
                    INSERT INTO entity_behavioral_windows (
                        source_id, entity_type, entity_key_hash,
                        window_minutes, window_start, window_end,
                        event_count, counters_json, extremes_json,
                        agg_distinct_counts_json, aggregation_origin,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, ("sysmon_windows", "user", u_hash, 15, now_iso, end_iso, 3, '{"process_events": 3}', '{}', '{}', 'events', now_iso, now_iso))
                conn.execute("""
                    INSERT INTO entity_behavioral_windows (
                        source_id, entity_type, entity_key_hash,
                        window_minutes, window_start, window_end,
                        event_count, counters_json, extremes_json,
                        agg_distinct_counts_json, aggregation_origin,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, ("authentication", "user", u_hash, 15, now_iso, end_iso, 2, '{"authentication_events": 2}', '{}', '{"unique_hosts": 4}', 'es_aggregation', now_iso, now_iso))

            ev_wins = fs.get_behavioral_windows("sysmon_windows", "user", entity_key_hash=u_hash)
            self.assertEqual(ev_wins[0]["aggregation_completeness"]["overall"], "complete")

            ag_wins = fs.get_behavioral_windows("authentication", "user", entity_key_hash=u_hash)
            self.assertEqual(ag_wins[0]["aggregation_completeness"]["overall"], "unknown")
            self.assertTrue(ag_wins[0]["aggregation_completeness"].get("legacy_unverified"))
            self.assertEqual(ag_wins[0]["distinct_counts"]["unique_hosts"], 4)

            # AnalyticsQueries also safely ignores __completeness__ in modern rows while keeping numeric distinct counts
            fs.upsert_aggregation_windows(
                source_id="authentication",
                window_minutes=15,
                rows=[{
                    "entity_type": "user",
                    "entity_key_hash": u_hash,
                    "window_start": "2026-12-01T10:15:00+00:00",
                    "window_end": "2026-12-01T10:30:00+00:00",
                    "event_count": 5,
                    "counters": {"authentication_events": 5},
                    "distinct_counts": {"unique_hosts": 7},
                    "completeness": {
                        "overall": "incomplete",
                        "slice_partial": False,
                        "dimensions": {"unique_hosts": {"status": "truncated", "sub_aggregation": "peer_hosts"}},
                    },
                }],
            )
            aq = AnalyticsQueryService(db_path=db_path)
            q_wins = aq.get_entity_features(u_hash, source_id="authentication", window_minutes=15)
            self.assertEqual(len(q_wins), 2)
            self.assertEqual(q_wins[-1]["distinct_counts"]["unique_hosts"], 7)


if __name__ == "__main__":
    unittest.main()
