"""
Cross-strategy behavioral aggregation parity tests for Sprint 2 Batch 2B.2:
Compares equivalent synthetic Windows Sysmon, Linux Sysmon, and PowerShell telemetry
processed through:
  1. events_pit (EventNormalizer + FeatureAggregator / AnalysisRunner)
  2. es_aggregation (AggregationEngine / AnalysisRunner query_strategy="aggregation_first")

Validates parity across:
- Discovery-command categories (account, domain, network, host, service) + benign negatives
- Script execution indicators (PowerShell, Windows interpreters, Linux shells) + unique executables
- Suspicious parent-child chains (no cross-document pairing, missing-parent safety, unique_parent_child_chains)
- End-to-end rules, user/host/process relationships, zero raw cmdlines, and zero processed_events bloat
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest

from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from extraction.aggregation_engine import AggregationEngine
from extraction.source_registry import get_source
from features.feature_aggregator import FeatureAggregator
from normalization.event_normalizer import EventNormalizer
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2b2-behavioral-parity-hmac-32b!"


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
        if not isinstance(val, str):
            return False
        return str(phrase).casefold() in val.casefold()
    if "wildcard" in clause:
        field, spec = next(iter(clause["wildcard"].items()))
        pattern = str(spec["value"] if isinstance(spec, dict) else spec).casefold()
        val = _es_get(doc, field)
        if not isinstance(val, str):
            return False
        val_l = val.casefold()
        if pattern.startswith("*"):
            return val_l.endswith(pattern[1:])
        return val_l == pattern
    return True


def _eval_agg(items: list[dict], spec: dict) -> dict:
    if "filter" in spec:
        sub_items = [x for x in items if _es_match(x, spec["filter"])]
        out: dict = {"doc_count": len(sub_items)}
        for k, v in (spec.get("aggs") or {}).items():
            out[k] = _eval_agg(sub_items, v)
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
        ordered = sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:size]
        child_aggs = spec.get("aggs") or {}
        buckets = []
        for k, sub_items in ordered:
            bdoc: dict = {"key": k, "doc_count": len(sub_items)}
            for ck, cspec in child_aggs.items():
                bdoc[ck] = _eval_agg(sub_items, cspec)
            buckets.append(bdoc)
        return {"buckets": buckets}
    return {}


class _ParityESSimulator:
    """In-memory ES simulator supporting nested terms sub-aggs and PIT search_after."""

    def __init__(
        self,
        events_by_source: dict[str, list[dict]],
        fields_by_source: dict[str, list[str]],
        field_types: dict[str, dict] | None = None,
    ):
        self.events_by_source = events_by_source
        self.fields_by_source = fields_by_source
        self.field_types = field_types or {}

    @staticmethod
    def _sid(index: str) -> str:
        mapping = {
            "logs-windows.sysmon_operational-default": "sysmon_windows",
            "logs-sysmon_linux.log-default": "linux_sysmon",
            "logs-windows.powershell_operational-default": "powershell",
            "logs-system.security-default": "authentication",
        }
        return mapping.get(index, "sysmon_windows")

    def field_caps(self, index: str, fields: list[str], **_kwargs):
        avail = set(self.fields_by_source.get(self._sid(index), []))
        return {
            "fields": {
                f: self.field_types.get(f, {"keyword": {"type": "keyword", "searchable": True, "aggregatable": True}})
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
        matched = [ev for ev in self.events_by_source.get(sid, []) if _es_match(ev, query)]

        size = kwargs.get("size", 10)
        if size == 0 and "aggs" in kwargs:
            aggs = kwargs["aggs"] or {}
            if "buckets" not in aggs:
                return {
                    "timed_out": False,
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "hits": {"total": {"value": len(matched)}},
                    "aggregations": {},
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
                    doc[sub_name] = _eval_agg(items, sub_spec)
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


def _distinct_hashes(db_path: Path, source_id: str, entity_type: str, entity_hash: str, metric: str) -> set[str]:
    with closing(sqlite3.connect(db_path)) as conn:
        return {
            r[0]
            for r in conn.execute(
                """
                SELECT value_hash
                FROM entity_window_distinct_sets
                WHERE source_id = ? AND entity_type = ? AND entity_key_hash = ? AND metric_name = ?
                """,
                (source_id, entity_type, entity_hash, metric),
            ).fetchall()
        }


class TestBatch2B2BehavioralAggregationParity(unittest.TestCase):

    def test_discovery_commands_all_5_categories_and_benign_negatives_cross_strategy(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        secret_tok = "SECRET_CMDLINE_SHOULD_NOT_PERSIST_9876"

        win_docs = [
            # All 5 categories on Windows via binary + cmdline
            {
                "_id": "w-acc", "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-recon"},
                "winlog": {"event_data": {"User": r"velox\alice", "Image": r"C:\Windows\System32\whoami.exe", "CommandLine": f"whoami /all {secret_tok}"}},
            },
            {
                "_id": "w-dom-netgrp", "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-recon"},
                "winlog": {"event_data": {"User": r"velox\alice", "Image": r"C:\Windows\System32\net.exe", "CommandLine": f'net group "Domain Admins" /domain {secret_tok}'}},
            },
            {
                "_id": "w-net", "@timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-recon"},
                "winlog": {"event_data": {"User": r"velox\alice", "Image": r"C:\Windows\System32\ipconfig.exe", "CommandLine": f"ipconfig /all {secret_tok}"}},
            },
            {
                "_id": "w-host", "@timestamp": (t0 + timedelta(minutes=4)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-recon"},
                "winlog": {"event_data": {"User": r"velox\alice", "Image": r"C:\Windows\System32\systeminfo.exe", "CommandLine": f"systeminfo {secret_tok}"}},
            },
            {
                "_id": "w-svc", "@timestamp": (t0 + timedelta(minutes=5)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-recon"},
                "winlog": {"event_data": {"User": r"velox\alice", "Image": r"C:\Windows\System32\sc.exe", "CommandLine": f"sc query state= all {secret_tok}"}},
            },
            # Benign negatives (MUST NOT trigger discovery!)
            {
                "_id": "w-benign-use", "@timestamp": (t0 + timedelta(minutes=6)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-benign"},
                "winlog": {"event_data": {"User": r"velox\bob", "Image": r"C:\Windows\System32\net.exe", "CommandLine": r"net use Z: \\fileserver\share"}},
            },
            {
                "_id": "w-benign-localgrp", "@timestamp": (t0 + timedelta(minutes=7)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-benign"},
                "winlog": {"event_data": {"User": r"velox\bob", "Image": r"C:\Windows\System32\net.exe", "CommandLine": "net group Developers"}},
            },
            {
                "_id": "w-benign-py", "@timestamp": (t0 + timedelta(minutes=8)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-benign"},
                "winlog": {"event_data": {"User": r"velox\bob", "Image": r"C:\Python311\python.exe", "CommandLine": "python.exe app.py --id 42"}},
            },
        ]
        lin_docs = [
            {
                "_id": "l-dom", "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"category": ["process"]}, "host": {"name": "lin-recon"}, "user": {"name": "carol_lin"},
                "process": {"executable": "/usr/bin/ldapsearch", "command_line": f"ldapsearch -x {secret_tok}"},
            },
            {
                "_id": "l-svc", "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"category": ["process"]}, "host": {"name": "lin-recon"}, "user": {"name": "carol_lin"},
                "process": {"executable": "/usr/bin/systemctl", "command_line": f"systemctl list-units {secret_tok}"},
            },
            {
                "_id": "l-benign", "@timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "event": {"category": ["process"]}, "host": {"name": "lin-benign"}, "user": {"name": "dave_lin"},
                "process": {"executable": "/usr/bin/python3", "command_line": "python3 worker.py --port 8000"},
            },
        ]

        es = _ParityESSimulator(
            {"sysmon_windows": win_docs, "linux_sysmon": lin_docs},
            {
                "sysmon_windows": ["@timestamp", "event.code", "host.name", "winlog.event_data.Image", "winlog.event_data.CommandLine", "winlog.event_data.User"],
                "linux_sysmon": ["@timestamp", "event.category", "host.name", "user.name", "process.executable", "process.command_line"],
            },
            field_types={
                "winlog.event_data.CommandLine": {"text": {"type": "text", "searchable": True, "aggregatable": False}},
                "process.command_line": {"text": {"type": "text", "searchable": True, "aggregatable": False}},
            },
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            agg_db, agg_cp = Path(tmpdir) / "agg.db", Path(tmpdir) / "agg_cp.db"
            pit_db, pit_cp = Path(tmpdir) / "pit.db", Path(tmpdir) / "pit_cp.db"

            r_agg = AnalysisRunner(analytics_db_path=agg_db, checkpoint_db_path=agg_cp, hmac_key=TEST_HMAC_KEY, es_client=es)
            r_pit = AnalysisRunner(analytics_db_path=pit_db, checkpoint_db_path=pit_cp, hmac_key=TEST_HMAC_KEY, es_client=es)

            scope_args = dict(
                source_ids=("sysmon_windows", "linux_sysmon"),
                mode="historical_hunt",
                checks=("lateral_and_endpoint",),
                start_time=t0 - timedelta(minutes=15),
                end_time=t0 + timedelta(minutes=30),
                incremental=False,
            )
            j_agg = r_agg.start_job(AnalysisScope(**scope_args, query_strategy="aggregation_first"), background=False)
            j_pit = r_pit.start_job(AnalysisScope(**scope_args, query_strategy="events_pit"), background=False)
            self.assertEqual(j_agg["status"], "completed")
            self.assertEqual(j_pit["status"], "completed")
            self.assertEqual(j_agg["source_summaries"]["sysmon_windows"]["mode_used"], "es_aggregation")
            self.assertEqual(j_pit["source_summaries"]["sysmon_windows"]["mode_used"], "events_pit")

            fs_a = FeatureStore(db_path=agg_db, hmac_key=TEST_HMAC_KEY)
            fs_p = FeatureStore(db_path=pit_db, hmac_key=TEST_HMAC_KEY)

            for sid, etype, eid in (
                ("sysmon_windows", "user", r"velox\alice"),
                ("sysmon_windows", "host", "ws-recon"),
                ("linux_sysmon", "user", "carol_lin"),
                ("linux_sysmon", "host", "lin-recon"),
            ):
                aw = fs_a.get_behavioral_windows(sid, etype, entity_id=eid)[0]
                pw = fs_p.get_behavioral_windows(sid, etype, entity_id=eid)[0]
                for key in (
                    "discovery_command_executions",
                    "discovery_account_commands",
                    "discovery_domain_commands",
                    "discovery_network_commands",
                    "discovery_host_commands",
                    "discovery_service_commands",
                ):
                    self.assertEqual(aw["counters"].get(key, 0), pw["counters"].get(key, 0), f"{sid}/{etype}/{eid} {key}")
                ehash = fs_a.hash_identifier(eid, "entity")
                self.assertEqual(
                    _distinct_hashes(agg_db, sid, etype, ehash, "unique_discovery_categories"),
                    _distinct_hashes(pit_db, sid, etype, ehash, "unique_discovery_categories"),
                )

            # Benign users/hosts MUST have 0 discovery indicators in both strategies
            for sid, eid in (("sysmon_windows", r"velox\bob"), ("linux_sysmon", "dave_lin")):
                aw = fs_a.get_behavioral_windows(sid, "user", entity_id=eid)[0]
                pw = fs_p.get_behavioral_windows(sid, "user", entity_id=eid)[0]
                self.assertEqual(aw["counters"].get("discovery_command_executions", 0), 0)
                self.assertEqual(pw["counters"].get("discovery_command_executions", 0), 0)

            # Both pipelines trigger endpoint_reconnaissance_command identically for user & host entities
            # (documented aggregation limit: es_aggregation emits user/host/network entities, not coarse process rows)
            with closing(sqlite3.connect(agg_db)) as ca, closing(sqlite3.connect(pit_db)) as cp:
                agg_anoms = {(r[0], r[1]) for r in ca.execute("SELECT entity_type, source_id FROM anomalies WHERE anomaly_type='endpoint_reconnaissance_command'").fetchall()}
                pit_anoms_all = {(r[0], r[1]) for r in cp.execute("SELECT entity_type, source_id FROM anomalies WHERE anomaly_type='endpoint_reconnaissance_command'").fetchall()}
                self.assertEqual(agg_anoms, {r for r in pit_anoms_all if r[0] in {"user", "host"}})
                self.assertGreaterEqual(len(agg_anoms), 2)
                self.assertEqual(ca.execute("SELECT COUNT(*) FROM processed_events").fetchone()[0], 0)
                tables = [r[0] for r in ca.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                dump = "\n".join(str(ca.execute(f"SELECT * FROM {t}").fetchall()) for t in tables)
            self.assertNotIn(secret_tok, dump)

    def test_powershell_and_script_execution_cross_strategy_parity(self):
        t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        ps_docs = [
            # PowerShell Operational event omitting process.name (defaults to powershell.exe via PowerShellAdapter)
            {
                "_id": "ps1", "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "4104"},
                "host": {"name": "ws-ps-01"},
                "user": {"name": r"velox\erin"},
                "process": {"parent": {"name": "winword.exe"}, "command_line": "Get-ADUser -Filter *"},
            },
            # PowerShell Operational event with explicit process.executable
            {
                "_id": "ps2", "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"code": "4104"},
                "host": {"name": "ws-ps-01"},
                "user": {"name": r"velox\erin"},
                "process": {
                    "executable": r"C:\Program Files\PowerShell\7\pwsh.exe",
                    "name": "pwsh.exe",
                    "parent": {"name": "explorer.exe"},
                    "command_line": "Write-Output ok",
                },
            },
        ]
        es = _ParityESSimulator(
            {"powershell": ps_docs},
            {
                "powershell": [
                    "@timestamp", "event.code", "host.name", "user.name",
                    "process.name", "process.executable", "process.parent.name", "process.command_line",
                ]
            },
            field_types={
                "process.command_line": {"text": {"type": "text", "searchable": True, "aggregatable": False}},
            },
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            agg_db, agg_cp = Path(tmpdir) / "ps_agg.db", Path(tmpdir) / "ps_agg_cp.db"
            pit_db, pit_cp = Path(tmpdir) / "ps_pit.db", Path(tmpdir) / "ps_pit_cp.db"

            scope = AnalysisScope(
                source_ids=("powershell",),
                mode="historical_hunt",
                checks=("lateral_and_endpoint",),
                start_time=t0 - timedelta(minutes=15),
                end_time=t0 + timedelta(minutes=30),
                incremental=False,
            )
            j_agg = AnalysisRunner(analytics_db_path=agg_db, checkpoint_db_path=agg_cp, hmac_key=TEST_HMAC_KEY, es_client=es).start_job(
                AnalysisScope(**{**scope.__dict__, "query_strategy": "aggregation_first"}), background=False
            )
            j_pit = AnalysisRunner(analytics_db_path=pit_db, checkpoint_db_path=pit_cp, hmac_key=TEST_HMAC_KEY, es_client=es).start_job(
                AnalysisScope(**{**scope.__dict__, "query_strategy": "events_pit"}), background=False
            )
            self.assertEqual(j_agg["source_summaries"]["powershell"]["mode_used"], "es_aggregation")
            self.assertEqual(j_pit["source_summaries"]["powershell"]["mode_used"], "events_pit")

            fs_a = FeatureStore(db_path=agg_db, hmac_key=TEST_HMAC_KEY)
            fs_p = FeatureStore(db_path=pit_db, hmac_key=TEST_HMAC_KEY)
            for etype, eid in (("user", r"velox\erin"), ("host", "ws-ps-01")):
                aw = fs_a.get_behavioral_windows("powershell", etype, entity_id=eid)[0]
                pw = fs_p.get_behavioral_windows("powershell", etype, entity_id=eid)[0]
                for ckey in (
                    "process_events",
                    "process_executions",
                    "powershell_events",
                    "script_interpreter_executions",
                    "suspicious_parent_child_chains",
                    "discovery_account_commands",
                    "discovery_command_executions",
                ):
                    self.assertEqual(aw["counters"].get(ckey, 0), pw["counters"].get(ckey, 0), f"{etype}/{eid} {ckey}")
                self.assertEqual(aw["counters"].get("network_connections", 0), 0)
                ehash = fs_a.hash_identifier(eid, "entity")
                for metric in ("unique_processes", "unique_executables", "unique_parent_child_chains", "unique_discovery_categories"):
                    self.assertEqual(
                        _distinct_hashes(agg_db, "powershell", etype, ehash, metric),
                        _distinct_hashes(pit_db, "powershell", etype, ehash, metric),
                        f"{etype}/{eid} {metric}",
                    )

    def test_suspicious_parent_child_chains_no_cross_event_invention_and_missing_parent_safety(self):
        t0 = datetime(2026, 12, 1, 14, 0, tzinfo=timezone.utc)
        # Window 1: winword->calc (benign child) AND explorer->powershell (benign parent) in SAME window.
        # MUST NOT cross-pair winword + powershell!
        # Window 2 (+1h): outlook->powershell (genuine suspicious parent-child chain).
        t2 = t0 + timedelta(hours=1)
        docs = [
            {
                "_id": "c1", "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-chain"},
                "winlog": {"event_data": {"User": r"velox\frank", "Image": r"C:\Windows\System32\calc.exe", "ParentImage": r"C:\Program Files\Office\WINWORD.EXE"}},
            },
            {
                "_id": "c2", "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-chain"},
                "winlog": {"event_data": {"User": r"velox\frank", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "ParentImage": r"C:\Windows\explorer.exe"}},
            },
            {
                "_id": "c3", "@timestamp": (t2 + timedelta(minutes=2)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-chain"},
                "winlog": {"event_data": {"User": r"velox\frank", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "ParentImage": r"C:\Program Files\Office\OUTLOOK.EXE"}},
            },
        ]
        es_with_parent = _ParityESSimulator(
            {"sysmon_windows": docs},
            {"sysmon_windows": ["@timestamp", "event.code", "host.name", "winlog.event_data.Image", "winlog.event_data.ParentImage", "winlog.event_data.User"]},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            agg_db, agg_cp = Path(tmpdir) / "ch_agg.db", Path(tmpdir) / "ch_agg_cp.db"
            pit_db, pit_cp = Path(tmpdir) / "ch_pit.db", Path(tmpdir) / "ch_pit_cp.db"
            scope = AnalysisScope(
                source_ids=("sysmon_windows",),
                mode="historical_hunt",
                checks=("lateral_and_endpoint",),
                start_time=t0 - timedelta(minutes=15),
                end_time=t2 + timedelta(minutes=30),
                incremental=False,
            )
            AnalysisRunner(analytics_db_path=agg_db, checkpoint_db_path=agg_cp, hmac_key=TEST_HMAC_KEY, es_client=es_with_parent).start_job(
                AnalysisScope(**{**scope.__dict__, "query_strategy": "aggregation_first"}), background=False
            )
            AnalysisRunner(analytics_db_path=pit_db, checkpoint_db_path=pit_cp, hmac_key=TEST_HMAC_KEY, es_client=es_with_parent).start_job(
                AnalysisScope(**{**scope.__dict__, "query_strategy": "events_pit"}), background=False
            )

            fs_a = FeatureStore(db_path=agg_db, hmac_key=TEST_HMAC_KEY)
            fs_p = FeatureStore(db_path=pit_db, hmac_key=TEST_HMAC_KEY)
            aw = fs_a.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-chain")
            pw = fs_p.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-chain")
            self.assertEqual(len(aw), 2)
            self.assertEqual(len(pw), 2)
            # Window 1 (t0): 0 suspicious chains!
            self.assertEqual(aw[0]["counters"].get("suspicious_parent_child_chains", 0), 0)
            self.assertEqual(pw[0]["counters"].get("suspicious_parent_child_chains", 0), 0)
            # Window 2 (t2): 1 suspicious chain!
            self.assertEqual(aw[1]["counters"].get("suspicious_parent_child_chains", 0), 1)
            self.assertEqual(pw[1]["counters"].get("suspicious_parent_child_chains", 0), 1)

            h_hash = fs_a.hash_identifier("ws-chain", "entity")
            agg_chains = _distinct_hashes(agg_db, "sysmon_windows", "host", h_hash, "unique_parent_child_chains")
            pit_chains = _distinct_hashes(pit_db, "sysmon_windows", "host", h_hash, "unique_parent_child_chains")
            self.assertEqual(agg_chains, pit_chains)
            self.assertNotIn(fs_a.hash_identifier("unique_parent_child_chains:winword.exe->powershell.exe", "distinct_value"), agg_chains)

            # Without ParentImage mapped in field_caps -> NEVER fabricate parent-child indicators
            es_no_parent = _ParityESSimulator(
                {"sysmon_windows": docs},
                {"sysmon_windows": ["@timestamp", "event.code", "host.name", "winlog.event_data.Image", "winlog.event_data.User"]},
            )
            np_db = Path(tmpdir) / "no_parent.db"
            fs_np = FeatureStore(db_path=np_db, hmac_key=TEST_HMAC_KEY)
            AggregationEngine(
                es_client=es_no_parent,
                feature_store=fs_np,
                entity_registry=EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=np_db),
                relationship_engine=EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=np_db),
            ).run_slice_aggregations("sysmon_windows", t0 - timedelta(minutes=15), t2 + timedelta(minutes=30))
            np_wins = fs_np.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-chain")
            self.assertTrue(all("suspicious_parent_child_chains" not in w["counters"] for w in np_wins))
            self.assertEqual(len(_distinct_hashes(np_db, "sysmon_windows", "host", h_hash, "unique_parent_child_chains")), 0)

    def test_cross_strategy_relationships_and_multi_host_bounded_behavior(self):
        t0 = datetime(2026, 12, 1, 15, 0, tzinfo=timezone.utc)
        # Window 1: grace runs powershell.exe on single host ws-a (both ran_process and executed_process emitted)
        # Window 2 (+1h): grace runs cmd.exe on ws-a and notepad.exe on ws-b in SAME 15m bucket (multi-host: unique_processes preserved, executed_process omitted)
        t2 = t0 + timedelta(hours=1)
        docs = [
            {
                "_id": "r1", "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-a"},
                "winlog": {"event_data": {"User": r"velox\grace", "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"}},
            },
            {
                "_id": "r2", "@timestamp": (t2 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-a"},
                "winlog": {"event_data": {"User": r"velox\grace", "Image": r"C:\Windows\System32\cmd.exe"}},
            },
            {
                "_id": "r3", "@timestamp": (t2 + timedelta(minutes=2)).isoformat(),
                "event": {"code": "1"}, "host": {"name": "ws-b"},
                "winlog": {"event_data": {"User": r"velox\grace", "Image": r"C:\Windows\System32\notepad.exe"}},
            },
        ]
        es = _ParityESSimulator(
            {"sysmon_windows": docs},
            {"sysmon_windows": ["@timestamp", "event.code", "host.name", "winlog.event_data.Image", "winlog.event_data.User"]},
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            agg_db, agg_cp = Path(tmpdir) / "rel_agg.db", Path(tmpdir) / "rel_agg_cp.db"
            pit_db, pit_cp = Path(tmpdir) / "rel_pit.db", Path(tmpdir) / "rel_pit_cp.db"
            scope = AnalysisScope(
                source_ids=("sysmon_windows",),
                mode="historical_hunt",
                checks=("lateral_and_endpoint",),
                start_time=t0 - timedelta(minutes=15),
                end_time=t2 + timedelta(minutes=30),
                incremental=False,
            )
            AnalysisRunner(analytics_db_path=agg_db, checkpoint_db_path=agg_cp, hmac_key=TEST_HMAC_KEY, es_client=es).start_job(
                AnalysisScope(**{**scope.__dict__, "query_strategy": "aggregation_first"}), background=False
            )
            AnalysisRunner(analytics_db_path=pit_db, checkpoint_db_path=pit_cp, hmac_key=TEST_HMAC_KEY, es_client=es).start_job(
                AnalysisScope(**{**scope.__dict__, "query_strategy": "events_pit"}), background=False
            )

            fs_a = FeatureStore(db_path=agg_db, hmac_key=TEST_HMAC_KEY)
            u_hash = fs_a.hash_identifier(r"velox\grace", "entity")
            # unique_processes distinct-set parity holds across BOTH single-host and multi-host windows!
            self.assertEqual(
                _distinct_hashes(agg_db, "sysmon_windows", "user", u_hash, "unique_processes"),
                _distinct_hashes(pit_db, "sysmon_windows", "user", u_hash, "unique_processes"),
            )
            with closing(sqlite3.connect(agg_db)) as ca, closing(sqlite3.connect(pit_db)) as cp:
                agg_active = {(r[0], r[1]) for r in ca.execute("SELECT target_entity_hash, bucket_start FROM entity_relationship_buckets WHERE relation_type='active_on'").fetchall()}
                pit_active = {(r[0], r[1]) for r in cp.execute("SELECT target_entity_hash, bucket_start FROM entity_relationship_buckets WHERE relation_type='active_on'").fetchall()}
                self.assertEqual(agg_active, pit_active)
                agg_ran = {(r[0], r[1], r[2]) for r in ca.execute("SELECT source_entity_hash, target_entity_hash, bucket_start FROM entity_relationship_buckets WHERE relation_type='ran_process'").fetchall()}
                pit_ran = {(r[0], r[1], r[2]) for r in cp.execute("SELECT source_entity_hash, target_entity_hash, bucket_start FROM entity_relationship_buckets WHERE relation_type='ran_process'").fetchall()}
                self.assertEqual(agg_ran, pit_ran)
                # Single-host window t0 emits executed_process; multi-host window t2 safely omits ambiguous executed_process in es_aggregation
                agg_exec_t0 = ca.execute("SELECT COUNT(*) FROM entity_relationship_buckets WHERE relation_type='executed_process' AND bucket_start=?", (t0.isoformat(),)).fetchone()[0]
                agg_exec_t2 = ca.execute("SELECT COUNT(*) FROM entity_relationship_buckets WHERE relation_type='executed_process' AND bucket_start=?", (t2.isoformat(),)).fetchone()[0]
                self.assertEqual(agg_exec_t0, 1)
                self.assertEqual(agg_exec_t2, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
