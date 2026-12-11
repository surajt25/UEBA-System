"""
Regression tests for Sprint 2 Batch 2B.1 — Sysmon & Auth Aggregation Correctness:
1. Sysmon EID 1 process execution parity against EndpointFeatureExtractor
2. Sysmon EID 3 network connection isolation (no process counter/distinct-set inflation)
3. Sysmon EID 11 file creation isolation (no process or network inflation)
4. Sysmon EID 22 DNS query isolation (no process inflation; network_connections only if destination.ip present)
5. Linux Sysmon process fields (process.executable, process.parent.name, process.command_line, event.category) & privacy
6. Authentication event 4672 SubjectUserName resolution, merge with 4624, and no double-counting
7. Mixed Sysmon event-code separation parity between es_aggregation and events_pit
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest

from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from extraction.aggregation_engine import AggregationEngine
from extraction.source_registry import get_source
from features.feature_aggregator import FeatureAggregator
from normalization.event_normalizer import EventNormalizer
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2b1-sysmon-agg-correctness-32b!"


def _es_get_field(doc: dict, dotted: str):
    if dotted in doc:
        return doc[dotted]
    cur = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _matches_clause(doc: dict, clause: dict) -> bool:
    if not isinstance(clause, dict):
        return True
    if "bool" in clause:
        b = clause["bool"]
        for flt in b.get("filter") or []:
            if not _matches_clause(doc, flt):
                return False
        for must in b.get("must") or []:
            if not _matches_clause(doc, must):
                return False
        for mn in b.get("must_not") or []:
            if _matches_clause(doc, mn):
                return False
        shoulds = b.get("should") or []
        if shoulds:
            min_match = int(b.get("minimum_should_match", 1))
            hits = sum(1 for s in shoulds if _matches_clause(doc, s))
            if hits < min_match:
                return False
        return True
    if "range" in clause:
        field, cond = next(iter(clause["range"].items()))
        val = _es_get_field(doc, field)
        if val is None:
            return False
        if "gte" in cond and str(val) < str(cond["gte"]):
            return False
        if "lt" in cond and str(val) >= str(cond["lt"]):
            return False
        return True
    if "term" in clause:
        field, expected = next(iter(clause["term"].items()))
        val = _es_get_field(doc, field)
        if isinstance(val, (list, tuple, set)):
            return str(expected) in [str(x) for x in val]
        return val is not None and str(val) == str(expected)
    if "terms" in clause:
        field, expected_vals = next(iter(clause["terms"].items()))
        val = _es_get_field(doc, field)
        exp_set = {str(x) for x in expected_vals}
        if isinstance(val, (list, tuple, set)):
            return any(str(x) in exp_set for x in val)
        return val is not None and str(val) in exp_set
    if "exists" in clause:
        field = clause["exists"]["field"]
        val = _es_get_field(doc, field)
        if val is None:
            return False
        if isinstance(val, str) and not val.strip():
            return False
        return True
    if "match_phrase" in clause:
        field, phrase = next(iter(clause["match_phrase"].items()))
        val = _es_get_field(doc, field)
        if not isinstance(val, str):
            return False
        return str(phrase).casefold() in val.casefold()
    if "wildcard" in clause:
        field, spec = next(iter(clause["wildcard"].items()))
        pattern = str(spec["value"] if isinstance(spec, dict) else spec).casefold()
        val = _es_get_field(doc, field)
        if not isinstance(val, str):
            return False
        val_l = val.casefold()
        if pattern.startswith("*"):
            return val_l.endswith(pattern[1:])
        return val_l == pattern
    return True


def _eval_sub_agg(items: list[dict], spec: dict) -> dict:
    if "filter" in spec:
        sub_items = [x for x in items if _matches_clause(x, spec["filter"])]
        out: dict = {"doc_count": len(sub_items)}
        for child_name, child_spec in (spec.get("aggs") or {}).items():
            out[child_name] = _eval_sub_agg(sub_items, child_spec)
        return out
    if "cardinality" in spec:
        field = spec["cardinality"]["field"]
        vals = {_es_get_field(x, field) for x in items}
        vals.discard(None)
        return {"value": len(vals)}
    if "terms" in spec:
        field = spec["terms"]["field"]
        size = int(spec["terms"].get("size", 100))
        counts: dict[str, int] = {}
        for x in items:
            v = _es_get_field(x, field)
            if v is not None and str(v).strip():
                sv = str(v)
                counts[sv] = counts.get(sv, 0) + 1
        ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:size]
        return {"buckets": [{"key": k, "doc_count": c} for k, c in ordered]}
    return {}


class _FullFilterAggregationES:
    """In-memory ES simulator supporting full bool filters and nested filter sub-aggregations."""

    def __init__(self, events_by_source: dict[str, list[dict]], fields_by_source: dict[str, list[str]], field_types: dict[str, dict] | None = None):
        self.events_by_source = events_by_source
        self.fields_by_source = fields_by_source
        self.field_types = field_types or {}

    @staticmethod
    def _sid(index: str) -> str:
        mapping = {
            "logs-system.security-default": "authentication",
            "logs-windows.sysmon_operational-default": "sysmon_windows",
            "logs-sysmon_linux.log-default": "linux_sysmon",
        }
        return mapping.get(index, "authentication")

    def field_caps(self, index: str, fields: list[str], **_kwargs):
        sid = self._sid(index)
        avail = set(self.fields_by_source.get(sid, []))
        caps: dict[str, dict] = {}
        for f in fields:
            if f not in avail:
                continue
            if f in self.field_types:
                caps[f] = self.field_types[f]
            else:
                caps[f] = {"keyword": {"type": "keyword", "searchable": True, "aggregatable": True}}
        return {"fields": caps}

    def search(self, **kwargs):
        sid = self._sid(str(kwargs.get("index", "")))
        query = kwargs.get("query") or {}
        matched = [ev for ev in self.events_by_source.get(sid, []) if _matches_clause(ev, query)]

        aggs = kwargs.get("aggs") or {}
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
            eval_v = _es_get_field(ev, entity_field)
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
                doc[sub_name] = _eval_sub_agg(items, sub_spec)
            buckets.append(doc)

        return {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "failed": 0},
            "hits": {"total": {"value": len(matched)}},
            "aggregations": {"buckets": {"buckets": buckets}},
        }


def _build_stores(db_path: Path):
    fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY, window_configs_minutes=(15,))
    resolver = EntityResolver()
    reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
    rel = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, resolver=resolver, db_path=db_path)
    return fs, resolver, reg, rel


def _sysmon_doc(
    doc_id: str,
    ts: datetime,
    code: str,
    host: str,
    user: str | None = None,
    image: str | None = None,
    parent_image: str | None = None,
    cmdline: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    dst_port: int | None = None,
    target_file: str | None = None,
    query_name: str | None = None,
) -> dict:
    ed: dict = {}
    if user:
        ed["User"] = user
    if image:
        ed["Image"] = image
    if parent_image:
        ed["ParentImage"] = parent_image
    if cmdline:
        ed["CommandLine"] = cmdline
    if src_ip:
        ed["SourceIp"] = src_ip
    if dst_ip:
        ed["DestinationIp"] = dst_ip
    if dst_port is not None:
        ed["DestinationPort"] = dst_port
    if target_file:
        ed["TargetFilename"] = target_file
    if query_name:
        ed["QueryName"] = query_name
    return {
        "_id": doc_id,
        "@timestamp": ts.isoformat(),
        "event": {"code": code},
        "host": {"name": host},
        "winlog": {"event_data": ed},
    }


SYSMON_ALL_FIELDS = [
    "@timestamp", "event.code", "event.category", "host.name",
    "winlog.event_data.Image", "winlog.event_data.ParentImage",
    "winlog.event_data.CommandLine", "winlog.event_data.User",
    "winlog.event_data.SourceIp", "winlog.event_data.DestinationIp",
    "winlog.event_data.DestinationPort",
]


class TestBatch2B1SysmonAggregationParity(unittest.TestCase):

    def test_1_sysmon_eid1_process_execution_matches_endpoint_extractor(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        docs = [
            _sysmon_doc(
                "s1", t0 + timedelta(minutes=1), "1", "ws-01",
                user=r"velox\alice",
                image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                parent_image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
                cmdline="powershell.exe -NoP -Command whoami",
            ),
            _sysmon_doc(
                "s2", t0 + timedelta(minutes=2), "1", "ws-01",
                user=r"velox\alice",
                image=r"C:\Windows\System32\cmd.exe",
                parent_image=r"C:\Windows\explorer.exe",
                cmdline="cmd.exe /c dir",
            ),
            _sysmon_doc(
                "s3", t0 + timedelta(minutes=3), "5", "ws-01",
                user=r"velox\alice",
                image=r"C:\Windows\System32\notepad.exe",
            ),
        ]
        es = _FullFilterAggregationES({"sysmon_windows": docs}, {"sysmon_windows": SYSMON_ALL_FIELDS})

        with tempfile.TemporaryDirectory() as tmpdir:
            agg_db = Path(tmpdir) / "agg.db"
            pit_db = Path(tmpdir) / "pit.db"
            fs_a, _, reg_a, rel_a = _build_stores(agg_db)
            fs_p, res_p, reg_p, rel_p = _build_stores(pit_db)

            AggregationEngine(es_client=es, feature_store=fs_a, entity_registry=reg_a, relationship_engine=rel_a).run_slice_aggregations(
                "sysmon_windows", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )
            src_codes = set(get_source("sysmon_windows").default_event_codes)
            pit_docs = [
                d for d in docs
                if not src_codes or str(_es_get_field(d, "event.code")) in src_codes
            ]
            norm = EventNormalizer().normalize_batch(
                "sysmon_windows", [{"_id": d["_id"], "_source": d} for d in pit_docs]
            )
            FeatureAggregator(
                feature_store=fs_p, entity_resolver=res_p, entity_registry=reg_p, relationship_engine=rel_p
            ).process_normalized_events(norm.normalized_events)

            for etype, eid in (("host", "ws-01"), ("user", r"velox\alice")):
                aw = fs_a.get_behavioral_windows("sysmon_windows", etype, entity_id=eid)
                pw = fs_p.get_behavioral_windows("sysmon_windows", etype, entity_id=eid)
                self.assertEqual(len(aw), 1)
                self.assertEqual(len(pw), 1)
                ac, pc = aw[0]["counters"], pw[0]["counters"]
                self.assertEqual(ac["process_events"], pc["process_events"])
                self.assertEqual(ac["process_executions"], pc["process_executions"])
                self.assertEqual(ac.get("process_terminations", 0), pc.get("process_terminations", 0))
                self.assertEqual(ac["script_interpreter_executions"], pc["script_interpreter_executions"])
                self.assertEqual(ac["suspicious_parent_child_chains"], pc["suspicious_parent_child_chains"])
                self.assertEqual(ac.get("network_connections", 0), pc.get("network_connections", 0))

                ehash = fs_a.hash_identifier(eid, "entity")
                with closing(sqlite3.connect(agg_db)) as ca, closing(sqlite3.connect(pit_db)) as cp:
                    ad = {r[0] for r in ca.execute("SELECT value_hash FROM entity_window_distinct_sets WHERE entity_type=? AND entity_key_hash=? AND metric_name='unique_processes'", (etype, ehash)).fetchall()}
                    pd = {r[0] for r in cp.execute("SELECT value_hash FROM entity_window_distinct_sets WHERE entity_type=? AND entity_key_hash=? AND metric_name='unique_processes'", (etype, ehash)).fetchall()}
                    self.assertEqual(ad, pd)

    def test_2_sysmon_eid3_network_connection_no_process_inflation(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        docs = [
            _sysmon_doc(
                f"n{i}", t0 + timedelta(minutes=i), "3", "ws-03",
                user=r"velox\bob",
                image=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                src_ip="10.0.0.5",
                dst_ip=f"93.184.216.{10 + (i % 2)}",
                dst_port=443 + (i % 2),
            )
            for i in range(3)
        ]
        es = _FullFilterAggregationES({"sysmon_windows": docs}, {"sysmon_windows": SYSMON_ALL_FIELDS})
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "eid3.db"
            fs, _, reg, rel = _build_stores(db)
            AggregationEngine(es_client=es, feature_store=fs, entity_registry=reg, relationship_engine=rel).run_slice_aggregations(
                "sysmon_windows", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )
            hw = fs.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-03")[0]
            self.assertEqual(hw["counters"].get("network_connections"), 3)
            self.assertEqual(hw["distinct_counts"].get("unique_destination_ips"), 2)
            self.assertEqual(hw["distinct_counts"].get("unique_destination_ports"), 2)
            self.assertNotIn("process_events", hw["counters"])
            self.assertNotIn("process_executions", hw["counters"])
            self.assertNotIn("unique_processes", hw["distinct_counts"])

            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM entity_window_distinct_sets WHERE metric_name='unique_processes'").fetchone()[0], 0)
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM entity_relationship_buckets WHERE relation_type IN ('ran_process','executed_process')").fetchone()[0], 0)

    def test_3_sysmon_eid11_file_creation_no_process_or_network_inflation(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        docs = [
            _sysmon_doc(
                "f1", t0 + timedelta(minutes=1), "11", "ws-11",
                user=r"velox\carol",
                image=r"C:\Windows\System32\notepad.exe",
                target_file=r"C:\Users\carol\note1.txt",
            ),
            _sysmon_doc(
                "f2", t0 + timedelta(minutes=2), "11", "ws-11",
                user=r"velox\carol",
                image=r"C:\Windows\System32\wordpad.exe",
                target_file=r"C:\Users\carol\note2.txt",
            ),
        ]
        es = _FullFilterAggregationES({"sysmon_windows": docs}, {"sysmon_windows": SYSMON_ALL_FIELDS})
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "eid11.db"
            fs, _, reg, rel = _build_stores(db)
            AggregationEngine(es_client=es, feature_store=fs, entity_registry=reg, relationship_engine=rel).run_slice_aggregations(
                "sysmon_windows", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )
            hw = fs.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-11")[0]
            self.assertEqual(hw["event_count"], 2)
            self.assertNotIn("process_events", hw["counters"])
            self.assertNotIn("process_executions", hw["counters"])
            self.assertNotIn("network_connections", hw["counters"])
            self.assertNotIn("unique_processes", hw["distinct_counts"])

    def test_4_sysmon_eid22_dns_activity_isolation(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        docs = [
            # EID 22 without DestinationIp -> neither process nor network_connections
            _sysmon_doc(
                "d1", t0 + timedelta(minutes=1), "22", "ws-dns-noip",
                user=r"velox\dave",
                image=r"C:\Windows\System32\curl.exe",
                query_name="c2.example.org",
            ),
            # EID 22 with DestinationIp -> still zero process inflation, network_connections == 1
            _sysmon_doc(
                "d2", t0 + timedelta(minutes=1), "22", "ws-dns-withip",
                user=r"velox\dave",
                image=r"C:\Windows\System32\curl.exe",
                dst_ip="198.51.100.42",
                query_name="c2.example.org",
            ),
        ]
        es = _FullFilterAggregationES({"sysmon_windows": docs}, {"sysmon_windows": SYSMON_ALL_FIELDS})
        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "eid22.db"
            fs, _, reg, rel = _build_stores(db)
            AggregationEngine(es_client=es, feature_store=fs, entity_registry=reg, relationship_engine=rel).run_slice_aggregations(
                "sysmon_windows", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )
            noip_w = fs.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-dns-noip")[0]
            self.assertNotIn("process_events", noip_w["counters"])
            self.assertNotIn("network_connections", noip_w["counters"])
            self.assertNotIn("unique_processes", noip_w["distinct_counts"])

            withip_w = fs.get_behavioral_windows("sysmon_windows", "host", entity_id="ws-dns-withip")[0]
            self.assertNotIn("process_events", withip_w["counters"])
            self.assertEqual(withip_w["counters"].get("network_connections"), 1)
            self.assertNotIn("unique_processes", withip_w["distinct_counts"])

    def test_5_linux_sysmon_process_fields_and_privacy_boundary(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        secret_tok = "SECRET_LINUX_CMDLINE_ARG_4499"
        docs = [
            {
                "_id": "lin1",
                "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"category": ["process"]},
                "host": {"name": "lin-app-01"},
                "user": {"name": "alice_lin"},
                "process": {
                    "executable": "/usr/bin/python3",
                    "parent": {"name": "w3wp.exe"},
                    "command_line": f"/usr/bin/python3 -c 'print(1)' {secret_tok}",
                },
            },
            {
                "_id": "lin2",
                "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"category": ["process"]},
                "host": {"name": "lin-app-01"},
                "user": {"name": "alice_lin"},
                "process": {
                    "executable": "/usr/bin/whoami",
                    "parent": {"name": "bash"},
                    "command_line": f"whoami {secret_tok}",
                },
            },
            {
                "_id": "lin3",
                "@timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "event": {"category": ["process"]},
                "host": {"name": "lin-app-01"},
                "user": {"name": "alice_lin"},
                "process": {
                    "executable": "/bin/ip",
                    "parent": {"name": "bash"},
                    "command_line": f"ip addr show {secret_tok}",
                },
            },
            {
                "_id": "lin-term",
                "@timestamp": (t0 + timedelta(minutes=3, seconds=30)).isoformat(),
                "event": {"code": "5", "category": ["process"]},
                "host": {"name": "lin-app-01"},
                "user": {"name": "alice_lin"},
                "process": {"executable": "/usr/bin/whoami"},
            },
            {
                "_id": "lin-net",
                "@timestamp": (t0 + timedelta(minutes=4)).isoformat(),
                "event": {"category": ["network"]},
                "host": {"name": "lin-app-01"},
                "user": {"name": "alice_lin"},
                "process": {"executable": "/usr/bin/curl"},
                "destination": {"ip": "93.184.216.34", "port": 443},
            },
        ]
        lin_fields = [
            "@timestamp", "event.code", "event.category", "host.name", "user.name",
            "process.executable", "process.parent.name", "process.command_line",
            "destination.ip", "destination.port",
        ]
        # Note process.command_line is text-only (searchable=True, aggregatable=False) like real Elasticsearch
        ftypes = {
            "process.command_line": {"text": {"type": "text", "searchable": True, "aggregatable": False}}
        }
        es = _FullFilterAggregationES({"linux_sysmon": docs}, {"linux_sysmon": lin_fields}, field_types=ftypes)

        with tempfile.TemporaryDirectory() as tmpdir:
            agg_db = Path(tmpdir) / "lin_agg.db"
            pit_db = Path(tmpdir) / "lin_pit.db"
            fs_a, _, reg_a, rel_a = _build_stores(agg_db)
            fs_p, res_p, reg_p, rel_p = _build_stores(pit_db)

            AggregationEngine(es_client=es, feature_store=fs_a, entity_registry=reg_a, relationship_engine=rel_a).run_slice_aggregations(
                "linux_sysmon", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )
            norm = EventNormalizer().normalize_batch(
                "linux_sysmon", [{"_id": d["_id"], "_source": d} for d in docs]
            )
            FeatureAggregator(
                feature_store=fs_p, entity_resolver=res_p, entity_registry=reg_p, relationship_engine=rel_p
            ).process_normalized_events(norm.normalized_events)

            aw = fs_a.get_behavioral_windows("linux_sysmon", "host", entity_id="lin-app-01")[0]
            pw = fs_p.get_behavioral_windows("linux_sysmon", "host", entity_id="lin-app-01")[0]
            self.assertEqual(aw["counters"]["process_events"], 4)
            self.assertEqual(aw["counters"]["process_executions"], 3)
            self.assertEqual(aw["counters"]["process_terminations"], 1)
            self.assertEqual(aw["counters"]["process_events"], pw["counters"]["process_events"])
            self.assertEqual(aw["counters"]["process_executions"], pw["counters"]["process_executions"])
            self.assertEqual(aw["counters"]["process_terminations"], pw["counters"]["process_terminations"])
            self.assertEqual(aw["counters"]["script_interpreter_executions"], pw["counters"]["script_interpreter_executions"])
            self.assertEqual(aw["counters"]["suspicious_parent_child_chains"], pw["counters"]["suspicious_parent_child_chains"])
            self.assertEqual(aw["counters"]["discovery_command_executions"], pw["counters"]["discovery_command_executions"])
            self.assertEqual(aw["counters"]["network_connections"], pw["counters"]["network_connections"])

            # Distinct hashes for unique_processes & unique_executables match events_pit identically (curl excluded!)
            h_hash = fs_a.hash_identifier("lin-app-01", "entity")
            with closing(sqlite3.connect(agg_db)) as ca, closing(sqlite3.connect(pit_db)) as cp:
                for metric in ("unique_processes", "unique_executables", "unique_discovery_categories"):
                    as_set = {r[0] for r in ca.execute("SELECT value_hash FROM entity_window_distinct_sets WHERE entity_type='host' AND entity_key_hash=? AND metric_name=?", (h_hash, metric)).fetchall()}
                    ps_set = {r[0] for r in cp.execute("SELECT value_hash FROM entity_window_distinct_sets WHERE entity_type='host' AND entity_key_hash=? AND metric_name=?", (h_hash, metric)).fetchall()}
                    self.assertEqual(as_set, ps_set, f"Mismatch for {metric}")
                tables = [r[0] for r in ca.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                dump = "\n".join(str(ca.execute(f"SELECT * FROM {t}").fetchall()) for t in tables)
            self.assertNotIn(secret_tok, dump)

    def test_6_authentication_4672_subject_user_resolution_and_merge(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        docs = [
            {
                "_id": "a1",
                "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "4624", "outcome": "success"},
                "host": {"name": "dc-01"},
                "source": {"ip": "10.0.0.20"},
                "winlog": {"event_data": {"TargetUserName": r"velox\alice", "LogonType": "3"}},
            },
            # Pure 4672 event: NO TargetUserName/user.name, ONLY SubjectUserName + SubjectDomainName!
            {
                "_id": "a2",
                "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"code": "4672", "outcome": "success"},
                "host": {"name": "dc-01"},
                "winlog": {"event_data": {"SubjectUserName": "alice", "SubjectDomainName": "VELOX"}},
            },
            # 4672 event that ALSO populates TargetUserName -> MUST NOT double-count via auth_4672_subject!
            {
                "_id": "a3",
                "@timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "event": {"code": "4672", "outcome": "success"},
                "host": {"name": "dc-01"},
                "winlog": {
                    "event_data": {
                        "TargetUserName": r"velox\bob",
                        "SubjectUserName": "bob",
                        "SubjectDomainName": "VELOX",
                    }
                },
            },
        ]
        auth_fields = [
            "@timestamp", "event.code", "event.outcome", "host.name", "source.ip",
            "winlog.event_data.TargetUserName", "winlog.event_data.SubjectUserName",
            "winlog.event_data.SubjectDomainName", "winlog.event_data.LogonType",
        ]
        es = _FullFilterAggregationES({"authentication": docs}, {"authentication": auth_fields})

        with tempfile.TemporaryDirectory() as tmpdir:
            db = Path(tmpdir) / "auth4672.db"
            fs, _, reg, rel = _build_stores(db)
            AggregationEngine(es_client=es, feature_store=fs, entity_registry=reg, relationship_engine=rel).run_slice_aggregations(
                "authentication", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )
            alice_w = fs.get_behavioral_windows("authentication", "user", entity_id=r"velox\alice")[0]
            self.assertEqual(alice_w["event_count"], 2)
            self.assertEqual(alice_w["counters"]["authentication_events"], 2)
            self.assertEqual(alice_w["counters"]["successful_logons"], 1)
            self.assertEqual(alice_w["counters"]["privileged_logons"], 1)
            self.assertEqual(alice_w["distinct_counts"]["unique_hosts"], 1)

            bob_w = fs.get_behavioral_windows("authentication", "user", entity_id=r"velox\bob")[0]
            self.assertEqual(bob_w["event_count"], 1)
            self.assertEqual(bob_w["counters"]["authentication_events"], 1)
            self.assertEqual(bob_w["counters"]["privileged_logons"], 1)
            self.assertEqual(bob_w["counters"]["successful_logons"], 0)

    def test_7_mixed_sysmon_event_codes_separate_process_and_network_counters(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        docs = [
            _sysmon_doc("m1", t0 + timedelta(minutes=1), "1", "ws-mix", user=r"velox\eve", image=r"C:\Windows\System32\cmd.exe"),
            _sysmon_doc("m2", t0 + timedelta(minutes=2), "1", "ws-mix", user=r"velox\eve", image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            _sysmon_doc("m3", t0 + timedelta(minutes=3), "5", "ws-mix", user=r"velox\eve", image=r"C:\Windows\System32\cmd.exe"),
            _sysmon_doc("m4", t0 + timedelta(minutes=4), "3", "ws-mix", user=r"velox\eve", image=r"C:\Program Files\chrome.exe", src_ip="10.0.0.7", dst_ip="93.184.216.10", dst_port=443),
            _sysmon_doc("m5", t0 + timedelta(minutes=5), "11", "ws-mix", user=r"velox\eve", image=r"C:\Program Files\Microsoft Office\EXCEL.EXE", target_file=r"C:\temp\a.xlsx"),
            _sysmon_doc("m6", t0 + timedelta(minutes=6), "22", "ws-mix", user=r"velox\eve", image=r"C:\Windows\System32\curl.exe", query_name="evil.test"),
        ]
        es = _FullFilterAggregationES({"sysmon_windows": docs}, {"sysmon_windows": SYSMON_ALL_FIELDS})

        with tempfile.TemporaryDirectory() as tmpdir:
            agg_db = Path(tmpdir) / "mix_agg.db"
            pit_db = Path(tmpdir) / "mix_pit.db"
            fs_a, _, reg_a, rel_a = _build_stores(agg_db)
            fs_p, res_p, reg_p, rel_p = _build_stores(pit_db)

            AggregationEngine(es_client=es, feature_store=fs_a, entity_registry=reg_a, relationship_engine=rel_a).run_slice_aggregations(
                "sysmon_windows", t0 - timedelta(minutes=15), t0 + timedelta(minutes=30)
            )
            src_codes = set(get_source("sysmon_windows").default_event_codes)
            pit_docs = [
                d for d in docs
                if not src_codes or str(_es_get_field(d, "event.code")) in src_codes
            ]
            norm = EventNormalizer().normalize_batch(
                "sysmon_windows", [{"_id": d["_id"], "_source": d} for d in pit_docs]
            )
            FeatureAggregator(
                feature_store=fs_p, entity_resolver=res_p, entity_registry=reg_p, relationship_engine=rel_p
            ).process_normalized_events(norm.normalized_events)

            aw = fs_a.get_behavioral_windows("sysmon_windows", "user", entity_id=r"velox\eve")[0]
            pw = fs_p.get_behavioral_windows("sysmon_windows", "user", entity_id=r"velox\eve")[0]

            # EID 1 (x2) included; EID 3, 11, 22 excluded from process counters; EID 5 outside default_event_codes
            self.assertEqual(aw["counters"]["process_events"], 2)
            self.assertEqual(aw["counters"]["process_executions"], 2)
            self.assertEqual(aw["counters"].get("process_terminations", 0), 0)
            self.assertEqual(aw["counters"]["script_interpreter_executions"], 2)
            self.assertEqual(aw["counters"]["network_connections"], 1)
            self.assertEqual(aw["counters"]["process_events"], pw["counters"]["process_events"])
            self.assertEqual(aw["counters"]["process_executions"], pw["counters"]["process_executions"])
            self.assertEqual(aw["counters"].get("process_terminations", 0), pw["counters"].get("process_terminations", 0))
            self.assertEqual(aw["counters"]["script_interpreter_executions"], pw["counters"]["script_interpreter_executions"])
            self.assertEqual(aw["counters"]["network_connections"], pw["counters"]["network_connections"])

            ehash = fs_a.hash_identifier(r"velox\eve", "entity")
            with closing(sqlite3.connect(agg_db)) as ca, closing(sqlite3.connect(pit_db)) as cp:
                ad = {r[0] for r in ca.execute("SELECT value_hash FROM entity_window_distinct_sets WHERE entity_type='user' AND entity_key_hash=? AND metric_name='unique_processes'", (ehash,)).fetchall()}
                pd = {r[0] for r in cp.execute("SELECT value_hash FROM entity_window_distinct_sets WHERE entity_type='user' AND entity_key_hash=? AND metric_name='unique_processes'", (ehash,)).fetchall()}
                self.assertEqual(ad, pd)
                self.assertEqual(len(ad), 2)  # cmd.exe and powershell.exe ONLY


if __name__ == "__main__":
    unittest.main(verbosity=2)
