"""
Cross-strategy behavioral aggregation parity tests for Sprint 2 Batch 2B.3:
Evaluates priority additional telemetry sources comparing:
  1. events_pit (AnalysisRunner query_strategy="events_pit")
  2. es_aggregation (AnalysisRunner query_strategy="aggregation_first")

Covers:
- linux_audit & linux_audit_manager: full multi-category parity (process, discovery, file/FIM, network, audit auth)
- powershell: winlog.event_data.User resolution & event.action="exit" process termination parity
- file_integrity: parity when file.path is aggregatable, and automatic fallback to events_pit when text-only/absent
- windows_defender: intentionally remains on events_pit without discarding telemetry
- Privacy guarantees: zero raw cmdlines or raw file paths in SQLite; zero processed_events bloat in es_aggregation
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest

from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from extraction.aggregation_engine import (
    SOURCE_CANDIDATE_FIELDS,
    supports_aggregation_first,
)
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2b3-additional-source-parity-hmac-32b!"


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
        if pattern.startswith("*") and pattern.endswith("*") and len(pattern) >= 2:
            return pattern[1:-1] in val_l
        if pattern.startswith("*"):
            return val_l.endswith(pattern[1:])
        if pattern.endswith("*"):
            return val_l.startswith(pattern[:-1])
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
    if "sum" in spec:
        field = spec["sum"]["field"]
        nums = [float(v) for x in items if (v := _es_get(x, field)) is not None]
        return {"value": float(sum(nums)) if nums else 0.0}
    if "max" in spec:
        field = spec["max"]["field"]
        nums = [float(v) for x in items if (v := _es_get(x, field)) is not None]
        return {"value": float(max(nums)) if nums else None}
    if "min" in spec:
        field = spec["min"]["field"]
        nums = [float(v) for x in items if (v := _es_get(x, field)) is not None]
        return {"value": float(min(nums)) if nums else None}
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


class _ParityESSimulator2B3:
    """In-memory ES simulator covering Batch 2B.3 sources, numeric stats, and PIT."""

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
            "logs-auditd.log-default": "linux_audit",
            "logs-auditd_manager.auditd-default": "linux_audit_manager",
            "logs-windows.powershell_operational-default": "powershell",
            "logs-fim.event-default": "file_integrity",
            "logs-windows.windows_defender-default": "windows_defender",
            "logs-windows.sysmon_operational-default": "sysmon_windows",
            "logs-sysmon_linux.log-default": "linux_sysmon",
            "logs-system.security-default": "authentication",
        }
        return mapping.get(index, "linux_audit")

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


def _rel_buckets_for(db_path: Path, source_entity_hash: str) -> set[tuple[str, str]]:
    with closing(sqlite3.connect(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT relation_type, target_entity_hash
            FROM entity_relationship_buckets
            WHERE source_entity_hash = ?
            """,
            (source_entity_hash,),
        ).fetchall()
        return {(r[0], r[1]) for r in rows}


def _run_source_strategy(
    tmpdir: Path,
    label: str,
    es_sim: _ParityESSimulator2B3,
    source_id: str,
    t0: datetime,
    strategy: str,
    checks: tuple[str, ...] = ("lateral_and_endpoint", "behavioral_deviation"),
    start_offset: timedelta = timedelta(minutes=-15),
):
    db_path = tmpdir / f"{label}.db"
    cp_path = tmpdir / f"{label}_cp.db"
    runner = AnalysisRunner(
        analytics_db_path=db_path,
        checkpoint_db_path=cp_path,
        hmac_key=TEST_HMAC_KEY,
        es_client=es_sim,
    )
    job = runner.start_job(
        AnalysisScope(
            source_ids=(source_id,),
            mode="historical_hunt",
            checks=checks,
            start_time=t0 + start_offset,
            end_time=t0 + timedelta(minutes=30),
            incremental=False,
            query_strategy=strategy,
        ),
        background=False,
    )
    fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
    return db_path, fs, job


class TestBatch2B3AdditionalSourceAggregation(unittest.TestCase):

    def test_linux_audit_and_audit_manager_full_cross_strategy_parity(self):
        t0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        secret_cmd = "SECRET_AUDIT_TOKEN_7744"
        audit_docs = [
            {
                "_id": "la-proc-recon",
                "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"category": ["process"], "type": ["start"], "outcome": "success", "action": "execve"},
                "host": {"name": "linux-app-01"},
                "user": {"name": "devops"},
                "process": {
                    "executable": "/usr/bin/whoami",
                    "name": "whoami",
                    "command_line": f"whoami {secret_cmd}",
                    "parent": {"executable": "/bin/bash", "name": "bash"},
                },
            },
            {
                "_id": "la-proc-net",
                "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"category": ["process"], "type": ["start"], "outcome": "success", "action": "execve"},
                "host": {"name": "linux-app-01"},
                "user": {"name": "devops"},
                "process": {
                    "executable": "/usr/bin/ss",
                    "name": "ss",
                    "command_line": f"ss -tulpn {secret_cmd}",
                    "parent": {"executable": "/bin/bash", "name": "bash"},
                },
            },
            {
                "_id": "la-file-ssh",
                "@timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "event": {"category": ["file"], "type": ["creation"], "outcome": "success", "action": "open"},
                "host": {"name": "linux-app-01"},
                "user": {"name": "devops"},
                "file": {"path": "/home/devops/.ssh/id_rsa", "size": 4096},
            },
            {
                "_id": "la-file-shadow-fail",
                "@timestamp": (t0 + timedelta(minutes=4)).isoformat(),
                "event": {"category": ["file"], "type": ["deletion"], "outcome": "failure", "action": "unlink"},
                "host": {"name": "linux-app-01"},
                "user": {"name": "devops"},
                "file": {"path": "/etc/shadow", "size": 512},
            },
            {
                "_id": "la-net-out",
                "@timestamp": (t0 + timedelta(minutes=5)).isoformat(),
                "event": {"category": ["network"], "type": ["connection"], "outcome": "failure"},
                "host": {"name": "linux-app-01"},
                "user": {"name": "devops"},
                "source": {"ip": "10.20.30.40"},
                "destination": {"ip": "198.51.100.88", "port": 8443},
                "network": {"direction": "outbound"},
            },
            {
                "_id": "la-auth-succ",
                "@timestamp": (t0 + timedelta(minutes=6)).isoformat(),
                "event": {"category": ["authentication"], "outcome": "success", "action": "sshd"},
                "host": {"name": "linux-app-01"},
                "user": {"name": "devops"},
                "source": {"ip": "10.20.30.40"},
            },
            {
                "_id": "la-auth-fail",
                "@timestamp": (t0 + timedelta(minutes=7)).isoformat(),
                "event": {"category": ["authentication"], "outcome": "failure", "action": "sshd"},
                "host": {"name": "linux-app-01"},
                "user": {"name": "devops"},
                "source": {"ip": "10.20.30.40"},
            },
        ]

        fields = [
            "@timestamp", "event.category", "event.type", "event.outcome", "event.action",
            "host.name", "user.name", "source.ip", "destination.ip", "destination.port",
            "network.direction", "process.executable", "process.name", "process.command_line",
            "process.parent.executable", "process.parent.name", "file.path", "file.size",
        ]

        for source_id in ("linux_audit", "linux_audit_manager"):
            es_sim = _ParityESSimulator2B3(
                events_by_source={source_id: audit_docs},
                fields_by_source={source_id: fields},
            )
            self.assertTrue(supports_aggregation_first(es_sim, source_id))

            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                db_pit, fs_pit, job_pit = _run_source_strategy(
                    tmp_path, f"{source_id}_pit", es_sim, source_id, t0, "events_pit"
                )
                db_agg, fs_agg, job_agg = _run_source_strategy(
                    tmp_path, f"{source_id}_agg", es_sim, source_id, t0, "aggregation_first"
                )

                self.assertEqual(job_pit["source_summaries"][source_id]["mode_used"], "events_pit")
                self.assertEqual(job_agg["source_summaries"][source_id]["mode_used"], "es_aggregation")

                u_hash = fs_pit.hash_identifier("devops", "entity")
                h_hash = fs_pit.hash_identifier("linux-app-01", "entity")

                w_pit = fs_pit.get_behavioral_windows(source_id, "user", entity_id="devops")
                w_agg = fs_agg.get_behavioral_windows(source_id, "user", entity_id="devops")
                self.assertEqual(len(w_pit), 1)
                self.assertEqual(len(w_agg), 1)

                c_pit = w_pit[0]["counters"]
                c_agg = w_agg[0]["counters"]
                for key in (
                    "process_events",
                    "discovery_command_executions",
                    "discovery_account_commands",
                    "discovery_network_commands",
                    "script_executions",
                    "suspicious_parent_child_chains",
                    "file_events",
                    "fim_events",
                    "file_access_events",
                    "file_creates",
                    "file_modifies",
                    "file_deletes",
                    "file_renames",
                    "file_access_failures",
                    "sensitive_path_touches",
                    "total_file_bytes",
                    "network_connections",
                    "outbound_connections",
                    "inbound_connections",
                    "failed_connections",
                    "authentication_events",
                    "successful_logons",
                    "failed_logons",
                ):
                    self.assertEqual(c_agg.get(key, 0), c_pit.get(key, 0), f"{source_id} mismatch on {key}: agg={c_agg}, pit={c_pit}")

                # Check specific non-zero behavioral metrics & extremes
                self.assertEqual(c_agg["process_events"], 2)
                self.assertEqual(c_agg["discovery_command_executions"], 2)
                self.assertEqual(c_agg["file_events"], 2)
                self.assertEqual(c_agg["sensitive_path_touches"], 2)
                self.assertEqual(c_agg["total_file_bytes"], 4608)
                self.assertEqual(w_agg[0]["extremes"]["max_file_size"]["max"], 4096.0)
                self.assertEqual(w_pit[0]["extremes"]["max_file_size"]["max"], 4096.0)
                self.assertEqual(c_agg["network_connections"], 1)
                self.assertEqual(c_agg["outbound_connections"], 1)
                self.assertEqual(c_agg["failed_connections"], 1)
                self.assertEqual(c_agg["authentication_events"], 2)
                self.assertEqual(c_agg["successful_logons"], 1)
                self.assertEqual(c_agg["failed_logons"], 1)

                for metric in (
                    "unique_processes",
                    "unique_file_paths",
                    "unique_file_directories",
                    "unique_destination_ips",
                    "unique_destination_ports",
                    "unique_hosts",
                ):
                    self.assertEqual(
                        _distinct_hashes(db_agg, source_id, "user", u_hash, metric),
                        _distinct_hashes(db_pit, source_id, "user", u_hash, metric),
                        f"{source_id} distinct set mismatch on {metric}",
                    )

                rels_agg = _rel_buckets_for(db_agg, u_hash)
                rels_pit = _rel_buckets_for(db_pit, u_hash)
                self.assertEqual(rels_agg, rels_pit)
                self.assertIn(("authenticated_on", h_hash), rels_agg)
                self.assertIn(("active_on", h_hash), rels_agg)
                self.assertTrue(any(rt == "executed_process" for rt, _ in rels_agg))
                self.assertTrue(any(rt == "touched_file" for rt, _ in rels_agg))
                self.assertTrue(any(rt == "observed_from_ip" for rt, _ in rels_agg))

                host_rels_agg = _rel_buckets_for(db_agg, h_hash)
                host_rels_pit = _rel_buckets_for(db_pit, h_hash)
                self.assertEqual(host_rels_agg, host_rels_pit)
                self.assertTrue(any(rt == "ran_process" for rt, _ in host_rels_agg))
                self.assertTrue(any(rt == "connected_to_ip" for rt, _ in host_rels_agg))

                # Privacy boundary: zero processed_events and zero raw command lines or sensitive file paths
                with closing(sqlite3.connect(db_agg)) as conn:
                    self.assertEqual(conn.execute("SELECT COUNT(*) FROM processed_events").fetchone()[0], 0)
                    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                    dump = "\n".join(str(conn.execute(f"SELECT * FROM {t}").fetchall()) for t in tables)
                self.assertNotIn(secret_cmd, dump)
                self.assertNotIn("/etc/shadow", dump)
                self.assertNotIn("id_rsa", dump)

    def test_powershell_action_exit_and_user_parity(self):
        t0 = datetime(2026, 12, 1, 11, 0, tzinfo=timezone.utc)
        ps_docs = [
            {
                "_id": "ps-run",
                "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "4104", "category": ["process"], "type": ["start"], "action": "start"},
                "host": {"name": "win-ps-01"},
                "user": {"name": r"CORP\jdoe"},
                "process": {
                    "executable": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "name": "powershell.exe",
                    "command_line": "powershell.exe -NoP Get-ADUser -Filter *",
                },
            },
            {
                "_id": "ps-exit",
                "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"code": "4104", "category": ["process"], "type": ["end"], "action": "exit"},
                "host": {"name": "win-ps-01"},
                "user": {"name": r"CORP\jdoe"},
                "process": {
                    "executable": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "name": "powershell.exe",
                },
            },
        ]
        fields = [
            "@timestamp", "event.category", "event.type", "event.action", "host.name",
            "user.name", "process.executable", "process.name", "process.command_line",
        ]
        es_sim = _ParityESSimulator2B3({"powershell": ps_docs}, {"powershell": fields})
        self.assertTrue(supports_aggregation_first(es_sim, "powershell"))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            _, fs_pit, job_pit = _run_source_strategy(
                tmp_path, "ps_pit", es_sim, "powershell", t0, "events_pit"
            )
            _, fs_agg, job_agg = _run_source_strategy(
                tmp_path, "ps_agg", es_sim, "powershell", t0, "aggregation_first"
            )
            self.assertEqual(job_pit["source_summaries"]["powershell"]["mode_used"], "events_pit")
            self.assertEqual(job_agg["source_summaries"]["powershell"]["mode_used"], "es_aggregation")

            w_pit = fs_pit.get_behavioral_windows("powershell", "user", entity_id=r"corp\jdoe")
            w_agg = fs_agg.get_behavioral_windows("powershell", "user", entity_id=r"corp\jdoe")
            self.assertEqual(len(w_pit), 1)
            self.assertEqual(len(w_agg), 1)
            c_pit, c_agg = w_pit[0]["counters"], w_agg[0]["counters"]
            for key in (
                "process_events",
                "process_executions",
                "process_terminations",
                "powershell_events",
                "script_interpreter_executions",
                "discovery_account_commands",
            ):
                self.assertEqual(c_agg.get(key, 0), c_pit.get(key, 0), f"powershell mismatch on {key}: agg={c_agg}, pit={c_pit}")
            self.assertEqual(c_agg["process_terminations"], 1)
            self.assertEqual(c_agg["script_interpreter_executions"], 1)
            self.assertEqual(c_agg["discovery_account_commands"], 1)

    def test_file_integrity_conditional_enablement_and_text_only_fallback(self):
        t0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        fim_docs = [
            {
                "_id": "fim-create",
                "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"category": ["file"], "type": ["creation"], "outcome": "success", "action": "created"},
                "host": {"name": "srv-fim-01"},
                "user": {"name": "svc_deploy"},
                "file": {"path": r"C:\Windows\System32\config\SAM", "size": 65536},
            },
            {
                "_id": "fim-modify",
                "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"category": ["file"], "type": ["change"], "outcome": "success", "action": "modified"},
                "host": {"name": "srv-fim-01"},
                "user": {"name": "svc_deploy"},
                "file": {"path": r"C:\app\config.json", "size": 2048},
            },
            {
                "_id": "fim-rename-fail",
                "@timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "event": {"category": ["file"], "type": ["rename"], "outcome": "failure", "action": "renamed"},
                "host": {"name": "srv-fim-01"},
                "user": {"name": "svc_deploy"},
                "file": {"path": r"C:\app\temp.bak", "size": 1024},
            },
        ]
        fields = [
            "@timestamp", "event.category", "event.type", "event.outcome", "event.action",
            "host.name", "user.name", "file.path", "file.size",
        ]

        # (a) Aggregatable file.path -> es_aggregation parity
        es_agg = _ParityESSimulator2B3({"file_integrity": fim_docs}, {"file_integrity": fields})
        self.assertTrue(supports_aggregation_first(es_agg, "file_integrity"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_pit, fs_pit, job_pit = _run_source_strategy(
                tmp_path, "fim_pit", es_agg, "file_integrity", t0, "events_pit"
            )
            db_aggr, fs_aggr, job_aggr = _run_source_strategy(
                tmp_path, "fim_agg", es_agg, "file_integrity", t0, "aggregation_first"
            )
            self.assertEqual(job_aggr["source_summaries"]["file_integrity"]["mode_used"], "es_aggregation")
            self.assertEqual(job_pit["source_summaries"]["file_integrity"]["mode_used"], "events_pit")

            h_hash = fs_aggr.hash_identifier("srv-fim-01", "entity")
            w_pit = fs_pit.get_behavioral_windows("file_integrity", "host", entity_id="srv-fim-01")
            w_aggr = fs_aggr.get_behavioral_windows("file_integrity", "host", entity_id="srv-fim-01")
            self.assertEqual(len(w_pit), 1)
            self.assertEqual(len(w_aggr), 1)
            c_pit, c_aggr = w_pit[0]["counters"], w_aggr[0]["counters"]
            for key in (
                "file_events", "fim_events", "file_access_events",
                "file_creates", "file_modifies", "file_deletes", "file_renames",
                "file_access_failures", "sensitive_path_touches", "total_file_bytes",
            ):
                self.assertEqual(c_aggr.get(key, 0), c_pit.get(key, 0), f"fim mismatch on {key}: agg={c_aggr}, pit={c_pit}")
            self.assertEqual(c_aggr["fim_events"], 3)
            self.assertEqual(c_aggr["file_access_events"], 0)
            self.assertEqual(c_aggr["file_renames"], 1)
            self.assertEqual(c_aggr["sensitive_path_touches"], 1)
            self.assertEqual(c_aggr["total_file_bytes"], 68608)
            self.assertEqual(w_aggr[0]["extremes"]["max_file_size"]["max"], 65536.0)
            self.assertEqual(
                _distinct_hashes(db_aggr, "file_integrity", "host", h_hash, "unique_file_paths"),
                _distinct_hashes(db_pit, "file_integrity", "host", h_hash, "unique_file_paths"),
            )
            self.assertEqual(
                _distinct_hashes(db_aggr, "file_integrity", "host", h_hash, "unique_file_directories"),
                _distinct_hashes(db_pit, "file_integrity", "host", h_hash, "unique_file_directories"),
            )

        # (b) Non-aggregatable text-only file.path -> automatic fallback to events_pit
        es_text_only = _ParityESSimulator2B3(
            events_by_source={"file_integrity": fim_docs},
            fields_by_source={"file_integrity": fields},
            field_types={"file.path": {"text": {"type": "text", "searchable": True, "aggregatable": False}}},
        )
        self.assertFalse(supports_aggregation_first(es_text_only, "file_integrity"))
        with tempfile.TemporaryDirectory() as tmp:
            _, fs_fb, job_fb = _run_source_strategy(
                Path(tmp), "fim_fb", es_text_only, "file_integrity", t0, "aggregation_first"
            )
            self.assertEqual(job_fb["source_summaries"]["file_integrity"]["mode_used"], "events_pit")
            w_fb = fs_fb.get_behavioral_windows("file_integrity", "host", entity_id="srv-fim-01")
            self.assertEqual(len(w_fb), 1)
            self.assertEqual(w_fb[0]["counters"]["fim_events"], 3)
            self.assertEqual(w_fb[0]["counters"]["sensitive_path_touches"], 1)

    def test_windows_defender_remains_on_events_pit_and_executes_cleanly(self):
        self.assertNotIn("windows_defender", SOURCE_CANDIDATE_FIELDS)
        t0 = datetime(2026, 12, 1, 13, 0, tzinfo=timezone.utc)
        wd_docs = [
            {
                "_id": "wd-1",
                "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"category": ["malware"], "code": "1116", "action": "Detected"},
                "host": {"name": "win-ep-09"},
                "user": {"name": "bob"},
                "file": {"path": r"C:\Users\bob\Downloads\payload.exe"},
            }
        ]
        es_sim = _ParityESSimulator2B3(
            events_by_source={"windows_defender": wd_docs},
            fields_by_source={"windows_defender": ["@timestamp", "host.name", "user.name", "event.code", "file.path"]},
        )
        self.assertFalse(supports_aggregation_first(es_sim, "windows_defender"))
        with tempfile.TemporaryDirectory() as tmp:
            _, _, job = _run_source_strategy(
                Path(tmp), "wd_run", es_sim, "windows_defender", t0, "aggregation_first"
            )
            self.assertEqual(job["source_summaries"]["windows_defender"]["mode_used"], "events_pit")
            self.assertEqual(job["status"], "completed")
            self.assertEqual(job["events_processed"], 1)

    def test_linux_audit_manager_end_to_end_detections_with_es_aggregation(self):
        t0 = datetime(2026, 12, 1, 14, 0, tzinfo=timezone.utc)
        docs = [
            {
                "_id": "lam-base-1",
                "@timestamp": (t0 - timedelta(hours=3)).isoformat(),
                "event": {"category": ["process"], "type": ["start"], "outcome": "success"},
                "host": {"name": "prod-node-1"},
                "user": {"name": "ops"},
                "process": {"executable": "/usr/bin/ls", "name": "ls", "command_line": "ls -la"},
            },
            {
                "_id": "lam-recon-1",
                "@timestamp": (t0 + timedelta(minutes=2)).isoformat(),
                "event": {"category": ["process"], "type": ["start"], "outcome": "success"},
                "host": {"name": "prod-node-1"},
                "user": {"name": "ops"},
                "process": {"executable": "/usr/bin/whoami", "name": "whoami", "command_line": "whoami"},
            },
            {
                "_id": "lam-recon-2",
                "@timestamp": (t0 + timedelta(minutes=2, seconds=30)).isoformat(),
                "event": {"category": ["process"], "type": ["start"], "outcome": "success"},
                "host": {"name": "prod-node-1"},
                "user": {"name": "ops"},
                "process": {"executable": "/usr/bin/ss", "name": "ss", "command_line": "ss -tulpn"},
            },
            {
                "_id": "lam-ssh-1",
                "@timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                "event": {"category": ["file"], "type": ["access"], "outcome": "success"},
                "host": {"name": "prod-node-1"},
                "user": {"name": "ops"},
                "file": {"path": "/root/.ssh/authorized_keys", "size": 512},
            },
        ]
        fields = [
            "@timestamp", "event.category", "event.type", "event.outcome",
            "host.name", "user.name", "process.executable", "process.name", "process.command_line",
            "file.path", "file.size",
        ]
        es_sim = _ParityESSimulator2B3({"linux_audit_manager": docs}, {"linux_audit_manager": fields})
        with tempfile.TemporaryDirectory() as tmp:
            db_path, _, job = _run_source_strategy(
                Path(tmp),
                "lam_e2e",
                es_sim,
                "linux_audit_manager",
                t0,
                "aggregation_first",
                start_offset=timedelta(hours=-4),
            )
            self.assertEqual(job["source_summaries"]["linux_audit_manager"]["mode_used"], "es_aggregation")
            self.assertEqual(job["status"], "completed")
            with closing(sqlite3.connect(db_path)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM processed_events").fetchone()[0], 0)
                atypes = {r[0] for r in conn.execute("SELECT anomaly_type FROM anomalies").fetchall()}
            self.assertIn("endpoint_reconnaissance_command", atypes)
            self.assertIn("sensitive_file_path_access", atypes)


if __name__ == "__main__":
    unittest.main()
