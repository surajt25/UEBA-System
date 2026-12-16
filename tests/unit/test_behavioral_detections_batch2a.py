"""
Unit and pipeline integration tests for Sprint 2 Batch 2A detection foundations:
- First-seen process execution (novelty, cold-start, no-dup, future-leakage prevention)
- First-time user-to-host access & newly discovered host
- Validated working-schedule config (IANA TZ, work days, overnight shifts, service-account exemption, learned temporal)
- Failed authentication followed by success sequences & duplicate suppression
- Windows & Linux endpoint discovery command indicators & SQLite telemetry privacy
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from baselines.baseline_engine import BaselineEngine, BaselineLevel
import config.settings as settings_module
from config.settings import (
    AppConfig,
    FeatureStoreConfig,
    WorkScheduleConfig,
    parse_work_days,
    validate_work_schedule_config,
)
from detection.anomaly_explainer import AnomalyStore
from detection.detector_registry import ANOMALY_TYPE_TO_CHECK_ID
from detection.rule_engine import (
    BehavioralRuleContext,
    MITRE_ATTACK_MAP,
    RuleConfig,
    RuleEngine,
    evaluate_work_schedule,
)
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver
from extraction.aggregation_engine import AggregationEngine
from features.endpoint import EndpointFeatureExtractor, classify_discovery_command
from features.feature_aggregator import FeatureAggregator
from normalization.ecs_mapper import NormalizedEvent
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-batch2a-detection-foundations-hmac-32b!"


def _make_process_event(
    doc_id: str,
    ts: datetime,
    user: str,
    host: str,
    proc_name: str,
    cmdline: str | None = None,
    parent_name: str = "explorer.exe",
    source_id: str = "sysmon_windows",
) -> NormalizedEvent:
    return NormalizedEvent(
        source_id=source_id,
        data_stream="logs-windows.sysmon_operational-default" if source_id == "sysmon_windows" else "logs-sysmon_linux.log-default",
        document_id=doc_id,
        timestamp=ts,
        event_code="1",
        event_category=("process",),
        event_outcome="success",
        user_name=user,
        user_domain="velox" if source_id == "sysmon_windows" else None,
        host_name=host,
        host_os_family="windows" if source_id == "sysmon_windows" else "linux",
        process_name=proc_name,
        process_pid=4200,
        process_command_line=cmdline,
        process_parent_name=parent_name,
        process_parent_pid=1000,
    )


def _make_auth_event(
    doc_id: str,
    ts: datetime,
    user: str,
    host: str,
    ip: str = "10.0.0.10",
    code: str = "4624",
    outcome: str = "success",
    logon_type: str = "2",
) -> NormalizedEvent:
    return NormalizedEvent(
        source_id="authentication",
        data_stream="logs-system.security-default",
        document_id=doc_id,
        timestamp=ts,
        event_code=code,
        event_category=("authentication",),
        event_outcome=outcome,
        user_name=user,
        user_domain="velox",
        host_name=host,
        source_ip=ip,
        logon_type=logon_type,
    )


def _build_aggregator(db_path: Path) -> tuple[FeatureStore, EntityRegistry, EntityRelationshipEngine, FeatureAggregator]:
    fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
    resolver = EntityResolver()
    reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
    rel = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, resolver=resolver, db_path=db_path)
    agg = FeatureAggregator(
        feature_store=fs,
        entity_resolver=resolver,
        entity_registry=reg,
        relationship_engine=rel,
        include_network_endpoint=True,
    )
    return fs, reg, rel, agg


class TestBatch2ADetectionFoundations(unittest.TestCase):

    def test_detector_registration_and_mitre_mappings(self):
        expected_new = {
            "new_process_execution": "lateral_and_endpoint",
            "new_host_access": "lateral_and_endpoint",
            "newly_discovered_host": "lateral_and_endpoint",
            "off_shift_activity": "behavioral_deviation",
            "failed_then_success_authentication": "auth_failures",
            "endpoint_reconnaissance_command": "lateral_and_endpoint",
        }
        for anom_type, check_id in expected_new.items():
            self.assertEqual(ANOMALY_TYPE_TO_CHECK_ID.get(anom_type), check_id)
            self.assertIn(anom_type, MITRE_ATTACK_MAP)
            self.assertTrue(MITRE_ATTACK_MAP[anom_type]["technique_id"].startswith("T"))

    def test_work_schedule_validation_timezones_days_and_overnight_shifts(self):
        self.assertEqual(parse_work_days("mon,wed,fri"), (0, 2, 4))
        with self.assertRaises(ValueError):
            validate_work_schedule_config(WorkScheduleConfig(timezone_name="Invalid/Zone"))
        with self.assertRaises(ValueError):
            validate_work_schedule_config(WorkScheduleConfig(work_days=()))
        with self.assertRaises(ValueError):
            validate_work_schedule_config(WorkScheduleConfig(shift_start_hour=25))
        with self.assertRaises(ValueError):
            validate_work_schedule_config(
                WorkScheduleConfig(enabled=True, shift_start_hour=9, shift_end_hour=9)
            )

        # Asia/Kolkata (+05:30): 09:00-18:00 IST == 03:30-12:30 UTC
        ist_sched = WorkScheduleConfig(
            enabled=True,
            timezone_name="Asia/Kolkata",
            work_days=(0, 1, 2, 3, 4),
            shift_start_hour=9,
            shift_end_hour=18,
        )
        mon_in = datetime(2026, 11, 30, 4, 0, tzinfo=timezone.utc)  # 09:30 IST Monday
        mon_out = datetime(2026, 11, 30, 14, 0, tzinfo=timezone.utc)  # 19:30 IST Monday
        sat_out = datetime(2026, 12, 5, 5, 0, tzinfo=timezone.utc)  # 10:30 IST Saturday
        self.assertTrue(evaluate_work_schedule(mon_in, ist_sched)["in_shift"])
        self.assertFalse(evaluate_work_schedule(mon_out, ist_sched)["in_shift"])
        self.assertFalse(evaluate_work_schedule(sat_out, ist_sched)["in_shift"])

        # Overnight shift: 22:00-06:00 UTC starting Mon-Fri nights
        night_sched = WorkScheduleConfig(
            enabled=True,
            timezone_name="UTC",
            work_days=(0, 1, 2, 3, 4),
            shift_start_hour=22,
            shift_end_hour=6,
        )
        # Mon 23:00 (start of Mon shift) -> IN
        self.assertTrue(evaluate_work_schedule(datetime(2026, 11, 30, 23, 0, tzinfo=timezone.utc), night_sched)["in_shift"])
        # Tue 03:00 (continuation of Mon shift) -> IN
        self.assertTrue(evaluate_work_schedule(datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc), night_sched)["in_shift"])
        # Sat 03:00 (continuation of Fri night shift) -> IN
        self.assertTrue(evaluate_work_schedule(datetime(2026, 12, 5, 3, 0, tzinfo=timezone.utc), night_sched)["in_shift"])
        # Sat 23:00 (Saturday night not in work_days) -> OFF
        self.assertFalse(evaluate_work_schedule(datetime(2026, 12, 5, 23, 0, tzinfo=timezone.utc), night_sched)["in_shift"])
        # Mon 12:00 (daytime outside overnight shift) -> OFF
        self.assertFalse(evaluate_work_schedule(datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc), night_sched)["in_shift"])

    def test_off_shift_service_exemption_and_learned_temporal_interaction(self):
        ny_sched = WorkScheduleConfig(
            enabled=True,
            timezone_name="America/New_York",
            work_days=(0, 1, 2, 3, 4),
            shift_start_hour=8,
            shift_end_hour=18,
            exempt_service_accounts=True,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "offshift.db"
            b_engine = BaselineEngine(db_path=db_path, min_samples_required=20, min_observation_days=7.0, rolling_days=60)
            start = datetime(2026, 11, 2, 14, 0, tzinfo=timezone.utc)  # 09:00 EST Mon
            day_wins = []
            for i in range(24):
                # Mon-Fri daytime in NY
                d_offset = (i // 2) + ((i // 10) * 2)
                ws = start + timedelta(days=d_offset, hours=i % 2)
                day_wins.append({
                    "source_id": "authentication",
                    "entity_type": "user",
                    "entity_key_hash": "hash-human",
                    "window_start": ws.isoformat(),
                    "window_end": (ws + timedelta(minutes=15)).isoformat(),
                    "counters": {"authentication_events": 2, "successful_logons": 2},
                })
            human_base, _ = b_engine.build_and_store_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "hash-human",
                15,
                day_wins,
                reference_time=start + timedelta(days=20),
            )
            self.assertEqual(human_base.confidence.learning_status, "established")

            engine = RuleEngine(work_schedule=ny_sched)
            # Sunday 02:00 EST (07:00 UTC) for human_user -> triggers off_shift_activity
            sun_win = {
                "source_id": "authentication",
                "entity_type": "user",
                "entity_subtype": "human_user",
                "entity_key_hash": "hash-human",
                "window_start": "2026-11-29T07:00:00+00:00",
                "window_end": "2026-11-29T07:15:00+00:00",
                "event_count": 2,
                "counters": {"authentication_events": 2, "successful_logons": 2},
            }
            human_hits = engine.evaluate_window(sun_win, baseline=human_base)
            self.assertIn("off_shift_activity", {f.anomaly_type for f in human_hits})

            # Service account at same off-shift time -> EXEMPT when exempt_service_accounts=True
            svc_win = dict(sun_win, entity_subtype="service_account")
            svc_hits = engine.evaluate_window(svc_win, baseline=human_base)
            self.assertNotIn("off_shift_activity", {f.anomaly_type for f in svc_hits})

            # User whose ESTABLISHED learned temporal distribution shows habitual weekend/night shift -> suppressed
            habit_wins = []
            night_start = datetime(2026, 11, 2, 7, 0, tzinfo=timezone.utc)
            for i in range(24):
                ws = night_start + timedelta(days=i % 14)
                habit_wins.append({
                    "source_id": "authentication",
                    "entity_type": "user",
                    "entity_key_hash": "hash-night",
                    "window_start": ws.isoformat(),
                    "window_end": (ws + timedelta(minutes=15)).isoformat(),
                    "counters": {"authentication_events": 2, "successful_logons": 2},
                })
            night_base, _ = b_engine.build_and_store_baseline(
                BaselineLevel.INDIVIDUAL_USER,
                "authentication",
                "user",
                "hash-night",
                15,
                habit_wins,
                reference_time=night_start + timedelta(days=15),
            )
            habit_hits = engine.evaluate_window(sun_win, baseline=night_base)
            self.assertNotIn("off_shift_activity", {f.anomaly_type for f in habit_hits})

    def test_first_seen_process_and_host_access_causality_no_leakage_and_cold_start(self):
        base_day = datetime(2026, 11, 2, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "novelty.db"
            cp_path = Path(tmpdir) / "cp.db"
            fs, reg, rel, agg = _build_aggregator(db_path)

            events: list[NormalizedEvent] = []
            # Cold-start / established history for alice (Days 0..7): explorer.exe on WS-01 (plus WS-02 & WS-03 hosts seeded in org)
            for d in range(8):
                ts = base_day + timedelta(days=d)
                events.append(_make_auth_event(f"a-ok-{d}", ts, "alice", "ws-01"))
                events.append(_make_process_event(f"p-ok-{d}", ts, "alice", "ws-01", "explorer.exe"))
            # Add extra org host history across Days 0..6 for newly_discovered_host cold-start threshold (>=12 windows, >=2d, >=2 hosts)
            for d in range(7):
                ts = base_day + timedelta(days=d, hours=2)
                events.append(_make_auth_event(f"b-ok-{d}", ts, "bob", "ws-02"))

            # Day 8 (target scoring window): alice runs previously unseen mimikatz.exe AND accesses unseen server fin-srv-02 via RDP
            day8_ts = base_day + timedelta(days=8, hours=1)
            events.append(_make_auth_event("a-new-host-1", day8_ts, "alice", "fin-srv-02", logon_type="10"))
            events.append(_make_process_event("p-new-proc-1", day8_ts, "alice", "ws-01", "mimikatz.exe"))
            # Second window later same day with SAME novel process and SAME newly accessed host -> must NOT duplicate!
            day8_later = day8_ts + timedelta(minutes=30)
            events.append(_make_auth_event("a-new-host-2", day8_later, "alice", "fin-srv-02", logon_type="10"))
            events.append(_make_process_event("p-new-proc-2", day8_later, "alice", "ws-01", "mimikatz.exe"))

            # Future Day 15 windows already persisted in DB BEFORE historical replay of Day 8 (must NOT leak!)
            day15_ts = base_day + timedelta(days=15, hours=1)
            events.append(_make_process_event("p-future", day15_ts, "alice", "ws-01", "future_backdoor.exe"))
            events.append(_make_auth_event("a-future", day15_ts, "alice", "future-srv-99"))
            events.append(_make_auth_event("h-future-early-dup", day15_ts, "bob", "fin-srv-02"))

            agg.process_normalized_events(events)

            runner = AnalysisRunner(analytics_db_path=db_path, checkpoint_db_path=cp_path, hmac_key=TEST_HMAC_KEY)
            # 1. Cold-start replay on Day 0 ONLY -> must suppress new_process_execution, new_host_access, newly_discovered_host
            j_cold = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="historical_hunt",
                    start_time=base_day,
                    end_time=base_day + timedelta(hours=6),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(j_cold["status"], "completed")
            with closing(sqlite3.connect(db_path)) as conn:
                cold_types = {
                    r[0]
                    for r in conn.execute("SELECT anomaly_type FROM anomalies").fetchall()
                }
            self.assertNotIn("new_process_execution", cold_types)
            self.assertNotIn("new_host_access", cold_types)
            self.assertNotIn("newly_discovered_host", cold_types)

            # 2. Replay Day 8 while Day 15 ALREADY exists in DB -> Day 8 detections must fire once each & ignore Day 15
            j_day8 = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="historical_hunt",
                    start_time=day8_ts - timedelta(minutes=15),
                    end_time=day8_later + timedelta(minutes=30),
                    rescore_only=True,
                    baseline_replay_mode="historical_backtest",
                ),
                background=False,
            )
            self.assertEqual(j_day8["status"], "completed")
            with closing(sqlite3.connect(db_path)) as conn:
                rows = conn.execute(
                    "SELECT anomaly_type, entity_type, window_start FROM anomalies WHERE window_start >= ?",
                    ((day8_ts - timedelta(minutes=15)).isoformat(),),
                ).fetchall()
            counts: dict[str, int] = {}
            by_pair: dict[tuple[str, str], int] = {}
            for atype, etype, _ in rows:
                counts[atype] = counts.get(atype, 0) + 1
                by_pair[(atype, etype)] = by_pair.get((atype, etype), 0) + 1
            # First-seen process triggers once per eligible entity (user alice + host ws-01), NOT duplicated at +30m
            self.assertEqual(by_pair.get(("new_process_execution", "user")), 1)
            self.assertEqual(by_pair.get(("new_process_execution", "host")), 1)
            self.assertEqual(by_pair.get(("new_host_access", "user")), 1)
            self.assertEqual(by_pair.get(("newly_discovered_host", "host")), 1)
            # Confirm distinction: benign-parent first-seen binary triggers new_process_execution, not suspicious_process_execution
            self.assertNotIn("suspicious_process_execution", counts)

            # Previously observed process spawned by suspicious parent -> triggers suspicious_process_execution WITHOUT new_process_execution
            susp_ts = base_day + timedelta(days=9, hours=1)
            agg.process_normalized_events([
                _make_process_event("p-old-parent", susp_ts, "alice", "ws-01", "explorer.exe", parent_name="winword.exe"),
                _make_process_event("p-ps-base", base_day + timedelta(days=1), "bob", "ws-02", "powershell.exe"),
            ])
            # Evaluate window for alice running previously-seen explorer.exe via suspicious parent? Wait: check powershell.exe already seen vs parent winword.exe!
            ps_seen_ts = base_day + timedelta(days=10, hours=1)
            agg.process_normalized_events([
                _make_process_event("p-alice-ps-old", base_day + timedelta(days=9, hours=2), "alice", "ws-01", "powershell.exe"),
                _make_process_event("p-alice-ps-susp", ps_seen_ts, "alice", "ws-01", "powershell.exe", parent_name="winword.exe"),
            ])
            j_day10 = runner.start_job(
                AnalysisScope(
                    source_ids=("sysmon_windows",),
                    mode="historical_hunt",
                    start_time=ps_seen_ts - timedelta(minutes=15),
                    end_time=ps_seen_ts + timedelta(minutes=30),
                    rescore_only=True,
                    baseline_replay_mode="historical_backtest",
                ),
                background=False,
            )
            self.assertEqual(j_day10["status"], "completed")
            with closing(sqlite3.connect(db_path)) as conn:
                day10_types = {
                    r[0]
                    for r in conn.execute(
                        "SELECT anomaly_type FROM anomalies WHERE window_start >= ?",
                        ((ps_seen_ts - timedelta(minutes=15)).isoformat(),),
                    ).fetchall()
                }
            self.assertIn("suspicious_process_execution", day10_types)
            self.assertNotIn("new_process_execution", day10_types)

    def test_failed_auth_then_success_sequence_and_duplicate_suppression(self):
        base = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "seq.db"
            cp_path = Path(tmpdir) / "cp.db"
            _, _, _, agg = _build_aggregator(db_path)

            evs = [
                # t0: 2 failures
                _make_auth_event("f1", base, "carol", "ws-1", "93.184.216.10", code="4625", outcome="failure"),
                _make_auth_event("f2", base + timedelta(seconds=10), "carol", "ws-1", "93.184.216.10", code="4625", outcome="failure"),
                # t1 (+15m): 2 failures
                _make_auth_event("f3", base + timedelta(minutes=15), "carol", "ws-1", "93.184.216.10", code="4625", outcome="failure"),
                _make_auth_event("f4", base + timedelta(minutes=15, seconds=10), "carol", "ws-1", "93.184.216.10", code="4625", outcome="failure"),
                # t2 (+30m): successful logon! (4 prior failures in <60m -> SHOULD trigger sequence!)
                _make_auth_event("s1", base + timedelta(minutes=30), "carol", "ws-1", "93.184.216.10", code="4624", outcome="success"),
                # t3 (+45m): another normal successful logon (same 60m lookback, NO new failures -> MUST NOT duplicate!)
                _make_auth_event("s2", base + timedelta(minutes=45), "carol", "ws-1", "93.184.216.10", code="4624", outcome="success"),
            ]
            agg.process_normalized_events(evs)

            runner = AnalysisRunner(analytics_db_path=db_path, checkpoint_db_path=cp_path, hmac_key=TEST_HMAC_KEY)
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="historical_hunt",
                    checks=("auth_failures",),
                    start_time=base - timedelta(minutes=15),
                    end_time=base + timedelta(hours=2),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")
            with closing(sqlite3.connect(db_path)) as conn:
                seq_rows = conn.execute(
                    "SELECT entity_type, window_start FROM anomalies WHERE anomaly_type = 'failed_then_success_authentication'"
                ).fetchall()
            # Exactly one sequence trigger for user carol (at t2) and one for IP 93.184.216.10 (at t2), none at t3!
            user_seqs = [r for r in seq_rows if r[0] == "user"]
            net_seqs = [r for r in seq_rows if r[0] == "network"]
            self.assertEqual(len(user_seqs), 1)
            self.assertEqual(len(net_seqs), 1)
            self.assertTrue(user_seqs[0][1].startswith("2026-11-30T10:30"))

    def test_windows_linux_discovery_commands_and_sqlite_privacy(self):
        # 1. Classification precision checks (Windows + Linux + benign negative checks)
        self.assertEqual(classify_discovery_command("whoami.exe", "whoami.exe /all"), ("account_discovery",))
        self.assertEqual(classify_discovery_command("nltest.exe", "nltest /dclist:corp.local"), ("domain_discovery",))
        self.assertEqual(classify_discovery_command("cmd.exe", "cmd /c net user && ipconfig /all"), ("account_discovery", "network_discovery"))
        self.assertEqual(classify_discovery_command("uname", "uname -a"), ("host_discovery",))
        self.assertEqual(classify_discovery_command("ss", "ss -tulnp"), ("network_discovery",))
        self.assertEqual(classify_discovery_command("systemctl", "systemctl list-units"), ("service_discovery",))
        self.assertEqual(classify_discovery_command("python.exe", "python.exe app.py --id 42"), ())
        self.assertEqual(classify_discovery_command("svchost.exe", "svchost.exe -k netsvcs"), ())

        secret_marker = "SECRET_RAW_CMDLINE_ARG_9911"
        base = datetime(2026, 11, 30, 11, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "recon_privacy.db"
            cp_path = Path(tmpdir) / "cp.db"
            _, _, _, agg = _build_aggregator(db_path)

            evs = [
                _make_process_event("r1", base, "dave", "ws-dev-01", "whoami.exe", f"whoami.exe /all {secret_marker}"),
                _make_process_event("r2", base + timedelta(seconds=10), "dave", "ws-dev-01", "nltest.exe", f"nltest /domain_trusts {secret_marker}"),
                _make_process_event("r3", base + timedelta(seconds=20), "dave", "ws-dev-01", "ipconfig.exe", f"ipconfig /all {secret_marker}"),
                _make_process_event("r4", base + timedelta(minutes=1), "alice_lin", "lin-srv-01", "ldapsearch", f"ldapsearch -x {secret_marker}", source_id="linux_sysmon"),
            ]
            agg.process_normalized_events(evs)

            runner = AnalysisRunner(analytics_db_path=db_path, checkpoint_db_path=cp_path, hmac_key=TEST_HMAC_KEY)
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("sysmon_windows", "linux_sysmon"),
                    mode="historical_hunt",
                    checks=("lateral_and_endpoint",),
                    start_time=base - timedelta(minutes=15),
                    end_time=base + timedelta(minutes=30),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")

            with closing(sqlite3.connect(db_path)) as conn:
                anoms = conn.execute(
                    "SELECT entity_type, source_id, feature_deviations_json, reason FROM anomalies WHERE anomaly_type = 'endpoint_reconnaissance_command'"
                ).fetchall()
                tables = [
                    r[0]
                    for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                ]
                full_dump = "\n".join(str(conn.execute(f"SELECT * FROM {t}").fetchall()) for t in tables)

            self.assertGreaterEqual(len(anoms), 2)
            # Both Windows and Linux triggered endpoint_reconnaissance_command
            self.assertTrue(any(a[1] == "sysmon_windows" for a in anoms))
            self.assertTrue(any(a[1] == "linux_sysmon" for a in anoms))
            # Raw command-line marker NEVER appears anywhere in SQLite
            self.assertNotIn(secret_marker, full_dump)

    def test_m1_auth_sequence_excludes_host_correlation_and_records_granularity(self):
        t0 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=15)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "m1.db"
            cp_path = Path(tmpdir) / "cp.db"
            _, _, _, agg = _build_aggregator(db_path)

            evs = []
            # User A fails 5 times on shared host ws-shared in window t0
            for i in range(5):
                evs.append(
                    _make_auth_event(
                        f"ua-f-{i}",
                        t0 + timedelta(seconds=i * 15),
                        "user_a",
                        "ws-shared",
                        ip="10.0.0.21",
                        code="4625",
                        outcome="failure",
                    )
                )
            # User B succeeds on the SAME shared host ws-shared in window t1 -> host MUST NOT correlate A+B!
            evs.append(
                _make_auth_event(
                    "ub-ok",
                    t1 + timedelta(minutes=1),
                    "user_b",
                    "ws-shared",
                    ip="10.0.0.22",
                    code="4624",
                    outcome="success",
                )
            )
            # User C fails 4 times and succeeds in the SAME 15m window -> user + network DO detect, with intra-window metadata
            for i in range(4):
                evs.append(
                    _make_auth_event(
                        f"uc-f-{i}",
                        t1 + timedelta(seconds=i * 10),
                        "user_c",
                        "ws-solo",
                        ip="93.184.216.23",
                        code="4625",
                        outcome="failure",
                    )
                )
            evs.append(
                _make_auth_event(
                    "uc-ok",
                    t1 + timedelta(minutes=2),
                    "user_c",
                    "ws-solo",
                    ip="93.184.216.23",
                    code="4624",
                    outcome="success",
                )
            )
            agg.process_normalized_events(evs)

            runner = AnalysisRunner(analytics_db_path=db_path, checkpoint_db_path=cp_path, hmac_key=TEST_HMAC_KEY)
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication",),
                    mode="historical_hunt",
                    checks=("auth_failures", "ip_behavior"),
                    start_time=t0 - timedelta(minutes=15),
                    end_time=t1 + timedelta(minutes=15),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")

            with closing(sqlite3.connect(db_path)) as conn:
                rows = conn.execute(
                    "SELECT entity_type, baseline_comparison_json, reason FROM anomalies WHERE anomaly_type = 'failed_then_success_authentication'"
                ).fetchall()

            etypes = {r[0] for r in rows}
            self.assertNotIn("host", etypes)
            self.assertIn("user", etypes)
            self.assertIn("network", etypes)
            for _et, bc_json, reason in rows:
                bc = json.loads(bc_json)
                self.assertEqual(bc["ordering_granularity"], "cross_window_causal_or_intra_window_15m_cooccurrence")
                self.assertFalse(bc["cross_window_order_established"])
                self.assertIn("15m", reason)

    def test_l1_net_use_excluded_while_discovery_commands_preserved(self):
        self.assertEqual(classify_discovery_command("net.exe", r"net use Z: \\fileserver\share"), ())
        self.assertEqual(classify_discovery_command("net1.exe", r"net1 use \\dc01\ipc$"), ())
        self.assertEqual(classify_discovery_command("cmd.exe", "cmd /c net use * /delete /y"), ())
        self.assertEqual(classify_discovery_command("net.exe", "net share"), ("network_discovery",))
        self.assertEqual(classify_discovery_command("net.exe", r"net view \\srv01"), ("network_discovery",))
        self.assertEqual(classify_discovery_command("ipconfig.exe", "ipconfig /all"), ("network_discovery",))
        self.assertEqual(classify_discovery_command("nltest.exe", "nltest /dclist:corp"), ("domain_discovery",))
        self.assertEqual(classify_discovery_command("ss", "ss -tulpn"), ("network_discovery",))

    def test_l2_new_process_execution_ignores_process_entities(self):
        engine = RuleEngine(RuleConfig())
        ctx = BehavioralRuleContext(
            entity_subtype="process",
            novel_process_count=1,
            prior_process_count=3,
            prior_process_windows=6,
        )
        base_win = {
            "source_id": "sysmon_windows",
            "entity_type": "process",
            "entity_key_hash": "proc-hash-1",
            "window_start": "2026-11-30T10:00:00+00:00",
            "window_end": "2026-11-30T10:15:00+00:00",
            "event_count": 2,
            "counters": {"process_events": 2, "process_executions": 2},
            "distinct_counts": {"unique_processes": 1},
            "extremes": {},
        }
        proc_hits = engine.evaluate_window(
            base_win,
            enabled_checks={"lateral_and_endpoint"},
            context=ctx,
        )
        self.assertFalse(any(h.anomaly_type == "new_process_execution" for h in proc_hits))

        for etype in ("user", "host"):
            win = dict(base_win, entity_type=etype)
            hits = engine.evaluate_window(
                win,
                enabled_checks={"lateral_and_endpoint"},
                context=BehavioralRuleContext(
                    entity_subtype=etype,
                    novel_process_count=1,
                    prior_process_count=3,
                    prior_process_windows=6,
                ),
            )
            self.assertTrue(any(h.anomaly_type == "new_process_execution" for h in hits))

    def test_m2_relationship_bucket_15m_endtime_and_utc_z_normalization(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "m2_tz.db"
            cp_path = Path(tmpdir) / "cp.db"
            FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY, window_configs_minutes=(60,))
            EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=db_path)

            with closing(sqlite3.connect(db_path)) as conn:
                conn.execute(
                    """
                    INSERT INTO entity_relationship_buckets (
                        source_entity_type, source_entity_hash, relation_type,
                        target_entity_type, target_entity_hash, source_id,
                        bucket_start, confidence, hit_count, updated_at
                    )
                    VALUES
                        ('human_user', 'u_hash_1', 'authenticated_on', 'workstation', 'h_hash_1', 'authentication',
                         '2026-12-01T10:00:00Z', 'direct', 1, '2026-12-01T10:05:00Z'),
                        ('human_user', 'u_hash_1', 'authenticated_on', 'workstation', 'h_hash_future', 'authentication',
                         '2026-12-01T11:00:00+00:00', 'direct', 1, '2026-12-01T11:05:00Z')
                    """
                )
                conn.commit()

            runner = AnalysisRunner(
                analytics_db_path=db_path,
                checkpoint_db_path=cp_path,
                hmac_key=TEST_HMAC_KEY,
            )
            max_end = datetime(2026, 12, 1, 10, 45, 0, 500000, tzinfo=timezone.utc)
            hist = runner._load_behavioral_novelty_history(window_minutes=60, max_end_dt=max_end)

            rel_list = hist["rel_events"][("user", "u_hash_1", "host")]
            self.assertEqual(len(rel_list), 1)
            b_we_ts, b_ws_ts, vals = rel_list[0]
            self.assertEqual(b_we_ts - b_ws_ts, 900.0)
            self.assertEqual(vals, frozenset({"h_hash_1"}))
            win_60_start_ts = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc).timestamp()
            self.assertEqual(hist["rel_at_window"][("user", "u_hash_1", "authentication", win_60_start_ts, "host")], {"h_hash_1"})

    def test_m2_aggregation_first_and_mixed_ingestion_novelty_consistency(self):
        class _MixedBehavioralES:
            def __init__(self, events_by_source: dict[str, list[dict]], fields_by_source: dict[str, list[str]]):
                self.events_by_source = events_by_source
                self.fields_by_source = fields_by_source

            @staticmethod
            def _sid(index: str) -> str:
                if "security" in index:
                    return "authentication"
                if "sysmon" in index:
                    return "sysmon_windows"
                return "authentication"

            def field_caps(self, index: str, fields: list[str], **_kwargs):
                avail = set(self.fields_by_source.get(self._sid(index), []))
                return {"fields": {f: {"keyword": {"type": "keyword", "aggregatable": True}} for f in fields if f in avail}}

            def search(self, **kwargs):
                sid = self._sid(str(kwargs.get("index", "")))
                filters = (kwargs.get("query") or {}).get("bool", {}).get("filter", [])
                rng = next((f["range"]["@timestamp"] for f in filters if isinstance(f, dict) and "range" in f), None)
                s_iso = rng["gte"] if rng else None
                e_iso = rng["lt"] if rng else None
                matched = [
                    ev for ev in self.events_by_source.get(sid, [])
                    if (not s_iso or ev["@timestamp"] >= s_iso) and (not e_iso or ev["@timestamp"] < e_iso)
                ]
                aggs = kwargs.get("aggs") or {}
                if "buckets" not in aggs:
                    return {"timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0}, "hits": {"total": {"value": len(matched)}}, "aggregations": {}}
                comp = aggs["buckets"]["composite"]
                entity_field = comp["sources"][1]["entity"]["terms"]["field"]
                sub = aggs["buckets"].get("aggs") or {}
                grouped: dict[tuple[str, str], list[dict]] = {}
                for ev in matched:
                    eval_v = ev.get(entity_field)
                    if not eval_v:
                        continue
                    dt = datetime.fromisoformat(ev["@timestamp"].replace("Z", "+00:00"))
                    b_iso = datetime.fromtimestamp((int(dt.timestamp()) // 900) * 900, tz=timezone.utc).isoformat()
                    grouped.setdefault((b_iso, str(eval_v)), []).append(ev)
                buckets = []
                for b_iso, ent_v in sorted(grouped.keys()):
                    items = grouped[(b_iso, ent_v)]
                    doc: dict = {"key": {"bucket": b_iso, "entity": ent_v}, "doc_count": len(items)}
                    if "succ" in sub:
                        doc["succ"] = {"doc_count": sum(1 for x in items if x.get("event.outcome") == "success")}
                    if "fail" in sub:
                        doc["fail"] = {"doc_count": sum(1 for x in items if x.get("event.outcome") == "failure")}
                    if "uniq_hosts" in sub:
                        hs = {x.get("host.name") for x in items if x.get("host.name")}
                        doc["uniq_hosts"] = {"value": len(hs)}
                    if "peer_hosts" in sub:
                        hc: dict[str, int] = {}
                        for x in items:
                            if x.get("host.name"):
                                hc[x["host.name"]] = hc.get(x["host.name"], 0) + 1
                        doc["peer_hosts"] = {"buckets": [{"key": k, "doc_count": v} for k, v in sorted(hc.items())]}
                    if "proc_events" in sub:
                        doc["proc_events"] = {"doc_count": sum(1 for x in items if x.get("winlog.event_data.Image") or x.get("process.name"))}
                    if "proc_exec" in sub:
                        doc["proc_exec"] = {"doc_count": sum(1 for x in items if (x.get("winlog.event_data.Image") or x.get("process.name")) and x.get("event.code") not in {"5", "4689"})}
                    if "uniq_procs" in sub:
                        ps = {x.get("winlog.event_data.Image") or x.get("process.name") for x in items}
                        ps.discard(None)
                        doc["uniq_procs"] = {"value": len(ps)}
                    if "peer_procs" in sub:
                        pc: dict[str, int] = {}
                        for x in items:
                            pv = x.get("winlog.event_data.Image") or x.get("process.name")
                            if pv:
                                pc[pv] = pc.get(pv, 0) + 1
                        doc["peer_procs"] = {"buckets": [{"key": k, "doc_count": v} for k, v in sorted(pc.items())]}
                    buckets.append(doc)
                return {
                    "timed_out": False,
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "hits": {"total": {"value": len(matched)}},
                    "aggregations": {"buckets": {"buckets": buckets}},
                }

        base = datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc)
        es_events_sysmon = []
        es_events_auth = []
        for idx, img in enumerate((
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\System32\conhost.exe",
            r"C:\Windows\System32\taskhostw.exe",
        )):
            ts = base + timedelta(hours=idx)
            es_events_sysmon.append({
                "@timestamp": ts.isoformat(),
                "event.code": "1",
                "host.name": "ws-corp-01",
                "user.name": r"velox\alice",
                "winlog.event_data.Image": img,
            })
        for d in range(5):
            ts = base + timedelta(hours=d)
            es_events_auth.append({
                "@timestamp": ts.isoformat(),
                "event.code": "4624",
                "event.outcome": "success",
                "winlog.event_data.TargetUserName": r"velox\alice",
                "host.name": f"ws-corp-0{d + 1}",
                "source.ip": "10.0.0.10",
                "winlog.event_data.LogonType": "2",
            })

        es = _MixedBehavioralES(
            {"sysmon_windows": es_events_sysmon, "authentication": es_events_auth},
            {
                "sysmon_windows": ["@timestamp", "event.code", "host.name", "user.name", "winlog.event_data.Image"],
                "authentication": ["@timestamp", "event.code", "event.outcome", "winlog.event_data.TargetUserName", "host.name", "source.ip", "winlog.event_data.LogonType"],
            },
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "mixed.db"
            cp_path = Path(tmpdir) / "cp.db"
            fs, reg, rel, agg = _build_aggregator(db_path)
            agg_engine = AggregationEngine(
                es_client=es,
                feature_store=fs,
                entity_registry=reg,
                relationship_engine=rel,
            )

            # Hours 0..4 ingested via aggregation_first (no processed_events rows written!)
            agg_end = base + timedelta(hours=5)
            out_sys = agg_engine.run_slice_aggregations("sysmon_windows", base - timedelta(minutes=15), agg_end)
            out_auth = agg_engine.run_slice_aggregations("authentication", base - timedelta(minutes=15), agg_end)
            self.assertGreater(out_sys.buckets_written, 0)
            self.assertGreater(out_auth.buckets_written, 0)

            with closing(sqlite3.connect(db_path)) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM processed_events").fetchone()[0], 0)
                dist_hashes = {r[0] for r in conn.execute("SELECT value_hash FROM entity_window_distinct_sets").fetchall()}
                rel_hashes = {r[0] for r in conn.execute("SELECT target_entity_hash FROM entity_relationship_buckets").fetchall()}
                self.assertGreater(len(dist_hashes), 0)
                self.assertGreater(len(rel_hashes), 0)
                # Separate HMAC namespaces ('distinct_value' vs 'entity') MUST never collide
                self.assertEqual(len(dist_hashes & rel_hashes), 0)

            # Now simulate mixed ingestion: Hour 6 arrives via events_pit (FeatureAggregator):
            # - Re-observes previously aggregated notepad.exe & ws-corp-01 -> MUST NOT trigger novelty!
            # - Also executes brand-new whoami.exe & logs into ws-corp-99 -> MUST trigger novelty!
            t_pit_same = base + timedelta(hours=6)
            t_pit_new = base + timedelta(hours=7)
            agg.process_normalized_events([
                _make_process_event("pit-same-proc", t_pit_same, "alice", "ws-corp-01", "notepad.exe"),
                _make_auth_event("pit-same-host", t_pit_same, "alice", "ws-corp-01"),
                _make_process_event("pit-new-proc", t_pit_new, "alice", "ws-corp-01", "whoami.exe"),
                _make_auth_event("pit-new-host", t_pit_new, "alice", "ws-corp-99"),
            ])

            runner = AnalysisRunner(analytics_db_path=db_path, checkpoint_db_path=cp_path, hmac_key=TEST_HMAC_KEY)
            job = runner.start_job(
                AnalysisScope(
                    source_ids=("sysmon_windows", "authentication"),
                    mode="historical_hunt",
                    checks=("lateral_and_endpoint",),
                    start_time=base - timedelta(minutes=15),
                    end_time=t_pit_new + timedelta(minutes=30),
                    rescore_only=True,
                ),
                background=False,
            )
            self.assertEqual(job["status"], "completed")

            with closing(sqlite3.connect(db_path)) as conn:
                proc_anoms = conn.execute(
                    "SELECT entity_type, window_start FROM anomalies WHERE anomaly_type = 'new_process_execution'"
                ).fetchall()
                host_anoms = conn.execute(
                    "SELECT entity_type, window_start FROM anomalies WHERE anomaly_type = 'new_host_access'"
                ).fetchall()

            # t_pit_same MUST NOT false-flag notepad.exe or ws-corp-01!
            self.assertFalse(any(ws.startswith(t_pit_same.strftime("%Y-%m-%dT%H:%M")) for _, ws in proc_anoms))
            self.assertFalse(any(ws.startswith(t_pit_same.strftime("%Y-%m-%dT%H:%M")) for _, ws in host_anoms))
            # t_pit_new MUST detect whoami.exe and ws-corp-99!
            self.assertTrue(any(et == "user" and ws.startswith(t_pit_new.strftime("%Y-%m-%dT%H:%M")) for et, ws in proc_anoms))
            self.assertTrue(any(et == "host" and ws.startswith(t_pit_new.strftime("%Y-%m-%dT%H:%M")) for et, ws in proc_anoms))
            self.assertTrue(any(et == "user" and ws.startswith(t_pit_new.strftime("%Y-%m-%dT%H:%M")) for et, ws in host_anoms))


if __name__ == "__main__":
    unittest.main(verbosity=2)
