"""
Phase 1B (ARCH-06) Stage 2C-C Comprehensive End-to-End Integration Suite:
Covers full AnalysisRunner pipeline integration across synthetic ES extraction,
normalization, entity resolution, feature aggregation, relationship & session
persistence, causal baselines, anomaly detection, persistent risk scoring,
single-entity correlation + incident creation, cross-entity correlation +
investigative alert lifecycle, completeness-gated stale-entity recalculation,
historical causality gates, quiet follow-ups, failure recovery, and cancellation.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from alerts.alert_manager import AlertManager
from api.services.analysis_runner import AnalysisRunner, AnalysisScope
from detection.anomaly_explainer import AnomalyFinding, AnomalyStore
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationship, EntityRelationshipEngine
from entities.entity_resolver import EntityType, ResolvedEntity
from extraction.source_registry import get_enabled_sources
from risk.risk_scorer import RiskScorer
from storage.checkpoint_manager import CheckpointManager

TEST_HMAC_KEY = "ueba-velox-phase1b-stage2cc-hmac-key-32!"


def _make_routed_es(hits_by_index_prefix: dict[str, list[dict]]):
    """
    Create a read-only mocked ES client routing `open_point_in_time(index=...)`
    to distinct PIT IDs so multiple sources execute cleanly in one job.
    """
    pit_to_hits: dict[str, list[dict]] = {}
    served: set[str] = set()
    counter = {"n": 0}

    def _open_pit(*args, **kwargs):
        idx_pattern = str(kwargs.get("index", "") or (args[0] if args else ""))
        counter["n"] += 1
        pit_id = f"pit-{counter['n']}"
        matched: list[dict] = []
        for pref, rows in hits_by_index_prefix.items():
            if idx_pattern.startswith(pref):
                matched = list(rows)
                break
        pit_to_hits[pit_id] = matched
        return {"id": pit_id}

    def _search(**kwargs):
        pit_info = kwargs.get("pit") or {}
        pit_id = str(pit_info.get("id", ""))
        if pit_id in served:
            return {"pit_id": pit_id, "hits": {"hits": []}}
        served.add(pit_id)
        return {"pit_id": pit_id, "hits": {"hits": pit_to_hits.get(pit_id, [])}}

    es = MagicMock()
    es.open_point_in_time.side_effect = _open_pit
    es.search.side_effect = _search
    es.indices = MagicMock()
    es.indices.get_field_mapping.side_effect = RuntimeError("No agg mapping in synthetic fixture")
    return es


def _build_attack_hits(t0: datetime, *, doc_prefix: str = "e2e", ip_addr: str = "198.51.100.77"):
    auth_hits = [
        {
            "_id": f"{doc_prefix}-auth-4624",
            "sort": [1, 0],
            "_source": {
                "@timestamp": (t0 + timedelta(minutes=1)).isoformat(),
                "event": {"code": "4624", "outcome": "success", "category": ["authentication"]},
                "host": {"name": "WS-TARGET-01"},
                "winlog": {
                    "event_data": {
                        "TargetUserName": "alice",
                        "TargetDomainName": "VELOX",
                        "TargetLogonId": f"0x5050{doc_prefix}",
                        "LogonType": "10",
                        "IpAddress": ip_addr,
                    }
                },
            },
        }
    ]
    for i in range(12):
        auth_hits.append({
            "_id": f"{doc_prefix}-auth-4625-{i}",
            "sort": [2 + i, 0],
            "_source": {
                "@timestamp": (t0 + timedelta(minutes=2, seconds=i * 5)).isoformat(),
                "event": {"code": "4625", "outcome": "failure", "category": ["authentication"]},
                "host": {"name": "WS-TARGET-01"},
                "winlog": {
                    "event_data": {
                        "TargetUserName": "alice",
                        "TargetDomainName": "VELOX",
                        "LogonType": "10",
                        "IpAddress": ip_addr,
                        "SubStatus": "0xc000006a",
                    }
                },
            },
        })

    sysmon_hits = [
        {
            "_id": f"{doc_prefix}-sysmon-proc-1",
            "sort": [1, 0],
            "_source": {
                "@timestamp": (t0 + timedelta(minutes=4)).isoformat(),
                "event": {"code": "1", "category": ["process"]},
                "host": {"name": "WS-TARGET-01"},
                "process": {
                    "name": "powershell.exe",
                    "executable": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "parent": {"name": "winword.exe"},
                },
            },
        },
        {
            "_id": f"{doc_prefix}-sysmon-net-3",
            "sort": [2, 0],
            "_source": {
                "@timestamp": (t0 + timedelta(minutes=5)).isoformat(),
                "event": {"code": "3", "category": ["network"]},
                "host": {"name": "WS-TARGET-01"},
                "winlog": {
                    "event_data": {
                        "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "SourceIp": "10.10.1.50",
                        "SourcePort": "51111",
                        "DestinationIp": ip_addr,
                        "DestinationPort": "443",
                        "Protocol": "tcp",
                        "Initiated": "true",
                    }
                },
            },
        },
    ]
    return {
        "logs-system.security": auth_hits,
        "logs-windows.sysmon_operational": sysmon_hits,
    }


def _fill_horizon(
    cm: CheckpointManager,
    sources: tuple[str, ...],
    start_dt: datetime,
    end_dt: datetime,
    *,
    feature_version: str = "events:v2",
    detector_id: str = "events",
    status: str = "empty_verified",
) -> None:
    for sid in sources:
        cm.record_coverage(
            source_id=sid,
            feature_version=feature_version,
            detector_id=detector_id,
            slice_start=start_dt,
            slice_end=end_dt,
            status=status,
            events_matched=0,
        )


class TestStage2CCRunnerEndToEndIntegration(unittest.TestCase):

    def test_full_pipeline_all_three_cross_entity_scenarios_and_single_entity_incidents(self):
        t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        t_end = t0 + timedelta(minutes=30)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "e2e_2cc.db"
            es1 = _make_routed_es(_build_attack_hits(t0, doc_prefix="run1"))
            runner = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY, es_client=es1)

            job1 = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=t0,
                    end_time=t_end,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(job1["status"], "completed")
            self.assertEqual(job1["cross_entity"]["findings_count"], 3)
            self.assertEqual(job1["cross_entity"]["alerts_created"], 3)
            # Single-entity brute force/IP scenarios may escalate incidents, while cross-entity scenarios MUST NOT escalate incidents!
            self.assertEqual(job1["incidents_created"], 3)
            # Source-filtered job cannot sweep stale entities
            self.assertFalse(job1["stale_entity_sweep"]["executed"])
            self.assertEqual(job1["stale_entity_sweep"]["reason"], "source_filtered_job")

            alert_mgr = AlertManager(db_path)
            all_alerts = alert_mgr.list_alerts(limit=50)
            cross_types = {
                a["alert_type"]: a
                for a in all_alerts
                if a["alert_type"].startswith("cross_entity_")
            }
            self.assertEqual(
                set(cross_types.keys()),
                {
                    "cross_entity_user_host_compromise",
                    "cross_entity_user_ip_activity",
                    "cross_entity_host_network_activity",
                },
            )

            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            rel_eng = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            u_hash = reg.hash_entity("velox\\alice")
            h_hash = reg.hash_entity("ws-target-01")
            ip_hash = reg.hash_entity("198.51.100.77")

            # Verify canonical sorted dedup_keys for every cross-entity alert
            expected_uh = "|".join(sorted([f"user:{u_hash}", f"host:{h_hash}"]))
            expected_uip = "|".join(sorted([f"user:{u_hash}", f"network:{ip_hash}"]))
            expected_hip = "|".join(sorted([f"host:{h_hash}", f"network:{ip_hash}"]))
            self.assertEqual(cross_types["cross_entity_user_host_compromise"]["dedup_key"], f"cross:cross_entity_user_host_compromise:{expected_uh}")
            self.assertEqual(cross_types["cross_entity_user_ip_activity"]["dedup_key"], f"cross:cross_entity_user_ip_activity:{expected_uip}")
            self.assertEqual(cross_types["cross_entity_host_network_activity"]["dedup_key"], f"cross:cross_entity_host_network_activity:{expected_hip}")

            # Record baseline occurrence counts before overlapping re-run
            occ_before = {
                r["relation_type"]: r["occurrence_count"]
                for r in rel_eng.get_relationships_for_entity("human_user", "velox\\alice")
            }
            with closing(sqlite3.connect(str(db_path))) as conn:
                risk_before = {
                    (r[0], r[1]): float(r[2])
                    for r in conn.execute("SELECT entity_type, entity_key_hash, risk_score FROM entity_risk_scores").fetchall()
                }
                inc_rows = conn.execute("SELECT scenario FROM incidents").fetchall()
            self.assertEqual(
                set(r[0] for r in inc_rows),
                {"possible_brute_force_activity", "suspicious_ip_multi_stage_activity"},
            )
            self.assertFalse(any(str(r[0]).startswith("cross_entity_") for r in inc_rows))

            # Overlapping replay with same ES hits: zero duplicate alerts, zero relationship count inflation, identical risk
            es2 = _make_routed_es(_build_attack_hits(t0, doc_prefix="run1"))
            runner2 = AnalysisRunner(analytics_db_path=db_path, hmac_key=TEST_HMAC_KEY, es_client=es2)
            job2 = runner2.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=t0 - timedelta(minutes=15),
                    end_time=t_end,
                    incremental=False,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(job2["status"], "completed")
            self.assertEqual(job2["cross_entity"]["alerts_created"], 0)
            self.assertEqual(job2["incidents_created"], 0)
            self.assertEqual(len(alert_mgr.list_alerts(limit=50)), len(all_alerts))

            occ_after = {
                r["relation_type"]: r["occurrence_count"]
                for r in rel_eng.get_relationships_for_entity("human_user", "velox\\alice")
            }
            self.assertEqual(occ_after, occ_before)
            with closing(sqlite3.connect(str(db_path))) as conn:
                risk_after = {
                    (r[0], r[1]): float(r[2])
                    for r in conn.execute("SELECT entity_type, entity_key_hash, risk_score FROM entity_risk_scores").fetchall()
                }
            self.assertEqual(risk_after[( "user", u_hash )], risk_before[( "user", u_hash )])
            self.assertEqual(risk_after[( "host", h_hash )], risk_before[( "host", h_hash )])
            self.assertEqual(risk_after[( "network", ip_hash )], risk_before[( "network", ip_hash )])

    def test_historical_vs_current_evidence_separation_and_full_alert_lifecycle(self):
        day1 = datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)
        day5 = day1 + timedelta(days=4)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "lifecycle_2cc.db"

            # Day 1 run: Host has suspicious_process_execution; User has direct authenticated_on link
            hits_day1 = {
                "logs-system.security": [
                    _build_attack_hits(day1, doc_prefix="d1")["logs-system.security"][0],  # 4624 logon (direct User<->Host)
                ],
                "logs-windows.sysmon_operational": [
                    _build_attack_hits(day1, doc_prefix="d1")["logs-windows.sysmon_operational"][0],  # EID 1 proc anomaly on host
                ],
            }
            runner = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_day1),
            )
            j_d1 = runner.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=day1,
                    end_time=day1 + timedelta(minutes=30),
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(j_d1["status"], "completed")
            self.assertEqual(j_d1["cross_entity"]["findings_count"], 0)

            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            h_hash = reg.hash_entity("ws-target-01")
            with closing(sqlite3.connect(str(db_path))) as conn:
                host_risk_d1 = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_hash,)).fetchone()[0])
            self.assertGreater(host_risk_d1, 50.0)

            # Day 5 run: alice logs onto ws-target-01 (4624 -> direct link to ws-target-01, NO failure on ws-target-01)
            # and fails 12 times against ws-decoy-02 (so ONLY user & ws-decoy-02 fire Day 5 anomalies; ws-target-01 has ZERO Day 5 anomalies!).
            # Historical Day 1 ws-target-01 anomaly stays in host risk (NOT treated as new Day 5 current-run cross-entity trigger!)
            d5_auth_hits = [
                _build_attack_hits(day5, doc_prefix="d5")["logs-system.security"][0],  # 4624 on WS-TARGET-01
            ]
            for fail_hit in _build_attack_hits(day5, doc_prefix="d5")["logs-system.security"][1:]:
                decoy = {
                    "_id": fail_hit["_id"],
                    "sort": list(fail_hit["sort"]),
                    "_source": {**fail_hit["_source"], "host": {"name": "WS-DECOY-02"}},
                }
                d5_auth_hits.append(decoy)

            hits_day5 = {
                "logs-system.security": d5_auth_hits,
                "logs-windows.sysmon_operational": [],
            }
            runner_d5 = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_day5),
            )
            j_d5 = runner_d5.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=day5,
                    end_time=day5 + timedelta(minutes=30),
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(j_d5["status"], "completed")
            alert_mgr = AlertManager(db_path)
            cross_uh = [
                a for a in alert_mgr.list_alerts(limit=50)
                if a["alert_type"] == "cross_entity_user_host_compromise"
                and h_hash in a["dedup_key"]
            ]
            # Must NOT correlate Day 1 historical ws-target-01 anomaly with Day 5 current user anomaly!
            self.assertEqual(cross_uh, [])

            # However User + IP both fired on Day 5 -> cross_entity_user_ip_activity exists!
            cross_uip = [
                a for a in alert_mgr.list_alerts(limit=50)
                if a["alert_type"] == "cross_entity_user_ip_activity"
            ]
            self.assertEqual(len(cross_uip), 1)
            uip_id = cross_uip[0]["alert_id"]

            # Test workflow transitions: new -> open -> investigating preserve active updates & audit history
            alert_mgr.update_status(uip_id, "open", actor="soc_1", comment="Triaging")
            # Re-run with a new failure hit batch (unseen IP/host burst or updated alert);
            # first test open -> investigating preserves state
            alert_mgr.update_status(uip_id, "investigating", actor="soc_1", comment="Checking NAT")
            runner_d5_dup = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_day5),
            )
            runner_d5_dup.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=day5,
                    end_time=day5 + timedelta(minutes=30),
                    incremental=False,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            uip_after = alert_mgr.get_alert(uip_id)
            self.assertEqual(uip_after["status"], "investigating")
            self.assertGreaterEqual(len(uip_after["audit_trail"]), 3)

            # Test resolved, closed, false_positive protection against reopening, plus unseen new evidence trigger
            alert_mgr.update_status(uip_id, "resolved", actor="soc_1")
            runner_res_replay = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_day5),
            )
            res_replay_job = runner_res_replay.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=day5,
                    end_time=day5 + timedelta(minutes=30),
                    incremental=False,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(res_replay_job["cross_entity"]["alerts_created"], 0)
            self.assertEqual(alert_mgr.get_alert(uip_id)["status"], "resolved")

            # Also verify `closed` status is never reopened by identical evidence replay
            alert_mgr.update_status(uip_id, "closed", actor="soc_1")
            closed_replay_job = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_day5),
            ).start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=day5,
                    end_time=day5 + timedelta(minutes=30),
                    incremental=False,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(closed_replay_job["cross_entity"]["alerts_created"], 0)
            self.assertEqual(alert_mgr.get_alert(uip_id)["status"], "closed")
            alert_mgr.update_status(uip_id, "resolved", actor="soc_1")

            # Mark a new single/cross entity alert as false_positive, then introduce new unseen day5+1h evidence on same dedup_key!
            # Use different anomaly window later in day5+2h so new UUID5 anomalies arrive!
            uip_fp, _ = alert_mgr.create_or_update_alert(
                title=uip_after["title"],
                alert_type=uip_after["alert_type"],
                entity_type=uip_after["entity_type"],
                entity_key_hash=uip_after["entity_key_hash"],
                severity="high",
                risk_score=75.0,
                confidence=0.9,
                first_seen_at=day5.isoformat(),
                last_seen_at=(day5 + timedelta(minutes=30)).isoformat(),
                reasons=["Dismissed burst"],
                related_anomaly_ids=["dismissed-fp-anom"],
                dedup_key=uip_after["dedup_key"],
            )
            alert_mgr.update_status(uip_fp["alert_id"], "false_positive", actor="soc_lead")

            hits_new_later = {
                "logs-system.security": _build_attack_hits(day5 + timedelta(hours=2), doc_prefix="d5_late")["logs-system.security"],
                "logs-windows.sysmon_operational": [],
            }
            runner_late = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_new_later),
            )
            j_late = runner_late.start_job(
                AnalysisScope(
                    source_ids=("authentication", "sysmon_windows"),
                    mode="recent",
                    start_time=day5 + timedelta(hours=2),
                    end_time=day5 + timedelta(hours=2, minutes=30),
                    incremental=False,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(j_late["cross_entity"]["alerts_created"], 3)
            # Both resolved original alert AND false_positive alert remain untouched in history!
            self.assertEqual(alert_mgr.get_alert(uip_id)["status"], "resolved")
            self.assertEqual(alert_mgr.get_alert(uip_fp["alert_id"])["status"], "false_positive")

    def test_multi_source_stale_sweep_quiet_followup_mid_sweep_cancel_and_db_failure(self):
        all_sources = tuple(sorted(get_enabled_sources().keys()))
        score_end = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        horizon_start = score_end - timedelta(days=30)
        recent_start = score_end - timedelta(days=1)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "full_sweep_2cc.db"
            cm = CheckpointManager(db_path=db_path)
            _fill_horizon(cm, all_sources, horizon_start, recent_start, status="empty_verified")

            reg = EntityRegistry(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            reg.record_entities(
                [
                    ResolvedEntity(EntityType.HUMAN_USER, "velox\\silent7d", "user", "actor"),
                    ResolvedEntity(EntityType.HUMAN_USER, "velox\\expired35d", "user", "actor"),
                ],
                source_id="authentication",
                observed_at=score_end - timedelta(days=7),
            )
            h_7d = reg.hash_entity("velox\\silent7d")
            h_35d = reg.hash_entity("velox\\expired35d")

            a_7d = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="repeated_failed_authentication",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=h_7d,
                window_start=(score_end - timedelta(days=7, minutes=15)).isoformat(),
                window_end=(score_end - timedelta(days=7)).isoformat(),
                score=0.80,
                confidence=0.90,
                reason="7d auth failure",
                detected_at=(score_end - timedelta(days=7)).isoformat(),
                first_detected_at=(score_end - timedelta(days=7)).isoformat(),
            )
            a_35d = AnomalyFinding.create(
                detector_type="rule",
                anomaly_type="repeated_failed_authentication",
                source_id="authentication",
                entity_type="user",
                entity_key_hash=h_35d,
                window_start=(score_end - timedelta(days=35, minutes=15)).isoformat(),
                window_end=(score_end - timedelta(days=35)).isoformat(),
                score=0.90,
                confidence=0.90,
                reason="35d expired auth failure",
                detected_at=(score_end - timedelta(days=35)).isoformat(),
                first_detected_at=(score_end - timedelta(days=35)).isoformat(),
            )
            AnomalyStore(db_path).save_findings([a_7d, a_35d])
            with closing(sqlite3.connect(str(db_path))) as conn, conn:
                conn.execute(
                    "UPDATE anomalies SET score_updated_at = window_end WHERE anomaly_id IN (?, ?)",
                    (a_7d.anomaly_id, a_35d.anomaly_id),
                )

            scorer = RiskScorer(db_path=db_path)
            r7_init = scorer.score_entity("user", h_7d, [a_7d], reference_time=score_end - timedelta(days=7)).risk_score
            scorer.score_entity("user", h_35d, [a_35d], reference_time=score_end - timedelta(days=35))

            # Day 30 run across ALL 14 enabled sources with an active attack hit for bob in the trailing 24h slice
            hits_day30 = {
                "logs-system.security": [
                    {
                        "_id": "bob-fail-" + str(i),
                        "sort": [i + 1, 0],
                        "_source": {
                            "@timestamp": (recent_start + timedelta(minutes=10, seconds=i * 3)).isoformat(),
                            "event": {"code": "4625", "outcome": "failure", "category": ["authentication"]},
                            "host": {"name": "WS-BOB-01"},
                            "winlog": {"event_data": {"TargetUserName": "bob", "TargetDomainName": "VELOX", "LogonType": "3"}},
                        },
                    }
                    for i in range(12)
                ],
            }
            runner = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_day30),
            )
            j1 = runner.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=recent_start,
                    end_time=score_end,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(j1["status"], "completed")
            self.assertTrue(j1["stale_entity_sweep"]["executed"])
            self.assertEqual(j1["stale_entity_sweep"]["swept_entities"], 2)

            with closing(sqlite3.connect(str(db_path))) as conn:
                r7_after = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0])
                r35_after = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_35d,)).fetchone()[0])
            self.assertAlmostEqual(r7_after, r7_init * 0.5, places=1)
            self.assertEqual(r35_after, 0.0)

            # Quiet follow-up 1d later across all 14 sources -> bob retains decayed score, silent7d decays further!
            score_end_next = score_end + timedelta(days=1)
            runner_quiet = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es({}),
            )
            j_quiet = runner_quiet.start_job(
                AnalysisScope(
                    source_ids=(),
                    mode="recent",
                    start_time=score_end,
                    end_time=score_end_next,
                    query_strategy="events_pit",
                ),
                background=False,
            )
            self.assertEqual(j_quiet["status"], "completed")
            self.assertTrue(j_quiet["stale_entity_sweep"]["executed"])
            self.assertEqual(j_quiet["alerts_created"], 0)

            bob_hash = reg.hash_entity("velox\\bob")
            with closing(sqlite3.connect(str(db_path))) as conn:
                bob_risk = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (bob_hash,)).fetchone()[0])
                r7_day8 = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (h_7d,)).fetchone()[0])
            self.assertGreater(bob_risk, 40.0)
            self.assertLess(r7_day8, r7_after)

            # Mid-sweep cancellation test: trigger cancel event right inside RiskScorer.score_entity during stale sweep!
            _fill_horizon(cm, all_sources, score_end_next, score_end_next + timedelta(days=1), status="empty_verified")
            orig_load = RiskScorer.load_eligible_historical_anomalies

            def _cancel_mid_sweep(self_rs, *args, **kwargs):
                for ev in runner_cancel._cancel_events.values():
                    ev.set()
                return orig_load(self_rs, *args, **kwargs)

            runner_cancel = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es({}),
            )
            with patch.object(RiskScorer, "load_eligible_historical_anomalies", new=_cancel_mid_sweep):
                j_cancel = runner_cancel.start_job(
                    AnalysisScope(
                        source_ids=(),
                        mode="recent",
                        start_time=score_end_next,
                        end_time=score_end_next + timedelta(days=1),
                        query_strategy="events_pit",
                    ),
                    background=False,
                )
            self.assertEqual(j_cancel["status"], "cancelled")
            self.assertIn("Cancelled by analyst", j_cancel["error_summary"])

            # SQLite persistence failure during AnomalyStore.save_findings marks job failed without corrupting existing scores
            runner_dbfail = AnalysisRunner(
                analytics_db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                es_client=_make_routed_es(hits_day30),
            )
            with patch.object(
                AnomalyStore,
                "save_findings",
                side_effect=sqlite3.OperationalError("Simulated database lock"),
            ):
                j_fail = runner_dbfail.start_job(
                    AnalysisScope(
                        source_ids=("authentication",),
                        mode="recent",
                        start_time=recent_start,
                        end_time=score_end,
                        incremental=False,
                        query_strategy="events_pit",
                    ),
                    background=False,
                )
            self.assertEqual(j_fail["status"], "failed")
            self.assertIn("OperationalError", j_fail["error_summary"])
            with closing(sqlite3.connect(str(db_path))) as conn:
                bob_risk_after_fail = float(conn.execute("SELECT risk_score FROM entity_risk_scores WHERE entity_key_hash=?", (bob_hash,)).fetchone()[0])
            self.assertEqual(bob_risk_after_fail, bob_risk)


if __name__ == "__main__":
    unittest.main(verbosity=2)
