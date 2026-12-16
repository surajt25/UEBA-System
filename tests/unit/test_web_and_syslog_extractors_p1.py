"""
Regression & integration tests for Sprint 2 P1: IIS Error & Generic Syslog Extractors.

Validates:
1. IISErrorAdapter & SyslogAdapter ECS normalization and privacy sanitization.
2. WebErrorFeatureExtractor & SyslogFeatureExtractor counters, distinct sets, and source scoping.
3. Missing & malformed field safety (no fabricated fields).
4. FeatureStore persistence for host & IP windows + EntityRegistry & EntityRelationshipEngine.
5. BaselineEngine, StatisticalDetector, and MLAnomalyDetector compatibility.
6. No double-counting across existing extractors.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import sqlite3
import tempfile
import unittest
from pathlib import Path

from baselines.baseline_engine import BaselineEngine, BaselineLevel
from detection.ml_detector import MLAnomalyDetector
from detection.statistical_detector import StatisticalDetector
from entities.entity_registry import EntityRegistry
from entities.entity_relationships import EntityRelationshipEngine
from entities.entity_resolver import EntityResolver, EntityType
from features.feature_aggregator import FeatureAggregator
from features.syslog import SyslogFeatureExtractor
from features.web_error import WebErrorFeatureExtractor
from normalization.ecs_mapper import get_adapter
from normalization.event_normalizer import EventNormalizer
from storage.feature_store import FeatureStore

TEST_HMAC_KEY = "ueba-p1-web-syslog-extractors-hmac-32!"


class TestWebAndSyslogExtractorsP1(unittest.TestCase):

    def test_iis_error_adapter_sanitization_and_malformed_fields(self):
        normalizer = EventNormalizer()
        raw_doc = {
            "_id": "iis-err-1",
            "_source": {
                "@timestamp": "2026-12-10T08:05:00Z",
                "host": {"name": "IIS-WEB-01"},
                "source": {"ip": "203.0.113.55"},
                "http": {
                    "request": {"method": "post"},
                    "response": {"status_code": 503, "substatus": 2},
                },
                "url": {"original": "https://portal.example.com/api/login?token=secret123#frag"},
                "error": {"code": "app_pool_unavailable"},
                "message": "RAW SENSITIVE PAYLOAD password=hunter2",
                "event": {"original": "RAW ORIGINAL PAYLOAD"},
            },
        }
        res = normalizer.normalize_batch("iis_error", [raw_doc], data_stream="logs-iis.error-default")
        self.assertEqual(len(res.normalized_events), 1)
        ev = res.normalized_events[0]

        self.assertEqual(ev.source_id, "iis_error")
        self.assertEqual(ev.http_status_code, 503)
        self.assertEqual(ev.http_substatus_code, 2)
        self.assertEqual(ev.http_request_method, "POST")
        self.assertEqual(ev.url_path, "/api/login")
        self.assertEqual(ev.error_code, "app_pool_unavailable")
        self.assertEqual(ev.source_ip, "203.0.113.55")
        self.assertEqual(ev.host_name, "iis-web-01")

        ecs_str = str(ev.to_ecs_dict())
        self.assertNotIn("secret123", ecs_str)
        self.assertNotIn("hunter2", ecs_str)
        self.assertNotIn("RAW SENSITIVE PAYLOAD", ecs_str)
        self.assertNotIn("RAW ORIGINAL PAYLOAD", ecs_str)

        # Malformed / missing optional fields do not crash or fabricate
        bad_doc = {
            "_id": "iis-err-bad",
            "_source": {
                "@timestamp": "2026-12-10T08:06:00Z",
                "host": {"name": "iis-web-01"},
                "source": {"ip": "not-an-ip"},
                "http": {"response": {"status_code": 999, "substatus": "abc"}},
            },
        }
        bad_ev = get_adapter("iis_error").map_event(
            "iis_error", "logs-iis.error-default", "iis-err-bad", bad_doc["_source"]
        )
        self.assertIsNone(bad_ev.source_ip)
        self.assertIsNone(bad_ev.http_status_code)
        self.assertIsNone(bad_ev.http_substatus_code)
        self.assertIsNone(bad_ev.url_path)

    def test_syslog_adapter_facility_severity_and_appname_fallback(self):
        raw = {
            "@timestamp": "2026-12-10T09:00:00Z",
            "host": {"name": "linux-edge-01"},
            "source": {"ip": "198.51.100.12"},
            "log": {
                "syslog": {
                    "facility": {"name": "authpriv", "code": 10},
                    "severity": {"name": "err", "code": 3},
                    "appname": "sshd",
                    "procid": "4421",
                }
            },
            "message": "Failed password for root secret-token",
        }
        ev = get_adapter("generic_syslog").map_event(
            "generic_syslog", "logs-generic.syslog-default", "sys-1", raw
        )
        self.assertEqual(ev.syslog_facility, "authpriv")
        self.assertEqual(ev.syslog_facility_code, 10)
        self.assertEqual(ev.syslog_severity, "err")
        self.assertEqual(ev.syslog_severity_code, 3)
        self.assertEqual(ev.process_name, "sshd")
        self.assertEqual(ev.process_pid, 4421)
        self.assertNotIn("secret-token", str(ev.to_ecs_dict()))

    def test_extractors_source_scoping_and_no_double_counting(self):
        web_ext = WebErrorFeatureExtractor()
        sys_ext = SyslogFeatureExtractor()

        iis_access_ev = get_adapter("iis_access").map_event(
            "iis_access",
            "logs-iis.access-default",
            "acc-1",
            {"@timestamp": "2026-12-10T08:00:00Z", "host": {"name": "iis-01"}},
        )
        linux_audit_ev = get_adapter("linux_audit").map_event(
            "linux_audit",
            "logs-auditd.log-default",
            "aud-1",
            {"@timestamp": "2026-12-10T08:00:00Z", "host": {"name": "lnx-01"}},
        )
        self.assertFalse(web_ext.supports(iis_access_ev))
        self.assertFalse(sys_ext.supports(linux_audit_ev))

        iis_err_ev = get_adapter("iis_error").map_event(
            "iis_error",
            "logs-iis.error-default",
            "err-404",
            {
                "@timestamp": "2026-12-10T08:00:00Z",
                "host": {"name": "iis-01"},
                "http": {"response": {"status_code": 404, "substatus": 0}},
            },
        )
        self.assertTrue(web_ext.supports(iis_err_ev))
        self.assertFalse(sys_ext.supports(iis_err_ev))
        obs = web_ext.extract_event(iis_err_ev)
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].counters["iis_error_events"], 1)
        self.assertEqual(obs[0].counters["http_4xx_errors"], 1)
        self.assertEqual(obs[0].counters["http_5xx_errors"], 0)
        self.assertEqual(obs[0].counters["http_substatus_errors"], 0)

    def test_end_to_end_persistence_relationships_baselines_and_detectors(self):
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "analytics.db"
            fs = FeatureStore(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            reg = EntityRegistry(db_path=db_path, hmac_key=TEST_HMAC_KEY)
            rel = EntityRelationshipEngine(hmac_key=TEST_HMAC_KEY, db_path=db_path)
            res = EntityResolver()
            agg = FeatureAggregator(
                feature_store=fs,
                window_configs_minutes=(15,),
                entity_resolver=res,
                entity_registry=reg,
                relationship_engine=rel,
                include_network_endpoint=True,
            )

            base_ts = datetime(2026, 11, 10, 10, 0, tzinfo=timezone.utc)
            events = []
            # 24 normal 15-minute windows (1 event each) + 1 spike window (12 events)
            for day_idx in range(12):
                for slot in range(2):
                    ts = base_ts + timedelta(days=day_idx, hours=slot)
                    events.append(
                        get_adapter("iis_error").map_event(
                            "iis_error",
                            "logs-iis.error-default",
                            f"iis-norm-{day_idx}-{slot}",
                            {
                                "@timestamp": ts.isoformat(),
                                "host": {"name": "web-01"},
                                "source": {"ip": "10.0.0.5"},
                                "http": {"response": {"status_code": 404, "substatus": 1}},
                                "url": {"path": "/health?secret=xyz"},
                                "error": {"code": "not_found"},
                                "message": "RAW_DO_NOT_STORE",
                            },
                        )
                    )
                    events.append(
                        get_adapter("generic_syslog").map_event(
                            "generic_syslog",
                            "logs-generic.syslog-default",
                            f"sys-norm-{day_idx}-{slot}",
                            {
                                "@timestamp": ts.isoformat(),
                                "host": {"name": "lnx-01"},
                                "source": {"ip": "10.0.0.9"},
                                "log": {
                                    "syslog": {
                                        "facility": {"name": "kern", "code": 0},
                                        "severity": {"name": "info", "code": 6},
                                        "appname": "kernel",
                                    }
                                },
                                "message": "RAW_SYSLOG_DO_NOT_STORE",
                            },
                        )
                    )

            spike_ts = base_ts + timedelta(days=13)
            for k in range(12):
                events.append(
                    get_adapter("iis_error").map_event(
                        "iis_error",
                        "logs-iis.error-default",
                        f"iis-spike-{k}",
                        {
                            "@timestamp": (spike_ts + timedelta(seconds=k)).isoformat(),
                            "host": {"name": "web-01"},
                            "source": {"ip": "203.0.113.99"},
                            "http": {"response": {"status_code": 500, "substatus": 19}},
                            "url": {"path": f"/checkout/{k}"},
                            "error": {"code": "unhandled_exception"},
                        },
                    )
                )
                events.append(
                    get_adapter("generic_syslog").map_event(
                        "generic_syslog",
                        "logs-generic.syslog-default",
                        f"sys-spike-{k}",
                        {
                            "@timestamp": (spike_ts + timedelta(seconds=k)).isoformat(),
                            "host": {"name": "lnx-01"},
                            "source": {"ip": "198.51.100.88"},
                            "log": {
                                "syslog": {
                                    "facility": {"name": "authpriv", "code": 10},
                                    "severity": {"name": "crit", "code": 2},
                                    "appname": "sudo",
                                }
                            },
                        },
                    )
                )

            agg_res = agg.process_normalized_events(events)
            self.assertGreater(agg_res.events_with_features, 0)
            self.assertGreater(agg_res.window_rows_updated, 0)

            # Check EntityRegistry classified web-01 as SERVER
            web_hash = fs.hash_identifier("web-01", "entity")
            lnx_hash = fs.hash_identifier("lnx-01", "entity")
            with closing(sqlite3.connect(str(db_path))) as conn:
                ent_row = conn.execute(
                    "SELECT entity_type FROM entity_registry WHERE entity_key_hash = ?",
                    (web_hash,),
                ).fetchone()
            self.assertIsNotNone(ent_row)
            self.assertEqual(ent_row[0], EntityType.SERVER.value)

            # Check SQLite windows and zero raw message/query secret leakage
            iis_wins = fs.get_behavioral_windows(source_id="iis_error", entity_type="host", entity_key_hash=web_hash, window_minutes=15)
            sys_wins = fs.get_behavioral_windows(source_id="generic_syslog", entity_type="host", entity_key_hash=lnx_hash, window_minutes=15)
            self.assertEqual(len(iis_wins), 25)
            self.assertEqual(len(sys_wins), 25)

            with closing(sqlite3.connect(str(db_path))) as conn:
                raw_dump = "\n".join(
                    str(r)
                    for r in conn.execute(
                        "SELECT counters_json FROM entity_behavioral_windows"
                    ).fetchall()
                )
                self.assertNotIn("RAW_DO_NOT_STORE", raw_dump)
                self.assertNotIn("RAW_SYSLOG_DO_NOT_STORE", raw_dump)
                self.assertNotIn("secret=xyz", raw_dump)

            # Check Relationships persisted
            rels = rel.query_relationships(base_ts, spike_ts + timedelta(hours=1), limit=100)
            rel_types = {(r["source_id"], r["relation_type"]) for r in rels}
            self.assertIn(("iis_error", "contacted_host"), rel_types)
            self.assertIn(("generic_syslog", "ran_process"), rel_types)
            self.assertIn(("generic_syslog", "contacted_host"), rel_types)

            # BaselineEngine + StatisticalDetector compatibility
            be = BaselineEngine(db_path=db_path)
            stat = StatisticalDetector()
            iis_bl, _ = be.build_and_store_baseline(
                baseline_level=BaselineLevel.INDIVIDUAL_HOST,
                source_id="iis_error",
                entity_type="host",
                entity_key_hash=web_hash,
                window_minutes=15,
                windows=iis_wins[:-1],
                reference_time=spike_ts,
            )
            sys_bl, _ = be.build_and_store_baseline(
                baseline_level=BaselineLevel.INDIVIDUAL_HOST,
                source_id="generic_syslog",
                entity_type="host",
                entity_key_hash=lnx_hash,
                window_minutes=15,
                windows=sys_wins[:-1],
                reference_time=spike_ts,
            )
            iis_findings = stat.evaluate_window(iis_wins[-1], iis_bl)
            sys_findings = stat.evaluate_window(sys_wins[-1], sys_bl)
            self.assertTrue(any(f.anomaly_type == "statistical_behavioral_deviation" for f in iis_findings))
            self.assertTrue(any(f.anomaly_type == "statistical_behavioral_deviation" for f in sys_findings))

            # MLAnomalyDetector compatibility
            ml = MLAnomalyDetector()
            ml.train_and_validate(iis_wins[:-1])
            ml_findings = ml.detect([iis_wins[-1]])
            self.assertTrue(any(f.anomaly_type == "ml_isolation_forest_outlier" for f in ml_findings))


if __name__ == "__main__":
    unittest.main()
