"""
Unit tests for multi-window FeatureStore behavioral aggregation, distinct-value
tracking, derived metric enrichment, and RetentionManager policies.
"""

from contextlib import closing
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from features.feature_aggregator import FeatureAggregator
from normalization.ecs_mapper import NormalizedEvent
from storage.feature_store import FeatureStore
from storage.retention import RetentionManager, RetentionPolicy

TEST_HMAC_KEY = "ueba-velox-stage3-multiwindow-key-32b!"


class TestMultiWindowAndRetention(unittest.TestCase):

    def test_multi_window_distinct_sets_and_privacy(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "features.db"
            fs = FeatureStore(
                db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                window_configs_minutes=(5, 15, 60, 1440, 10080),
            )
            agg = FeatureAggregator(feature_store=fs)

            events = [
                NormalizedEvent(
                    source_id="sysmon_windows",
                    data_stream="logs-windows.sysmon_operational-default",
                    document_id="mw-1",
                    timestamp=datetime(2026, 12, 1, 10, 2, tzinfo=timezone.utc),
                    event_code="3",
                    event_category=("network",),
                    host_name="ws-secret-01",
                    destination_ip="1.1.1.1",
                    destination_port=443,
                    network_protocol="tcp",
                    network_direction="outbound",
                ),
                NormalizedEvent(
                    source_id="sysmon_windows",
                    data_stream="logs-windows.sysmon_operational-default",
                    document_id="mw-2",
                    timestamp=datetime(2026, 12, 1, 10, 7, tzinfo=timezone.utc),
                    event_code="3",
                    event_category=("network",),
                    host_name="ws-secret-01",
                    destination_ip="8.8.4.4",
                    destination_port=8443,
                    network_protocol="tcp",
                    network_direction="outbound",
                ),
                NormalizedEvent(
                    source_id="sysmon_windows",
                    data_stream="logs-windows.sysmon_operational-default",
                    document_id="mw-3",
                    timestamp=datetime(2026, 12, 1, 10, 8, tzinfo=timezone.utc),
                    event_code="3",
                    event_category=("network",),
                    host_name="ws-secret-01",
                    destination_ip="1.1.1.1",  # repeat IP in same 15m window
                    destination_port=443,
                    network_protocol="tcp",
                    network_direction="outbound",
                ),
            ]

            res = agg.process_normalized_events(events)
            self.assertEqual(res.new_events, 3)

            # 5-minute windows should split into two buckets (10:00 and 10:05)
            w5 = agg.get_entity_feature_vectors(
                "sysmon_windows", "host", entity_id="ws-secret-01", window_minutes=5
            )
            self.assertEqual(len(w5), 2)

            # 15-minute window combines all 3 events, with 2 distinct destination IPs
            w15 = agg.get_entity_feature_vectors(
                "sysmon_windows", "host", entity_id="ws-secret-01", window_minutes=15
            )
            self.assertEqual(len(w15), 1)
            self.assertEqual(w15[0]["counters"]["network_connections"], 3)
            self.assertEqual(w15[0]["distinct_counts"]["unique_destination_ips"], 2)
            self.assertEqual(w15[0]["distinct_counts"]["unique_destination_ports"], 2)
            self.assertEqual(w15[0]["derived_metrics"]["external_connection_ratio"], 1.0)

            # Verify zero raw IP/host strings in SQLite
            with closing(sqlite3.connect(db_path)) as conn:
                dump = " ".join(
                    str(row)
                    for tbl in ("entity_behavioral_windows", "entity_window_distinct_sets")
                    for row in conn.execute(f"SELECT * FROM {tbl}").fetchall()
                )
            self.assertNotIn("ws-secret-01", dump)
            self.assertNotIn("1.1.1.1", dump)
            self.assertNotIn("8.8.4.4", dump)

    def test_retention_policy_and_integrity_check(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "retention.db"
            fs = FeatureStore(
                db_path=db_path,
                hmac_key=TEST_HMAC_KEY,
                window_configs_minutes=(15,),
            )
            agg = FeatureAggregator(feature_store=fs, window_configs_minutes=(15,))

            now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
            old_ts = now - timedelta(days=200)
            recent_ts = now - timedelta(days=2)

            agg.process_normalized_events([
                NormalizedEvent(
                    source_id="sysmon_windows",
                    data_stream="logs-windows.sysmon_operational-default",
                    document_id="old-doc",
                    timestamp=old_ts,
                    event_code="3",
                    event_category=("network",),
                    host_name="ws-01",
                    destination_ip="10.0.0.5",
                ),
                NormalizedEvent(
                    source_id="sysmon_windows",
                    data_stream="logs-windows.sysmon_operational-default",
                    document_id="new-doc",
                    timestamp=recent_ts,
                    event_code="3",
                    event_category=("network",),
                    host_name="ws-01",
                    destination_ip="10.0.0.6",
                ),
            ])

            ret = RetentionManager(db_path)
            summary = ret.apply_retention(
                policy=RetentionPolicy(
                    processed_events_days=90,
                    feature_windows_days=90,
                    distinct_sets_days=90,
                ),
                reference_time=now,
            )

            self.assertEqual(summary.deleted_processed_events, 1)
            self.assertEqual(summary.deleted_behavioral_windows, 1)
            self.assertGreaterEqual(summary.deleted_distinct_sets, 1)

            integrity = ret.check_integrity()
            self.assertTrue(integrity["ok"])
            self.assertEqual(integrity["table_counts"]["processed_events"], 1)
            self.assertEqual(integrity["table_counts"]["entity_behavioral_windows"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
