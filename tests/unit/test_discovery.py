"""
Unit tests for extraction.discovery using mocked Elasticsearch responses.
Runs strictly offline.
"""

import unittest
from unittest.mock import MagicMock

from extraction.discovery import (
    build_log_inventory,
    discover_data_streams,
    discover_indices,
    get_cluster_summary,
    inspect_source_capabilities,
    render_inventory_markdown,
)


class TestDiscovery(unittest.TestCase):

    def test_cluster_and_stream_discovery_skips_system_entries(self):
        mock_es = MagicMock()
        mock_es.info.return_value = {
            "cluster_name": "test-cluster",
            "name": "test-node",
            "version": {"number": "8.19.23"},
        }
        mock_es.indices.get_data_stream.return_value = {
            "data_streams": [
                {"name": ".monitoring-es", "generation": 1, "indices": [], "status": "GREEN"},
                {"name": "logs-system.security-default", "generation": 2, "indices": [{"index_name": ".ds-1"}], "status": "GREEN"},
            ]
        }
        mock_es.cat.indices.return_value = [
            {"index": ".kibana", "docs.count": "10", "store.size": "1mb", "health": "green"},
            {"index": "siem_alerts", "docs.count": "50", "store.size": "100kb", "health": "yellow"},
        ]

        summary = get_cluster_summary(mock_es)
        self.assertEqual(summary["cluster_name"], "test-cluster")

        streams = discover_data_streams(mock_es)
        self.assertEqual(len(streams), 1)
        self.assertEqual(streams[0]["name"], "logs-system.security-default")

        indices = discover_indices(es_client=mock_es)
        self.assertEqual(len(indices), 1)
        self.assertEqual(indices[0]["index"], "siem_alerts")
        self.assertEqual(indices[0]["docs_count"], 50)

    def test_inspect_source_capabilities_and_markdown_render(self):
        mock_es = MagicMock()
        mock_es.info.return_value = {
            "cluster_name": "test-cluster",
            "name": "node-1",
            "version": {"number": "8.19.23"},
        }
        mock_es.indices.get_data_stream.return_value = {
            "data_streams": [
                {"name": "logs-system.security-default", "generation": 1, "indices": [], "status": "GREEN"},
                {"name": "logs-custom.extra-default", "generation": 1, "indices": [], "status": "GREEN"},
            ]
        }
        mock_es.cat.indices.return_value = [
            {"index": "device_ip_index", "docs.count": "41", "store.size": "27kb", "health": "green"},
        ]
        mock_es.field_caps.return_value = {
            "fields": {
                "@timestamp": {"date": {"searchable": True, "aggregatable": True}},
                "event.code": {"keyword": {"searchable": True, "aggregatable": True}},
                "user.name": {"keyword": {"searchable": True, "aggregatable": True}},
                "host.name": {"keyword": {"searchable": True, "aggregatable": True}},
            }
        }
        mock_es.search.return_value = {
            "hits": {"total": {"value": 250}},
            "aggregations": {
                "earliest_timestamp": {"value_as_string": "2026-11-01T00:00:00Z"},
                "latest_timestamp": {"value_as_string": "2026-12-01T00:00:00Z"},
                "event_code": {"buckets": [{"key": "4624", "doc_count": 200}]},
            },
        }

        cap = inspect_source_capabilities("logs-system.security-default", lookback_days=30, es_client=mock_es)
        self.assertEqual(cap["doc_count"], 250)
        self.assertEqual(cap["status"], "active")
        self.assertEqual(cap["distributions"]["event.code"][0]["key"], "4624")

        inventory = build_log_inventory(lookback_days=30, es_client=mock_es)
        md = render_inventory_markdown(inventory)
        self.assertIn("test-cluster", md)
        self.assertIn("logs-custom.extra-default", md)
        self.assertIn("device_ip_index", md)

    def test_inspect_source_capabilities_handles_errors_safely(self):
        mock_es = MagicMock()
        mock_es.field_caps.side_effect = ConnectionError("unreachable")
        cap = inspect_source_capabilities("logs-missing", es_client=mock_es)
        self.assertEqual(cap["status"], "error")
        self.assertEqual(cap["error"], "ConnectionError")


if __name__ == "__main__":
    unittest.main(verbosity=2)
