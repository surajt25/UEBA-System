"""
Unit tests for extraction.query_builder.
Runs strictly offline.
"""

import unittest
from datetime import datetime, timedelta, timezone

from extraction.query_builder import build_source_query, build_time_filter


class TestQueryBuilder(unittest.TestCase):

    def test_time_filter_rejects_naive_datetimes(self):
        naive = datetime(2026, 11, 30, 10, 0)
        aware = datetime(2026, 11, 30, 11, 0, tzinfo=timezone.utc)
        with self.assertRaises(ValueError):
            build_time_filter(start_time=naive, end_time=aware)

    def test_time_filter_rejects_excessive_duration(self):
        end = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        start = end - timedelta(days=120)
        with self.assertRaises(ValueError):
            build_time_filter(start_time=start, end_time=end)

    def test_source_includes_valid_and_invalid(self):
        query = build_source_query(
            source_id="authentication",
            lookback_days=1,
            event_codes=["4624", "4625"],
            source_includes=["@timestamp", "event.code", "winlog.event_data.TargetUserName"],
            size=100,
        )
        self.assertEqual(query["size"], 100)
        self.assertEqual(
            query["source_includes"],
            ["@timestamp", "event.code", "winlog.event_data.TargetUserName"],
        )

        with self.assertRaises(ValueError):
            build_source_query(
                source_id="authentication",
                lookback_days=1,
                source_includes=[],
            )

        with self.assertRaises(ValueError):
            build_source_query(
                source_id="authentication",
                lookback_days=1,
                source_includes=["valid.field", "bad field; DROP"],
            )

    def test_unknown_source_rejected(self):
        with self.assertRaises(ValueError):
            build_source_query(source_id="unknown_source", lookback_days=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
