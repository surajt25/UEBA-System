"""
Unit tests for extraction.pagination and extraction.extractor using a mocked ES client
and temporary SQLite CheckpointManager.
"""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

from extraction.extractor import extract_source, extract_source_incremental
from extraction.pagination import iter_search_batches
from extraction.query_builder import build_source_query
from storage.checkpoint_manager import CheckpointManager


def _make_mock_es(pages: list[dict]):
    client = MagicMock()
    client.open_point_in_time.return_value = {"id": "pit-initial"}
    client.search.side_effect = pages
    return client


class TestPaginationAndExtractor(unittest.TestCase):

    def test_pagination_advances_pit_and_closes_in_finally(self):
        pages = [
            {
                "pit_id": "pit-updated",
                "hits": {
                    "hits": [
                        {"_id": "1", "_source": {"@timestamp": "2026-11-30T10:00:00Z"}, "sort": [100, 1]},
                    ]
                },
            },
            {
                "pit_id": "pit-updated",
                "hits": {"hits": []},
            },
        ]
        mock_es = _make_mock_es(pages)
        query = build_source_query(
            source_id="authentication",
            lookback_days=1,
            source_includes=["@timestamp", "event.code"],
            size=10,
        )

        batches = list(
            iter_search_batches(
                index="logs-system.security-default",
                query=query,
                batch_size=10,
                es_client=mock_es,
            )
        )

        self.assertEqual(len(batches), 1)
        self.assertEqual(batches[0][0]["_id"], "1")
        mock_es.open_point_in_time.assert_called_once()
        mock_es.close_point_in_time.assert_called_once_with(id="pit-updated")

        first_call_kwargs = mock_es.search.call_args_list[0].kwargs
        self.assertEqual(first_call_kwargs["source_includes"], ["@timestamp", "event.code"])
        second_call_kwargs = mock_es.search.call_args_list[1].kwargs
        self.assertEqual(second_call_kwargs["search_after"], [100, 1])

    def test_pagination_closes_pit_on_search_error(self):
        mock_es = MagicMock()
        mock_es.open_point_in_time.return_value = {"id": "pit-err"}
        mock_es.search.side_effect = RuntimeError("ES timeout")

        query = build_source_query(source_id="authentication", lookback_days=1, size=10)
        with self.assertRaises(RuntimeError):
            list(
                iter_search_batches(
                    index="logs-system.security-default",
                    query=query,
                    batch_size=10,
                    es_client=mock_es,
                )
            )

        mock_es.close_point_in_time.assert_called_once_with(id="pit-err")

    def test_extract_source_with_default_fields(self):
        mock_es = _make_mock_es([
            {
                "pit_id": "pit-1",
                "hits": {
                    "hits": [
                        {"_id": "d1", "_source": {"@timestamp": "2026-11-30T10:05:00Z"}, "sort": [1, 0]},
                        {"_id": "d2", "_source": {"@timestamp": "2026-11-30T10:10:00Z"}, "sort": [2, 0]},
                    ]
                },
            },
            {"pit_id": "pit-1", "hits": {"hits": []}},
        ])

        seen = []
        result = extract_source(
            source_id="authentication",
            lookback_days=1,
            batch_size=10,
            use_default_fields=True,
            batch_processor=seen.extend,
            es_client=mock_es,
        )

        self.assertEqual(result.total_documents, 2)
        self.assertEqual(result.total_batches, 1)
        self.assertEqual(len(seen), 2)
        self.assertEqual(
            result.checkpoint_timestamp,
            datetime(2026, 11, 30, 10, 10, tzinfo=timezone.utc),
        )
        search_kwargs = mock_es.search.call_args_list[0].kwargs
        self.assertIn("winlog.event_data.TargetLogonId", search_kwargs["source_includes"])

    def test_incremental_extraction_advances_and_preserves_on_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cm = CheckpointManager(db_path=Path(tmpdir) / "checkpoints.db")
            end1 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)

            mock_es_1 = _make_mock_es([
                {
                    "pit_id": "pit-a",
                    "hits": {
                        "hits": [
                            {"_id": "e1", "_source": {"@timestamp": "2026-12-01T09:30:00Z"}, "sort": [1, 0]},
                        ]
                    },
                },
                {"pit_id": "pit-a", "hits": {"hits": []}},
            ])

            res1 = extract_source_incremental(
                source_id="authentication",
                end_time=end1,
                initial_lookback_days=1,
                batch_size=10,
                checkpoint_mgr=cm,
                es_client=mock_es_1,
            )
            self.assertEqual(res1.total_documents, 1)
            cp1 = cm.get_checkpoint("authentication")
            self.assertEqual(
                cp1["last_processed_timestamp"],
                "2026-12-01T09:30:00+00:00",
            )

            # Next incremental run starts with 5-minute overlap before 09:30 -> 09:25
            end2 = datetime(2026, 12, 1, 10, 15, tzinfo=timezone.utc)
            mock_es_2 = _make_mock_es([{"pit_id": "pit-b", "hits": {"hits": []}}])

            def failing_processor(_batch):
                raise RuntimeError("Downstream error")

            # Verify overlap window on a clean run first
            res2 = extract_source_incremental(
                source_id="authentication",
                end_time=end2,
                overlap_minutes=5,
                batch_size=10,
                checkpoint_mgr=cm,
                es_client=mock_es_2,
            )
            self.assertEqual(res2.total_documents, 0)
            q_range = mock_es_2.search.call_args_list[0].kwargs["query"]["bool"]["filter"][0]["range"]["@timestamp"]
            self.assertEqual(q_range["gte"], (datetime(2026, 12, 1, 9, 25, tzinfo=timezone.utc)).isoformat())

            # Failed run must not advance checkpoint
            mock_es_3 = _make_mock_es([
                {
                    "pit_id": "pit-c",
                    "hits": {
                        "hits": [
                            {"_id": "e2", "_source": {"@timestamp": "2026-12-01T10:10:00Z"}, "sort": [2, 0]},
                        ]
                    },
                },
            ])
            with self.assertRaises(RuntimeError):
                extract_source_incremental(
                    source_id="authentication",
                    end_time=end2 + timedelta(minutes=5),
                    batch_size=10,
                    batch_processor=failing_processor,
                    checkpoint_mgr=cm,
                    es_client=mock_es_3,
                )

            cp_after_fail = cm.get_checkpoint("authentication")
            self.assertEqual(cp_after_fail["status"], "failed")
            self.assertEqual(cp_after_fail["last_processed_timestamp"], "2026-12-01T09:30:00+00:00")
            mock_es_3.close_point_in_time.assert_called_once_with(id="pit-c")


if __name__ == "__main__":
    unittest.main(verbosity=2)
