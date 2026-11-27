
"""
UEBA-VELOX: Checkpoint Manager Tests.

Uses a temporary SQLite database.
Does not connect to Elasticsearch.
"""

import tempfile

from pathlib import Path
from datetime import datetime, timezone, timedelta

from storage.checkpoint_manager import CheckpointManager


def main():

    print("\nCHECKPOINT MANAGER TEST")
    print("=" * 60)

    with tempfile.TemporaryDirectory() as temp_dir:

        db_path = Path(temp_dir) / "test_ingestion.db"

        manager = CheckpointManager(db_path)

        print("\n1. Database initialization: PASSED")

        # Register source.
        manager.register_source("sysmon_windows")

        checkpoint = manager.get_checkpoint(
            "sysmon_windows"
        )

        assert checkpoint is not None
        assert checkpoint["last_processed_timestamp"] is None

        print("2. Source registration: PASSED")

        # Start ingestion run.
        run_id = manager.start_run("sysmon_windows")

        print("3. Ingestion run creation: PASSED")

        # Update checkpoint.
        timestamp = datetime.now(timezone.utc)

        manager.update_checkpoint(
            "sysmon_windows",
            timestamp
        )

        checkpoint = manager.get_checkpoint(
            "sysmon_windows"
        )

        assert checkpoint["status"] == "ready"

        print("4. Checkpoint update: PASSED")

        # Verify checkpoint cannot move backwards.
        try:

            manager.update_checkpoint(
                "sysmon_windows",
                timestamp - timedelta(minutes=10)
            )

            raise AssertionError(
                "Backward checkpoint movement was allowed."
            )

        except ValueError:
            print("5. Backward checkpoint protection: PASSED")

        # Complete ingestion run.
        manager.complete_run(
            run_id=run_id,
            documents_processed=500,
            batches_processed=5
        )

        history = manager.get_run_history(
            "sysmon_windows"
        )

        assert len(history) == 1
        assert history[0]["status"] == "success"
        assert history[0]["documents_processed"] == 500

        print("6. Run completion and history: PASSED")

        # Test failure tracking.
        failed_run = manager.start_run("sysmon_windows")

        manager.fail_run(
            failed_run,
            "Simulated test failure"
        )

        history = manager.get_run_history(
            "sysmon_windows"
        )

        assert history[0]["status"] == "failed"

        print("7. Failure tracking: PASSED")

        # Checkpoint must remain unchanged after failure.
        final_checkpoint = manager.get_checkpoint(
            "sysmon_windows"
        )

        assert final_checkpoint["last_processed_timestamp"] == (
            timestamp.isoformat()
        )

        print("8. Checkpoint preservation after failure: PASSED")

        print("\nALL CHECKPOINT MANAGER TESTS PASSED")


if __name__ == "__main__":
    main()
