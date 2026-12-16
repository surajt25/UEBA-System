"""
UEBA-VELOX: Pagination Integration Test.

Verifies:
1. Expected Elasticsearch document count.
2. Actual retrieved document count.
3. Duplicate document IDs.
4. PIT cleanup logging.
"""

import logging
from datetime import datetime, timedelta, timezone

from extraction.es_client import es
from extraction.pagination import iter_search_batches
from extraction.query_builder import build_source_query
from extraction.source_registry import get_source


logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s - %(name)s - %(message)s"
)

def main():

    print("\nUEBA PAGINATION VERIFICATION")
    print("=" * 65)

    source_id = "sysmon_windows"
    source = get_source(source_id)

    # Use a historical window ending five minutes ago.
    end_time = datetime.now(timezone.utc) - timedelta(minutes=5)
    start_time = end_time - timedelta(hours=1)

    query = build_source_query(
        source_id=source_id,
        start_time=start_time,
        end_time=end_time,
        size=100
    )

    print("Source:", source.name)
    print("Data stream:", source.data_stream)
    print("Batch size: 100")
    print("Time window:", start_time.isoformat())
    print("             ", end_time.isoformat())

    # 1. EXPECTED DOCUMENT COUNT

    count_response = es.count(
        index=source.data_stream,
        query=query["query"]
    )

    expected_count = count_response["count"]

    print("\nExpected documents:", expected_count)

    # 2. PAGINATION

    total_documents = 0
    batch_count = 0
    document_ids = set()

    try:

        for batch in iter_search_batches(
            index=source.data_stream,
            query=query,
            batch_size=100,
            keep_alive="2m"
        ):

            batch_count += 1

            for document in batch:

                document_id = document.get("_id")

                if not document_id:
                    raise RuntimeError(
                        "Document returned without an ID."
                    )

                if document_id in document_ids:
                    raise RuntimeError(
                        f"Duplicate document: {document_id}"
                    )

                document_ids.add(document_id)

            total_documents += len(batch)

            print(
                f"Batch {batch_count}: "
                f"{len(batch)} documents"
            )

    except Exception as error:

        print("\nPAGINATION FAILED")
        print(type(error).__name__, str(error))
        raise

    # 3. VERIFICATION

    print("\nVERIFICATION RESULTS")
    print("-" * 65)

    print("Expected documents:", expected_count)
    print("Retrieved documents:", total_documents)
    print("Unique document IDs:", len(document_ids))

    count_match = expected_count == total_documents
    duplicate_check = len(document_ids) == total_documents

    print(
        "Document count verification:",
        "PASSED" if count_match else "FAILED"
    )

    print(
        "Duplicate verification:",
        "PASSED" if duplicate_check else "FAILED"
    )

    if not count_match or not duplicate_check:
        raise RuntimeError(
            "Pagination verification failed."
        )

    print("\nALL PAGINATION CHECKS PASSED")
    print(
        "Check the INFO logs above for "
        "PIT closure confirmation."
    )


if __name__ == "__main__":
    main()
