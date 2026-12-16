"""
UEBA-VELOX: Central Extractor Integration Test.

Tests single-source extraction against Elasticsearch.
"""

import logging

from datetime import datetime, timedelta, timezone

from extraction.es_client import es
from extraction.extractor import extract_source
from extraction.query_builder import build_source_query
from extraction.source_registry import get_source


logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s - %(name)s - %(message)s"
)


def main():

    print("\nUEBA CENTRAL EXTRACTOR TEST")
    print("=" * 65)

    source_id = "sysmon_windows"
    source = get_source(source_id)

    # Use a historical one-hour window.
    end_time = datetime.now(timezone.utc) - timedelta(minutes=5)
    start_time = end_time - timedelta(hours=1)

    batch_size = 100

    # 1. BUILD QUERY FOR COUNT VERIFICATION

    query = build_source_query(
        source_id=source_id,
        start_time=start_time,
        end_time=end_time,
        size=batch_size
    )

    expected_count = es.count(
        index=source.data_stream,
        query=query["query"]
    )["count"]

    print("Source:", source.name)
    print("Data stream:", source.data_stream)
    print("Expected documents:", expected_count)
    print("Batch size:", batch_size)

    # 2. INITIALIZE BATCH PROCESSOR
    processed_documents = 0
    unique_document_ids = set()

    def process_batch(batch):

        nonlocal processed_documents

        for document in batch:

            document_id = document.get("_id")

            if not document_id:
                raise RuntimeError(
                    "Document returned without an ID."
                )

            if document_id in unique_document_ids:
                raise RuntimeError(
                    f"Duplicate document: {document_id}"
                )

            unique_document_ids.add(document_id)

        processed_documents += len(batch)

    # 3. RUN CENTRAL EXTRACTOR
    result = extract_source(
        source_id=source_id,
        start_time=start_time,
        end_time=end_time,
        batch_size=batch_size,
        batch_processor=process_batch
    )

    # 4. DISPLAY EXTRACTION STATISTICS
    print("\nEXTRACTION RESULTS")
    print("-" * 65)

    print("Source ID:", result.source_id)
    print("Source Name:", result.source_name)
    print("Data Stream:", result.data_stream)

    print("Total Batches:", result.total_batches)
    print("Total Documents:", result.total_documents)

    print("Processed Documents:", processed_documents)
    print("Unique Document IDs:", len(unique_document_ids))

    print("Duration:", result.duration_seconds, "seconds")
    print("Status:", result.status)

    # 5. VERIFY RESULTS
    count_check = (
        expected_count == result.total_documents
    )

    processor_check = (
        processed_documents == result.total_documents
    )

    duplicate_check = (
        len(unique_document_ids) == result.total_documents
    )

    print("\nVERIFICATION")
    print("-" * 65)

    print(
        "Document count:",
        "PASSED" if count_check else "FAILED"
    )

    print(
        "Batch processing:",
        "PASSED" if processor_check else "FAILED"
    )

    print(
        "Duplicate check:",
        "PASSED" if duplicate_check else "FAILED"
    )

    if not all([
        count_check,
        processor_check,
        duplicate_check
    ]):
        raise RuntimeError(
            "Central extractor verification failed."
        )

    print("\nALL EXTRACTOR CHECKS PASSED")


if __name__ == "__main__":
    main()
