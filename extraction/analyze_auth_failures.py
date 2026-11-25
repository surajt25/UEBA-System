

from extraction.es_client import es

INDEX = "logs-system.security-default"


def analyze_auth_failures():

    query = {
        "bool": {
            "filter": [
                {"term": {"event.code": "4625"}},
                {
                    "range": {
                        "@timestamp": {
                            "gte": "now-90d",
                            "lte": "now"
                        }
                    }
                }
            ]
        }
    }

    fields = [
        "winlog.event_data.Status",
        "winlog.event_data.SubStatus",
        "winlog.event_data.FailureReason",
        "winlog.event_data.LogonType"
    ]

    aggregations = {}

    for field in fields:

        aggregations[field.split(".")[-1]] = {
            "terms": {
                "field": field,
                "size": 20,
                "missing": "NOT_RECORDED"
            }
        }

    try:

        response = es.search(
            index=INDEX,
            size=0,
            query=query,
            aggs=aggregations,
            track_total_hits=True
        )

        total = response["hits"]["total"]["value"]

        print("\nAUTHENTICATION FAILURE ANALYSIS")
        print("=" * 65)

        print("Total failed authentication events:", total)

        for aggregation_name in aggregations:

            print(f"\n{aggregation_name.upper()} DISTRIBUTION")
            print("-" * 50)

            buckets = response["aggregations"][
                aggregation_name
            ]["buckets"]

            for bucket in buckets:

                print(
                    f"{bucket['key']}: "
                    f"{bucket['doc_count']}"
                )

    except Exception as error:

        print(
            "\nAnalysis failed:",
            type(error).__name__,
            str(error)
        )


if __name__ == "__main__":
    analyze_auth_failures()
