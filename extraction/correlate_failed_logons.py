

from extraction.es_client import es

INDEX = "logs-system.security-default"

FIELDS = {
    "Source IP": "winlog.event_data.IpAddress",
    "Target Account": "winlog.event_data.TargetUserName",
    "Workstation": "winlog.event_data.WorkstationName"
}


def correlate_failed_logons():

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

    aggregations = {}

    # Check available and missing values.
    for name, field in FIELDS.items():

        aggregations[name.replace(" ", "_")] = {
            "filters": {
                "filters": {
                    "present": {"exists": {"field": field}},
                    "missing": {
                        "bool": {
                            "must_not": [
                                {"exists": {"field": field}}
                            ]
                        }
                    }
                }
            }
        }

    # Correlate only events with all three fields present.
    all_fields_present = {
        "bool": {
            "filter": [
                {"exists": {"field": field}}
                for field in FIELDS.values()
            ]
        }
    }

    aggregations["correlated_entities"] = {
        "filter": all_fields_present,
        "aggs": {
            "combinations": {
                "multi_terms": {
                    "terms": [
                        {"field": FIELDS["Source IP"]},
                        {"field": FIELDS["Target Account"]},
                        {"field": FIELDS["Workstation"]}
                    ],
                    "size": 20
                }
            }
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

        print("\nFAILED LOGON CORRELATION ANALYSIS")
        print("=" * 65)

        print(
            "Total failed events:",
            response["hits"]["total"]["value"]
        )

        for name in FIELDS:

            key = name.replace(" ", "_")
            buckets = response["aggregations"][key]["buckets"]

            print(f"\n{name.upper()}")

            print("Present:", buckets["present"]["doc_count"])
            print("Missing:", buckets["missing"]["doc_count"])

        correlated = response["aggregations"][
            "correlated_entities"
        ]

        print("\nCORRELATED ENTITY COMBINATIONS")
        print(
            "Events with all three fields:",
            correlated["doc_count"]
        )

        combinations = correlated["combinations"]["buckets"]

        print(
            "Distinct combinations:",
            len(combinations)
        )

        for i, bucket in enumerate(combinations, start=1):

            # Never display the actual combination keys.
            print(
                f"Combination {i}: "
                f"{bucket['doc_count']} events"
            )

    except Exception as error:

        print(
            "Analysis failed:",
            type(error).__name__,
            str(error)
        )


if __name__ == "__main__":
    correlate_failed_logons()
