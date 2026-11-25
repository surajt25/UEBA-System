

from extraction.es_client import es

INDEX = "logs-system.security-default"


def correlate_auth_entities():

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

    aggregations = {

        "source_ip_available": {
            "filter": {
                "exists": {"field": "source.ip"}
            }
        },

        "source_ip_missing": {
            "filter": {
                "bool": {
                    "must_not": [
                        {"exists": {"field": "source.ip"}}
                    ]
                }
            }
        },

        "entity_combinations": {
            "filter": {
                "bool": {
                    "filter": [
                        {"exists": {"field": "source.ip"}},
                        {
                            "exists": {
                                "field":
                                "winlog.event_data.TargetUserName"
                            }
                        },
                        {"exists": {"field": "host.name"}}
                    ]
                }
            },
            "aggs": {
                "combinations": {
                    "multi_terms": {
                        "terms": [
                            {"field": "source.ip"},
                            {
                                "field":
                                "winlog.event_data.TargetUserName"
                            },
                            {"field": "host.name"}
                        ],
                        "size": 20
                    }
                }
            }
        }
    }

    try:

        response = es.search(
            index=INDEX,
            #size=0,
            size=20,
            query=query,
            aggs=aggregations,
            track_total_hits=True
        )

        print("\nAUTHENTICATION ENTITY CORRELATION")
        print("=" * 65)

        print(
            "Total failed events:",
            response["hits"]["total"]["value"]
        )

        aggs = response["aggregations"]

        print(
            "\nEvents with source IP:",
            aggs["source_ip_available"]["doc_count"]
        )

        print(
            "Events without source IP:",
            aggs["source_ip_missing"]["doc_count"]
        )

        entity_data = aggs["entity_combinations"]

        print(
            "\nEvents eligible for correlation:",
            entity_data["doc_count"]
        )

        buckets = entity_data["combinations"]["buckets"]

        print(
            "Distinct top combinations:",
            len(buckets)
        )

        print("\nANONYMIZED CORRELATION RESULTS")

        for i, bucket in enumerate(buckets, start=1):

            print(
                f"Combination {i}: "
                f"{bucket['doc_count']} failed events"
            )

    except Exception as error:

        print(
            "\nCorrelation failed:",
            type(error).__name__,
            str(error)
        )


if __name__ == "__main__":
    correlate_auth_entities()
