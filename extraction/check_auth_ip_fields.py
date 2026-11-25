

from extraction.es_client import es

INDEX = "logs-system.security-default"

FIELDS = [
    "source.ip",
    "source.address",
    "winlog.event_data.IpAddress",
    "winlog.event_data.WorkstationName",
    "host.name",
    "winlog.event_data.TargetUserName"
]


def check_field_availability():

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

    for field in FIELDS:

        aggregations[field.replace(".", "_")] = {
            "filters": {
                "filters": {
                    "present": {
                        "exists": {"field": field}
                    },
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

    response = es.search(
        index=INDEX,
        size=0,
        query=query,
        aggs=aggregations
    )

    total = response["hits"]["total"]["value"]

    print("\nAUTHENTICATION FIELD AVAILABILITY")
    print("=" * 65)
    print("Total failed events:", total)

    for field in FIELDS:

        key = field.replace(".", "_")

        buckets = response["aggregations"][key]["buckets"]

        present = buckets["present"]["doc_count"]
        missing = buckets["missing"]["doc_count"]

        print(f"\nField: {field}")
        print("Present:", present)
        print("Missing:", missing)


if __name__ == "__main__":
    check_field_availability()
