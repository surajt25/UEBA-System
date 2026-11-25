

from extraction.es_client import es

INDEX = "logs-system.security-default"


def analyze_logon_types():

    query = {
        "bool": {
            "filter": [
                {
                    "terms": {
                        "event.code": ["4624", "4625"]
                    }
                },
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
        "event_types": {
            "terms": {
                "field": "event.code",
                "size": 10
            },
            "aggs": {
                "logon_types": {
                    "terms": {
                        "field": "winlog.event_data.LogonType",
                        "size": 20
                    }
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

        print("\nAUTHENTICATION BEHAVIOUR ANALYSIS")
        print("=" * 60)

        total = response["hits"]["total"]["value"]

        print("Total matching events:", total)

        buckets = response["aggregations"]["event_types"]["buckets"]

        for event in buckets:

            code = event["key"]

            event_name = (
                "Successful Logon"
                if code == "4624"
                else "Failed Logon"
            )

            print(f"\n{event_name} (Event ID: {code})")
            print("Total:", event["doc_count"])

            for logon in event["logon_types"]["buckets"]:

                print(
                    f"  Logon Type {logon['key']}: "
                    f"{logon['doc_count']}"
                )

    except Exception as error:

        print(
            "Analysis failed:",
            type(error).__name__,
            str(error)
        )


if __name__ == "__main__":
    analyze_logon_types()
