

from extraction.es_client import es

INDEX = "logs-system.security-default"


def analyze_failed_logon_sources():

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

        "source_ips": {
            "terms": {
                "field": "winlog.event_data.IpAddress",
                "size": 10,
                "missing": "NOT_RECORDED"
            }
        },

        "target_accounts": {
            "terms": {
                "field": "winlog.event_data.TargetUserName",
                "size": 10,
                "missing": "NOT_RECORDED"
            }
        },

        "workstations": {
            "terms": {
                "field": "winlog.event_data.WorkstationName",
                "size": 10,
                "missing": "NOT_RECORDED"
            }
        },

        "hourly_activity": {
            "date_histogram": {
                "field": "@timestamp",
                "fixed_interval": "1h",
                "min_doc_count": 1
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

        print("\nFAILED AUTHENTICATION SOURCE ANALYSIS")
        print("=" * 65)

        print(
            "Total failed events:",
            response["hits"]["total"]["value"]
        )

        for name in [
            "source_ips",
            "target_accounts",
            "workstations"
        ]:

            buckets = response["aggregations"][name]["buckets"]

            print(f"\n{name.upper()}")

            for i, bucket in enumerate(buckets, start=1):

                # Never display actual identities or IP addresses.
                print(
                    f"Entity {i}: "
                    f"{bucket['doc_count']} failed attempts"
                )

        print("\nHOURLY FAILED AUTHENTICATION ACTIVITY")

        for bucket in response["aggregations"][
            "hourly_activity"
        ]["buckets"]:

            print(
                bucket["key_as_string"],
                "->",
                bucket["doc_count"],
                "failures"
            )

    except Exception as error:

        print(
            "Analysis failed:",
            type(error).__name__,
            str(error)
        )


if __name__ == "__main__":
    analyze_failed_logon_sources()
