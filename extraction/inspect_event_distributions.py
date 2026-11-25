

from extraction.es_client import es

SOURCES = {
    "Authentication": "logs-system.security-default",
    "Windows Sysmon": "logs-windows.sysmon_operational-default",
    "File Integrity": "logs-fim.event-default",
    "PowerShell": "logs-windows.powershell_operational-default"
}

FIELDS = [
    "event.code",
    "event.action",
    "event.category",
    "host.name"
]


def inspect_distributions():

    for category, index in SOURCES.items():

        print("\n" + "=" * 75)
        print(f"SOURCE: {category}")
        print(f"DATA STREAM: {index}")
        print("=" * 75)

        for field in FIELDS:

            try:
                response = es.search(
                    index=index,
                    size=0,
                    query={
                        "range": {
                            "@timestamp": {
                                "gte": "now-90d",
                                "lte": "now"
                            }
                        }
                    },
                    aggs={
                        "distribution": {
                            "terms": {
                                "field": field,
                                "size": 15
                            }
                        }
                    }
                )

                buckets = response["aggregations"][
                    "distribution"
                ]["buckets"]

                print(f"\nField: {field}")

                if not buckets:
                    print("No values found.")
                    continue

                for bucket in buckets:
                    print(
                        f"  {bucket['key']}: "
                        f"{bucket['doc_count']}"
                    )

            except Exception as error:

                print(
                    f"\nCould not aggregate {field}: "
                    f"{type(error).__name__}: {error}"
                )


if __name__ == "__main__":
    inspect_distributions()
