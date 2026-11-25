
from extraction.es_client import es
# import json # To be removed as it is not used in the code

INDEX = "logs-windows.sysmon_operational-default"

EVENTS = {
    "Network Connection": "3",
    "DNS Query": "22"
}

def inspect_network_events():

    for event_name, event_code in EVENTS.items():

        print("\n" + "=" * 70)
        print("EVENT:", event_name)
        print("EVENT CODE:", event_code)
        print("=" * 70)

        try:
            response = es.search(
                index=INDEX,
                size=1,
                query={
                    "bool": {
                        "filter": [
                            {"term": {"event.code": event_code}},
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
                },
                sort=[
                    {"@timestamp": {"order": "desc"}}
                ],
                source_includes=[
                    "@timestamp",
                    "event.code",
                    "event.action",
                    "host.name",
                    "host.id",
                    "winlog.event_data"
                ]
            )

            hits = response["hits"]["hits"]

            if not hits:
                print("No matching documents found.")
                continue

            source = hits[0]["_source"]

            print("\nTimestamp:", source.get("@timestamp"))
            print("Host:", source.get("host", {}).get("name"))
            print("Event code:", source.get("event", {}).get("code"))
            print("Event action:", source.get("event", {}).get("action"))

            print("\nWinlog event data:")

            event_data = source.get(
                "winlog", {}
            ).get("event_data", {})

            for key, value in event_data.items():

                # Avoid printing sensitive command or user data.
                sensitive_fields = {
                    "User",
                    "CommandLine",
                    "ParentCommandLine",
                    "Hashes"
                }

                if key in sensitive_fields:
                    value = "[REDACTED]"

                print(f"{key}: {value}")

        except Exception as error:

            print(
                "Error:",
                type(error).__name__,
                str(error)
            )

if __name__ == "__main__":
    inspect_network_events()