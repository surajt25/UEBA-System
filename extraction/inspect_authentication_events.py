

from extraction.es_client import es

INDEX = "logs-system.security-default"

EVENTS = {
    "Successful Logon": "4624",
    "Failed Logon": "4625"
}


def inspect_authentication():

    for name, code in EVENTS.items():

        print("\n" + "=" * 65)
        print("EVENT:", name)
        print("EVENT ID:", code)
        print("=" * 65)

        try:

            response = es.search(
                index=INDEX,
                size=1,
                query={
                    "bool": {
                        "filter": [
                            {"term": {"event.code": code}},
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
                    "event.outcome",
                    "host.name",
                    "user.name",
                    "user.id",
                    "winlog.event_data.LogonType",
                    "winlog.event_data.TargetUserName",
                    "winlog.event_data.IpAddress",
                    "winlog.event_data.WorkstationName",
                    "winlog.event_data.AuthenticationPackageName"
                ]
            )

            hits = response["hits"]["hits"]

            if not hits:
                print("No matching events found.")
                continue

            source = hits[0]["_source"]

            print("\nTimestamp:", source.get("@timestamp"))
            print("Event:", source.get("event", {}))
            print("Host:", source.get("host", {}).get("name"))

            # Do not print actual user identities or IP addresses.
            print("User identity: [REDACTED]")

            winlog = source.get("winlog", {})
            event_data = winlog.get("event_data", {})

            for field in [
                "LogonType",
                "AuthenticationPackageName"
            ]:
                print(f"{field}: {event_data.get(field)}")

            for field in [
                "TargetUserName",
                "IpAddress",
                "WorkstationName"
            ]:
                if field in event_data:
                    print(f"{field}: [REDACTED]")

        except Exception as error:

            print(
                "Inspection failed:",
                type(error).__name__,
                str(error)
            )


if __name__ == "__main__":
    inspect_authentication()
