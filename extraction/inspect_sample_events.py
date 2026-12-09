

from extraction.es_client import es
import json

SAMPLES = {
    "Authentication": {
        "index": "logs-system.security-default",
        "event_codes": ["5156", "4688", "4799"]
    },
    "Windows Sysmon": {
        "index": "logs-windows.sysmon_operational-default",
        "event_codes": ["1", "3", "22"]
    },
    "File Integrity": {
        "index": "logs-fim.event-default",
        "actions": ["created", "deleted", "updated"]
    },
    "PowerShell": {
        "index": "logs-windows.powershell_operational-default",
        "event_codes": ["4104"]
    }
}


def inspect_samples():

    for category, config in SAMPLES.items():

        print("\n" + "=" * 75)
        print("SOURCE:", category)
        print("=" * 75)

        if "event_codes" in config:
            filter_query = {
                "terms": {
                    "event.code": config["event_codes"]
                }
            }
        else:
            filter_query = {
                "terms": {
                    "event.action": config["actions"]
                }
            }

        query = {
            "bool": {
                "filter": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": "now-90d",
                                "lte": "now"
                            }
                        }
                    },
                    filter_query
                ]
            }
        }

        try:
            response = es.search(
                index=config["index"],
                size=1,
                query=query,
                sort=[
                    {"@timestamp": {"order": "desc"}}
                ],
                source=True
            )

            hits = response["hits"]["hits"]

            if not hits:
                print("No matching event found.")
                continue

            document = hits[0]["_source"]

            print("\nDocument ID: [REDACTED]")
            print("Available top-level fields:")

            for field in sorted(document):
                print(" -", field)

            print("\nRedacted event schema summary:")

            sensitive_top_level = {
                "user",
                "source",
                "destination",
            }
            sensitive_winlog_keys = {
                "TargetUserName",
                "TargetDomainName",
                "TargetUserSid",
                "TargetLogonId",
                "SubjectUserName",
                "SubjectDomainName",
                "SubjectUserSid",
                "SubjectLogonId",
                "User",
                "IpAddress",
                "WorkstationName",
                "CommandLine",
                "ParentCommandLine",
                "ScriptBlockText",
                "Hashes",
            }

            for field in [
                "@timestamp",
                "event",
                "host",
                "user",
                "source",
                "destination",
                "process",
                "file",
                "network",
                "winlog"
            ]:
                if field not in document:
                    continue

                if field in sensitive_top_level and isinstance(document[field], dict):
                    print(f"\n{field} keys:", sorted(document[field].keys()))
                    continue

                if field == "host" and isinstance(document[field], dict):
                    print("\nhost keys:", sorted(document[field].keys()))
                    continue

                if field == "winlog" and isinstance(document[field], dict):
                    ed = document[field].get("event_data", {})
                    if isinstance(ed, dict):
                        redacted_ed = {
                            k: ("[REDACTED]" if k in sensitive_winlog_keys else v)
                            for k, v in ed.items()
                        }
                        print(
                            "\nwinlog.event_data:",
                            json.dumps(redacted_ed, indent=2, default=str)[:1500],
                        )
                    continue

                print(
                    f"\n{field}:",
                    json.dumps(
                        document[field],
                        indent=2,
                        default=str
                    )[:1500]
                )

        except Exception as error:

            print(
                "\nInspection failed:",
                type(error).__name__,
                str(error)
            )


if __name__ == "__main__":
    inspect_samples()
