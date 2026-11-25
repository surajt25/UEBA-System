
from extraction.es_client import es

LOG_SOURCES = {
    "firewall": "logs-windows.firewall-default",
    "sysmon_windows": "logs-windows.sysmon_operational-default",
    "authentication": "logs-system.security-default",
    "dns_server": "logs-windows.dns_server-default",
    "file_integrity": "logs-fim.event-default",
    "linux_audit": "logs-auditd.log-default",
    "linux_audit_manager": "logs-auditd_manager.auditd-default",
    "active_directory": "logs-windows.ad_directory_service-default",
    "windows_defender": "logs-windows.windows_defender-default",
    "powershell": "logs-windows.powershell_operational-default",
    "iis_access": "logs-iis.access-default",
    "linux_sysmon": "logs-sysmon_linux.log-default",
    "generic_syslog": "logs-generic.syslog-default"
}


def inspect_log_sources():

    print("\nUEBA LOG SOURCE INVENTORY")
    print("=" * 75)

    for category, index in LOG_SOURCES.items():

        print(f"\nCategory: {category}")
        print(f"Data stream: {index}")

        try:
            response = es.search(
                index=index,
                size=1,
                track_total_hits=True,
                query={
                    "range": {
                        "@timestamp": {
                            "gte": "now-90d",
                            "lte": "now"
                        }
                    }
                },
                sort=[
                    {"@timestamp": {"order": "desc"}}
                ],
                source_includes=[
                    "@timestamp",
                    "event.code",
                    "event.action",
                    "event.dataset",
                    "event.provider",
                    "host.name",
                    "message",
                    "winlog.event_id"
                ]
            )

            total = response["hits"]["total"]
            count = total["value"]

            print(f"Documents in last 90 days: {count}")

            if count > 0:

                source = response["hits"]["hits"][0]["_source"]

                print("Latest event timestamp:",
                      source.get("@timestamp"))

                print("Event code:",
                      source.get("event", {}).get("code"))

                print("Dataset:",
                      source.get("event", {}).get("dataset"))

                print("Host:",
                      source.get("host", {}).get("name"))

            else:
                print("No matching documents found.")

        except Exception as error:

            print("Inspection failed:",
                  type(error).__name__, str(error))

    print("\nInventory inspection completed.")


if __name__ == "__main__":
    inspect_log_sources()
