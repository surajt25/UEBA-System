
"""
UEBA-VELOX: Centralized Log Source Registry.

Maintains metadata about Elasticsearch data streams
used by the UEBA analysis pipeline.

This module does not execute Elasticsearch queries.
"""

from dataclasses import dataclass
from typing import Optional

# 1. LOG SOURCE DEFINITION

@dataclass(frozen=True)
class LogSource:
    """
    Metadata describing an Elasticsearch log source.
    """

    name: str
    data_stream: str
    category: str
    description: str
    priority: str = "medium"
    enabled: bool = True
    coverage_note: Optional[str] = None
    default_fields: tuple[str, ...] = ()
    default_event_codes: tuple[str, ...] = ()


# 2. CENTRAL SOURCE REGISTRY

SOURCE_REGISTRY = {


    # AUTHENTICATION AND SECURITY
    "authentication": LogSource(
        name="Authentication",
        data_stream="logs-system.security-default",
        category="authentication",
        description="Windows security and authentication events.",
        priority="critical",
        coverage_note=(
            "Mixed Windows Security telemetry. "
            "Filter event IDs and categories to isolate "
            "authentication events."
        ),
        default_fields=(
            "@timestamp",
            "event.code",
            "event.category",
            "event.action",
            "event.outcome",
            "host.name",
            "host.hostname",
            "user.name",
            "user.domain",
            "source.ip",
            "source.port",
            "destination.ip",
            "destination.port",
            "network.transport",
            "network.direction",
            "winlog.event_data.TargetUserName",
            "winlog.event_data.TargetDomainName",
            "winlog.event_data.TargetLogonId",
            "winlog.event_data.SubjectUserName",
            "winlog.event_data.SubjectDomainName",
            "winlog.event_data.SubjectLogonId",
            "winlog.event_data.LogonType",
            "winlog.event_data.Status",
            "winlog.event_data.SubStatus",
            "winlog.event_data.IpAddress",
            "winlog.event_data.WorkstationName",
        ),
        default_event_codes=(
            "4624", "4625", "4634", "4647", "4648",
            "4672", "4768", "4769", "4771", "4776",
        ),
    ),

    "active_directory": LogSource(
        name="Active Directory",
        data_stream="logs-windows.ad_directory_service-default",
        category="identity",
        description="Active Directory directory service events.",
        priority="high",
        coverage_note="Currently limited historical event volume."
    ),


    # NETWORK AND FIREWALL
    "firewall": LogSource(
        name="Windows Firewall",
        data_stream="logs-windows.firewall-default",
        category="network",
        description="Windows Firewall configuration and activity.",
        priority="critical"
    ),

    "sysmon_windows": LogSource(
        name="Windows Sysmon",
        data_stream="logs-windows.sysmon_operational-default",
        category="network_process",
        description=(
            "Windows process creation, network connections, "
            "DNS queries and other system activities."
        ),
        priority="critical",
        default_fields=(
            "@timestamp",
            "event.code",
            "event.action",
            "host.name",
            "host.id",
            "winlog.event_data",
        ),
        default_event_codes=("1", "3", "11", "22"),
    ),

    "dns_server": LogSource(
        name="Windows DNS Server",
        data_stream="logs-windows.dns_server-default",
        category="dns",
        description="Windows DNS server events.",
        priority="medium",
        coverage_note="Currently very limited event volume."
    ),

    "linux_sysmon": LogSource(
        name="Linux Sysmon",
        data_stream="logs-sysmon_linux.log-default",
        category="network_process",
        description="Linux system and process monitoring events.",
        priority="high"
    ),

    "generic_syslog": LogSource(
        name="Generic Syslog",
        data_stream="logs-generic.syslog-default",
        category="system",
        description="Generic system log events.",
        priority="low",
        coverage_note="Currently very limited event volume."
    ),


    # PROCESS AND COMMAND EXECUTION
    "powershell": LogSource(
        name="Windows PowerShell",
        data_stream="logs-windows.powershell_operational-default",
        category="process",
        description="PowerShell script and command execution events.",
        priority="high",
        default_event_codes=("4104",),
    ),


    # FILE ACTIVITY
    "file_integrity": LogSource(
        name="File Integrity Monitoring",
        data_stream="logs-fim.event-default",
        category="file",
        description=(
            "File creation, modification, deletion and "
            "other file integrity events."
        ),
        priority="critical",
        coverage_note=(
            "File integrity events do not necessarily provide "
            "file read or access activity."
        ),
        default_fields=(
            "@timestamp",
            "event.category",
            "event.type",
            "event.action",
            "event.outcome",
            "host.name",
            "host.id",
            "user.name",
            "user.id",
            "process.name",
            "process.pid",
            "process.executable",
            "file.path",
            "file.size",
        )
    ),


    # LINUX AUDIT
    "linux_audit": LogSource(
        name="Linux Audit",
        data_stream="logs-auditd.log-default",
        category="system_audit",
        description="Linux audit events.",
        priority="high"
    ),

    "linux_audit_manager": LogSource(
        name="Linux Audit Manager",
        data_stream="logs-auditd_manager.auditd-default",
        category="system_audit",
        description="Linux Auditbeat manager events.",
        priority="high"
    ),

    # ENDPOINT SECURITY
    "windows_defender": LogSource(
        name="Windows Defender",
        data_stream="logs-windows.windows_defender-default",
        category="endpoint_security",
        description="Windows Defender security events.",
        priority="high"
    ),


    # WEB SERVER
    "iis_access": LogSource(
        name="IIS Access Logs",
        data_stream="logs-iis.access-default",
        category="web",
        description="IIS web server access events.",
        priority="medium",
        coverage_note="Currently very limited event volume."
    ),

    "iis_error": LogSource(
        name="IIS Error Logs",
        data_stream="logs-iis.error-default",
        category="web",
        description="IIS web server error events.",
        priority="medium"
    ),

}


# 3. GET A SOURCE BY ITS IDENTIFIER

def get_source(source_id: str) -> LogSource:
    """
    Return metadata for a specific registered source.
    """

    if source_id not in SOURCE_REGISTRY:
        raise ValueError(
            f"Unknown UEBA log source: {source_id}"
        )

    return SOURCE_REGISTRY[source_id]


# 4. GET ALL REGISTERED SOURCES

def get_all_sources() -> dict[str, LogSource]:
    """
    Return all registered log sources.
    """

    return SOURCE_REGISTRY.copy()


# 5. GET ENABLED SOURCES

def get_enabled_sources() -> dict[str, LogSource]:
    """
    Return only sources enabled for analysis.
    """

    return {
        source_id: source
        for source_id, source in SOURCE_REGISTRY.items()
        if source.enabled
    }


# 6. GET SOURCES BY CATEGORY

def get_sources_by_category(
    category: str
) -> dict[str, LogSource]:
    """
    Return sources belonging to a particular category.
    """

    return {
        source_id: source
        for source_id, source in SOURCE_REGISTRY.items()
        if source.category == category
    }


# 7. VALIDATE SOURCE REGISTRY

def validate_source_registry() -> None:
    """
    Validate registry identifiers and data streams.
    """

    seen_streams = set()

    for source_id, source in SOURCE_REGISTRY.items():

        if not source_id.strip():
            raise ValueError("Source identifier cannot be empty.")

        if not source.data_stream.strip():
            raise ValueError(
                f"Missing data stream for {source_id}"
            )

        if source.data_stream in seen_streams:
            raise ValueError(
                f"Duplicate data stream: {source.data_stream}"
            )

        seen_streams.add(source.data_stream)

        if source.priority not in {
            "critical", "high", "medium", "low"
        }:
            raise ValueError(
                f"Invalid priority for source: {source_id}"
            )


# 8. DISPLAY REGISTRY

def display_source_registry() -> None:
    """
    Print registered UEBA log sources.
    """

    print("\nUEBA LOG SOURCE REGISTRY")
    print("=" * 85)

    for source_id, source in SOURCE_REGISTRY.items():

        print(f"\nSource ID: {source_id}")
        print(f"Name: {source.name}")
        print(f"Data Stream: {source.data_stream}")
        print(f"Category: {source.category}")
        print(f"Priority: {source.priority}")
        print(f"Enabled: {source.enabled}")

        if source.coverage_note:
            print(f"Coverage Note: {source.coverage_note}")

    print("\n" + "=" * 85)
    print("Total registered sources:", len(SOURCE_REGISTRY))


# 9. EXECUTION ENTRY POINT

if __name__ == "__main__":

    validate_source_registry()

    print("Source registry validation successful!")

    display_source_registry()
