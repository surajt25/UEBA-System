"""
UEBA-VELOX: Endpoint and Process Behavioral Feature Extractor.

Extracts process execution frequency, script-interpreter usage,
parent-child process chain indicators, and process diversity.
"""

import re
from typing import Iterable, Optional

from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from normalization.ecs_mapper import NormalizedEvent

DEFAULT_SCRIPT_INTERPRETERS = frozenset({
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "bash",
    "sh",
    "zsh",
    "python",
    "python3",
    "curl",
    "wget",
})

DEFAULT_SUSPICIOUS_PARENTS = frozenset({
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "acrord32.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "w3wp.exe",
})

# Exact executable basenames for Windows & Linux discovery utilities (privacy-safe category mapping only)
_DISCOVERY_PROC_EXACT: dict[str, str] = {
    # Account discovery
    "whoami": "account_discovery",
    "whoami.exe": "account_discovery",
    "id": "account_discovery",
    "users": "account_discovery",
    "last": "account_discovery",
    # Domain discovery
    "nltest": "domain_discovery",
    "nltest.exe": "domain_discovery",
    "dsquery": "domain_discovery",
    "dsquery.exe": "domain_discovery",
    "ldapsearch": "domain_discovery",
    "sharphound": "domain_discovery",
    "sharphound.exe": "domain_discovery",
    "bloodhound": "domain_discovery",
    "adfind": "domain_discovery",
    "adfind.exe": "domain_discovery",
    # Network discovery
    "ipconfig": "network_discovery",
    "ipconfig.exe": "network_discovery",
    "ifconfig": "network_discovery",
    "arp": "network_discovery",
    "arp.exe": "network_discovery",
    "netstat": "network_discovery",
    "netstat.exe": "network_discovery",
    "ss": "network_discovery",
    "nmap": "network_discovery",
    "nmap.exe": "network_discovery",
    "masscan": "network_discovery",
    "tracert": "network_discovery",
    "tracert.exe": "network_discovery",
    "traceroute": "network_discovery",
    "nslookup": "network_discovery",
    "nslookup.exe": "network_discovery",
    "dig": "network_discovery",
    "smbclient": "network_discovery",
    # Host discovery
    "systeminfo": "host_discovery",
    "systeminfo.exe": "host_discovery",
    "hostname": "host_discovery",
    "hostname.exe": "host_discovery",
    "hostnamectl": "host_discovery",
    "uname": "host_discovery",
    "lscpu": "host_discovery",
    "lsblk": "host_discovery",
    "dmidecode": "host_discovery",
    # Service / process discovery
    "tasklist": "service_discovery",
    "tasklist.exe": "service_discovery",
    "ps": "service_discovery",
}

_DISCOVERY_CMDLINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "account_discovery",
        re.compile(
            r"(?:^|[\s;|&'\"])(?:whoami(?:\.exe)?|net1?(?:\.exe)?\s+(?:user|users|localgroup|accounts)"
            r"|get-(?:localuser|localgroup|aduser)|dsquery\s+user|/etc/passwd|/etc/group)(?:$|[\s;|&'\"/])",
            re.IGNORECASE,
        ),
    ),
    (
        "domain_discovery",
        re.compile(
            r"(?:^|[\s;|&'\"])(?:nltest(?:\.exe)?|net1?(?:\.exe)?\s+group\b.*?(?:/domain|/do)"
            r"|get-(?:addomain|adforest|adgroup|adtrust|domainuser)|dsquery|ldapsearch|sharphound|bloodhound|adfind)(?:$|[\s;|&'\"])",
            re.IGNORECASE,
        ),
    ),
    (
        "network_discovery",
        re.compile(
            r"(?:^|[\s;|&'\"])(?:ipconfig(?:\.exe)?|ifconfig|ip\s+(?:addr|address|route|neigh|link)"
            r"|route(?:\.exe)?\s+print|netstat(?:\.exe)?|arp(?:\.exe)?\s+-[ag]"
            r"|net1?(?:\.exe)?\s+(?:share|view)|netsh(?:\.exe)?\s+(?:wlan|interface|advfirewall)"
            r"|nmap(?:\.exe)?|masscan|nslookup(?:\.exe)?|dig|tracert(?:\.exe)?|traceroute|smbclient"
            r"|test-netconnection|get-netipaddress|get-nettcpconnection)(?:$|[\s;|&'\"])",
            re.IGNORECASE,
        ),
    ),
    (
        "host_discovery",
        re.compile(
            r"(?:^|[\s;|&'\"])(?:systeminfo(?:\.exe)?|hostname(?:\.exe)?|hostnamectl|uname"
            r"|wmic(?:\.exe)?\s+(?:os|computersystem|qfe)|get-computerinfo|lscpu|lsblk|dmidecode)(?:$|[\s;|&'\"])",
            re.IGNORECASE,
        ),
    ),
    (
        "service_discovery",
        re.compile(
            r"(?:^|[\s;|&'\"])(?:sc(?:\.exe)?\s+query|net1?(?:\.exe)?\s+start|tasklist(?:\.exe)?"
            r"|systemctl\s+(?:list-units|status)|service\s+--status-all|wmic(?:\.exe)?\s+(?:service|process)"
            r"|get-(?:service|process)|ps\s+-(?:ef|aux)|ps\s+aux)(?:$|[\s;|&'\"])",
            re.IGNORECASE,
        ),
    ),
)

_DISCOVERY_CATEGORY_COUNTER: dict[str, str] = {
    "account_discovery": "discovery_account_commands",
    "domain_discovery": "discovery_domain_commands",
    "network_discovery": "discovery_network_commands",
    "host_discovery": "discovery_host_commands",
    "service_discovery": "discovery_service_commands",
}


def classify_discovery_command(
    process_name: Optional[str],
    command_line: Optional[str],
) -> tuple[str, ...]:
    """
    Classify normalized Windows/Linux process telemetry into discovery categories
    without storing or returning raw command-line strings.
    """
    matched: list[str] = []
    proc_lower = (process_name or "").strip().casefold()
    if proc_lower and proc_lower in _DISCOVERY_PROC_EXACT:
        matched.append(_DISCOVERY_PROC_EXACT[proc_lower])

    cmd_text = (command_line or "").strip()
    if cmd_text:
        for cat, pat in _DISCOVERY_CMDLINE_PATTERNS:
            if cat not in matched and pat.search(cmd_text):
                matched.append(cat)

    return tuple(matched)


class EndpointFeatureExtractor(BaseBehavioralExtractor):
    """Extracts process and endpoint execution behavioral features."""

    category_name = "endpoint"

    def __init__(
        self,
        script_interpreters: Optional[Iterable[str]] = None,
        suspicious_parents: Optional[Iterable[str]] = None,
    ):
        self.script_interpreters = frozenset(
            p.casefold()
            for p in (
                script_interpreters
                if script_interpreters is not None
                else DEFAULT_SCRIPT_INTERPRETERS
            )
        )
        self.suspicious_parents = frozenset(
            p.casefold()
            for p in (
                suspicious_parents
                if suspicious_parents is not None
                else DEFAULT_SUSPICIOUS_PARENTS
            )
        )

    def supports(self, event: NormalizedEvent) -> bool:
        if event.event_code in {"3", "11", "22", "26", "5152", "5156"}:
            return False
        return bool(
            "process" in event.event_category
            or event.source_id == "powershell"
            or event.event_code in {"1", "5", "4688", "4689", "4103", "4104"}
            or (event.process_name and "network" not in event.event_category and "file" not in event.event_category)
        )

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        is_termination = event.event_code in {"5", "4689"} or "exit" in (event.event_action or "")
        is_powershell = event.source_id == "powershell" or event.event_code in {"4103", "4104"}
        is_execution = not is_termination

        proc = (event.process_name or "").casefold()
        parent = (event.process_parent_name or "").casefold()

        is_script_interpreter = is_execution and proc in self.script_interpreters
        is_suspicious_chain = (
            is_execution
            and bool(parent)
            and parent in self.suspicious_parents
            and proc in self.script_interpreters
        )
        discovery_categories = (
            classify_discovery_command(event.process_name, event.process_command_line)
            if is_execution
            else ()
        )

        counters = {
            "process_events": 1,
            "process_executions": int(is_execution),
            "process_terminations": int(is_termination),
            "powershell_events": int(is_powershell),
            "script_interpreter_executions": int(is_script_interpreter),
            "suspicious_parent_child_chains": int(is_suspicious_chain),
            "discovery_command_executions": int(bool(discovery_categories)),
            "discovery_account_commands": int("account_discovery" in discovery_categories),
            "discovery_domain_commands": int("domain_discovery" in discovery_categories),
            "discovery_network_commands": int("network_discovery" in discovery_categories),
            "discovery_host_commands": int("host_discovery" in discovery_categories),
            "discovery_service_commands": int("service_discovery" in discovery_categories),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if proc:
            distinct_sets["unique_processes"] = (proc,)
        if event.process_executable:
            distinct_sets["unique_executables"] = (event.process_executable.casefold(),)
        if proc and parent:
            distinct_sets["unique_parent_child_chains"] = (f"{parent}->{proc}",)
        if discovery_categories:
            distinct_sets["unique_discovery_categories"] = discovery_categories

        observations: list[EntityFeatureObservation] = []
        if event.host_name:
            observations.append(
                EntityFeatureObservation(
                    entity_type="host",
                    entity_id=event.host_name,
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                )
            )
        if event.qualified_user:
            observations.append(
                EntityFeatureObservation(
                    entity_type="user",
                    entity_id=event.qualified_user,
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                )
            )
        if proc and event.host_name:
            observations.append(
                EntityFeatureObservation(
                    entity_type="process",
                    entity_id=f"{event.host_name}:{proc}",
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                )
            )

        return observations
