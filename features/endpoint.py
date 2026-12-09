"""
UEBA-VELOX: Endpoint and Process Behavioral Feature Extractor.

Extracts process execution frequency, script-interpreter usage,
parent-child process chain indicators, and process diversity.
"""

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

        counters = {
            "process_events": 1,
            "process_executions": int(is_execution),
            "process_terminations": int(is_termination),
            "powershell_events": int(is_powershell),
            "script_interpreter_executions": int(is_script_interpreter),
            "suspicious_parent_child_chains": int(is_suspicious_chain),
        }

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if proc:
            distinct_sets["unique_processes"] = (proc,)
        if event.process_executable:
            distinct_sets["unique_executables"] = (event.process_executable.casefold(),)
        if proc and parent:
            distinct_sets["unique_parent_child_chains"] = (f"{parent}->{proc}",)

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
