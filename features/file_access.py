"""
UEBA-VELOX: File Integrity and File Access Behavioral Feature Extractor.

Distinguishes File Integrity Monitoring (FIM) state-change telemetry from
actual user file-access auditing while extracting path diversity and bulk
modification signals.
"""

import ntpath
import posixpath
from typing import Iterable, Optional

from features.base import BaseBehavioralExtractor, EntityFeatureObservation
from normalization.ecs_mapper import NormalizedEvent

DEFAULT_SENSITIVE_PATH_MARKERS = (
    "\\windows\\system32\\config",
    "\\lsass",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/.ssh/",
    "\\ntds.dit",
)


class FileFeatureExtractor(BaseBehavioralExtractor):
    """Extracts file integrity and file access behavioral features."""

    category_name = "file"

    def __init__(self, sensitive_markers: Optional[Iterable[str]] = None):
        self.sensitive_markers = tuple(
            m.casefold()
            for m in (
                sensitive_markers
                if sensitive_markers is not None
                else DEFAULT_SENSITIVE_PATH_MARKERS
            )
        )

    def supports(self, event: NormalizedEvent) -> bool:
        return bool(
            "file" in event.event_category
            or event.source_id == "file_integrity"
            or event.file_path
        )

    @staticmethod
    def _parent_dir(file_path: str) -> Optional[str]:
        if "\\" in file_path or (len(file_path) >= 2 and file_path[1] == ":"):
            parent = ntpath.dirname(file_path)
        else:
            parent = posixpath.dirname(file_path)
        return parent.casefold() if parent else None

    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        is_fim = event.source_id == "file_integrity" or event.event_code in {"11", "26"}
        action = (event.event_action or "").casefold()

        is_create = action in {"created", "create"} or event.event_code == "11"
        is_delete = action in {"deleted", "delete"} or event.event_code == "26"
        is_rename = action in {"moved", "renamed", "rename"}
        is_modify = action in {
            "updated",
            "modified",
            "attributes_modified",
            "changed-file-ownership-of",
            "changed-file-permissions-of",
        }
        is_failed = event.event_outcome == "failure"

        path_lower = (event.file_path or "").casefold()
        is_sensitive = any(marker in path_lower for marker in self.sensitive_markers)

        counters: dict[str, int | float] = {
            "file_events": 1,
            "fim_events": int(is_fim),
            "file_access_events": int(not is_fim),
            "file_creates": int(is_create),
            "file_modifies": int(is_modify),
            "file_deletes": int(is_delete),
            "file_renames": int(is_rename),
            "file_access_failures": int(is_failed),
            "sensitive_path_touches": int(is_sensitive),
        }
        extremes: dict[str, float] = {}
        if event.file_size is not None:
            counters["total_file_bytes"] = event.file_size
            extremes["max_file_size"] = float(event.file_size)

        distinct_sets: dict[str, tuple[str, ...]] = {}
        if path_lower:
            distinct_sets["unique_file_paths"] = (path_lower,)
            parent = self._parent_dir(event.file_path or "")
            if parent:
                distinct_sets["unique_file_directories"] = (parent,)

        observations: list[EntityFeatureObservation] = []
        if event.host_name:
            observations.append(
                EntityFeatureObservation(
                    entity_type="host",
                    entity_id=event.host_name,
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                    extremes=dict(extremes),
                )
            )
        if event.qualified_user:
            observations.append(
                EntityFeatureObservation(
                    entity_type="user",
                    entity_id=event.qualified_user,
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                    extremes=dict(extremes),
                )
            )
        if event.process_name and event.host_name:
            observations.append(
                EntityFeatureObservation(
                    entity_type="process",
                    entity_id=f"{event.host_name}:{event.process_name}",
                    counters=dict(counters),
                    distinct_sets=dict(distinct_sets),
                    extremes=dict(extremes),
                )
            )

        return observations
