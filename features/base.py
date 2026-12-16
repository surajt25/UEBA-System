"""
UEBA-VELOX: Shared Base Types for Normalized Behavioral Feature Extractors.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Iterable

from normalization.ecs_mapper import NormalizedEvent


@dataclass(frozen=True)
class EntityFeatureObservation:
    """Behavioral counters, distinct-value sets, and scalar extremes for one entity."""

    entity_type: str
    entity_id: str
    counters: dict[str, int | float] = field(default_factory=dict)
    distinct_sets: dict[str, tuple[str, ...]] = field(default_factory=dict)
    extremes: dict[str, float] = field(default_factory=dict)

    def to_store_dict(self) -> dict:
        return {
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "counters": dict(self.counters),
            "distinct_sets": {k: list(v) for k, v in self.distinct_sets.items()},
            "extremes": dict(self.extremes),
        }


class BaseBehavioralExtractor(ABC):
    """Abstract base for modular NormalizedEvent behavioral feature extractors."""

    category_name: str = "base"

    @abstractmethod
    def supports(self, event: NormalizedEvent) -> bool:
        """Return True if this extractor should extract features from the event."""

    @abstractmethod
    def extract_event(self, event: NormalizedEvent) -> list[EntityFeatureObservation]:
        """Extract entity-scoped behavioral observations from one NormalizedEvent."""

    def extract_batch(self, events: Iterable[NormalizedEvent]) -> list[dict]:
        """Convert matching NormalizedEvents into FeatureStore behavioral batch payloads."""

        payloads: list[dict] = []
        for event in events:
            if not self.supports(event):
                continue
            observations = self.extract_event(event)
            if not observations:
                continue
            payloads.append({
                "source_id": event.source_id,
                "document_id": event.document_id,
                "event_timestamp": event.timestamp.isoformat(),
                "entity_observations": [obs.to_store_dict() for obs in observations],
            })
        return payloads
