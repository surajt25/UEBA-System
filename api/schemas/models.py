"""
UEBA-VELOX: Request and Response Validation Schemas for FastAPI v1 Routes.
"""

from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, Field, model_validator


AlertStatusLiteral = Literal[
    "new",
    "open",
    "investigating",
    "resolved",
    "false_positive",
    "closed",
]

SeverityLiteral = Literal[
    "informational",
    "low",
    "medium",
    "high",
    "critical",
]


class AnalysisRunRequest(BaseModel):
    """Validated parameters for triggering a UEBA analysis run."""

    source_ids: Optional[list[str]] = Field(default=None, max_length=20)
    mode: Literal["recent", "historical_hunt"] = "recent"
    checks: Optional[list[str]] = Field(default=None, max_length=20)
    lookback_days: Optional[int] = Field(default=None, ge=1, le=90)
    baseline_days: Optional[int] = Field(default=None, ge=0, le=90)
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    batch_size: Optional[int] = Field(default=None, ge=1, le=5000)
    window_minutes: int = Field(default=15, ge=5, le=10080)
    slice_hours: Optional[int] = Field(default=None, ge=1, le=168)
    overlap_minutes: int = Field(default=15, ge=0, le=1440)
    incremental: bool = True
    rescore_only: bool = False
    query_strategy: Literal["auto", "aggregation_first", "events_pit"] = "auto"
    enforce_retention: bool = False
    baseline_replay_mode: Literal["operational_rescore", "historical_backtest"] = "operational_rescore"

    @model_validator(mode="after")
    def validate_time_range(self) -> "AnalysisRunRequest":
        if (self.start_time is None) != (self.end_time is None):
            raise ValueError("Provide both start_time and end_time together.")
        if self.start_time is not None and self.end_time is not None:
            if self.start_time.tzinfo is None or self.end_time.tzinfo is None:
                raise ValueError("start_time and end_time must include timezone info.")
            if self.start_time >= self.end_time:
                raise ValueError("start_time must be earlier than end_time.")
        return self


class AlertStatusUpdateRequest(BaseModel):
    """Validated analyst alert status update payload."""

    status: AlertStatusLiteral
    comment: Optional[str] = Field(default=None, max_length=2000)


class AlertCommentRequest(BaseModel):
    """Validated analyst alert comment payload."""

    comment: str = Field(min_length=1, max_length=2000)


class IncidentStatusUpdateRequest(BaseModel):
    """Validated analyst incident status update payload."""

    status: AlertStatusLiteral
    note: Optional[str] = Field(default=None, max_length=2000)
