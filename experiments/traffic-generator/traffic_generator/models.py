from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class Credentials:
    """Credentials held in memory only; never included in run metadata."""

    username: str
    password: str

    def __post_init__(self) -> None:
        if not self.username.strip() or not self.password:
            raise ValueError("Credentials must contain a non-empty username and password")


@dataclass(frozen=True)
class RequestSpec:
    sequence: int
    scheduled_offset_seconds: float
    method: str
    path: str
    body: bytes | None = None
    content_type: str | None = None

    def __post_init__(self) -> None:
        if self.sequence < 1:
            raise ValueError("Request sequence must be positive")
        if self.scheduled_offset_seconds < 0:
            raise ValueError("Request offset must not be negative")
        if not self.path.startswith("/") or ".." in self.path.split("/"):
            raise ValueError("Request paths must be relative, absolute paths without traversal")
        if self.body is not None and not self.content_type:
            raise ValueError("A request body requires a content type")


@dataclass(frozen=True)
class ScenarioPlan:
    scenario_id: str
    ground_truth_label: str
    behavior_class: str
    seed: int
    duration_seconds: float
    target_rate_per_second: float
    requests: tuple[RequestSpec, ...]
    parameters: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.ground_truth_label not in {"normal", "anomalous"}:
            raise ValueError("Ground-truth label must be normal or anomalous")
        if self.duration_seconds <= 0 or self.target_rate_per_second <= 0:
            raise ValueError("Scenario duration and rate must be positive")
        if not self.requests:
            raise ValueError("Scenario plan must contain at least one request")
        if any(request.scheduled_offset_seconds >= self.duration_seconds for request in self.requests):
            raise ValueError("All planned requests must start before the scenario duration ends")


@dataclass(frozen=True)
class ExecutionLimits:
    duration_seconds: float
    request_count: int
    concurrency: int
    max_rate_per_second: float
    timeout_seconds: float

    MAX_DURATION_SECONDS = 3600.0
    MAX_REQUEST_COUNT = 100_000
    MAX_CONCURRENCY = 64
    MAX_RATE_PER_SECOND = 1_000.0
    MAX_TIMEOUT_SECONDS = 60.0

    def __post_init__(self) -> None:
        if not 0 < self.duration_seconds <= self.MAX_DURATION_SECONDS:
            raise ValueError(f"Duration must be between 0 and {self.MAX_DURATION_SECONDS} seconds")
        if not 1 <= self.request_count <= self.MAX_REQUEST_COUNT:
            raise ValueError(f"Request count must be between 1 and {self.MAX_REQUEST_COUNT}")
        if not 1 <= self.concurrency <= self.MAX_CONCURRENCY:
            raise ValueError(f"Concurrency must be between 1 and {self.MAX_CONCURRENCY}")
        if not 0 < self.max_rate_per_second <= self.MAX_RATE_PER_SECOND:
            raise ValueError(f"Rate must be between 0 and {self.MAX_RATE_PER_SECOND} requests/second")
        if not 0 < self.timeout_seconds <= self.MAX_TIMEOUT_SECONDS:
            raise ValueError(f"Timeout must be between 0 and {self.MAX_TIMEOUT_SECONDS} seconds")


@dataclass(frozen=True)
class RequestResult:
    sequence: int
    method: str
    path: str
    scheduled_offset_seconds: float
    started_at_utc: datetime | None
    completed_at_utc: datetime | None
    duration_ms: float | None
    status: int | None
    outcome: str
    error_type: str | None = None

    def to_metadata(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "method": self.method,
            "path": self.path,
            "scheduled_offset_seconds": self.scheduled_offset_seconds,
            "started_at_utc": self.started_at_utc.isoformat().replace("+00:00", "Z")
            if self.started_at_utc else None,
            "completed_at_utc": self.completed_at_utc.isoformat().replace("+00:00", "Z")
            if self.completed_at_utc else None,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "outcome": self.outcome,
            "error_type": self.error_type,
        }
