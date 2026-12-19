"""Typed, versioned data model shared by collectors and analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import math
from typing import Any

SCHEMA_VERSION = 1


@dataclass(slots=True)
class BootEvent:
    name: str
    timestamp: float | None
    stage: str
    source: str
    confidence: str = "measured"
    severity: str = "info"
    message: str = ""
    unit: str | None = None
    duration: float | None = None
    dependencies: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        if isinstance(self.timestamp, (int, float)) and not math.isfinite(self.timestamp):
            result["timestamp"] = None
            result["metadata"]["timestamp_anomaly"] = "non_finite"
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BootEvent":
        allowed = cls.__dataclass_fields__.keys()
        return cls(**{key: value for key, value in data.items() if key in allowed})


@dataclass(slots=True)
class BootRecord:
    boot_id: str
    captured_at: str
    hostname: str
    schema_version: int = SCHEMA_VERSION
    kernel: dict[str, Any] = field(default_factory=dict)
    platform: dict[str, Any] = field(default_factory=dict)
    boot_parameters: list[str] = field(default_factory=list)
    init_system: str = "unknown"
    firmware: dict[str, Any] = field(default_factory=dict)
    drivers: list[str] = field(default_factory=list)
    services: dict[str, dict[str, Any]] = field(default_factory=dict)
    stage_durations: dict[str, float] = field(default_factory=dict)
    critical_chain: list[dict[str, Any]] = field(default_factory=list)
    events: list[BootEvent] = field(default_factory=list)
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    completeness: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["events"] = [event.to_dict() for event in self.events]
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BootRecord":
        payload = dict(data)
        payload["events"] = [BootEvent.from_dict(item) for item in payload.get("events", [])]
        allowed = cls.__dataclass_fields__.keys()
        return cls(**{key: value for key, value in payload.items() if key in allowed})

    @classmethod
    def empty(cls, boot_id: str = "unknown", hostname: str = "unknown") -> "BootRecord":
        return cls(
            boot_id=boot_id,
            captured_at=datetime.now(timezone.utc).isoformat(),
            hostname=hostname,
        )
