"""Typed, versioned data model shared by collectors and analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import math
from typing import Any

SCHEMA_VERSION = 1


def _finite_number(value: Any) -> bool:
    if not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except (OverflowError, ValueError):
        return False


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
        if isinstance(self.timestamp, (int, float)) and not _finite_number(self.timestamp):
            result["timestamp"] = None
            result["metadata"]["timestamp_anomaly"] = "non_finite"
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BootEvent":
        if not isinstance(data, dict):
            raise ValueError("boot event must be an object")
        metadata = data.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {"malformed_metadata_type": type(metadata).__name__}
        else:
            metadata = dict(metadata)
        timestamp = data.get("timestamp")
        if timestamp is not None and (
            not _finite_number(timestamp)
        ):
            metadata.setdefault("timestamp_raw", str(timestamp))
            metadata["timestamp_anomaly"] = "non_finite_or_invalid"
            timestamp = None
        dependencies = data.get("dependencies", [])
        if not isinstance(dependencies, list):
            dependencies = []
        dependencies = [str(item) for item in dependencies if isinstance(item, (str, int))]
        name = data.get("name", "unknown")
        stage = data.get("stage", "unknown")
        source = data.get("source", "unknown")
        message = data.get("message", "")
        unit = data.get("unit")
        duration = data.get("duration")
        if not _finite_number(duration):
            duration = None
        return cls(
            name=str(name), timestamp=timestamp, stage=str(stage), source=str(source),
            confidence=str(data.get("confidence", "measured")),
            severity=str(data.get("severity", "info")),
            message=str(message), unit=str(unit) if unit is not None else None,
            duration=duration, dependencies=dependencies, metadata=metadata,
        )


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
    completeness: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["events"] = [event.to_dict() for event in self.events]
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BootRecord":
        if not isinstance(data, dict):
            raise ValueError("boot snapshot root must be an object")
        payload = dict(data)
        warnings = payload.get("warnings", [])
        warnings = [str(item) for item in warnings] if isinstance(warnings, list) else []
        events = payload.get("events", [])
        if not isinstance(events, list):
            warnings.append("Malformed events field was ignored.")
            events = []
        valid_events: list[BootEvent] = []
        malformed_events = 0
        for item in events:
            if not isinstance(item, dict):
                malformed_events += 1
                continue
            try:
                valid_events.append(BootEvent.from_dict(item))
            except (TypeError, ValueError):
                malformed_events += 1
        if malformed_events:
            warnings.append(f"Ignored {malformed_events} malformed event record(s).")
        payload["events"] = valid_events
        payload["warnings"] = warnings

        mapping_fields = ("kernel", "platform", "firmware", "sources", "completeness")
        for key in mapping_fields:
            if not isinstance(payload.get(key), dict):
                if key in payload:
                    warnings.append(f"Malformed {key} metadata was ignored.")
                payload[key] = {}
        if not isinstance(payload.get("services"), dict):
            warnings.append("Malformed service inventory was ignored.")
            payload["services"] = {}
        else:
            payload["services"] = {
                str(name): details for name, details in payload["services"].items()
                if isinstance(details, dict)
            }
        if not isinstance(payload.get("stage_durations"), dict):
            warnings.append("Malformed stage durations were ignored.")
            payload["stage_durations"] = {}
        else:
            cleaned_durations: dict[str, float] = {}
            for name, value in payload["stage_durations"].items():
                if _finite_number(value) and value >= 0:
                    cleaned_durations[str(name)] = float(value)
                else:
                    warnings.append(f"Invalid duration for stage {name!r} was ignored.")
            payload["stage_durations"] = cleaned_durations
        for key in ("boot_parameters", "drivers"):
            value = payload.get(key, [])
            if not isinstance(value, list):
                warnings.append(f"Malformed {key} list was ignored.")
                value = []
            payload[key] = [str(item) for item in value if isinstance(item, (str, int))]
        if not isinstance(payload.get("critical_chain"), list):
            payload["critical_chain"] = []
        else:
            payload["critical_chain"] = [
                item for item in payload["critical_chain"] if isinstance(item, dict)
            ]
        payload.setdefault("boot_id", "unknown")
        payload.setdefault("captured_at", datetime.now(timezone.utc).isoformat())
        payload.setdefault("hostname", "unknown")
        payload.setdefault("init_system", "unknown")
        try:
            payload["schema_version"] = int(payload.get("schema_version", SCHEMA_VERSION))
        except (TypeError, ValueError):
            payload["schema_version"] = SCHEMA_VERSION
            warnings.append("Invalid schema version replaced with the current version.")
        allowed = cls.__dataclass_fields__.keys()
        return cls(**{key: value for key, value in payload.items() if key in allowed})

    @classmethod
    def empty(cls, boot_id: str = "unknown", hostname: str = "unknown") -> "BootRecord":
        return cls(
            boot_id=boot_id,
            captured_at=datetime.now(timezone.utc).isoformat(),
            hostname=hostname,
        )
