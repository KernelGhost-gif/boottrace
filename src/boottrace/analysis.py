"""Boot timeline normalization, fingerprints, and regression analysis."""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from boottrace.model import BootRecord


def _sort_key(event: Any) -> tuple[bool, float, str, str]:
    value = event.timestamp
    valid = isinstance(value, (int, float)) and math.isfinite(value)
    return (not valid, float(value) if valid else math.inf, event.stage, event.name)


def timeline(record: BootRecord) -> dict[str, Any]:
    anomalies: list[str] = []
    previous: dict[str, float] = {}
    for event in record.events:
        value = event.timestamp
        if value is None:
            if event.metadata.get("timestamp_anomaly"):
                anomalies.append(f"Non-finite timestamp in {event.source}")
            continue
        if not isinstance(value, (int, float)) or not math.isfinite(value):
            anomalies.append(f"Non-finite timestamp {value!r} in {event.source}")
            continue
        if value < 0:
            anomalies.append(f"Negative monotonic timestamp {value:.6f}s in {event.source}")
        if event.source in previous and value + 1e-6 < previous[event.source]:
            anomalies.append(f"Non-monotonic source timestamps in {event.source}: {value:.6f}s after {previous[event.source]:.6f}s")
        previous[event.source] = value
    ordered = sorted(record.events, key=_sort_key)
    uptime = record.platform.get("uptime_seconds")
    for event in ordered:
        value = event.timestamp
        if isinstance(value, (int, float)) and math.isfinite(value) and isinstance(uptime, (int, float)) and value > uptime + 60:
            anomalies.append(f"Event timestamp {value:.3f}s exceeds captured uptime {uptime:.3f}s")
            break
    return {
        "boot_id": record.boot_id,
        "hostname": record.hostname,
        "events": [event.to_dict() for event in ordered],
        "stage_durations": dict(sorted(record.stage_durations.items())),
        "critical_chain": record.critical_chain,
        "anomalies": anomalies,
        "measurement_notes": [
            "Monotonic timestamps are relative to boot and are preferred for ordering.",
            "Events without timestamps are retained without fabricated positions.",
            "Firmware and bootloader stages are shown only when a source explicitly supplies a duration.",
        ],
    }


def fingerprint(record: BootRecord) -> dict[str, Any]:
    body = {
        "schema_version": record.schema_version,
        "kernel": record.kernel,
        "boot_parameters": sorted(record.boot_parameters),
        "init_system": record.init_system,
        "firmware": record.firmware,
        "drivers": sorted(set(record.drivers)),
        "services": {
            name: {key: value for key, value in sorted(details.items()) if key in {"load", "active", "sub", "failed"}}
            for name, details in sorted(record.services.items())
        },
        "stage_durations": dict(sorted(record.stage_durations.items())),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"algorithm": "sha256", "digest": hashlib.sha256(canonical.encode()).hexdigest(), **body}


def compare(old: BootRecord, new: BootRecord, *, absolute_threshold: float = 1.0,
            relative_threshold: float = 0.15) -> dict[str, Any]:
    if not math.isfinite(absolute_threshold) or not math.isfinite(relative_threshold) or absolute_threshold < 0 or relative_threshold < 0:
        raise ValueError("Regression thresholds must be finite and non-negative")
    regressions: list[dict[str, Any]] = []
    stage_deltas: dict[str, dict[str, Any]] = {}
    for stage in sorted(set(old.stage_durations) | set(new.stage_durations)):
        before, after = old.stage_durations.get(stage), new.stage_durations.get(stage)
        if before is None or after is None:
            stage_deltas[stage] = {"before": before, "after": after, "regressed": False}
            continue
        delta = after - before
        relative = delta / before if before > 0 else (1.0 if delta > 0 else 0.0)
        regressed = delta > 0 and delta >= absolute_threshold and relative >= relative_threshold
        stage_deltas[stage] = {"before": before, "after": after, "delta": delta, "relative_change": relative, "regressed": regressed}
        if regressed:
            regressions.append({"kind": "stage_delay", "severity": "warning", "subject": stage,
                                "before": before, "after": after, "delta": delta,
                                "message": f"{stage} duration increased by {delta:.2f}s ({relative:.0%})."})
    for unit in sorted(set(old.services) & set(new.services)):
        before = old.services[unit].get("duration_seconds")
        after = new.services[unit].get("duration_seconds")
        if isinstance(before, (int, float)) and isinstance(after, (int, float)):
            delta = after - before
            relative = delta / before if before > 0 else (1.0 if delta > 0 else 0.0)
            if delta > 0 and delta >= absolute_threshold and relative >= relative_threshold:
                regressions.append({"kind": "unit_delay", "severity": "warning", "subject": unit,
                                    "before": before, "after": after, "delta": delta,
                                    "message": f"Unit {unit} startup duration increased by {delta:.2f}s ({relative:.0%})."})
    old_failed = {name for name, data in old.services.items() if data.get("failed") or data.get("active") == "failed"}
    new_failed = {name for name, data in new.services.items() if data.get("failed") or data.get("active") == "failed"}
    for unit in sorted(new_failed - old_failed):
        regressions.append({"kind": "new_service_failure", "severity": "error", "subject": unit,
                            "message": f"Service {unit} is failed in the newer boot but was not failed in the baseline."})
    removed = sorted(set(old.drivers) - set(new.drivers))
    added = sorted(set(new.drivers) - set(old.drivers))
    for driver in removed:
        regressions.append({"kind": "driver_removed", "severity": "warning", "subject": driver,
                            "message": f"Previously loaded driver {driver} is absent from the newer inventory; this may be intentional."})
    if old.kernel.get("release") and new.kernel.get("release") and old.kernel.get("release") != new.kernel.get("release"):
        regressions.append({"kind": "kernel_version_change", "severity": "info", "subject": "kernel",
                            "before": old.kernel.get("release"), "after": new.kernel.get("release"),
                            "message": "Kernel release changed between snapshots."})
    if old.init_system != new.init_system:
        regressions.append({"kind": "init_system_change", "severity": "info", "subject": "init_system",
                            "before": old.init_system, "after": new.init_system,
                            "message": "Init system changed between snapshots."})
    if set(old.boot_parameters) != set(new.boot_parameters):
        regressions.append({"kind": "boot_parameter_change", "severity": "info", "subject": "kernel command line",
                            "added": sorted(set(new.boot_parameters) - set(old.boot_parameters)),
                            "removed": sorted(set(old.boot_parameters) - set(new.boot_parameters)),
                            "message": "Kernel boot parameters changed between snapshots."})
    for warning in new.warnings:
        lowered = warning.lower()
        if any(word in lowered for word in ("initramfs", "initrd", "rootfs")):
            regressions.append({"kind": "initramfs_diagnostic", "severity": "warning", "subject": "initramfs", "message": warning})
    old_counts = _initialization_failures(old)
    new_counts = _initialization_failures(new)
    for signature, count in sorted(new_counts.items()):
        if count >= 2 and count > old_counts.get(signature, 0):
            regressions.append({"kind": "repeated_initialization_failure", "severity": "warning", "subject": signature,
                                "before_count": old_counts.get(signature, 0), "after_count": count,
                                "message": f"Repeated initialization diagnostic increased to {count}: {signature}"})
    return {
        "baseline": {"boot_id": old.boot_id, "captured_at": old.captured_at, "hostname": old.hostname},
        "candidate": {"boot_id": new.boot_id, "captured_at": new.captured_at, "hostname": new.hostname},
        "thresholds": {"absolute_seconds": absolute_threshold, "relative_fraction": relative_threshold},
        "stage_deltas": stage_deltas,
        "driver_changes": {"added": added, "removed": removed},
        "regressions": regressions,
        "summary": {"count": len(regressions), "errors": sum(x["severity"] == "error" for x in regressions),
                    "warnings": sum(x["severity"] == "warning" for x in regressions)},
    }


def _initialization_failures(record: BootRecord) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in record.events:
        if event.severity != "error" or event.stage not in {"kernel", "drivers", "initramfs", "rootfs"}:
            continue
        message = " ".join(event.message.lower().split())
        if any(token in message for token in ("failed", "failure", "error", "timed out", "timeout")):
            signature = message[:180]
            counts[signature] = counts.get(signature, 0) + 1
    return counts
