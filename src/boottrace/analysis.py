"""Boot timeline normalization, fingerprints, and regression analysis."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from boottrace.model import BootRecord
from boottrace.correlation import compare_journal_evidence


def _finite_number(value: Any) -> bool:
    if not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except (OverflowError, ValueError):
        return False


def _sort_key(event: Any) -> tuple[bool, float, str, str]:
    value = event.timestamp
    valid = _finite_number(value)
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
        if not _finite_number(value):
            anomalies.append(f"Non-finite timestamp {value!r} in {event.source}")
            continue
        if value < 0:
            anomalies.append(f"Negative monotonic timestamp {value:.6f}s in {event.source}")
        if event.source in previous and value + 1e-6 < previous[event.source]:
            anomalies.append(
                f"Non-monotonic source timestamps in {event.source}: "
                f"{value:.6f}s after {previous[event.source]:.6f}s"
            )
        previous[event.source] = value
    ordered = sorted(record.events, key=_sort_key)
    uptime = record.platform.get("uptime_seconds")
    context = record.platform.get("collection_context", {})
    if not isinstance(context, dict):
        context = {}
    runtime_boot_id = context.get("runtime_boot_id")
    uptime_matches_selected_boot = (
        not context.get("historical_journal_selection")
        and (not runtime_boot_id or runtime_boot_id == record.boot_id)
    )
    if uptime_matches_selected_boot:
        for event in ordered:
            value = event.timestamp
            if (
                _finite_number(value)
                and isinstance(uptime, (int, float)) and value > uptime + 60
            ):
                anomalies.append(f"Event timestamp {value:.3f}s exceeds captured uptime {uptime:.3f}s")
                break
    return {
        "boot_id": record.boot_id, "hostname": record.hostname,
        "events": [event.to_dict() for event in ordered],
        "stage_durations": dict(sorted(record.stage_durations.items())),
        "critical_chain": record.critical_chain, "anomalies": anomalies,
        "measurement_notes": [
            "Monotonic timestamps are relative to boot and are preferred for ordering.",
            "Events without timestamps are retained without fabricated positions.",
            "Historical journal timestamps are not compared with the current boot's uptime.",
            "Firmware and bootloader stages are shown only when a source explicitly supplies a duration.",
        ],
    }


def fingerprint(record: BootRecord) -> dict[str, Any]:
    body = {
        "schema_version": record.schema_version, "kernel": record.kernel,
        "boot_parameters": sorted(record.boot_parameters), "init_system": record.init_system,
        "observation_scope": {
            "selected_boot": "historical_journal_only" if _selected_historical(record) else "current_runtime_boot",
            "kernel_driver_firmware_metadata": "current_runtime_system",
            "systemd_metrics": (
                "skipped_for_historical_boot" if _selected_historical(record)
                else "current_runtime_system" if record.init_system == "systemd" else "not_applicable_non_systemd"
            ),
            "service_manager_data": "skipped_for_historical_boot" if _selected_historical(record) else "current_runtime_system",
        },
        "firmware": record.firmware, "drivers": sorted(set(record.drivers)),
        "services": {
            name: {
                key: value for key, value in sorted(details.items())
                if key in {"load", "active", "sub", "failed", "unit_file_state", "preset"}
            }
            for name, details in sorted(record.services.items())
        },
        "stage_durations": dict(sorted(record.stage_durations.items())),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return {"algorithm": "sha256", "digest": hashlib.sha256(canonical.encode()).hexdigest(), **body}


def _critical_chain_snapshot(record: BootRecord) -> dict[str, Any]:
    """Return normalized chain evidence and an explicit availability explanation."""
    if _selected_historical(record):
        return {"available": False, "reason": "historical_boot_selection", "entries": [], "invalid_rows": 0}
    raw_source = record.sources.get("systemd_critical_chain", {})
    source = raw_source if isinstance(raw_source, dict) else {}
    status = source.get("status")
    if status in {"skipped_historical_boot", "not_running", "not_present", "unavailable", "tools_missing"}:
        return {"available": False, "reason": str(status), "entries": [], "invalid_rows": 0}

    entries: list[dict[str, Any]] = []
    invalid_rows = 0
    raw_chain = record.critical_chain if isinstance(record.critical_chain, list) else []
    for raw in raw_chain:
        if not isinstance(raw, dict):
            invalid_rows += 1
            continue
        unit = raw.get("unit")
        if not isinstance(unit, str) or not unit.strip() or unit in {item["unit"] for item in entries}:
            invalid_rows += 1
            continue
        dependency = raw.get("dependency")
        entries.append({
            "unit": unit,
            "dependency": dependency if isinstance(dependency, str) and dependency else None,
            "activated_at_seconds": (
                float(raw["activated_at_seconds"])
                if _valid_duration(raw.get("activated_at_seconds")) else None
            ),
            "activation_duration_seconds": (
                float(raw["activation_duration_seconds"])
                if _valid_duration(raw.get("activation_duration_seconds")) else None
            ),
        })
    available = bool(entries) and status not in {"skipped_historical_boot", "not_running", "not_present"}
    return {
        "available": available,
        "reason": None if available else (str(status or "no_valid_chain_rows")),
        "entries": entries,
        "invalid_rows": invalid_rows,
    }


def _delay_threshold_met(
    before: float, after: float, absolute_threshold: float, relative_threshold: float,
) -> bool:
    delta = after - before
    relative = delta / before if before > 0 else None
    return (
        delta > 0 and delta >= absolute_threshold
        and (before == 0 or (relative is not None and relative >= relative_threshold))
    )


def compare_critical_chains(
    old: BootRecord, new: BootRecord, *, absolute_threshold: float = 1.0,
    relative_threshold: float = 0.15,
) -> dict[str, Any]:
    """Compare systemd's observed dependency chains across two independently captured boots."""
    before = _critical_chain_snapshot(old)
    after = _critical_chain_snapshot(new)
    base_entries = before["entries"]
    new_entries = after["entries"]
    base_units = [item["unit"] for item in base_entries]
    new_units = [item["unit"] for item in new_entries]
    base_set, new_set = set(base_units), set(new_units)
    added_units = sorted(new_set - base_set)
    removed_units = sorted(base_set - new_set)
    common_units = sorted(base_set & new_set)
    base_by_unit = {item["unit"]: item for item in base_entries}
    new_by_unit = {item["unit"]: item for item in new_entries}

    def edges(entries: list[dict[str, Any]]) -> set[tuple[str, str]]:
        return {
            (item["unit"], item["dependency"])
            for item in entries
            if item.get("dependency")
        }

    base_edges, new_edges = edges(base_entries), edges(new_entries)
    added_edges = sorted(
        [{"unit": unit, "dependency": dep} for unit, dep in new_edges - base_edges],
        key=lambda item: (item["unit"], item["dependency"]),
    )
    removed_edges = sorted(
        [{"unit": unit, "dependency": dep} for unit, dep in base_edges - new_edges],
        key=lambda item: (item["unit"], item["dependency"]),
    )
    base_target = base_units[0] if base_units else None
    new_target = new_units[0] if new_units else None
    result: dict[str, Any] = {
        "status": "comparable" if before["available"] and after["available"] else "insufficient_data",
        "availability": {
            "baseline": {"available": before["available"], "reason": before["reason"],
                         "unit_count": len(base_entries), "invalid_rows": before["invalid_rows"]},
            "candidate": {"available": after["available"], "reason": after["reason"],
                          "unit_count": len(new_entries), "invalid_rows": after["invalid_rows"]},
        },
        "target": {"baseline": base_target, "candidate": new_target,
                   "changed": bool(base_target and new_target and base_target != new_target)},
        "units": {"added": added_units, "removed": removed_units, "common": common_units},
        "dependency_edges": {"added": added_edges, "removed": removed_edges},
        "order": {
            "baseline": base_units,
            "candidate": new_units,
            "changed": bool(base_units and new_units and base_units != new_units),
        },
        "timing": {
            "target_activation": None,
            "activation_time_deltas": [],
            "activation_duration_deltas": [],
            "missing_activation_time": [],
            "missing_activation_duration": [],
        },
        "findings": [],
        "interpretation": (
            "Critical-chain differences describe systemd's selected dependency-chain evidence. "
            "They do not reconstruct the full parallel job graph or prove causation."
        ),
    }
    if result["status"] != "comparable":
        result["summary"] = {
            "added_units": 0, "removed_units": 0, "added_dependency_edges": 0,
            "removed_dependency_edges": 0, "activation_time_regressions": 0,
            "activation_duration_regressions": 0,
        }
        return result

    findings: list[dict[str, Any]] = []
    for unit in added_units:
        findings.append({
            "kind": "critical_chain_unit_added", "severity": "info", "subject": unit,
            "message": f"Unit {unit} appears in the candidate critical chain but not the baseline chain.",
        })
    for unit in removed_units:
        findings.append({
            "kind": "critical_chain_unit_removed", "severity": "info", "subject": unit,
            "message": f"Unit {unit} appears in the baseline critical chain but not the candidate chain.",
        })
    target_changed = result["target"]["changed"]
    if target_changed:
        findings.append({
            "kind": "critical_chain_target_changed", "severity": "info",
            "subject": str(new_target),
            "before": base_target, "after": new_target,
            "message": f"Observed critical-chain target changed from {base_target} to {new_target}; target timings are not directly comparable.",
        })
    elif result["order"]["changed"]:
        findings.append({
            "kind": "critical_chain_order_changed", "severity": "info",
            "subject": str(new_target),
            "before": base_units, "after": new_units,
            "message": "The order of units in the observed critical chain changed between snapshots.",
        })
    for item in added_edges:
        findings.append({
            "kind": "critical_chain_dependency_added", "severity": "info",
            "subject": item["unit"], "dependency": item["dependency"],
            "message": f"Observed chain relationship {item['unit']} → {item['dependency']} is new.",
        })
    for item in removed_edges:
        findings.append({
            "kind": "critical_chain_dependency_removed", "severity": "info",
            "subject": item["unit"], "dependency": item["dependency"],
            "message": f"Observed chain relationship {item['unit']} → {item['dependency']} is no longer present.",
        })

    activation_time_regressions = 0
    activation_duration_regressions = 0
    target_delta = None
    if not target_changed and base_target and new_target:
        old_time = base_by_unit[base_target]["activated_at_seconds"]
        new_time = new_by_unit[new_target]["activated_at_seconds"]
        if old_time is not None and new_time is not None:
            delta = new_time - old_time
            relative = delta / old_time if old_time > 0 else None
            target_delta = {
                "before_seconds": old_time, "after_seconds": new_time, "delta_seconds": delta,
                "relative_change": relative,
                "regressed": _delay_threshold_met(old_time, new_time, absolute_threshold, relative_threshold),
            }
            if target_delta["regressed"]:
                activation_time_regressions += 1
                findings.append({
                    "kind": "critical_chain_target_delay", "severity": "warning",
                    "subject": str(new_target), "before": old_time, "after": new_time, "delta": delta,
                    "message": (
                        f"Target {new_target} activated {delta:.2f}s later ({old_time:.2f}s → "
                        f"{new_time:.2f}s). This is a boot-relative target timing shift, not proof "
                        "that any one dependency caused the delay."
                    ),
                })
        else:
            if new_target not in result["timing"]["missing_activation_time"]:
                result["timing"]["missing_activation_time"].append(new_target)

    for unit in common_units:
        base = base_by_unit[unit]
        candidate = new_by_unit[unit]
        for key, output_key in (
            ("activated_at_seconds", "activation_time_deltas"),
            ("activation_duration_seconds", "activation_duration_deltas"),
        ):
            left, right = base[key], candidate[key]
            if left is None or right is None:
                missing_key = (
                    "missing_activation_time" if key == "activated_at_seconds"
                    else "missing_activation_duration"
                )
                if unit not in result["timing"][missing_key]:
                    result["timing"][missing_key].append(unit)
                continue
            delta = right - left
            relative = delta / left if left > 0 else None
            regressed = _delay_threshold_met(left, right, absolute_threshold, relative_threshold)
            entry = {
                "unit": unit, "before_seconds": left, "after_seconds": right,
                "delta_seconds": delta, "relative_change": relative, "regressed": regressed,
            }
            result["timing"][output_key].append(entry)
            if key == "activated_at_seconds" and unit != base_target and regressed:
                activation_time_regressions += 1
                findings.append({
                    "kind": "critical_chain_activation_shift", "severity": "warning",
                    "subject": unit, "before": left, "after": right, "delta": delta,
                    "message": (
                        f"{unit} activated {delta:.2f}s later in the candidate boot. "
                        "This is a chain-node timing shift and may reflect upstream waiting."
                    ),
                })
            if key == "activation_duration_seconds" and regressed:
                activation_duration_regressions += 1
                findings.append({
                    "kind": "critical_chain_unit_delay", "severity": "warning",
                    "subject": unit, "before": left, "after": right, "delta": delta,
                    "message": (
                        f"Systemd reports {unit} activation taking {delta:.2f}s longer "
                        f"({left:.2f}s → {right:.2f}s) on the observed critical chain."
                    ),
                })
    result["timing"]["target_activation"] = target_delta
    result["findings"] = findings
    result["summary"] = {
        "added_units": len(added_units),
        "removed_units": len(removed_units),
        "added_dependency_edges": len(added_edges),
        "removed_dependency_edges": len(removed_edges),
        "activation_time_regressions": activation_time_regressions,
        "activation_duration_regressions": activation_duration_regressions,
    }
    return result


def compare(
    old: BootRecord, new: BootRecord, *, absolute_threshold: float = 1.0,
    relative_threshold: float = 0.15, journal_window_seconds: float = 15.0,
    journal_minimum_severity: str = "warning",
) -> dict[str, Any]:
    if (
        not _finite_number(absolute_threshold) or not _finite_number(relative_threshold)
        or absolute_threshold < 0 or relative_threshold < 0
    ):
        raise ValueError("Regression thresholds must be finite and non-negative")

    regressions: list[dict[str, Any]] = []
    stage_deltas: dict[str, dict[str, Any]] = {}
    for stage in sorted(set(old.stage_durations) | set(new.stage_durations)):
        before, after = old.stage_durations.get(stage), new.stage_durations.get(stage)
        if not _valid_duration(before) or not _valid_duration(after):
            stage_deltas[stage] = {"before": before, "after": after, "regressed": False}
            continue
        delta = after - before
        relative = delta / before if before > 0 else None
        relative_pass = before == 0 or (relative is not None and relative >= relative_threshold)
        regressed = delta > 0 and delta >= absolute_threshold and relative_pass
        stage_deltas[stage] = {
            "before": before, "after": after, "delta": delta,
            "relative_change": relative, "regressed": regressed,
        }
        if regressed:
            percentage = "new from zero" if relative is None else f"{relative:.0%}"
            regressions.append({
                "kind": "stage_delay", "severity": "warning", "subject": stage,
                "before": before, "after": after, "delta": delta,
                "message": f"{stage} duration increased by {delta:.2f}s ({percentage}).",
            })

    for unit in sorted(set(old.services) & set(new.services)):
        before = old.services[unit].get("duration_seconds")
        after = new.services[unit].get("duration_seconds")
        if not _valid_duration(before) or not _valid_duration(after):
            continue
        delta = after - before
        relative = delta / before if before > 0 else None
        relative_pass = before == 0 or (relative is not None and relative >= relative_threshold)
        if delta > 0 and delta >= absolute_threshold and relative_pass:
            percentage = "new from zero" if relative is None else f"{relative:.0%}"
            regressions.append({
                "kind": "unit_delay", "severity": "warning", "subject": unit,
                "before": before, "after": after, "delta": delta,
                "message": f"Unit {unit} startup duration increased by {delta:.2f}s ({percentage}).",
            })

    old_inventory = (
        old.sources.get("service_inventory", {}).get("status") == "collected"
        or old.sources.get("systemd_units", {}).get("status") == "collected"
    )
    old_failed = {
        name for name, data in old.services.items()
        if data.get("failed") or data.get("active") == "failed"
    }
    new_failed = {
        name for name, data in new.services.items()
        if data.get("failed") or data.get("active") == "failed"
    }
    for unit in sorted(new_failed - old_failed):
        old_details = old.services.get(unit, {})
        baseline_state_known = old_inventory or (
            (isinstance(old_details.get("failed"), bool) and old_details.get("active") != "unknown")
            or old_details.get("active") in {"active", "inactive", "failed"}
        )
        if not baseline_state_known:
            continue
        regressions.append({
            "kind": "new_service_failure", "severity": "error", "subject": unit,
            "message": f"Service {unit} is failed in the newer boot but was not failed in the baseline.",
        })

    metadata_comparable = not _selected_historical(old) and not _selected_historical(new)
    old_driver_inventory = old.sources.get("driver_inventory", {}).get("status") == "collected"
    new_driver_inventory = new.sources.get("driver_inventory", {}).get("status") == "collected"
    removed: list[str] = []
    added: list[str] = []
    if metadata_comparable and old_driver_inventory and new_driver_inventory:
        removed = sorted(set(old.drivers) - set(new.drivers))
        added = sorted(set(new.drivers) - set(old.drivers))
        for driver in removed:
            regressions.append({
                "kind": "driver_removed", "severity": "warning", "subject": driver,
                "message": f"Previously observed driver {driver} is absent from the newer inventory; this may be intentional.",
            })

    if metadata_comparable:
        old_kernel, new_kernel = old.kernel.get("release"), new.kernel.get("release")
        if old_kernel and new_kernel and old_kernel != new_kernel:
            regressions.append({
                "kind": "kernel_version_change", "severity": "info", "subject": "kernel",
                "before": old_kernel, "after": new_kernel,
                "message": "Kernel release changed between snapshots.",
            })
        if old.init_system != new.init_system:
            regressions.append({
                "kind": "init_system_change", "severity": "info", "subject": "init_system",
                "before": old.init_system, "after": new.init_system,
                "message": "Init system changed between snapshots.",
            })
        if set(old.boot_parameters) != set(new.boot_parameters):
            regressions.append({
                "kind": "boot_parameter_change", "severity": "info", "subject": "kernel command line",
                "added": sorted(set(new.boot_parameters) - set(old.boot_parameters)),
                "removed": sorted(set(old.boot_parameters) - set(new.boot_parameters)),
                "message": "Kernel boot parameters changed between snapshots.",
            })
        regressions.extend(_firmware_changes(old, new))
        if (
            old.sources.get("systemd_unit_files", {}).get("status") == "collected"
            and new.sources.get("systemd_unit_files", {}).get("status") == "collected"
        ):
            for unit in sorted(set(old.services) & set(new.services)):
                before_state = old.services[unit].get("unit_file_state")
                after_state = new.services[unit].get("unit_file_state")
                if before_state is not None and after_state is not None and before_state != after_state:
                    regressions.append({
                        "kind": "unit_enablement_change", "severity": "info", "subject": unit,
                        "before": before_state, "after": after_state,
                        "message": f"Unit file state for {unit} changed from {before_state} to {after_state}.",
                    })
    for warning in new.warnings:
        lowered = warning.lower()
        if any(word in lowered for word in ("initramfs", "initrd", "rootfs")):
            regressions.append({
                "kind": "initramfs_diagnostic", "severity": "warning",
                "subject": "initramfs", "message": warning,
            })

    chain_comparison = compare_critical_chains(
        old, new, absolute_threshold=absolute_threshold,
        relative_threshold=relative_threshold,
    )
    regressions.extend(chain_comparison["findings"])
    journal_correlation = compare_journal_evidence(
        old, new, chain_comparison,
        window_seconds=journal_window_seconds,
        minimum_severity=journal_minimum_severity,
    )
    regressions.extend(journal_correlation["findings"])

    old_counts = _initialization_failures(old)
    new_counts = _initialization_failures(new)
    for signature, count in sorted(new_counts.items()):
        if count >= 2 and count > old_counts.get(signature, 0):
            regressions.append({
                "kind": "repeated_initialization_failure", "severity": "warning",
                "subject": signature, "before_count": old_counts.get(signature, 0),
                "after_count": count,
                "message": f"Repeated initialization diagnostic increased to {count}: {signature}",
            })
    return {
        "baseline": {"boot_id": old.boot_id, "captured_at": old.captured_at, "hostname": old.hostname},
        "candidate": {"boot_id": new.boot_id, "captured_at": new.captured_at, "hostname": new.hostname},
        "thresholds": {"absolute_seconds": absolute_threshold, "relative_fraction": relative_threshold},
        "stage_deltas": stage_deltas, "driver_changes": {"added": added, "removed": removed},
        "critical_chain_comparison": chain_comparison,
        "journal_correlation": journal_correlation,
        "scope": {
            "configuration_metadata_comparable": metadata_comparable,
            "note": (
                "At least one snapshot was collected using a historical journal boot selector. "
                "Kernel, command-line, driver, systemd and firmware metadata describe the current "
                "runtime host, not that historical boot; cross-snapshot configuration comparisons were skipped."
                if not metadata_comparable else "Both snapshots describe their current runtime boot."
            ),
        },
        "regressions": regressions,
        "summary": {
            "count": len(regressions),
            "errors": sum(item["severity"] == "error" for item in regressions),
            "warnings": sum(item["severity"] == "warning" for item in regressions),
        },
    }


def _selected_historical(record: BootRecord) -> bool:
    context = record.platform.get("collection_context", {})
    return bool(context.get("historical_journal_selection")) if isinstance(context, dict) else False


def _valid_duration(value: Any) -> bool:
    return _finite_number(value) and value >= 0


def _firmware_changes(old: BootRecord, new: BootRecord) -> list[dict[str, Any]]:
    before, after = old.firmware, new.firmware
    changes: list[dict[str, Any]] = []
    for key in ("efi_present", "platform_size_bits"):
        if key in before and key in after and before[key] != after[key]:
            changes.append({
                "kind": "firmware_metadata_change", "severity": "info", "subject": key,
                "before": before[key], "after": after[key],
                "message": f"Firmware metadata field {key} changed between snapshots.",
            })
    old_vars, new_vars = before.get("efi_variables", {}), after.get("efi_variables", {})
    if not isinstance(old_vars, dict) or not isinstance(new_vars, dict):
        return changes
    for key in ("boot_current", "boot_order"):
        left, right = old_vars.get(key), new_vars.get(key)
        if left is not None and right is not None and left != right:
            changes.append({
                "kind": "efi_boot_selection_change", "severity": "info", "subject": key,
                "before": left, "after": right,
                "message": f"EFI {key} changed between snapshots.",
            })
    return changes


def _initialization_failures(record: BootRecord) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in record.events:
        if event.severity != "error" or event.stage not in {"kernel", "drivers", "initramfs", "rootfs"}:
            continue
        message = " ".join(event.message.lower().split())
        if any(token in message for token in ("failed", "failure", "error", "timed out", "timeout")):
            counts[message[:180]] = counts.get(message[:180], 0) + 1
    return counts



def _critical_chain_index(record: BootRecord) -> tuple[dict[str, dict[str, Any]], bool]:
    """Index valid systemd critical-chain rows; retain source availability separately."""
    raw_chain = record.critical_chain if isinstance(record.critical_chain, list) else []
    source_collected = _source_details(record, "systemd_critical_chain").get("status") == "collected"
    indexed: dict[str, dict[str, Any]] = {}
    for position, raw_item in enumerate(raw_chain, start=1):
        if not isinstance(raw_item, dict):
            continue
        unit = raw_item.get("unit")
        if not isinstance(unit, str) or not unit.strip():
            continue
        dependency = raw_item.get("dependency")
        indexed.setdefault(unit, {
            "unit": unit,
            "position": position,
            "activated_at_seconds": (
                raw_item.get("activated_at_seconds")
                if _valid_duration(raw_item.get("activated_at_seconds")) else None
            ),
            "activation_duration_seconds": (
                raw_item.get("activation_duration_seconds")
                if _valid_duration(raw_item.get("activation_duration_seconds")) else None
            ),
            "dependency": dependency if isinstance(dependency, str) and dependency else None,
        })
    return indexed, bool(indexed) or source_collected


def diagnose(record: BootRecord, *, slow_unit_seconds: float = 5.0) -> dict[str, Any]:
    """Produce evidence-ranked diagnostic findings without asserting unsupported causation."""
    if not _finite_number(slow_unit_seconds) or slow_unit_seconds < 0:
        raise ValueError("slow-unit threshold must be finite and non-negative")

    findings: list[dict[str, Any]] = []
    critical_chain_by_unit, critical_chain_available = _critical_chain_index(record)
    service_inventory_available = (
        _source_details(record, "service_inventory").get("status") == "collected"
        or _source_details(record, "systemd_units").get("status") == "collected"
    )

    for name, details in sorted(record.services.items()):
        state = details.get("active")
        failed = bool(details.get("failed")) or state == "failed"
        if failed:
            known_state = service_inventory_available or state == "failed"
            findings.append({
                "kind": "service_failure",
                "severity": "error",
                "confidence": "high" if known_state else "medium",
                "subject": name,
                "message": f"Service {name} is reported failed.",
                "evidence": {
                    "active": state,
                    "sub": details.get("sub"),
                    "manager": details.get("manager"),
                    "status_source": details.get("status_source"),
                },
                "recommendation": (
                    f"Inspect the {name} service journal and its dependency chain before restarting it."
                ),
            })

    failed_service_names = {
        name for name, details in record.services.items()
        if details.get("failed") or details.get("active") == "failed"
    }
    diagnostic_events = [
        event for event in record.events
        if not (event.name == "service_failure" and event.unit in failed_service_names)
        and event.severity in {"error", "warning"}
        and event.stage in {"kernel", "drivers", "initramfs", "rootfs", "userspace", "services"}
    ]
    for event in diagnostic_events:
        severity = "error" if event.severity == "error" else "warning"
        source = event.source
        message = " ".join(event.message.split())
        findings.append({
            "kind": "boot_log_error" if severity == "error" else "boot_log_warning",
            "severity": severity,
            "confidence": (
                "high" if event.timestamp is not None and event.confidence == "measured"
                and event.metadata.get("stage_confidence") != "inferred" else "medium"
            ),
            "subject": event.unit or event.stage,
            "message": message[:500] or f"{severity.title()} reported during {event.stage}.",
            "evidence": {
                "source": source,
                "stage": event.stage,
                "timestamp_seconds": event.timestamp,
                "unit": event.unit,
            },
            "recommendation": (
                "Review the surrounding kernel or journal messages and identify the affected device or subsystem."
                if event.stage in {"kernel", "drivers", "initramfs", "rootfs"}
                else "Inspect the affected service logs and its declared dependencies."
            ),
        })

    for name, details in sorted(record.services.items()):
        duration = details.get("duration_seconds")
        if not _valid_duration(duration) or duration < slow_unit_seconds:
            continue
        chain_entry = critical_chain_by_unit.get(name)
        if chain_entry is not None:
            membership = "on_observed_critical_chain"
            chain_note = (
                f" It appears at position {chain_entry['position']} in the captured systemd "
                "critical chain; membership makes it path-relevant, but does not prove causation."
            )
            recommendation = (
                "Correlate the unit's journal timestamps with its neighboring critical-chain units "
                "and inspect its declared dependencies; blame durations are not additive."
            )
        elif critical_chain_available:
            membership = "not_on_observed_critical_chain"
            chain_note = (
                " It is not present in the captured systemd critical chain, so this observation "
                "does not show that it delayed the selected target."
            )
            recommendation = (
                "Do not prioritize this unit as a critical-path bottleneck from blame data alone; "
                "inspect other targets or collect the relevant target's critical chain."
            )
        else:
            membership = "unknown"
            chain_note = " Critical-chain data is unavailable, so path membership is unknown."
            recommendation = (
                "Collect systemd-analyze critical-chain for the relevant target before treating "
                "this unit as a boot-path contributor; blame durations are not additive."
            )
        evidence = {
            "duration_seconds": duration,
            "source": details.get("source", "service manager"),
            "threshold_seconds": slow_unit_seconds,
            "critical_chain_membership": membership,
        }
        if chain_entry is not None:
            evidence.update({
                "critical_chain_position": chain_entry["position"],
                "critical_chain_dependency": chain_entry["dependency"],
                "critical_chain_activated_at_seconds": chain_entry["activated_at_seconds"],
            })
        findings.append({
            "kind": "slow_service_start",
            "severity": "info",
            "confidence": "medium",
            "subject": name,
            "message": (
                f"Systemd startup accounting reports {duration:.3f}s for {name}; "
                "this is a duration observation, not proof that the unit delayed the critical path."
                + chain_note
            ),
            "evidence": evidence,
            "recommendation": recommendation,
        })

    for chain_entry in critical_chain_by_unit.values():
        duration = chain_entry["activation_duration_seconds"]
        if not _valid_duration(duration) or duration < slow_unit_seconds:
            continue
        dependency_text = (
            f" and depends on {chain_entry['dependency']}"
            if chain_entry["dependency"] else ""
        )
        findings.append({
            "kind": "critical_chain_delay_candidate",
            "severity": "info",
            "confidence": "medium",
            "subject": chain_entry["unit"],
            "message": (
                f"Systemd critical-chain output reports {duration:.3f}s of activation time for "
                f"{chain_entry['unit']} at position {chain_entry['position']}{dependency_text}. "
                "This is a chain-local delay candidate, not proof of a global boot bottleneck."
            ),
            "evidence": {
                "source": "systemd-analyze critical-chain",
                "position": chain_entry["position"],
                "activated_at_seconds": chain_entry["activated_at_seconds"],
                "activation_duration_seconds": duration,
                "depends_on": chain_entry["dependency"],
                "threshold_seconds": slow_unit_seconds,
            },
            "recommendation": (
                "Compare this unit's journal timestamps with the adjacent chain units and the "
                "target activation time; investigate the dependency relationship before changing it."
            ),
        })

    anomaly_data = timeline(record)
    for anomaly in anomaly_data["anomalies"]:
        findings.append({
            "kind": "timeline_anomaly",
            "severity": "warning",
            "confidence": "medium",
            "subject": "timestamps",
            "message": anomaly,
            "evidence": {"source": "timeline validation"},
            "recommendation": (
                "Check source timestamp quality and boot selection. Do not compare monotonic clocks "
                "from different boots."
            ),
        })

    skipped_statuses = {"skipped_historical_boot", "not_running", "not_present"}
    for source, raw_details in sorted(record.sources.items()):
        details = raw_details if isinstance(raw_details, dict) else {}
        status = details.get("status", "unknown")
        if status in {"unavailable", "partial", "tools_missing", "inventory_only"}:
            severity = "warning" if status in {"partial", "inventory_only"} else "info"
            findings.append({
                "kind": "collector_gap",
                "severity": severity,
                "confidence": "high",
                "subject": source,
                "message": f"Collector {source} status is {status}.",
                "evidence": {
                    "status": status,
                    "reason": details.get("reason"),
                    "manager": details.get("manager"),
                },
                "recommendation": _collector_recommendation(source, details),
            })
        elif status in skipped_statuses:
            # Historical selection and non-applicable init managers are deliberate omissions.
            continue

    if not record.stage_durations:
        skipped_historical = bool(
            isinstance(record.platform.get("collection_context"), dict)
            and record.platform["collection_context"].get("historical_journal_selection")
        )
        findings.append({
            "kind": "boot_timing_unavailable",
            "severity": "info",
            "confidence": "high",
            "subject": "stage timings",
            "message": (
                "Live stage timing was intentionally skipped for a historical journal boot."
                if skipped_historical else
                "No explicit stage-duration measurements were collected."
            ),
            "evidence": {"available_stage_durations": []},
            "recommendation": (
                "Collect the boot while it is running to capture live timing data."
                if skipped_historical else
                "Check whether systemd-analyze is installed and whether the host uses systemd."
            ),
        })

    severity_order = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda item: (
        severity_order.get(item["severity"], 3),
        item["kind"], item["subject"], item["message"],
    ))
    return {
        "boot": {
            "boot_id": record.boot_id,
            "hostname": record.hostname,
            "captured_at": record.captured_at,
        },
        "thresholds": {"slow_unit_seconds": slow_unit_seconds},
        "findings": findings,
        "summary": {
            "count": len(findings),
            "errors": sum(item["severity"] == "error" for item in findings),
            "warnings": sum(item["severity"] == "warning" for item in findings),
            "info": sum(item["severity"] == "info" for item in findings),
        },
        "interpretation": (
            "Findings describe observed failures, timing signals and collection limitations. "
            "They are not causal proof; verify the cited evidence before changing system state."
        ),
    }


def _source_details(record: BootRecord, source: str) -> dict[str, Any]:
    details = record.sources.get(source, {})
    return details if isinstance(details, dict) else {}


def _collector_recommendation(source: str, details: dict[str, Any]) -> str:
    reason = str(details.get("reason") or "").lower()
    if source == "dmesg":
        return "Check kernel.dmesg_restrict and the caller's read permissions; collect only with appropriate authorization."
    if source == "journal":
        return "Check journal persistence and whether the current user has access to the system journal."
    if source.startswith("systemd") or source in {"systemd_units", "systemd_unit_files"}:
        return "Verify that PID 1 is systemd and that the corresponding systemd tools are installed."
    if source == "firmware_metadata":
        return "Check whether efivarfs and the TPM securityfs event-log files are exposed and readable."
    if "permission" in reason or "denied" in reason:
        return "Check source permissions and access controls; avoid granting broad persistent privileges."
    if source in {"service_inventory", "non_systemd_services"}:
        return "Verify the init manager's native read-only status utility and service directory permissions."
    return "Check the collector's recorded reason and the availability/permissions of its source."
