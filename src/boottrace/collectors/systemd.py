"""Optional systemd timing, unit inventory, and dependency collectors."""

from __future__ import annotations

import math
import re

from boottrace.model import BootEvent, BootRecord
from .base import run_readonly

DURATION = re.compile(r"(?<![A-Za-z0-9_.])(?P<value>(?:\d+(?:\.\d*)?|\.\d+))\s*(?P<unit>ms|s|min)\b")


def _seconds(value: str, unit: str) -> float:
    number = float(value)
    result = number / 1000 if unit == "ms" else number * 60 if unit == "min" else number
    if not math.isfinite(result):
        raise ValueError("non-finite systemd duration")
    return result


def collect_systemd(record: BootRecord, *, live_metrics: bool = True) -> None:
    detected_init = _detect_init_system()
    record.init_system = detected_init
    if detected_init != "systemd":
        record.sources["systemd"] = {
            "status": "not_running", "detected_pid1": detected_init, "privileged": False,
        }
        record.completeness["systemd_timings"] = f"unavailable: PID 1 is {detected_init}, not systemd"
        return
    if not live_metrics:
        record.sources["systemd"] = {
            "status": "skipped_historical_boot",
            "detected_pid1": detected_init,
            "reason": "systemd-analyze and systemctl describe the currently running boot, not the selected historical journal boot",
            "privileged": False,
        }
        record.completeness["systemd_timings"] = "unavailable_for_historical_boot"
        return

    version = run_readonly(["systemctl", "--version"], timeout=4)
    if not version.ok:
        record.sources["systemd"] = {
            "status": "tools_missing", "reason": version.error or "systemctl is unavailable",
            "detected_pid1": detected_init, "privileged": False,
        }
        record.completeness["systemd_timings"] = "unavailable: systemd command-line tools are missing"
        return
    version_line = version.stdout.splitlines()[0] if version.stdout.splitlines() else "unknown version"
    record.sources["systemd"] = {"status": "available", "version": version_line, "privileged": False}

    timing = run_readonly(["systemd-analyze", "time"], timeout=12)
    if timing.ok:
        measured = parse_systemd_time(timing.stdout)
        record.stage_durations.update(measured)
        record.sources["systemd_analyze_time"] = {"status": "collected", "stages": sorted(measured)}
        for stage, duration in measured.items():
            record.events.append(BootEvent(
                name="stage_duration", timestamp=None, stage=stage,
                source="systemd-analyze time", confidence="measured", duration=duration,
                message=f"systemd-analyze reports {stage}: {duration:.3f}s",
            ))
    else:
        record.sources["systemd_analyze_time"] = {"status": "unavailable", "reason": timing.error}

    blame = run_readonly(["systemd-analyze", "blame", "--no-pager"], timeout=15)
    if blame.ok:
        measured_units = parse_blame(blame.stdout)
        record.services.update(measured_units)
        for unit, details in measured_units.items():
            duration = details.get("duration_seconds")
            if isinstance(duration, (int, float)) and math.isfinite(duration):
                record.events.append(BootEvent(
                    name="service_startup_duration",
                    timestamp=None,
                    stage="userspace",
                    source="systemd-analyze blame",
                    confidence="measured",
                    severity="info",
                    message=f"Unit {unit} startup accounting: {duration:.3f}s",
                    unit=unit,
                    duration=float(duration),
                ))
        record.sources["systemd_blame"] = {
            "status": "collected", "unit_count": len(measured_units),
            "note": "Per-unit durations are reported without event timestamps; blame values are not additive.",
        }
    else:
        record.sources["systemd_blame"] = {"status": "unavailable", "reason": blame.error}

    chain = run_readonly(["systemd-analyze", "critical-chain", "--no-pager"], timeout=15)
    if chain.ok:
        record.critical_chain = parse_critical_chain(chain.stdout)
        if record.critical_chain and record.critical_chain[0].get("activated_at_seconds") is not None:
            record.stage_durations["critical_path_estimate"] = float(record.critical_chain[0]["activated_at_seconds"])
        record.sources["systemd_critical_chain"] = {
            "status": "collected", "unit_count": len(record.critical_chain),
        }
    else:
        record.sources["systemd_critical_chain"] = {"status": "unavailable", "reason": chain.error}

    units = run_readonly([
        "systemctl", "list-units", "--all", "--type=service", "--no-pager", "--plain", "--no-legend",
    ], timeout=20)
    if units.ok:
        for line in units.stdout.splitlines():
            fields = line.split(None, 4)
            if len(fields) >= 4:
                name, load, active, sub = fields[:4]
                record.services.setdefault(name, {}).update({
                    "load": load, "active": active, "sub": sub,
                    "failed": active == "failed" or sub == "failed",
                })
        record.sources["systemd_units"] = {"status": "collected", "unit_count": len(record.services)}
    else:
        record.sources["systemd_units"] = {"status": "unavailable", "reason": units.error}

    unit_files = run_readonly([
        "systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend",
    ], timeout=20)
    if unit_files.ok:
        count = 0
        for line in unit_files.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 2:
                details = record.services.setdefault(fields[0], {})
                details["unit_file_state"] = fields[1]
                if len(fields) >= 3:
                    details["preset"] = fields[2]
                count += 1
        record.sources["systemd_unit_files"] = {"status": "collected", "unit_file_count": count}
    else:
        record.sources["systemd_unit_files"] = {"status": "unavailable", "reason": unit_files.error}

    if record.sources.get("systemd_units", {}).get("status") == "collected":
        record.sources["service_inventory"] = {
            "status": "collected", "manager": "systemd", "service_count": len(record.services),
        }
    elif record.sources.get("systemd_unit_files", {}).get("status") == "collected":
        record.sources["service_inventory"] = {
            "status": "partial", "manager": "systemd", "service_count": len(record.services),
        }

    for name, details in record.services.items():
        if details.get("failed"):
            record.events.append(BootEvent(
                name="service_failure", timestamp=None, stage="services", source="systemctl",
                confidence="measured", severity="error", unit=name,
                message=f"Service unit {name} is failed",
            ))


def parse_systemd_time(output: str) -> dict[str, float]:
    """Extract only explicitly labelled duration terms; do not infer firmware."""
    labels = {
        "kernel": "kernel", "initrd": "initramfs", "userspace": "userspace",
        "firmware": "firmware", "loader": "bootloader",
    }
    result: dict[str, float] = {}
    for label, stage in labels.items():
        match = re.search(rf"(?P<duration>{DURATION.pattern})\s*\({label}\)", output, re.I)
        if match:
            duration = DURATION.search(match.group("duration"))
            if duration:
                try:
                    result[stage] = _seconds(duration.group("value"), duration.group("unit"))
                except ValueError:
                    continue
    total_part = output.rsplit("=", 1)[-1]
    total = DURATION.search(total_part)
    if total:
        try:
            result["total_reported"] = _seconds(total.group("value"), total.group("unit"))
        except ValueError:
            pass
    return result


def parse_blame(output: str) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    for line in output.splitlines():
        match = re.match(r"\s*(?P<value>\d+(?:\.\d+)?)(?P<unit>ms|s|min)\s+(?P<name>\S+)", line)
        if match:
            try:
                seconds = _seconds(match.group("value"), match.group("unit"))
            except ValueError:
                continue
            result[match.group("name")] = {
                "duration_seconds": seconds,
                "source": "systemd-analyze blame",
            }
    return result


def _critical_chain_timing(rest: str) -> tuple[float | None, float | None]:
    """Parse @activation-time and optional +activation-duration from one chain row."""
    marker = re.search(r"@", rest)
    if marker is None:
        return None, None
    timing_text = rest[marker.end():]
    first = DURATION.search(timing_text)
    if first is None:
        return None, None

    try:
        activated_at = _seconds(first.group("value"), first.group("unit"))
        consumed = first.end()
        # systemd may render an activation timestamp as "1min 20.123s".
        if first.group("unit") == "min":
            second = DURATION.search(timing_text, consumed)
            if second is not None and second.group("unit") in {"s", "ms"}:
                if timing_text[consumed:second.start()].isspace():
                    activated_at += _seconds(second.group("value"), second.group("unit"))
                    consumed = second.end()
        remaining = timing_text[consumed:]
        plus = re.search(r"\+", remaining)
        activation_duration = None
        if plus is not None:
            duration_match = DURATION.search(remaining, plus.end())
            if duration_match is not None and not remaining[plus.end():duration_match.start()].strip():
                activation_duration = _seconds(
                    duration_match.group("value"), duration_match.group("unit")
                )
        return activated_at, activation_duration
    except ValueError:
        return None, None


def parse_critical_chain(output: str) -> list[dict[str, object]]:
    """Parse the ordered systemd dependency chain without inventing missing timings."""
    result: list[dict[str, object]] = []
    unit_re = re.compile(r"(?P<unit>[\w@.\\:-]+\.(?:target|service|socket|mount|path|timer))")
    for line in output.splitlines():
        match = unit_re.search(line)
        if not match:
            continue
        activated_at, activation_duration = _critical_chain_timing(line[match.end():])
        prefix = line[:match.start()]
        result.append({
            "unit": match.group("unit"),
            "depth": prefix.count("│") + prefix.count("|") + prefix.count("└") + prefix.count("├"),
            "activated_at_seconds": activated_at,
            "activation_duration_seconds": activation_duration,
            "raw": line.strip(),
        })
    for index, item in enumerate(result):
        item["dependency"] = result[index + 1]["unit"] if index + 1 < len(result) else None
    return result


def _detect_init_system() -> str:
    """Identify PID 1 and well-known init families, not merely installed systemd tools."""
    from pathlib import Path

    comm = ""
    try:
        comm = Path("/proc/1/comm").read_text(encoding="utf-8").strip().lower()
    except OSError:
        pass
    try:
        executable = Path("/proc/1/exe").resolve().name.lower()
    except OSError:
        executable = ""
    if comm == "systemd" or executable.startswith("systemd"):
        return "systemd"
    if "openrc" in comm or "openrc" in executable or Path("/run/openrc").exists():
        return "openrc"
    if any(token in value for value in (comm, executable) for token in ("runit", "runsvdir", "runsv")):
        return "runit"
    if any(token in value for value in (comm, executable) for token in ("s6-svscan", "s6-supervise")):
        return "s6"
    if "upstart" in comm or "upstart" in executable:
        return "upstart"
    if "busybox" in comm or "busybox" in executable:
        return "busybox"
    if comm == "init" or executable in {"init", "sysvinit"}:
        return "sysv"
    return comm or executable or "unknown"
