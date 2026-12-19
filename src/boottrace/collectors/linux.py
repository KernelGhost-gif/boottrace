"""Unprivileged Linux metadata and kernel-message collectors."""

from __future__ import annotations

import math
import platform
import re
import socket
from pathlib import Path

from boottrace.model import BootEvent, BootRecord
from .base import run_readonly

DMESG_RE = re.compile(r"^\[\s*(?P<time>[-+0-9.eE]+)\s*\]\s*(?P<message>.*)$")


def read_text(path: str, limit: int = 2_000_000) -> str | None:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read(limit)
    except (OSError, PermissionError):
        return None


def collect_linux(record: BootRecord) -> None:
    record.hostname = socket.gethostname()
    record.kernel = {
        "release": platform.release(), "version": platform.version(),
        "machine": platform.machine(), "system": platform.system(),
    }
    boot_id = read_text("/proc/sys/kernel/random/boot_id", 256)
    if boot_id and boot_id.strip():
        record.boot_id = boot_id.strip()
    cmdline = read_text("/proc/cmdline", 256_000)
    record.boot_parameters = cmdline.strip().split() if cmdline else []
    record.platform = {
        "architecture": platform.machine(),
        "os_release": _os_release(),
        "uptime_seconds": _uptime(),
        "virt": _virtualization(),
    }
    modules = read_text("/proc/modules", 4_000_000)
    drivers: set[str] = set()
    if modules:
        for line in modules.splitlines():
            fields = line.split()
            if fields:
                drivers.add(fields[0])
    lsmod = run_readonly(["lsmod"], timeout=5)
    if lsmod.ok:
        for line in lsmod.stdout.splitlines()[1:]:
            fields = line.split()
            if fields:
                drivers.add(fields[0])
    for bus in ("pci", "usb", "platform", "virtio", "i2c", "spi"):
        directory = Path("/sys/bus") / bus / "drivers"
        try:
            drivers.update(path.name for path in directory.iterdir() if path.is_dir() or path.is_symlink())
        except OSError:
            continue
    record.drivers = sorted(drivers)
    record.platform["driver_inventory_scope"] = "Loaded modules and exposed sysfs bus-driver names; built-in drivers may not appear."
    record.sources["linux_proc"] = {
        "status": "available", "details": "Kernel, cmdline, uptime and loaded-module metadata",
        "privileged": False,
    }
    dmesg = run_readonly(["dmesg", "--time-format=raw"], timeout=12)
    if not dmesg.ok:
        dmesg = run_readonly(["dmesg"], timeout=12)
    if dmesg.ok:
        parsed = parse_dmesg(dmesg.stdout)
        record.events.extend(parsed)
        record.sources["dmesg"] = {"status": "collected", "event_count": len(parsed), "privileged": "sometimes"}
        _annotate_kernel_issues(record, parsed)
    else:
        record.sources["dmesg"] = {"status": "unavailable", "reason": dmesg.error or "permission denied", "privileged": True}
        record.completeness["kernel_messages"] = "unavailable"


def parse_dmesg(text: str) -> list[BootEvent]:
    events: list[BootEvent] = []
    for line in text.splitlines():
        match = DMESG_RE.match(line)
        if not match:
            continue
        try:
            timestamp = float(match.group("time"))
        except ValueError:
            continue
        timestamp_metadata = {}
        if not math.isfinite(timestamp):
            timestamp_metadata = {"timestamp_raw": match.group("time"), "timestamp_anomaly": "non_finite"}
            timestamp = None
        message = match.group("message").strip()
        lower = message.lower()
        severity = "error" if any(x in lower for x in ("error", "failed", "panic", "bug:")) else "info"
        stage = "kernel"
        if "efi:" in lower or "uefi" in lower:
            stage = "firmware"
        elif "initramfs" in lower or "initrd" in lower:
            stage = "initramfs"
        elif "mount" in lower or "rootfs" in lower:
            stage = "rootfs"
        elif any(token in lower for token in ("driver", "probe", "registered new", "initialized")):
            stage = "drivers"
        events.append(BootEvent(
            name="kernel_message", timestamp=timestamp, stage=stage, source="dmesg",
            confidence="measured", severity=severity,
            message=message, metadata={**timestamp_metadata, "stage_assignment": "classified_from_kernel_message"},
        ))
    return events


def _annotate_kernel_issues(record: BootRecord, events: list[BootEvent]) -> None:
    patterns = ("failed to", "error", "timed out", "unknown symbol", "firmware: failed", "initramfs")
    for event in events:
        if event.severity == "error" and any(token in event.message.lower() for token in patterns):
            record.warnings.append(f"Kernel diagnostic at {event.timestamp:.3f}s: {event.message[:220]}")


def _os_release() -> dict[str, str]:
    raw = read_text("/etc/os-release", 64_000) or ""
    result: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            result[key] = value.strip().strip('"')
    return result


def _uptime() -> float | None:
    raw = read_text("/proc/uptime", 128)
    try:
        return float(raw.split()[0]) if raw else None
    except (ValueError, IndexError):
        return None


def _virtualization() -> str | None:
    result = run_readonly(["systemd-detect-virt"], timeout=3)
    return result.stdout.strip() if result.ok and result.stdout.strip() != "none" else None
