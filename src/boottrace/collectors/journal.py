"""systemd journal collector with monotonic timestamps."""

from __future__ import annotations

import json

from boottrace.model import BootEvent, BootRecord
from .base import run_readonly


def collect_journal(record: BootRecord, boot: str = "0") -> None:
    result = run_readonly(["journalctl", "-b", boot, "--no-pager", "-o", "json", "--all"], timeout=30)
    if not result.ok:
        record.sources["journal"] = {
            "status": "unavailable", "reason": result.error or "journalctl failed",
            "privileged": "depends on journal ACLs / group membership",
        }
        record.completeness["journal"] = "unavailable"
        return
    count = 0
    malformed = 0
    boot_ids: set[str] = set()
    for line in result.stdout.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        mono = _microseconds(entry.get("__MONOTONIC_TIMESTAMP"))
        realtime = _microseconds(entry.get("__REALTIME_TIMESTAMP"))
        message = _string(entry.get("MESSAGE", "")) or ""
        unit = _string(entry.get("_SYSTEMD_UNIT")) or _string(entry.get("UNIT"))
        ident = _string(entry.get("SYSLOG_IDENTIFIER"))
        priority = _string(entry.get("PRIORITY"))
        severity = "error" if priority in {"0", "1", "2", "3"} else "warning" if priority == "4" else "info"
        lower = message.lower()
        stage = "userspace"
        if "initramfs" in lower or "initrd" in lower:
            stage = "initramfs"
        elif "mount" in lower and ("root" in lower or "sysroot" in lower):
            stage = "rootfs"
        elif "kernel" in (ident or "").lower():
            stage = "kernel"
        event_name = "journal_message"
        if "failed" in lower or "failure" in lower:
            event_name = "failure"
            severity = "error"
        elif "reached target" in lower and any(token in lower for token in ("multi-user", "graphical", "system initialization", "basic system")):
            event_name = "readiness"
        elif "started" in lower or "reached target" in lower:
            event_name = "startup"
        entry_boot_id = _string(entry.get("_BOOT_ID"))
        if entry_boot_id:
            boot_ids.add(entry_boot_id)
        record.events.append(BootEvent(
            name=event_name, timestamp=mono, stage=stage, source="journal",
            confidence="measured", severity=severity,
            message=message[:2000], unit=unit, metadata={
                "realtime_epoch": realtime, "identifier": ident,
                "boot_id": entry_boot_id,
                "pid": _string(entry.get("_PID")),
                "stage_assignment": "classified_from_journal_message",
            },
        ))
        count += 1
    record.sources["journal"] = {
        "status": "collected", "event_count": count, "malformed_lines": malformed,
        "boot_selector": boot, "boot_ids_seen": sorted(boot_ids),
        "privileged": "depends on journal ACLs / group membership",
    }
    if boot not in {"0", "current"} and len(boot_ids) == 1:
        context = record.platform.setdefault("collection_context", {})
        context["runtime_boot_id"] = record.boot_id
        context["selected_journal_boot_id"] = next(iter(boot_ids))
        record.boot_id = next(iter(boot_ids))


def _microseconds(value: object) -> float | None:
    try:
        return int(value) / 1_000_000
    except (TypeError, ValueError):
        return None


def _string(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        try:
            return bytes(value).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return str(value)
    return str(value)
