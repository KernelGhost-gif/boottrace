"""systemd journal collector with monotonic timestamps."""

from __future__ import annotations

import json

from boottrace.model import BootEvent, BootRecord
from .base import run_readonly


def collect_journal(record: BootRecord, boot: str = "0") -> None:
    boot_argument = "0" if boot == "current" else boot
    result = run_readonly(["journalctl", "-b", boot_argument, "--no-pager", "-o", "json", "--all"], timeout=30)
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
        if not isinstance(entry, dict):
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
        elif any(term in lower for term in ("switching root", "mounted root", "mounting /sysroot", "/dev/root")):
            stage = "rootfs"
        elif "kernel" in (ident or "").lower():
            stage = "kernel"
        event_name = "journal_message"
        if "failed" in lower or "failure" in lower:
            event_name = "failure"
            severity = "error"
        elif "reached target" in lower and any(token in lower for token in (
            "multi-user", "graphical", "system initialization", "basic system",
        )):
            event_name = "readiness"
        elif "started" in lower or "reached target" in lower:
            event_name = "startup"
        entry_boot_id = _string(entry.get("_BOOT_ID"))
        if entry_boot_id:
            boot_ids.add(entry_boot_id)
        record.events.append(BootEvent(
            name=event_name, timestamp=mono, stage=stage, source="journal",
            confidence="measured", severity=severity, message=message[:2000], unit=unit,
            metadata={
                "realtime_epoch": realtime, "identifier": ident, "boot_id": entry_boot_id,
                "pid": _string(entry.get("_PID")),
                "stage_assignment": "classified_from_journal_message",
                "stage_confidence": "inferred",
                "timestamp_confidence": "measured" if mono is not None else "unavailable",
            },
        ))
        count += 1
    record.sources["journal"] = {
        "status": "collected", "event_count": count, "malformed_lines": malformed,
        "boot_selector": boot_argument, "boot_ids_seen": sorted(boot_ids),
        "privileged": "depends on journal ACLs / group membership",
    }
    if len(boot_ids) == 1:
        selected_boot_id = next(iter(boot_ids))
        context = record.platform.setdefault("collection_context", {})
        context["selected_journal_boot_id"] = selected_boot_id
        if boot_argument not in {"0", "current"}:
            context["runtime_boot_id"] = record.boot_id
            context["historical_journal_selection"] = True
            record.boot_id = selected_boot_id
        elif record.boot_id in {"", "unknown"}:
            record.boot_id = selected_boot_id
            context["runtime_boot_id"] = selected_boot_id
        elif record.boot_id != selected_boot_id:
            record.warnings.append(
                f"Current journal boot ID {selected_boot_id} differs from /proc boot ID {record.boot_id}."
            )


def _microseconds(value: object) -> float | None:
    try:
        return int(value) / 1_000_000
    except (TypeError, ValueError, OverflowError):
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
