"""Read-only service inventory collectors for non-systemd init systems."""

from __future__ import annotations

import re
from pathlib import Path
from boottrace.model import BootEvent, BootRecord
from .base import run_readonly

OPENRC_STATE = re.compile(r"^\s*(?P<name>[\w@.:-]+)\s+\[\s*(?P<state>[\w -]+)\s*\]")
UPSTART_STATE = re.compile(r"^\s*(?P<name>[^\s]+)\s+(?P<action>start|stop)/(?P<state>running|waiting)\b")


def collect_non_systemd_services(record: BootRecord) -> None:
    """Collect status only through the selected init system's read-only interface."""
    init = record.init_system.lower()
    if init in {"", "unknown", "systemd"}:
        return

    if "openrc" in init:
        _collect_openrc(record)
    elif any(token in init for token in ("upstart",)):
        _collect_upstart(record)
    elif any(token in init for token in ("runit", "runsvdir", "runsv")):
        _collect_runit(record)
    elif any(token in init for token in ("s6",)):
        _collect_s6(record)
    elif init in {"init", "sysv", "busybox"}:
        _collect_sysv_inventory(record)
    else:
        record.sources["non_systemd_services"] = {
            "status": "unsupported_init", "init_system": record.init_system,
            "reason": "No safe native read-only service status adapter is known for this init system.",
        }
        record.sources["service_inventory"] = {"status": "unavailable", "manager": record.init_system}


def _collect_openrc(record: BootRecord) -> None:
    result = run_readonly(["rc-status", "--all"], timeout=12)
    if not result.available:
        _unavailable(record, "openrc", result.error or "rc-status is unavailable")
        return
    services = parse_openrc_status(result.stdout)
    _store_services(record, "openrc", services, result.ok, result.error)


def parse_openrc_status(output: str) -> dict[str, dict[str, object]]:
    services: dict[str, dict[str, object]] = {}
    for line in output.splitlines():
        match = OPENRC_STATE.match(line)
        if not match:
            continue
        name = match.group("name")
        state = " ".join(match.group("state").lower().split())
        failed = state in {"crashed", "failed", "crash"}
        active = "active" if state in {"started", "starting", "active"} else "failed" if failed else "inactive"
        services[name] = {
            "active": active, "sub": state, "failed": failed,
            "status_source": "rc-status", "manager": "openrc",
        }
    return services


def _collect_upstart(record: BootRecord) -> None:
    result = run_readonly(["initctl", "list"], timeout=12)
    if not result.available:
        _unavailable(record, "upstart", result.error or "initctl is unavailable")
        return
    services = parse_upstart_status(result.stdout)
    _store_services(record, "upstart", services, result.ok, result.error)


def parse_upstart_status(output: str) -> dict[str, dict[str, object]]:
    services: dict[str, dict[str, object]] = {}
    for line in output.splitlines():
        match = UPSTART_STATE.match(line)
        if not match:
            continue
        active = match.group("action") == "start" and match.group("state") == "running"
        services[match.group("name")] = {
            "active": "active" if active else "inactive",
            "sub": "running" if active else "waiting",
            "failed": False, "status_source": "initctl list", "manager": "upstart",
        }
    return services


def _service_directories(candidates: tuple[Path, ...], limit: int = 256) -> list[Path]:
    found: dict[str, Path] = {}
    for root in candidates:
        try:
            if not root.is_dir():
                continue
            for path in sorted(root.iterdir(), key=lambda item: item.name):
                if path.name.startswith("."):
                    continue
                if path.is_dir() or path.is_symlink():
                    found.setdefault(path.name, path)
                if len(found) >= limit:
                    return list(found.values())
        except OSError:
            continue
    return list(found.values())


def _collect_runit(record: BootRecord) -> None:
    services = _service_directories((Path("/run/service"), Path("/etc/service"), Path("/var/service")))
    if not services:
        _unavailable(record, "runit", "No runit service directories were exposed")
        return
    inventory: dict[str, dict[str, object]] = {}
    unavailable = 0
    for path in services:
        result = run_readonly(["sv", "status", str(path)], timeout=4)
        if not result.available or not result.stdout.strip():
            unavailable += 1
            inventory[path.name] = {
                "active": "unknown", "failed": False, "status_source": "sv status",
                "manager": "runit", "status_error": result.error,
            }
            continue
        inventory[path.name] = parse_runit_status(result.stdout, path.name)
    status = "collected" if unavailable == 0 else "partial"
    _store_services(record, "runit", inventory, status == "collected",
                    f"{unavailable} service status query(s) unavailable" if unavailable else None, status=status)


def parse_runit_status(output: str, name: str = "unknown") -> dict[str, object]:
    line = output.strip().splitlines()[0] if output.strip() else ""
    prefix = line.split(":", 1)[0].strip().lower()
    failed = prefix in {"fail", "failed", "error"} or line.lower().startswith(("fail:", "unable to"))
    active = "active" if prefix == "run" else "failed" if failed else "inactive" if prefix == "down" else "unknown"
    return {
        "active": active, "failed": failed, "sub": prefix or "unknown",
        "status_source": "sv status", "manager": "runit", "raw_status": line[:500],
    }


def _collect_s6(record: BootRecord) -> None:
    services = _service_directories((Path("/run/service"), Path("/etc/s6/service"), Path("/run/s6/services")))
    if not services:
        _unavailable(record, "s6", "No s6 service directories were exposed")
        return
    inventory: dict[str, dict[str, object]] = {}
    unavailable = 0
    for path in services:
        result = run_readonly(["s6-svstat", str(path)], timeout=4)
        output = result.stdout.strip()
        if not result.available or not output:
            unavailable += 1
            inventory[path.name] = {
                "active": "unknown", "failed": False, "status_source": "s6-svstat",
                "manager": "s6", "status_error": result.error,
            }
            continue
        inventory[path.name] = parse_s6_status(output)
    status = "collected" if unavailable == 0 else "partial"
    _store_services(record, "s6", inventory, status == "collected",
                    f"{unavailable} service status query(s) unavailable" if unavailable else None, status=status)


def parse_s6_status(output: str) -> dict[str, object]:
    line = output.strip().splitlines()[0] if output.strip() else ""
    lower = line.lower()
    failed = lower.startswith(("fail", "error", "unknown")) or "not running" in lower and "down" not in lower
    active = "active" if lower.startswith("up ") or lower == "up" else "failed" if failed else "inactive" if lower.startswith("down") else "unknown"
    return {
        "active": active, "failed": failed, "sub": line[:120],
        "status_source": "s6-svstat", "manager": "s6", "raw_status": line[:500],
    }


def _collect_sysv_inventory(record: BootRecord) -> None:
    directory = Path("/etc/init.d")
    try:
        names = sorted(path.name for path in directory.iterdir() if path.is_file() or path.is_symlink())
    except OSError as exc:
        _unavailable(record, "sysv", f"Cannot inspect /etc/init.d: {exc}")
        return
    services = {
        name: {
            "active": "unknown", "failed": False, "status_source": "init-script inventory",
            "manager": record.init_system, "runtime_state_available": False,
        }
        for name in names[:512]
    }
    record.services.update(services)
    record.sources["non_systemd_services"] = {
        "status": "inventory_only", "manager": record.init_system,
        "service_count": len(services), "runtime_state": "not_available",
        "note": "Scripts are listed, but no portable read-only runtime status interface is assumed.",
    }
    record.sources["service_inventory"] = {
        "status": "partial", "manager": record.init_system,
        "service_count": len(services), "runtime_state": "not_available",
    }


def _store_services(
    record: BootRecord,
    manager: str,
    services: dict[str, dict[str, object]],
    ok: bool,
    error: str | None,
    *,
    status: str | None = None,
) -> None:
    record.services.update(services)
    failures = 0
    for name, details in services.items():
        if details.get("failed") or details.get("active") == "failed":
            failures += 1
            record.events.append(BootEvent(
                name="service_failure", timestamp=None, stage="services",
                source=f"{manager} status", confidence="measured", severity="error",
                unit=name, message=f"{manager} service {name} is reported failed",
            ))
    final_status = status or ("collected" if ok else "partial")
    record.sources["non_systemd_services"] = {
        "status": final_status, "manager": manager,
        "service_count": len(services), "failed_count": failures, "reason": error,
    }
    record.sources["service_inventory"] = {
        "status": "collected" if final_status == "collected" else "partial",
        "manager": manager, "service_count": len(services),
    }


def _unavailable(record: BootRecord, manager: str, reason: str) -> None:
    record.sources["non_systemd_services"] = {
        "status": "unavailable", "manager": manager, "reason": reason,
    }
    record.sources["service_inventory"] = {"status": "unavailable", "manager": manager}
