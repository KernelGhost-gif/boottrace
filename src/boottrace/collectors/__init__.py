"""Boot data source collectors."""

from __future__ import annotations

from boottrace.model import BootRecord
from .firmware import collect_firmware
from .journal import collect_journal
from .linux import collect_linux
from .systemd import collect_systemd


def collect_all(boot: str = "0") -> BootRecord:
    record = BootRecord.empty()
    collect_linux(record)
    record.platform["collection_context"] = {
        "journal_boot_selector": boot,
        "proc_kernel_driver_firmware_scope": "currently running system",
        "systemd_measurement_scope": "currently running system",
    }
    collect_journal(record, boot=boot)
    collect_systemd(record)
    collect_firmware(record)
    record.completeness["stage_assessment"] = classify_stage_coverage(record)
    if not record.events:
        record.warnings.append("No boot events were collected; check permissions and available data sources.")
    return record


def classify_stage_coverage(record: BootRecord) -> dict[str, str]:
    """Describe evidence coverage without treating missing observations as success."""
    stages = {event.stage for event in record.events}
    dmesg_available = record.sources.get("dmesg", {}).get("status") == "collected"
    journal_available = record.sources.get("journal", {}).get("status") == "collected"
    logs_available = dmesg_available or journal_available
    assessment = {
        "firmware": (
            "measured_by_systemd_analyze" if "firmware" in record.stage_durations
            else "metadata_available_no_timing" if record.firmware.get("efi_present")
            else "unavailable"
        ),
        "bootloader": "measured_by_systemd_analyze" if "bootloader" in record.stage_durations else "unavailable",
        "kernel_initialization": "observed_in_logs" if "kernel" in stages or "drivers" in stages else "not_observed" if logs_available else "unavailable",
        "driver_initialization": "observed_in_logs" if "drivers" in stages else "not_observed" if logs_available else "unavailable",
        "initramfs": "observed_in_logs" if "initramfs" in stages else "not_observed" if logs_available else "unavailable",
        "root_filesystem_transition": "observed_in_logs" if "rootfs" in stages else "not_observed" if logs_available else "unavailable",
        "init_system": "identified_from_pid1" if record.init_system != "unknown" else "unavailable",
        "service_inventory": (
            "observed_from_systemd_manager" if record.sources.get("systemd_units", {}).get("status") == "collected"
            else "not_applicable" if record.init_system != "systemd" else "unavailable"
        ),
        "userspace_readiness": (
            "observed_in_journal" if any(event.name == "readiness" for event in record.events)
            else "not_observed" if journal_available else "unavailable"
        ),
    }
    return assessment
