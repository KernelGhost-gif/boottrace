"""Boot data source collectors."""

from __future__ import annotations

from boottrace.model import BootRecord
from .firmware import collect_firmware
from .journal import collect_journal
from .linux import collect_linux
from .non_systemd import collect_non_systemd_services
from .systemd import collect_systemd


def collect_all(boot: str = "0") -> BootRecord:
    record = BootRecord.empty()
    historical = boot not in {"0", "current"}
    collect_linux(record, collect_kernel_logs=not historical)
    runtime_boot_id = record.boot_id
    record.platform["collection_context"] = {
        "journal_boot_selector": boot,
        "runtime_boot_id": runtime_boot_id,
        "historical_journal_selection": historical,
        "proc_kernel_driver_firmware_scope": "currently running system",
        "systemd_measurement_scope": (
            "skipped because historical journal boot was selected" if historical else "currently running system"
        ),
        "service_manager_scope": (
            "skipped because historical journal boot was selected" if historical else "currently running system"
        ),
    }
    collect_journal(record, boot=boot)
    collect_systemd(record, live_metrics=not historical)
    if record.init_system != "systemd" and not historical:
        collect_non_systemd_services(record)
    elif record.init_system != "systemd" and historical:
        record.sources["non_systemd_services"] = {
            "status": "skipped_historical_boot",
            "reason": "Native init service status describes the currently running host, not the selected historical journal boot.",
        }
        record.sources["service_inventory"] = {
            "status": "skipped_historical_boot", "manager": record.init_system,
        }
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
    firmware_metadata_available = (
        record.firmware.get("efi_present")
        or record.firmware.get("tpm_event_logs", {}).get("status") == "present"
    )
    assessment = {
        "firmware": (
            "measured_by_systemd_analyze" if "firmware" in record.stage_durations
            else "metadata_available_no_timing" if firmware_metadata_available
            else "unavailable"
        ),
        "bootloader": "measured_by_systemd_analyze" if "bootloader" in record.stage_durations else "unavailable",
        "kernel_initialization": "inferred_from_logs" if "kernel" in stages or "drivers" in stages else "not_observed" if logs_available else "unavailable",
        "driver_initialization": "inferred_from_logs" if "drivers" in stages else "not_observed" if logs_available else "unavailable",
        "initramfs": "inferred_from_logs" if "initramfs" in stages else "not_observed" if logs_available else "unavailable",
        "root_filesystem_transition": "inferred_from_logs" if "rootfs" in stages else "not_observed" if logs_available else "unavailable",
        "init_system": "identified_from_pid1" if record.init_system != "unknown" else "unavailable",
        "service_inventory": (
            "observed_from_systemd_manager" if record.sources.get("service_inventory", {}).get("manager") == "systemd"
            and record.sources.get("service_inventory", {}).get("status") == "collected"
            else "observed_from_non_systemd_manager" if record.sources.get("service_inventory", {}).get("status") == "collected"
            else "partial_inventory_or_runtime_state" if record.sources.get("service_inventory", {}).get("status") == "partial"
            else "skipped_for_historical_boot" if record.sources.get("service_inventory", {}).get("status") == "skipped_historical_boot"
            else "unavailable"
        ),
        "userspace_readiness": (
            "inferred_from_journal" if any(event.name == "readiness" for event in record.events)
            else "not_observed" if journal_available else "unavailable"
        ),
    }
    return assessment
