"""Read-only EFI and TPM event-log metadata. No variable writes are performed."""

from __future__ import annotations

import re
from pathlib import Path

from boottrace.model import BootRecord

EFI_DIR = Path("/sys/firmware/efi/efivars")
TPM_DIR = Path("/sys/kernel/security/tpm0")


def collect_firmware(record: BootRecord) -> None:
    efi_root_present = EFI_DIR.parent.exists()
    efi_variables_status = "unavailable"
    firmware: dict[str, object] = {
        "efi_present": efi_root_present,
        "platform_size_bits": _read_int("/sys/firmware/efi/fw_platform_size"),
        "efi_variables": {"status": "not_present" if not efi_root_present else "unavailable"},
        "tpm_event_logs": {"status": "not_present_or_securityfs_unavailable"},
        "measurement_scope": "Metadata only; EFI/TPM availability does not reveal firmware stage timestamps.",
        "timing_source": "systemd-analyze" if "firmware" in record.stage_durations else None,
    }
    if EFI_DIR.is_dir():
        try:
            paths = list(EFI_DIR.iterdir())
            names = sorted(path.name for path in paths)
            boot_vars = [name for name in names if re.fullmatch(r"Boot[0-9A-Fa-f]{4}-.+", name)]
            firmware["efi_variables"] = {
                "status": "enumerated", "variable_count": len(names),
                "boot_variable_count": len(boot_vars),
                "boot_current": _read_efi_uint(paths, "BootCurrent", 2),
                "boot_next": _read_efi_uint(paths, "BootNext", 2),
                "boot_order": _read_efi_uint_list(paths, "BootOrder"),
            }
            efi_variables_status = "collected"
        except OSError as exc:
            firmware["efi_variables"] = {"status": "permission_denied_or_unavailable", "reason": str(exc)}
    event_paths = [TPM_DIR / "binary_bios_measurements", TPM_DIR / "ascii_bios_measurements"]
    present = [path for path in event_paths if path.exists()]
    tpm_status = "unavailable"
    if present:
        try:
            sizes = {path.name: path.stat().st_size for path in present}
            ascii_path = TPM_DIR / "ascii_bios_measurements"
            ascii_summary = (
                _parse_ascii_event_log(ascii_path.read_text(encoding="utf-8", errors="replace")[:4_000_000])
                if ascii_path in present else None
            )
            firmware["tpm_event_logs"] = {
                "status": "present", "files": [path.name for path in present],
                "sizes_bytes": sizes, "ascii_summary": ascii_summary,
                "binary_log_interpretation": "not implemented; presence and size only",
            }
            tpm_status = "collected"
        except OSError as exc:
            firmware["tpm_event_logs"] = {"status": "permission_denied_or_unavailable", "reason": str(exc)}
    elif not TPM_DIR.exists():
        tpm_status = "not_present_or_securityfs_unavailable"
    record.firmware = firmware
    metadata_available = efi_variables_status == "collected" or tpm_status == "collected"
    record.sources["firmware_metadata"] = {
        "status": "collected" if metadata_available else "unavailable",
        "efi_status": efi_variables_status,
        "tpm_status": tpm_status,
        "privileged": "sometimes",
        "note": "Read-only EFI variable directory and TPM event-log metadata only.",
    }
    record.completeness["firmware_timestamps"] = (
        "reported_by_systemd_analyze" if "firmware" in record.stage_durations else "unavailable"
    )
    record.completeness["bootloader_timestamps"] = (
        "reported_by_systemd_analyze" if "bootloader" in record.stage_durations else "unavailable"
    )


def _read_int(path: str) -> int | None:
    try:
        return int(Path(path).read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None


def _find_efi_variable(paths: list[Path], name: str) -> Path | None:
    return next((path for path in paths if path.name.startswith(name + "-")), None)


def _read_efi_uint(paths: list[Path], name: str, width: int) -> int | None:
    variable = _find_efi_variable(paths, name)
    if variable is None:
        return None
    try:
        raw = variable.read_bytes()
        data = raw[4:]  # efivarfs prepends the 32-bit EFI variable attributes field.
        return int.from_bytes(data[:width], "little") if len(data) >= width else None
    except OSError:
        return None


def _read_efi_uint_list(paths: list[Path], name: str) -> list[int] | None:
    variable = _find_efi_variable(paths, name)
    if variable is None:
        return None
    try:
        raw = variable.read_bytes()
        data = raw[4:]
        return [int.from_bytes(data[index:index + 2], "little") for index in range(0, len(data) - 1, 2)]
    except OSError:
        return None


def _parse_ascii_event_log(content: str) -> dict[str, object]:
    """Summarize the Linux ASCII TPM event log without exposing event payloads."""
    pcr_counts: dict[str, int] = {}
    type_counts: dict[str, int] = {}
    digest_lengths: dict[str, int] = {}
    parsed = 0
    malformed = 0
    for line in content.splitlines():
        fields = line.split(None, 3)
        if len(fields) < 3:
            if line.strip():
                malformed += 1
            continue
        try:
            try:
                pcr_number = int(fields[0], 10)
            except ValueError:
                pcr_number = int(fields[0], 0)
            pcr = str(pcr_number)
            event_type = hex(int(fields[1], 0))
        except ValueError:
            malformed += 1
            continue
        digest = fields[2].removeprefix("0x")
        if not digest or len(digest) % 2 or any(char not in "0123456789abcdefABCDEF" for char in digest):
            malformed += 1
            continue
        pcr_counts[pcr] = pcr_counts.get(pcr, 0) + 1
        type_counts[event_type] = type_counts.get(event_type, 0) + 1
        length = str(len(digest) // 2)
        digest_lengths[length] = digest_lengths.get(length, 0) + 1
        parsed += 1
    return {
        "parsed_records": parsed, "malformed_records": malformed,
        "records_by_pcr": pcr_counts, "records_by_event_type": type_counts,
        "digest_lengths_bytes": digest_lengths, "event_payloads_omitted": True,
    }
