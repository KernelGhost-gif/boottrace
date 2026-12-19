from pathlib import Path

from boottrace.collectors.firmware import _parse_ascii_event_log, _read_efi_uint, _read_efi_uint_list


def test_ascii_tpm_event_log_summary_omits_payloads():
    sample = "0 0x00000003 " + "ab" * 20 + " 12 sensitive event text\n1 0x00000004 " + "cd" * 32 + " 4 payload\nmalformed\n"
    result = _parse_ascii_event_log(sample)
    assert result["parsed_records"] == 2
    assert result["malformed_records"] == 1
    assert result["records_by_pcr"] == {"0": 1, "1": 1}
    assert result["digest_lengths_bytes"] == {"20": 1, "32": 1}
    assert "event_payloads_omitted" in result
    assert "sensitive event text" not in str(result)


def test_efi_uint_metadata_parsing(tmp_path: Path):
    current = tmp_path / "BootCurrent-1234"
    current.write_bytes((7).to_bytes(4, "little") + (0x0004).to_bytes(2, "little"))
    order = tmp_path / "BootOrder-1234"
    order.write_bytes((7).to_bytes(4, "little") + b"\x01\x00\x02\x00")
    paths = [current, order]
    assert _read_efi_uint(paths, "BootCurrent", 2) == 4
    assert _read_efi_uint_list(paths, "BootOrder") == [1, 2]
    assert _read_efi_uint(paths, "BootNext", 2) is None


def test_firmware_collector_reads_only_boot_variable_metadata_and_tpm_summary(tmp_path, monkeypatch):
    from boottrace.collectors import firmware
    from boottrace.model import BootRecord

    efi_dir = tmp_path / "efi" / "efivars"
    efi_dir.mkdir(parents=True)
    (efi_dir / "Boot0001-1234").write_bytes((7).to_bytes(4, "little") + b"option-data")
    (efi_dir / "BootCurrent-1234").write_bytes((7).to_bytes(4, "little") + (1).to_bytes(2, "little"))
    (efi_dir / "BootOrder-1234").write_bytes((7).to_bytes(4, "little") + (1).to_bytes(2, "little"))
    tpm_dir = tmp_path / "tpm0"
    tpm_dir.mkdir()
    (tpm_dir / "ascii_bios_measurements").write_text("0 0x00000003 " + "ab" * 20 + " 10 ignored payload\n")
    monkeypatch.setattr(firmware, "EFI_DIR", efi_dir)
    monkeypatch.setattr(firmware, "TPM_DIR", tpm_dir)
    monkeypatch.setattr(firmware, "_read_int", lambda path: 64)
    record = BootRecord.empty()
    record.stage_durations["firmware"] = 2.5
    firmware.collect_firmware(record)
    assert record.firmware["efi_present"] is True
    assert record.firmware["efi_variables"]["boot_current"] == 1
    assert record.firmware["efi_variables"]["boot_order"] == [1]
    assert record.firmware["efi_variables"]["boot_variable_count"] == 1
    assert record.firmware["tpm_event_logs"]["ascii_summary"]["parsed_records"] == 1
    assert record.sources["firmware_metadata"]["status"] == "collected"
    assert record.completeness["firmware_timestamps"] == "reported_by_systemd_analyze"
    assert "ignored payload" not in str(record.firmware)
