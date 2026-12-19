import json
from pathlib import Path

from boottrace.collectors import journal, classify_stage_coverage
from boottrace.collectors.base import CommandResult
from boottrace.model import BootRecord

FIXTURES = Path(__file__).parent / "fixtures"


def test_journal_parses_monotonic_and_missing_timestamp(monkeypatch):
    content = (FIXTURES / "journal-sample.jsonl").read_text()
    monkeypatch.setattr(journal, "run_readonly", lambda *a, **k: CommandResult(True, True, stdout=content))
    record = BootRecord.empty("id", "host")
    journal.collect_journal(record)
    assert len(record.events) == 3
    assert record.events[0].timestamp == 1.2
    assert record.events[1].name == "failure"
    assert record.events[2].timestamp is None
    assert record.sources["journal"]["malformed_lines"] == 0


def test_missing_journal_marks_source_unavailable(monkeypatch):
    monkeypatch.setattr(journal, "run_readonly", lambda *a, **k: CommandResult(False, False, error="missing"))
    record = BootRecord.empty()
    journal.collect_journal(record)
    assert record.sources["journal"]["status"] == "unavailable"
    assert record.completeness["journal"] == "unavailable"


def test_bad_journal_record_counted(monkeypatch):
    monkeypatch.setattr(journal, "run_readonly", lambda *a, **k: CommandResult(True, True, stdout='not json\n{"MESSAGE":"ok"}\n[]\n'))
    record = BootRecord.empty()
    journal.collect_journal(record)
    assert record.sources["journal"]["malformed_lines"] == 2
    assert len(record.events) == 1


def test_systemd_tools_are_not_mistaken_for_systemd_pid1(monkeypatch):
    from boottrace.collectors import systemd

    monkeypatch.setattr(systemd, "_detect_init_system", lambda: "busybox")
    monkeypatch.setattr(systemd, "run_readonly", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not call systemctl")))
    record = BootRecord.empty()
    systemd.collect_systemd(record)
    assert record.init_system == "busybox"
    assert record.sources["systemd"]["status"] == "not_running"


def test_historical_journal_boot_id_is_used_for_snapshot_identity(monkeypatch):
    content = json.dumps({"__MONOTONIC_TIMESTAMP": "1000000", "_BOOT_ID": "historical-id", "MESSAGE": "Reached target Multi-User System."})
    monkeypatch.setattr(journal, "run_readonly", lambda *a, **k: CommandResult(True, True, stdout=content))
    record = BootRecord.empty("current-id", "host")
    record.platform["collection_context"] = {"journal_boot_selector": "-1"}
    journal.collect_journal(record, boot="-1")
    assert record.boot_id == "historical-id"
    assert record.platform["collection_context"]["runtime_boot_id"] == "current-id"
    assert record.platform["collection_context"]["historical_journal_selection"] is True
    assert record.events[0].name == "readiness"


def test_stage_coverage_distinguishes_not_observed_and_unavailable():
    record = BootRecord.empty()
    record.sources = {"dmesg": {"status": "collected"}, "journal": {"status": "unavailable"}}
    record.init_system = "runit"
    record.firmware = {"efi_present": True}
    coverage = classify_stage_coverage(record)
    assert coverage["firmware"] == "metadata_available_no_timing"
    assert coverage["initramfs"] == "not_observed"
    assert coverage["service_inventory"] == "unavailable"
    record.sources["dmesg"]["status"] = "unavailable"
    assert classify_stage_coverage(record)["initramfs"] == "unavailable"


def test_stage_coverage_includes_tpm_metadata_without_efi():
    record = BootRecord.empty()
    record.firmware = {"efi_present": False, "tpm_event_logs": {"status": "present"}}
    assert classify_stage_coverage(record)["firmware"] == "metadata_available_no_timing"



def test_current_journal_selector_normalizes_to_zero_and_recovers_boot_id(monkeypatch):
    seen = {}
    content = json.dumps({
        "__MONOTONIC_TIMESTAMP": "2000000",
        "_BOOT_ID": "journal-current-id",
        "MESSAGE": "Started service.",
    })

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return CommandResult(True, True, stdout=content)

    monkeypatch.setattr(journal, "run_readonly", fake_run)
    record = BootRecord.empty("unknown", "host")
    journal.collect_journal(record, boot="current")
    assert seen["argv"][2] == "0"
    assert record.boot_id == "journal-current-id"
    assert record.platform["collection_context"]["runtime_boot_id"] == "journal-current-id"
    assert not record.platform["collection_context"].get("historical_journal_selection", False)
