from boottrace.collectors import linux
from boottrace.collectors.base import CommandResult
from boottrace.model import BootRecord


def test_historical_collection_skips_dmesg_command(monkeypatch):
    calls = []

    def fake_run(argv, timeout=15.0):
        calls.append(list(argv))
        if argv[0] == "lsmod":
            return CommandResult(False, False, error="missing")
        if argv[0] == "systemd-detect-virt":
            return CommandResult(False, False, error="missing")
        raise AssertionError(f"Unexpected command: {argv}")

    monkeypatch.setattr(linux, "run_readonly", fake_run)
    monkeypatch.setattr(linux, "read_text", lambda *a, **k: None)
    record = BootRecord.empty()
    linux.collect_linux(record, collect_kernel_logs=False)
    assert not any(command[0] == "dmesg" for command in calls)
    assert record.sources["dmesg"]["status"] == "skipped_historical_boot"
    assert record.completeness["kernel_messages"] == "unavailable_for_historical_boot"
