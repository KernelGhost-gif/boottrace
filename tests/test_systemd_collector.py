from boottrace.collectors import systemd
from boottrace.collectors.base import CommandResult
from boottrace.model import BootRecord


def test_systemd_collector_with_synthetic_systemd_outputs(monkeypatch):
    monkeypatch.setattr(systemd, "_detect_init_system", lambda: "systemd")

    def fake_run(argv, timeout=15):
        key = tuple(argv)
        if key == ("systemctl", "--version"):
            return CommandResult(True, True, stdout="systemd 256\n")
        if key[:2] == ("systemd-analyze", "time"):
            return CommandResult(True, True, stdout="Startup finished in 2s (firmware) + 1s (loader) + 3s (kernel) + 1s (initrd) + 4s (userspace) = 11s\n")
        if key[:2] == ("systemd-analyze", "blame"):
            return CommandResult(True, True, stdout="  2.500s slow.service\n  100ms quick.service\n")
        if key[:2] == ("systemd-analyze", "critical-chain"):
            return CommandResult(True, True, stdout="multi-user.target @8.5s\n└─slow.service @6.0s +2.5s\n")
        if key[:2] == ("systemctl", "list-units"):
            return CommandResult(True, True, stdout="slow.service loaded active running Slow service\nbroken.service loaded failed failed Broken service\n")
        if key[:2] == ("systemctl", "list-unit-files"):
            return CommandResult(True, True, stdout="slow.service enabled enabled\nbroken.service static -\n")
        raise AssertionError(f"Unexpected command: {argv}")

    monkeypatch.setattr(systemd, "run_readonly", fake_run)
    record = BootRecord.empty()
    systemd.collect_systemd(record)
    assert record.init_system == "systemd"
    assert record.stage_durations["firmware"] == 2.0
    assert record.stage_durations["bootloader"] == 1.0
    assert record.stage_durations["critical_path_estimate"] == 8.5
    assert record.services["slow.service"]["duration_seconds"] == 2.5
    assert record.services["slow.service"]["unit_file_state"] == "enabled"
    startup_event = next(event for event in record.events if event.name == "service_startup_duration")
    assert startup_event.unit == "slow.service"
    assert startup_event.timestamp is None
    assert startup_event.duration == 2.5
    assert record.services["broken.service"]["failed"] is True
    assert record.sources["service_inventory"]["status"] == "collected"
    assert any(event.name == "service_failure" for event in record.events)


def test_historical_selection_skips_live_systemd_measurements(monkeypatch):
    monkeypatch.setattr(systemd, "_detect_init_system", lambda: "systemd")
    monkeypatch.setattr(
        systemd, "run_readonly",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("live command must not run for historical boot")),
    )
    record = BootRecord.empty()
    systemd.collect_systemd(record, live_metrics=False)
    assert record.init_system == "systemd"
    assert record.sources["systemd"]["status"] == "skipped_historical_boot"
    assert not record.stage_durations
