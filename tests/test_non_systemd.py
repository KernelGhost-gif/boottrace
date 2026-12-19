from pathlib import Path

from boottrace.collectors import non_systemd
from boottrace.collectors.base import CommandResult
from boottrace.model import BootRecord


def test_openrc_status_parser():
    services = non_systemd.parse_openrc_status(
        "Runlevel: default\n"
        " acpid [ started ]\n"
        " crond [ stopped ]\n"
        " bad-service [ crashed ]\n"
        "Dynamic runlevel: hotplugged\n"
    )
    assert services["acpid"]["active"] == "active"
    assert services["crond"]["active"] == "inactive"
    assert services["bad-service"]["active"] == "failed"
    assert services["bad-service"]["failed"] is True


def test_upstart_status_parser():
    services = non_systemd.parse_upstart_status(
        "ssh start/running, process 123\n"
        "tty1 stop/waiting\n"
        "cron start/running, process 456\n"
    )
    assert services["ssh"]["active"] == "active"
    assert services["tty1"]["active"] == "inactive"
    assert services["cron"]["failed"] is False


def test_runit_and_s6_status_parsers():
    run = non_systemd.parse_runit_status("run: /etc/service/sshd: (pid 42) 120s", "sshd")
    down = non_systemd.parse_runit_status("down: /etc/service/cron: 30s, normally up", "cron")
    up = non_systemd.parse_s6_status("up (pid 42) 120 seconds")
    assert run["active"] == "active"
    assert down["active"] == "inactive"
    assert up["active"] == "active"


def test_openrc_collector_records_failures_and_inventory(monkeypatch):
    monkeypatch.setattr(
        non_systemd, "run_readonly",
        lambda *a, **k: CommandResult(True, True, stdout="acpid [ started ]\nbad [ crashed ]\n"),
    )
    record = BootRecord.empty()
    record.init_system = "openrc"
    non_systemd.collect_non_systemd_services(record)
    assert record.sources["service_inventory"]["status"] == "collected"
    assert record.services["acpid"]["active"] == "active"
    assert record.services["bad"]["failed"] is True
    assert any(event.name == "service_failure" and event.unit == "bad" for event in record.events)


def test_runit_collector_queries_service_paths_without_shell(monkeypatch, tmp_path: Path):
    services = [tmp_path / "sshd", tmp_path / "cron"]
    for path in services:
        path.mkdir()
    calls = []
    monkeypatch.setattr(non_systemd, "_service_directories", lambda *a, **k: services)

    def fake_run(argv, timeout=15):
        calls.append(argv)
        state = "run: /service/sshd: (pid 42) 60s" if argv[-1].endswith("sshd") else "down: /service/cron: 60s"
        return CommandResult(True, True, stdout=state)

    monkeypatch.setattr(non_systemd, "run_readonly", fake_run)
    record = BootRecord.empty()
    record.init_system = "runit"
    non_systemd.collect_non_systemd_services(record)
    assert [details["active"] for details in record.services.values()] == ["active", "inactive"]
    assert record.sources["service_inventory"]["manager"] == "runit"
    assert all(call[:2] == ["sv", "status"] for call in calls)


def test_missing_native_non_systemd_tool_is_reported(monkeypatch):
    monkeypatch.setattr(
        non_systemd, "run_readonly",
        lambda *a, **k: CommandResult(False, False, error="rc-status missing"),
    )
    record = BootRecord.empty()
    record.init_system = "openrc"
    non_systemd.collect_non_systemd_services(record)
    assert record.sources["non_systemd_services"]["status"] == "unavailable"
    assert record.sources["service_inventory"]["status"] == "unavailable"


def test_sysv_collector_does_not_invent_runtime_service_states(monkeypatch, tmp_path):
    (tmp_path / "sshd").write_text("#!/bin/sh\n")
    (tmp_path / "cron").write_text("#!/bin/sh\n")
    monkeypatch.setattr(non_systemd, "Path", lambda value: tmp_path if value == "/etc/init.d" else Path(value))
    record = BootRecord.empty()
    record.init_system = "sysv"
    non_systemd.collect_non_systemd_services(record)
    assert record.sources["non_systemd_services"]["status"] == "inventory_only"
    assert all(details["active"] == "unknown" for details in record.services.values())
