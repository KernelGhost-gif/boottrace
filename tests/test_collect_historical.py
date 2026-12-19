from boottrace import collectors
from boottrace.model import BootEvent


def test_historical_collection_skips_live_systemd_metrics(monkeypatch):
    def fake_linux(record, *, collect_kernel_logs=True):
        assert collect_kernel_logs is False
        record.boot_id = "current-boot"
        record.hostname = "host"
        record.sources["dmesg"] = {"status": "unavailable"}

    def fake_journal(record, boot="0"):
        record.boot_id = "historical-boot"
        record.events.append(BootEvent("journal_message", 10.0, "userspace", "journal"))

    def fake_systemd(record, *, live_metrics=True):
        assert live_metrics is False
        record.init_system = "systemd"
        record.sources["systemd"] = {"status": "skipped_historical_boot"}

    monkeypatch.setattr(collectors, "collect_linux", fake_linux)
    monkeypatch.setattr(collectors, "collect_journal", fake_journal)
    monkeypatch.setattr(collectors, "collect_systemd", fake_systemd)
    monkeypatch.setattr(collectors, "collect_firmware", lambda record: None)
    result = collectors.collect_all(boot="-1")
    assert result.boot_id == "historical-boot"
    assert result.platform["collection_context"]["runtime_boot_id"] == "current-boot"
    assert result.platform["collection_context"]["historical_journal_selection"] is True



def test_historical_non_systemd_collection_skips_live_service_queries(monkeypatch):
    def fake_linux(record, *, collect_kernel_logs=True):
        assert collect_kernel_logs is False
        record.boot_id = "current-boot"
        record.hostname = "host"

    def fake_journal(record, boot="0"):
        record.boot_id = "historical-boot"
        record.events.append(BootEvent("journal_message", 10.0, "userspace", "journal"))

    def fake_systemd(record, *, live_metrics=True):
        assert live_metrics is False
        record.init_system = "openrc"
        record.sources["systemd"] = {"status": "not_running"}

    def fail_live_collector(record):
        raise AssertionError("historical service status must not be collected from the live host")

    monkeypatch.setattr(collectors, "collect_linux", fake_linux)
    monkeypatch.setattr(collectors, "collect_journal", fake_journal)
    monkeypatch.setattr(collectors, "collect_systemd", fake_systemd)
    monkeypatch.setattr(collectors, "collect_non_systemd_services", fail_live_collector)
    monkeypatch.setattr(collectors, "collect_firmware", lambda record: None)
    result = collectors.collect_all(boot="-1")
    assert result.sources["service_inventory"]["status"] == "skipped_historical_boot"
    assert result.completeness["stage_assessment"]["service_inventory"] == "skipped_for_historical_boot"



def test_historical_collection_marks_dmesg_unqueried(monkeypatch):
    def fake_linux(record, *, collect_kernel_logs=True):
        assert collect_kernel_logs is False
        record.boot_id = "current-boot"
        record.hostname = "host"
        record.sources["dmesg"] = {
            "status": "skipped_historical_boot",
            "reason": "current kernel ring buffer is not historical",
        }

    def fake_journal(record, boot="0"):
        record.boot_id = "past-boot"
        record.events.append(BootEvent("journal_message", 10.0, "userspace", "journal"))

    def fake_systemd(record, *, live_metrics=True):
        record.init_system = "systemd"
        assert live_metrics is False
        record.sources["systemd"] = {"status": "skipped_historical_boot"}

    monkeypatch.setattr(collectors, "collect_linux", fake_linux)
    monkeypatch.setattr(collectors, "collect_journal", fake_journal)
    monkeypatch.setattr(collectors, "collect_systemd", fake_systemd)
    monkeypatch.setattr(collectors, "collect_firmware", lambda record: None)
    result = collectors.collect_all(boot="-1")
    assert result.sources["dmesg"]["status"] == "skipped_historical_boot"
    assert all(event.source != "dmesg" for event in result.events)
    assert result.events[0].source == "journal"
