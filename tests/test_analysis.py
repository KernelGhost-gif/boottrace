from boottrace.analysis import compare, fingerprint, timeline
from boottrace.model import BootEvent, BootRecord


def record(boot_id="a"):
    return BootRecord.empty(boot_id=boot_id, hostname="testhost")


def test_timeline_preserves_missing_timestamps_and_flags_anomalies():
    item = record()
    item.platform["uptime_seconds"] = 10
    item.events = [
        BootEvent("later", 2.0, "kernel", "dmesg"),
        BootEvent("untimed", None, "services", "systemctl"),
        BootEvent("negative", -0.2, "kernel", "dmesg"),
        BootEvent("future", 99, "userspace", "journal"),
    ]
    result = timeline(item)
    assert result["events"][0]["name"] == "negative"
    assert any("Negative" in warning for warning in result["anomalies"])
    assert any("exceeds captured uptime" in warning for warning in result["anomalies"])
    assert next(e for e in result["events"] if e["name"] == "untimed")["timestamp"] is None


def test_timeline_flags_source_order_timestamp_regression():
    item = record()
    item.events = [
        BootEvent("first", 5.0, "kernel", "dmesg"),
        BootEvent("second", 4.0, "kernel", "dmesg"),
    ]
    result = timeline(item)
    assert any("Non-monotonic source timestamps" in warning for warning in result["anomalies"])


def test_compare_detects_delay_failure_and_removed_driver():
    old, new = record("old"), record("new")
    old.stage_durations = {"kernel": 3.0, "userspace": 5.0}
    new.stage_durations = {"kernel": 4.5, "userspace": 5.2}
    old.services = {"db.service": {"failed": False, "duration_seconds": 1.0}}
    new.services = {"db.service": {"failed": True, "duration_seconds": 3.0}}
    old.drivers = ["ext4", "nvme"]
    new.drivers = ["ext4"]
    old.boot_parameters = ["quiet"]
    new.boot_parameters = ["quiet", "loglevel=7"]
    old.kernel = {"release": "6.6.0"}
    new.kernel = {"release": "6.7.0"}
    result = compare(old, new)
    kinds = {entry["kind"] for entry in result["regressions"]}
    assert "stage_delay" in kinds
    assert "new_service_failure" in kinds
    assert "unit_delay" in kinds
    assert "driver_removed" in kinds
    assert "boot_parameter_change" in kinds
    assert "kernel_version_change" in kinds
    assert result["summary"]["errors"] == 1


def test_compare_detects_repeated_initialization_failure():
    old, new = record("old"), record("new")
    new.events = [
        BootEvent("kernel_message", 1.0, "drivers", "dmesg", severity="error", message="probe failed for device xyz"),
        BootEvent("kernel_message", 1.1, "drivers", "dmesg", severity="error", message="probe failed for device xyz"),
    ]
    result = compare(old, new)
    assert any(item["kind"] == "repeated_initialization_failure" for item in result["regressions"])


def test_fingerprint_ignores_capture_time_and_boot_id():
    left, right = record("one"), record("two")
    left.kernel = right.kernel = {"release": "6.8.1"}
    left.boot_parameters = right.boot_parameters = ["quiet"]
    left.captured_at = "2026-01-01T00:00:00Z"
    right.captured_at = "2026-01-02T00:00:00Z"
    assert fingerprint(left)["digest"] == fingerprint(right)["digest"]


def test_fingerprint_changes_when_kernel_command_line_changes():
    left, right = record(), record()
    left.boot_parameters = ["quiet"]
    right.boot_parameters = ["quiet", "iommu=on"]
    assert fingerprint(left)["digest"] != fingerprint(right)["digest"]


def test_compare_rejects_negative_thresholds():
    try:
        compare(record("a"), record("b"), absolute_threshold=-1)
    except ValueError:
        pass
    else:
        raise AssertionError("negative threshold accepted")


def test_compare_rejects_non_finite_thresholds():
    try:
        compare(record("a"), record("b"), relative_threshold=float("nan"))
    except ValueError:
        pass
    else:
        raise AssertionError("non-finite threshold accepted")


def test_timeline_sorts_non_finite_timestamps_last():
    item = record()
    item.events = [
        BootEvent("invalid", float("inf"), "kernel", "synthetic"),
        BootEvent("valid", 1.0, "kernel", "synthetic"),
    ]
    data = timeline(item)
    assert data["events"][0]["name"] == "valid"
    assert data["events"][1]["timestamp"] is None
    assert any("Non-finite timestamp" in issue for issue in data["anomalies"])
