from boottrace.analysis import timeline
from boottrace.model import BootRecord


def test_incomplete_snapshot_is_normalized_without_losing_valid_events():
    record = BootRecord.from_dict({
        "boot_id": "partial",
        "hostname": "host",
        "events": [
            {"name": "kernel_message", "timestamp": float("inf"), "stage": "kernel", "source": "dmesg", "metadata": []},
            "malformed-event",
            {"name": "valid", "timestamp": 1.5, "stage": "userspace", "source": "journal"},
        ],
        "stage_durations": {"kernel": 2.0, "userspace": float("nan"), "bad": "unknown"},
        "services": "broken",
        "kernel": [],
        "boot_parameters": "not-a-list",
        "completeness": {"journal": "collected"},
    })
    assert record.boot_id == "partial"
    assert len(record.events) == 2
    assert record.events[0].timestamp is None
    assert record.events[0].metadata["timestamp_anomaly"] == "non_finite_or_invalid"
    assert record.events[0].metadata["malformed_metadata_type"] == "list"
    assert record.events[1].timestamp == 1.5
    assert record.stage_durations == {"kernel": 2.0}
    assert record.services == {}
    assert record.kernel == {}
    assert record.boot_parameters == []
    assert any("malformed event" in warning.lower() for warning in record.warnings)
    assert any("stage durations" in warning.lower() or "duration" in warning.lower() for warning in record.warnings)


def test_large_integer_timestamps_are_rejected_safely():
    record = BootRecord.from_dict({
        "events": [{"name": "large", "timestamp": 10 ** 1000, "stage": "kernel", "source": "fixture"}],
    })
    assert record.events[0].timestamp is None
    assert timeline(record)["events"][0]["timestamp"] is None
