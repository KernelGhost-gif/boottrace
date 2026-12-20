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


def test_historical_journal_boot_is_not_compared_with_current_uptime():
    item = record("previous-boot")
    item.platform = {
        "uptime_seconds": 5,
        "collection_context": {
            "runtime_boot_id": "current-boot",
            "historical_journal_selection": True,
        },
    }
    item.events = [BootEvent("later", 500.0, "userspace", "journal")]
    result = timeline(item)
    assert not any("exceeds captured uptime" in warning for warning in result["anomalies"])


def test_compare_detects_delay_failure_and_removed_driver():
    old, new = record("old"), record("new")
    old.stage_durations = {"kernel": 3.0, "userspace": 5.0}
    new.stage_durations = {"kernel": 4.5, "userspace": 5.2}
    old.services = {"db.service": {"failed": False, "duration_seconds": 1.0}}
    new.services = {"db.service": {"failed": True, "duration_seconds": 3.0}}
    old.drivers = ["ext4", "nvme"]
    new.drivers = ["ext4"]
    old.sources["driver_inventory"] = {"status": "collected"}
    new.sources["driver_inventory"] = {"status": "collected"}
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


def test_compare_does_not_call_new_failure_when_baseline_inventory_missing():
    old, new = record("old"), record("new")
    new.services = {"new.service": {"failed": True, "active": "failed"}}
    result = compare(old, new)
    assert "new_service_failure" not in {entry["kind"] for entry in result["regressions"]}
    old.sources["systemd_units"] = {"status": "collected"}
    result = compare(old, new)
    assert "new_service_failure" in {entry["kind"] for entry in result["regressions"]}


def test_compare_detects_zero_to_positive_delay():
    old, new = record("old"), record("new")
    old.stage_durations = {"kernel": 0.0}
    new.stage_durations = {"kernel": 2.0}
    result = compare(old, new)
    issue = next(item for item in result["regressions"] if item["kind"] == "stage_delay")
    assert issue["delta"] == 2.0
    assert issue["message"].endswith("(new from zero).")
    assert result["stage_deltas"]["kernel"]["relative_change"] is None


def test_compare_detects_firmware_boot_selection_change():
    old, new = record("old"), record("new")
    old.firmware = {"efi_variables": {"boot_current": 1, "boot_order": [1, 2]}}
    new.firmware = {"efi_variables": {"boot_current": 2, "boot_order": [2, 1]}}
    result = compare(old, new)
    assert len([item for item in result["regressions"] if item["kind"] == "efi_boot_selection_change"]) == 2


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


def test_historical_snapshots_do_not_compare_current_host_configuration():
    old, new = record("old"), record("new")
    old.platform["collection_context"] = {"historical_journal_selection": True}
    old.kernel = {"release": "6.1"}
    new.kernel = {"release": "6.2"}
    old.boot_parameters = ["quiet"]
    new.boot_parameters = ["debug"]
    old.drivers = ["old-driver"]
    new.drivers = ["new-driver"]
    old.sources["driver_inventory"] = {"status": "collected"}
    new.sources["driver_inventory"] = {"status": "collected"}
    old.firmware = {"efi_present": True}
    new.firmware = {"efi_present": False}
    result = compare(old, new)
    kinds = {item["kind"] for item in result["regressions"]}
    assert "kernel_version_change" not in kinds
    assert "boot_parameter_change" not in kinds
    assert "driver_removed" not in kinds
    assert "firmware_metadata_change" not in kinds
    assert result["driver_changes"] == {"added": [], "removed": []}
    assert result["scope"]["configuration_metadata_comparable"] is False


def test_compare_detects_service_unit_file_state_change():
    old, new = record("old"), record("new")
    old.sources["systemd_unit_files"] = {"status": "collected"}
    new.sources["systemd_unit_files"] = {"status": "collected"}
    old.services = {"example.service": {"unit_file_state": "enabled"}}
    new.services = {"example.service": {"unit_file_state": "disabled"}}
    result = compare(old, new)
    assert any(item["kind"] == "unit_enablement_change" for item in result["regressions"])


def test_compare_does_not_use_blame_only_service_as_known_baseline_state():
    old, new = record("old"), record("new")
    old.services = {"example.service": {"duration_seconds": 1.0}}
    new.services = {"example.service": {"failed": True, "active": "failed"}}
    result = compare(old, new)
    assert "new_service_failure" not in {item["kind"] for item in result["regressions"]}



def test_compare_does_not_treat_unknown_sysv_baseline_as_healthy():
    old, new = record("old"), record("new")
    old.services = {"example": {"active": "unknown", "failed": False}}
    new.services = {"example": {"active": "failed", "failed": True}}
    result = compare(old, new)
    assert "new_service_failure" not in {item["kind"] for item in result["regressions"]}



def test_new_openrc_failure_is_detected_when_baseline_inventory_is_known():
    old, new = record("old"), record("new")
    old.sources["service_inventory"] = {"status": "collected", "manager": "openrc"}
    old.services = {"cron": {"active": "active", "failed": False}}
    new.sources["service_inventory"] = {"status": "collected", "manager": "openrc"}
    new.services = {"cron": {"active": "failed", "failed": True}}
    result = compare(old, new)
    assert any(item["kind"] == "new_service_failure" and item["subject"] == "cron" for item in result["regressions"])


from boottrace.analysis import timeline
from boottrace.model import BootEvent, BootRecord


def test_historical_timeline_skips_current_uptime_check_even_without_journal_boot_id():
    record = BootRecord.empty("current-runtime-id", "host")
    record.platform = {
        "uptime_seconds": 20,
        "collection_context": {
            "runtime_boot_id": "current-runtime-id",
            "historical_journal_selection": True,
        },
    }
    record.events = [BootEvent("old-event", 500.0, "userspace", "journal")]
    result = timeline(record)
    assert not any("exceeds captured uptime" in item for item in result["anomalies"])



def _chain_record(boot_id, rows):
    item = record(boot_id)
    item.critical_chain = rows
    item.sources["systemd_critical_chain"] = {"status": "collected"}
    return item


def test_compare_critical_chains_reports_added_and_removed_units():
    old = _chain_record("old", [
        {"unit": "default.target", "dependency": "network.service"},
        {"unit": "network.service", "dependency": None},
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "dependency": "storage.service"},
        {"unit": "storage.service", "dependency": None},
    ])
    result = compare(old, new)["critical_chain_comparison"]
    assert result["status"] == "comparable"
    assert result["units"]["added"] == ["storage.service"]
    assert result["units"]["removed"] == ["network.service"]


def test_compare_critical_chains_detects_target_and_order_changes():
    old = _chain_record("old", [
        {"unit": "multi-user.target", "dependency": "a.service"},
        {"unit": "a.service", "dependency": "b.service"},
        {"unit": "b.service", "dependency": None},
    ])
    new = _chain_record("new", [
        {"unit": "graphical.target", "dependency": "b.service"},
        {"unit": "b.service", "dependency": "a.service"},
        {"unit": "a.service", "dependency": None},
    ])
    result = compare(old, new)["critical_chain_comparison"]
    assert result["target"]["changed"] is True
    assert result["order"]["changed"] is True
    assert "critical_chain_target_changed" in {f["kind"] for f in result["findings"]}


def test_compare_critical_chains_detects_dependency_edge_changes():
    old = _chain_record("old", [
        {"unit": "default.target", "dependency": "network.service"},
        {"unit": "network.service", "dependency": None},
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "dependency": "disk.service"},
        {"unit": "disk.service", "dependency": None},
    ])
    result = compare(old, new)["critical_chain_comparison"]
    assert result["dependency_edges"]["added"] == [
        {"unit": "default.target", "dependency": "disk.service"}
    ]
    assert result["dependency_edges"]["removed"] == [
        {"unit": "default.target", "dependency": "network.service"}
    ]


def test_compare_critical_chains_detects_target_activation_regression():
    old = _chain_record("old", [
        {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": None}
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "activated_at_seconds": 24.0, "dependency": None}
    ])
    result = compare(old, new)["critical_chain_comparison"]
    assert result["timing"]["target_activation"]["delta_seconds"] == 4.0
    assert result["timing"]["target_activation"]["regressed"] is True
    assert any(f["kind"] == "critical_chain_target_delay" for f in result["findings"])


def test_compare_critical_chains_detects_unit_activation_duration_regression():
    old = _chain_record("old", [
        {"unit": "default.target", "dependency": "slow.service"},
        {"unit": "slow.service", "activation_duration_seconds": 2.0, "dependency": None},
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "dependency": "slow.service"},
        {"unit": "slow.service", "activation_duration_seconds": 5.0, "dependency": None},
    ])
    result = compare(old, new)["critical_chain_comparison"]
    delta = next(x for x in result["timing"]["activation_duration_deltas"] if x["unit"] == "slow.service")
    assert delta["delta_seconds"] == 3.0
    assert delta["regressed"] is True
    assert any(f["kind"] == "critical_chain_unit_delay" for f in result["findings"])


def test_compare_critical_chains_reports_per_unit_activation_time_shift():
    old = _chain_record("old", [
        {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": "worker.service"},
        {"unit": "worker.service", "activated_at_seconds": 12.0, "dependency": None},
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "activated_at_seconds": 24.0, "dependency": "worker.service"},
        {"unit": "worker.service", "activated_at_seconds": 16.0, "dependency": None},
    ])
    result = compare(old, new)["critical_chain_comparison"]
    shift = next(x for x in result["timing"]["activation_time_deltas"] if x["unit"] == "worker.service")
    assert shift["delta_seconds"] == 4.0
    assert any(f["kind"] == "critical_chain_activation_shift" for f in result["findings"])


def test_compare_critical_chains_requires_two_usable_snapshots():
    old = _chain_record("old", [
        {"unit": "default.target", "activated_at_seconds": 20.0}
    ])
    new = record("new")
    new.sources["systemd_critical_chain"] = {"status": "unavailable"}
    result = compare(old, new)["critical_chain_comparison"]
    assert result["status"] == "insufficient_data"
    assert result["findings"] == []
    assert result["availability"]["candidate"]["reason"] == "unavailable"


def test_compare_critical_chains_skips_historical_journal_snapshots():
    old = _chain_record("old", [{"unit": "default.target"}])
    old.platform["collection_context"] = {"historical_journal_selection": True}
    new = _chain_record("new", [{"unit": "default.target"}])
    result = compare(old, new)["critical_chain_comparison"]
    assert result["status"] == "insufficient_data"
    assert result["availability"]["baseline"]["reason"] == "historical_boot_selection"


def test_compare_critical_chains_ignores_invalid_rows_and_nonfinite_timings():
    old = _chain_record("old", [
        None,
        {"unit": "default.target", "activated_at_seconds": float("inf")},
        {"unit": "default.target", "activated_at_seconds": 18.0},
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "activated_at_seconds": 18.0}
    ])
    result = compare(old, new)["critical_chain_comparison"]
    assert result["status"] == "comparable"
    assert result["availability"]["baseline"]["invalid_rows"] == 2
    assert result["timing"]["target_activation"] is None
    assert result["timing"]["missing_activation_time"] == ["default.target"]


def test_compare_critical_chains_respects_absolute_and_relative_thresholds():
    old = _chain_record("old", [
        {"unit": "default.target", "activated_at_seconds": 20.0}
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "activated_at_seconds": 21.0}
    ])
    strict = compare(old, new, absolute_threshold=2.0)["critical_chain_comparison"]
    assert strict["timing"]["target_activation"]["regressed"] is False
    tiny_relative = compare(old, new, absolute_threshold=0.5, relative_threshold=0.10)["critical_chain_comparison"]
    assert tiny_relative["timing"]["target_activation"]["regressed"] is False


def test_compare_critical_chains_records_missing_timing_coverage():
    old = _chain_record("old", [
        {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": "worker.service"},
        {"unit": "worker.service", "dependency": None},
    ])
    new = _chain_record("new", [
        {"unit": "default.target", "activated_at_seconds": 21.0, "dependency": "worker.service"},
        {"unit": "worker.service", "dependency": None},
    ])
    result = compare(old, new)["critical_chain_comparison"]
    assert result["timing"]["missing_activation_time"] == ["worker.service"]
    assert result["timing"]["missing_activation_duration"] == ["default.target", "worker.service"]



def test_compare_includes_journal_dependency_correlation():
    from boottrace.model import BootEvent
    old, new = record("old-journal"), record("new-journal")
    for item in (old, new):
        item.critical_chain = [
            {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": "api.service"},
            {"unit": "api.service", "activated_at_seconds": 10.0, "dependency": None},
        ]
        item.sources["systemd_critical_chain"] = {"status": "collected"}
        item.sources["journal"] = {"status": "collected"}
    old.events = [
        BootEvent("failure", 9.0, "userspace", "journal", severity="error",
                  message="worker failed", unit="api.service",
                  metadata={"boot_id": "old-journal", "timestamp_confidence": "measured"})
    ]
    new.events = [
        BootEvent("failure", 9.5, "userspace", "journal", severity="error",
                  message="worker failed", unit="api.service",
                  metadata={"boot_id": "new-journal", "timestamp_confidence": "measured"}),
        BootEvent("failure", 10.5, "userspace", "journal", severity="error",
                  message="worker failed", unit="api.service",
                  metadata={"boot_id": "new-journal", "timestamp_confidence": "measured"}),
    ]
    result = compare(old, new)
    assert result["journal_correlation"]["summary"]["new_error_signatures"] == 1
    assert any(item["kind"] == "journal_error_near_activation" for item in result["regressions"])
