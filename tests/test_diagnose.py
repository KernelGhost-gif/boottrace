from boottrace.analysis import diagnose
from boottrace.model import BootEvent, BootRecord


def record():
    return BootRecord.empty("diag-boot", "diag-host")


def test_diagnose_ranks_failed_services_before_advisory_slow_units():
    item = record()
    item.services = {
        "database.service": {
            "active": "failed", "sub": "failed", "failed": True,
            "manager": "systemd", "status_source": "systemctl",
        },
        "slow.service": {
            "duration_seconds": 8.0, "source": "systemd-analyze blame",
        },
    }
    item.sources["service_inventory"] = {"status": "collected", "manager": "systemd"}
    item.stage_durations = {"kernel": 1.0}
    result = diagnose(item, slow_unit_seconds=5.0)
    assert result["summary"] == {"count": 2, "errors": 1, "warnings": 0, "info": 1}
    assert result["findings"][0]["kind"] == "service_failure"
    assert result["findings"][0]["confidence"] == "high"
    assert result["findings"][1]["kind"] == "slow_service_start"
    assert "not proof" in result["findings"][1]["message"]


def test_diagnose_surfaces_kernel_and_timestamp_evidence():
    item = record()
    item.events = [
        BootEvent("kernel_message", -1.0, "drivers", "dmesg", severity="error", message="probe failed"),
        BootEvent("kernel_message", 1.0, "drivers", "dmesg", severity="warning", message="device retry"),
    ]
    result = diagnose(item)
    kinds = [finding["kind"] for finding in result["findings"]]
    assert "boot_log_error" in kinds
    assert "boot_log_warning" in kinds
    assert "timeline_anomaly" in kinds


def test_diagnose_surfaces_collector_gaps_but_not_intentional_skips():
    item = record()
    item.sources = {
        "dmesg": {"status": "unavailable", "reason": "permission denied"},
        "journal": {"status": "collected"},
        "systemd": {"status": "skipped_historical_boot"},
        "non_systemd_services": {"status": "skipped_historical_boot"},
    }
    item.platform["collection_context"] = {"historical_journal_selection": True}
    result = diagnose(item)
    gaps = [finding for finding in result["findings"] if finding["kind"] == "collector_gap"]
    assert [finding["subject"] for finding in gaps] == ["dmesg"]
    assert "permissions" in gaps[0]["recommendation"]


def test_diagnose_explains_missing_stage_timing_for_historical_boot():
    item = record()
    item.platform["collection_context"] = {"historical_journal_selection": True}
    result = diagnose(item)
    finding = next(item for item in result["findings"] if item["kind"] == "boot_timing_unavailable")
    assert "intentionally skipped" in finding["message"]
    assert "while it is running" in finding["recommendation"]


def test_diagnose_rejects_negative_or_nonfinite_threshold():
    for value in (-1, float("nan"), float("inf")):
        try:
            diagnose(record(), slow_unit_seconds=value)
        except ValueError:
            continue
        raise AssertionError(f"invalid threshold accepted: {value}")


def test_diagnose_does_not_report_fast_service_as_slow():
    item = record()
    item.services = {"fast.service": {"duration_seconds": 4.999, "source": "systemd-analyze blame"}}
    result = diagnose(item, slow_unit_seconds=5.0)
    assert "slow_service_start" not in {finding["kind"] for finding in result["findings"]}



def test_diagnose_handles_malformed_source_details():
    item = record()
    item.sources = {"malformed": "not-an-object", "journal": {"status": "collected"}}
    result = diagnose(item)
    assert "collector_gap" not in {finding["kind"] for finding in result["findings"]}


def test_diagnose_does_not_overstate_inferred_stage_attribution():
    item = record()
    item.events = [
        BootEvent(
            "kernel_message", 1.0, "drivers", "dmesg",
            severity="error", message="device probe failed",
            metadata={"stage_confidence": "inferred"},
        )
    ]
    result = diagnose(item)
    finding = next(item for item in result["findings"] if item["kind"] == "boot_log_error")
    assert finding["confidence"] == "medium"



def test_diagnose_correlates_blame_durations_with_critical_chain_membership():
    item = record()
    item.services = {
        "network.service": {
            "duration_seconds": 7.0, "source": "systemd-analyze blame",
        },
        "metrics.service": {
            "duration_seconds": 12.0, "source": "systemd-analyze blame",
        },
    }
    item.critical_chain = [
        {
            "unit": "graphical.target", "activated_at_seconds": 30.0,
            "activation_duration_seconds": None, "dependency": "network.service",
        },
        {
            "unit": "network.service", "activated_at_seconds": 20.0,
            "activation_duration_seconds": 6.5, "dependency": None,
        },
    ]
    item.sources["systemd_critical_chain"] = {"status": "collected"}

    result = diagnose(item, slow_unit_seconds=5.0)
    slow = {
        finding["subject"]: finding
        for finding in result["findings"]
        if finding["kind"] == "slow_service_start"
    }
    assert slow["network.service"]["evidence"]["critical_chain_membership"] == "on_observed_critical_chain"
    assert slow["network.service"]["evidence"]["critical_chain_position"] == 2
    assert slow["metrics.service"]["evidence"]["critical_chain_membership"] == "not_on_observed_critical_chain"
    assert "does not show that it delayed" in slow["metrics.service"]["message"]

    candidate = next(
        finding for finding in result["findings"]
        if finding["kind"] == "critical_chain_delay_candidate"
    )
    assert candidate["subject"] == "network.service"
    assert candidate["evidence"]["activation_duration_seconds"] == 6.5
    assert candidate["evidence"]["depends_on"] is None
    assert "not proof" in candidate["message"]


def test_diagnose_does_not_infer_chain_delay_from_blame_alone():
    item = record()
    item.services = {
        "slow.service": {"duration_seconds": 15.0, "source": "systemd-analyze blame"},
    }
    item.critical_chain = [
        {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": "base.target"},
        {"unit": "base.target", "activated_at_seconds": 10.0, "dependency": None},
    ]
    item.sources["systemd_critical_chain"] = {"status": "collected"}
    result = diagnose(item)
    assert "critical_chain_delay_candidate" not in {
        finding["kind"] for finding in result["findings"]
    }
    slow = next(f for f in result["findings"] if f["kind"] == "slow_service_start")
    assert slow["evidence"]["critical_chain_membership"] == "not_on_observed_critical_chain"
