"""Repeated-boot trend analysis and 1,000-scenario statistical regression matrix."""

import math
import json

import pytest

from boottrace.history import analyze_history, bootstrap_median_difference
from boottrace.model import BootEvent, BootRecord


def make_record(index, stage_value=None, *, host="history-host", kernel="6.8.1",
                init="systemd", command_line=("quiet",)):
    record = BootRecord.empty(f"boot-{index}", host)
    record.kernel = {"release": kernel}
    record.init_system = init
    record.boot_parameters = list(command_line)
    record.platform = {"architecture": "x86_64", "os_release": {"ID": "linux"}}
    if stage_value is not None:
        record.stage_durations["userspace"] = stage_value
    return record


def metric(result, metric_id="stage:userspace"):
    return next(item for item in result["cohorts"][0]["metrics"] if item["metric_id"] == metric_id)


@pytest.mark.parametrize("scenario", range(1000))
def test_001_to_1000_statistical_scenario_grid(scenario):
    """1,000 unique combinations of baseline, noise and regression magnitude."""
    base_index = scenario % 10
    noise_index = (scenario // 10) % 10
    delta_index = (scenario // 100) % 10
    base = 5.0 + base_index * 2.5
    noise = noise_index * 0.025
    delta = delta_index * 0.75
    baseline_values = [base - noise, base, base + noise]
    candidate_values = [base + delta - noise, base + delta, base + delta + noise]
    records = [
        *(make_record(index, value) for index, value in enumerate(baseline_values)),
        *(make_record(index + 3, value) for index, value in enumerate(candidate_values)),
    ]
    result = analyze_history(
        records, baseline_window=3, candidate_window=3, min_samples=3,
        absolute_threshold=0.0, relative_threshold=0.0,
        confidence_level=0.80, bootstrap_iterations=100, seed=scenario,
    )
    item = metric(result)
    assert item["status"] == "analyzed"
    assert item["sample_counts"] == {"baseline": 3, "candidate": 3, "required_per_window": 3}
    assert item["baseline"]["median"] == pytest.approx(base)
    assert item["candidate"]["median"] == pytest.approx(base + delta)
    assert item["change"]["delta"] == pytest.approx(delta)
    interval = item["change"]["confidence_interval"]
    assert math.isfinite(interval["lower"])
    assert math.isfinite(interval["upper"])
    assert interval["lower"] <= interval["upper"]
    assert interval["iterations"] == 100.0
    assert len(item["candidate"]["boot_ids"]) == 3


def test_persistent_regression_requires_ci_threshold_and_recurrence():
    records = [make_record(0, 10.0), make_record(1, 10.0), make_record(2, 10.0),
               make_record(3, 15.0), make_record(4, 15.0), make_record(5, 15.0)]
    result = analyze_history(records, baseline_window=3, candidate_window=3, bootstrap_iterations=200)
    item = metric(result)
    assert item["classification"] == "persistent_regression"
    assert item["change"]["confidence_interval"]["lower"] == 5.0
    assert item["change"]["candidate_persistence_fraction"] == 1.0


def test_single_candidate_outlier_is_reported_but_not_called_persistent():
    records = [make_record(0, 10.0), make_record(1, 10.0), make_record(2, 10.0),
               make_record(3, 10.0), make_record(4, 10.0), make_record(5, 30.0)]
    result = analyze_history(records, baseline_window=3, candidate_window=3, bootstrap_iterations=200)
    item = metric(result)
    assert item["classification"] in {"uncertain_change", "stable", "below_threshold"}
    assert [x["boot_id"] for x in item["outliers"]["outliers"]] == ["boot-5"]
    assert item["change"]["candidate_persistence_fraction"] < 0.67


def test_configuration_changes_create_separate_cohorts():
    records = [make_record(i, 5.0) for i in range(6)]
    records[-1].kernel["release"] = "6.9.0"
    result = analyze_history(records, bootstrap_iterations=100)
    assert result["summary"]["cohort_count"] == 2
    assert sorted(item["sample_count"] for item in result["cohorts"]) == [1, 5]
    assert all(item["status"] == "insufficient_boots" for item in result["cohorts"])


def test_duplicate_unknown_and_historical_snapshots_are_excluded():
    records = [make_record(i, 5.0) for i in range(6)]
    duplicate = make_record(0, 8.0)
    unknown = make_record(99, 8.0)
    unknown.boot_id = "unknown"
    historical = make_record(100, 8.0)
    historical.platform["collection_context"] = {"historical_journal_selection": True}
    result = analyze_history(records + [duplicate, unknown, historical], bootstrap_iterations=100)
    reasons = [item["reason"] for item in result["excluded"]]
    assert reasons == ["duplicate_boot_id", "unknown_boot_id", "historical_journal_selection"]
    assert result["accepted_count"] == 6


def test_insufficient_metric_coverage_is_not_treated_as_zero():
    records = [make_record(i, 10.0 if i < 4 else None) for i in range(6)]
    result = analyze_history(records, baseline_window=3, candidate_window=3, min_samples=3,
                             bootstrap_iterations=100)
    item = metric(result)
    assert item["status"] == "insufficient_samples"
    assert item["candidate"]["median"] == 10.0
    assert item["sample_counts"]["candidate"] == 1
    assert item["classification"] == "insufficient_data"


def test_service_and_critical_chain_metrics_are_included():
    records = [make_record(i, 10.0) for i in range(6)]
    for index, record in enumerate(records):
        record.services["api.service"] = {"duration_seconds": 2.0 + (5.0 if index >= 3 else 0)}
        record.critical_chain = [
            {"unit": "default.target", "activated_at_seconds": 20.0 + index,
             "activation_duration_seconds": None, "dependency": "api.service"},
            {"unit": "api.service", "activated_at_seconds": 15.0 + index,
             "activation_duration_seconds": 1.0 + (3.0 if index >= 3 else 0), "dependency": None},
        ]
    result = analyze_history(records, bootstrap_iterations=100)
    all_metrics = {item["metric_id"]: item for item in result["cohorts"][0]["metrics"]}
    assert "service:api.service:duration" in all_metrics
    assert "critical_chain:api.service:duration" in all_metrics
    assert "critical_chain:target_activation" in all_metrics


def test_journal_signature_metrics_use_presence_counts_across_collected_boots():
    records = [make_record(i, 10.0) for i in range(6)]
    for record in records:
        record.critical_chain = [{"unit": "api.service", "activated_at_seconds": 10.0}]
        record.sources["journal"] = {"status": "collected"}
        record.sources["systemd_critical_chain"] = {"status": "collected"}
    for index in range(3, 6):
        records[index].events = [
            BootEvent("failure", 10.5, "userspace", "journal", severity="error",
                      message="daemon worker failed", unit="api.service",
                      metadata={"boot_id": records[index].boot_id,
                                "timestamp_confidence": "measured"})
        ]
    result = analyze_history(records, bootstrap_iterations=100)
    item = next(x for x in result["cohorts"][0]["metrics"] if x["kind"] == "journal_signature_count")
    assert item["baseline"]["values"] == [0.0, 0.0, 0.0]
    assert item["candidate"]["values"] == [1.0, 1.0, 1.0]
    assert item["classification"] == "persistent_regression"
    assert item["signature"]["message"] == "daemon worker failed"


def test_history_analysis_is_deterministic_for_the_same_seed():
    records = [make_record(i, float(10 + i % 3)) for i in range(8)]
    first = analyze_history(records, baseline_window=5, candidate_window=3, seed=42, bootstrap_iterations=200)
    second = analyze_history(records, baseline_window=5, candidate_window=3, seed=42, bootstrap_iterations=200)
    assert first == second


def test_bootstrap_median_difference_is_deterministic():
    left = [1.0, 2.0, 3.0, 4.0]
    right = [4.0, 5.0, 6.0, 7.0]
    one = bootstrap_median_difference(left, right, iterations=500, seed=123)
    two = bootstrap_median_difference(left, right, iterations=500, seed=123)
    assert one == two
    assert one["lower"] <= 3.0 <= one["upper"]


@pytest.mark.parametrize("kwargs", [
    {"baseline_window": 0}, {"candidate_window": 0}, {"min_samples": 1},
    {"absolute_threshold": -1}, {"relative_threshold": float("nan")},
    {"confidence_level": 0.5}, {"confidence_level": 1.0},
    {"bootstrap_iterations": 99}, {"bootstrap_iterations": 100001},
    {"seed": True}, {"max_metrics_per_cohort": 0}, {"max_metrics_per_cohort": 10001},
])
def test_history_options_reject_invalid_values(kwargs):
    with pytest.raises(ValueError):
        analyze_history([], **kwargs)


def test_bootstrap_rejects_empty_samples_and_nonfinite_values():
    with pytest.raises(ValueError):
        bootstrap_median_difference([], [1.0])
    with pytest.raises(ValueError):
        bootstrap_median_difference([float("nan")], [1.0])


def test_bootstrap_rejects_invalid_confidence_and_iterations():
    with pytest.raises(ValueError):
        bootstrap_median_difference([1.0], [2.0], confidence_level=1.0)
    with pytest.raises(ValueError):
        bootstrap_median_difference([1.0], [2.0], iterations=10)


def test_candidate_window_uses_latest_boots_in_supplied_order():
    records = [make_record(i, float(i)) for i in range(8)]
    result = analyze_history(records, baseline_window=5, candidate_window=3,
                             absolute_threshold=0, relative_threshold=0, bootstrap_iterations=100)
    item = metric(result)
    assert item["baseline"]["boot_ids"] == ["boot-0", "boot-1", "boot-2", "boot-3", "boot-4"]
    assert item["candidate"]["boot_ids"] == ["boot-5", "boot-6", "boot-7"]


def test_journal_metrics_ignore_unknown_boot_identity_and_missing_unit():
    records = [make_record(i, 10.0) for i in range(6)]
    for item in records:
        item.critical_chain = [{"unit": "api.service", "activated_at_seconds": 10.0}]
        item.sources["journal"] = {"status": "collected"}
    records[-1].events = [
        BootEvent("failure", 10.0, "userspace", "journal", severity="error",
                  message="worker failed", unit="api.service",
                  metadata={"boot_id": "wrong-boot", "timestamp_confidence": "measured"}),
        BootEvent("failure", 10.0, "userspace", "journal", severity="error",
                  message="unattributed failure", unit=None,
                  metadata={"boot_id": records[-1].boot_id, "timestamp_confidence": "measured"}),
    ]
    result = analyze_history(records, bootstrap_iterations=100)
    assert not any(x["kind"] == "journal_signature_count" for x in result["cohorts"][0]["metrics"])


def test_multiple_hosts_are_not_mixed_into_one_cohort():
    records = [make_record(i, 10.0, host="host-a" if i < 3 else "host-b") for i in range(6)]
    result = analyze_history(records, bootstrap_iterations=100)
    assert result["summary"]["cohort_count"] == 2
    assert {item["configuration"]["hostname"] for item in result["cohorts"]} == {"host-a", "host-b"}


def test_history_result_is_json_serializable_without_nan_or_infinity():
    records = [make_record(i, 10.0) for i in range(6)]
    result = analyze_history(records, bootstrap_iterations=100)
    json.dumps(result, allow_nan=False)
