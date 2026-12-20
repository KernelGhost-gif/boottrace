"""Broad regression matrix for evidence-bounded journal correlation."""

import pytest

from boottrace.correlation import (
    classify_activation_window, compare_journal_evidence, normalize_message, severity_matches,
)
from boottrace.model import BootEvent, BootRecord


def record(boot_id, unit="api.service", activation=10.0):
    item = BootRecord.empty(boot_id, "matrix-host")
    item.critical_chain = [
        {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": unit},
        {"unit": unit, "activated_at_seconds": activation, "dependency": None},
    ]
    item.sources["systemd_critical_chain"] = {"status": "collected"}
    item.sources["journal"] = {"status": "collected"}
    return item


def event(boot_id, *, unit="api.service", timestamp=10.0, severity="error",
          message="worker failed", source="journal", name="failure"):
    return BootEvent(
        name, timestamp, "userspace", source, confidence="measured",
        severity=severity, message=message, unit=unit,
        metadata={"boot_id": boot_id, "timestamp_confidence": "measured"},
    )


def correlate(old, new, **kwargs):
    chain = {
        "status": "comparable",
        "dependency_edges": {"added": [], "removed": []},
        "timing": {"activation_time_deltas": [], "activation_duration_deltas": []},
    }
    return compare_journal_evidence(old, new, chain, **kwargs)


@pytest.mark.parametrize("offset,expected", [
    (-15.1, "outside_window"), (-15.0, "pre_activation"), (-10.0, "pre_activation"),
    (-1.0, "pre_activation"), (-0.001, "pre_activation"), (0.0, "at_activation"),
    (0.001, "post_activation"), (1.0, "post_activation"),
    (15.0, "post_activation"), (15.1, "outside_window"),
])
def test_001_to_010_activation_window_boundaries(offset, expected):
    assert classify_activation_window(offset, 15.0) == expected


@pytest.mark.parametrize("raw,expected", [
    ("  FAILED   to start worker  ", "failed to start worker"),
    ("Failed at 12:34:56", "failed at <time>"),
    ("Failed at 01:02:03.123", "failed at <time>"),
    ("process 41 exited", "process <pid> exited"), ("PID=1234 exited", "pid=<pid> exited"),
    ("bad address 0xDEADBEEF", "bad address <hex>"), ("unit took 2.5s", "unit took <duration>"),
    ("unit took 80 milliseconds", "unit took <duration>"),
    ("00000000-0000-0000-0000-000000000001 failed", "<uuid> failed"),
    ("failed\n  to\tstart", "failed to start"),
])
def test_011_to_020_message_normalization(raw, expected):
    assert normalize_message(raw) == expected


@pytest.mark.parametrize("severity,minimum,expected", [
    ("info", "info", True), ("warning", "info", True), ("error", "info", True),
    ("info", "warning", False), ("warning", "warning", True), ("error", "warning", True),
    ("info", "error", False), ("warning", "error", False),
    ("error", "error", True), ("critical", "warning", False),
])
def test_021_to_030_severity_threshold_matrix(severity, minimum, expected):
    assert severity_matches(severity, minimum) is expected


@pytest.mark.parametrize("timestamp,expected", [
    (None, 0), (-1.0, 0), (float("nan"), 0), (float("inf"), 0), (float("-inf"), 0),
    ("10.0", 0), (True, 0), (10.0, 1), (10.1, 1), (9.9, 1),
])
def test_031_to_040_timestamp_validity_matrix(timestamp, expected):
    old, new = record("old"), record("new")
    new.events = [event("new", timestamp=timestamp)]
    result = correlate(old, new)
    assert result["summary"]["candidate_events_in_window"] == expected
    assert result["skipped_events"]["candidate"].get("invalid_or_missing_timestamp", 0) == (
        0 if expected else 1
    )


@pytest.mark.parametrize("event_boot_id,expected", [
    ("wrong-1", 0), ("wrong-2", 0), ("wrong-3", 0), ("wrong-4", 0), ("wrong-5", 0),
    ("wrong-6", 0), ("wrong-7", 0), ("wrong-8", 0), ("wrong-9", 0), ("new", 1),
])
def test_041_to_050_journal_boot_id_matching(event_boot_id, expected):
    old, new = record("old"), record("new")
    new.events = [event(event_boot_id)]
    result = correlate(old, new)
    assert result["summary"]["candidate_events_in_window"] == expected
    assert result["skipped_events"]["candidate"].get("boot_id_mismatch", 0) == (
        0 if expected else 1
    )


@pytest.mark.parametrize("unit", [
    "api.service", "worker@1.service", "dbus.service", "systemd-logind.service",
    "NetworkManager.service", "sshd.service", "nginx.service", "user@1000.service",
    "my-worker.service", "queue.service",
])
def test_051_to_060_exact_systemd_unit_attribution(unit):
    old, new = record("old", unit=unit), record("new", unit=unit)
    new.events = [event("new", unit=unit)]
    result = correlate(old, new)
    assert result["summary"]["candidate_events_in_window"] == 1
    assert any(item["unit"] == unit for item in result["unit_summary"])


@pytest.mark.parametrize("source,expected", [
    ("journal", 1), ("dmesg", 0), ("systemctl", 0), ("kernel", 0), ("syslog", 0),
    ("journald", 0), ("", 0), ("Journal", 0), ("journalctl", 0), ("systemd-analyze", 0),
])
def test_061_to_070_only_journal_source_is_correlated(source, expected):
    old, new = record("old"), record("new")
    new.events = [event("new", source=source)]
    result = correlate(old, new)
    assert result["summary"]["candidate_events_in_window"] == expected
    assert result["skipped_events"]["candidate"].get("non_journal_source", 0) == (
        0 if expected else 1
    )


@pytest.mark.parametrize("count_before,count_after,expected_delta", [
    (0, 1, 1), (0, 2, 2), (1, 2, 1), (1, 3, 2), (2, 2, 0),
    (3, 1, -2), (5, 4, -1), (2, 5, 3), (7, 7, 0), (4, 0, -4),
])
def test_071_to_080_signature_frequency_delta_matrix(count_before, count_after, expected_delta):
    old, new = record("old"), record("new")
    old.events = [event("old") for _ in range(count_before)]
    new.events = [event("new") for _ in range(count_after)]
    result = correlate(old, new)
    actual = result["event_deltas"][0]["delta_count"] if result["event_deltas"] else 0
    assert actual == expected_delta
    assert result["summary"]["findings_total"] == (1 if expected_delta > 0 else 0)


@pytest.mark.parametrize("severity,minimum,expected", [
    ("info", "warning", 0), ("warning", "warning", 1), ("error", "warning", 1),
    ("info", "error", 0), ("warning", "error", 0), ("error", "error", 1),
    ("info", "info", 1), ("warning", "info", 1), ("error", "info", 1),
    ("unknown", "info", 0),
])
def test_081_to_090_end_to_end_minimum_severity_filter(severity, minimum, expected):
    old, new = record("old"), record("new")
    new.events = [event("new", severity=severity)]
    result = correlate(old, new, minimum_severity=minimum)
    assert result["summary"]["candidate_events_in_window"] == expected


@pytest.mark.parametrize("window", [
    -1, -0.001, float("nan"), float("inf"), float("-inf"),
    "15", True, None, [], {},
])
def test_091_to_100_invalid_window_matrix(window):
    old, new = record("old"), record("new")
    with pytest.raises(ValueError):
        correlate(old, new, window_seconds=window)


def test_correlation_only_emits_increased_error_signatures_with_offsets():
    old, new = record("old"), record("new")
    old.events = [event("old", timestamp=9.0, message="PID=10 worker failed")]
    new.events = [
        event("new", timestamp=9.5, message="PID=20 worker failed"),
        event("new", timestamp=10.5, message="PID=21 worker failed"),
    ]
    result = correlate(old, new, window_seconds=2.0)
    assert result["summary"]["new_error_signatures"] == 1
    finding = result["findings"][0]
    assert finding["kind"] == "journal_error_near_activation"
    assert finding["severity"] == "warning"
    assert finding["evidence"]["baseline_count"] == 1
    assert finding["evidence"]["candidate_count"] == 2
    assert finding["evidence"]["baseline_offsets"]["median_seconds"] == -1.0
    assert finding["evidence"]["candidate_offsets"]["median_seconds"] == 0.0
    assert finding["evidence"]["association"] == "within_unit_activation_window"
    assert "not causal proof" in finding["message"]


def test_correlation_excludes_historical_boot_chain_snapshots():
    old, new = record("old"), record("new")
    old.platform["collection_context"] = {"historical_journal_selection": True}
    result = correlate(old, new)
    assert result["status"] == "insufficient_data"
    assert result["availability"]["critical_chains"]["available"] is False


def test_correlation_excludes_event_with_wrong_embedded_boot_id():
    old, new = record("old"), record("new")
    new.events = [event("not-new")]
    result = correlate(old, new)
    assert result["skipped_events"]["candidate"]["boot_id_mismatch"] == 1


def test_correlation_counts_events_without_unit_or_shared_chain_membership():
    old, new = record("old"), record("new")
    new.events = [event("new", unit=None), event("new", unit="other.service")]
    result = correlate(old, new)
    assert result["summary"]["candidate_events_in_window"] == 0
    assert result["skipped_events"]["candidate"]["unit_not_shared_by_both_chains"] == 2


def test_correlation_excludes_events_outside_activation_window():
    old, new = record("old"), record("new")
    new.events = [event("new", timestamp=30.1)]
    result = correlate(old, new, window_seconds=5.0)
    assert result["summary"]["candidate_events_in_window"] == 0
    assert result["skipped_events"]["candidate"]["outside_activation_window"] == 1


def test_correlation_does_not_increase_confidence_on_different_hosts():
    old, new = record("old"), record("new")
    new.hostname = "different-host"
    new.events = [event("new")]
    result = correlate(old, new)
    assert result["host_relation"] == "different_hosts"
    assert result["findings"][0]["confidence"] == "low"


def test_correlation_sorts_findings_deterministically():
    old, new = record("old"), record("new")
    new.events = [event("new", message="zeta failed"), event("new", message="alpha failed")]
    first = correlate(old, new)
    second = correlate(old, new)
    assert [x["evidence"]["message_signature"] for x in first["findings"]] == [
        x["evidence"]["message_signature"] for x in second["findings"]
    ]


def test_correlation_respects_finding_output_cap():
    old, new = record("old"), record("new")
    new.events = [event("new", message=f"failure signature {index}") for index in range(8)]
    result = correlate(old, new, max_findings=3)
    assert result["summary"]["findings_total"] == 8
    assert result["summary"]["findings_returned"] == 3
    assert result["summary"]["findings_truncated"] is True


def test_correlation_reports_warning_signatures_as_informational_findings():
    old, new = record("old"), record("new")
    new.events = [event("new", severity="warning", message="slow dependency warning")]
    result = correlate(old, new)
    assert result["summary"]["new_warning_signatures"] == 1
    assert result["findings"][0]["kind"] == "journal_warning_near_activation"
    assert result["findings"][0]["severity"] == "info"


def test_correlation_reports_missing_journal_and_chain_availability():
    old, new = record("old"), record("new")
    old.sources["journal"] = {"status": "unavailable"}
    result = correlate(old, new)
    assert result["status"] == "insufficient_data"
    assert result["availability"]["baseline_journal"]["reason"] == "unavailable"
    assert result["findings"] == []



def test_correlation_requires_known_distinct_boot_ids():
    old, new = record("old"), record("unknown")
    result = correlate(old, new)
    assert result["status"] == "insufficient_data"
    assert result["availability"]["distinct_boots"]["reason"] == "same_boot_id"


def test_correlation_rejects_same_boot_comparison():
    old, new = record("same"), record("same")
    result = correlate(old, new)
    assert result["status"] == "insufficient_data"
