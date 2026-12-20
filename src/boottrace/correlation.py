"""Evidence-bounded correlation of journal events with systemd boot dependencies."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from statistics import median
from typing import Any

from boottrace.model import BootRecord

_SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_HEX = re.compile(r"\b0x[0-9a-f]+\b", re.I)
_CLOCK = re.compile(r"\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b")
_PID = re.compile(r"\b(pid|process)\s*[=: ]\s*\d+\b", re.I)
_DURATION = re.compile(r"\b\d+(?:\.\d+)?\s*(?:milliseconds?|msec|ms|seconds?|secs?|s)\b", re.I)


def _finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except (OverflowError, ValueError):
        return False


def normalize_message(message: Any) -> str:
    """Normalize common volatile message fragments without removing diagnostic wording."""
    value = str(message or "").strip().lower()
    value = _UUID.sub("<uuid>", value)
    value = _HEX.sub("<hex>", value)
    value = _CLOCK.sub("<time>", value)
    value = _PID.sub(
        lambda match: f"{match.group(1).lower()}{'=' if '=' in match.group(0) else ' '}<pid>",
        value,
    )
    value = _DURATION.sub("<duration>", value)
    return re.sub(r"\s+", " ", value)


def severity_matches(severity: str, minimum: str = "warning") -> bool:
    """Return whether a known severity reaches the requested minimum."""
    if minimum not in _SEVERITY_ORDER:
        raise ValueError("minimum journal severity must be info, warning, or error")
    return severity in _SEVERITY_ORDER and _SEVERITY_ORDER[severity] >= _SEVERITY_ORDER[minimum]


def classify_activation_window(offset_seconds: float, window_seconds: float = 15.0) -> str:
    """Classify event time relative to activation using an inclusive time window."""
    if not _finite_number(offset_seconds) or not _finite_number(window_seconds) or window_seconds < 0:
        raise ValueError("activation offsets and windows must be finite; window must be non-negative")
    if offset_seconds < -window_seconds or offset_seconds > window_seconds:
        return "outside_window"
    if offset_seconds == 0:
        return "at_activation"
    return "pre_activation" if offset_seconds < 0 else "post_activation"


def _historical(record: BootRecord) -> bool:
    context = record.platform.get("collection_context", {})
    return bool(context.get("historical_journal_selection")) if isinstance(context, dict) else False


def _chain_anchors(record: BootRecord) -> dict[str, float | None]:
    if _historical(record) or not isinstance(record.critical_chain, list):
        return {}
    result: dict[str, float | None] = {}
    for row in record.critical_chain:
        if not isinstance(row, dict):
            continue
        unit = row.get("unit")
        if not isinstance(unit, str) or not unit.strip() or unit in result:
            continue
        timestamp = row.get("activated_at_seconds")
        result[unit] = float(timestamp) if _finite_number(timestamp) and timestamp >= 0 else None
    return result


def _source_available(record: BootRecord, name: str) -> tuple[bool, str | None]:
    raw = record.sources.get(name, {})
    details = raw if isinstance(raw, dict) else {}
    status = details.get("status")
    if status in {"collected", "partial"}:
        return True, None
    if status in {"unavailable", "tools_missing", "not_present", "skipped_historical_boot", "not_running"}:
        return False, str(status)
    has_events = any(getattr(event, "source", None) == name for event in record.events)
    return (True, None) if has_events else (False, str(status or "not_collected"))


def _collect_windowed_events(
    record: BootRecord,
    anchors: dict[str, float | None],
    *,
    window_seconds: float,
    minimum_severity: str,
) -> tuple[dict[tuple[str, str, str, str, str], list[float]], dict[str, int], dict[str, int]]:
    grouped: dict[tuple[str, str, str, str, str], list[float]] = defaultdict(list)
    skipped: Counter[str] = Counter()
    per_unit: Counter[str] = Counter()
    for event in record.events:
        if getattr(event, "source", None) != "journal":
            skipped["non_journal_source"] += 1
            continue
        severity = getattr(event, "severity", "info")
        if not severity_matches(severity, minimum_severity):
            skipped["below_severity_threshold"] += 1
            continue
        timestamp = getattr(event, "timestamp", None)
        if not _finite_number(timestamp) or timestamp < 0:
            skipped["invalid_or_missing_timestamp"] += 1
            continue
        metadata = getattr(event, "metadata", {})
        metadata = metadata if isinstance(metadata, dict) else {}
        if metadata.get("timestamp_confidence") == "unavailable":
            skipped["invalid_or_missing_timestamp"] += 1
            continue
        event_boot_id = metadata.get("boot_id")
        if (
            isinstance(event_boot_id, str) and event_boot_id
            and record.boot_id not in {"", "unknown"}
            and event_boot_id != record.boot_id
        ):
            skipped["boot_id_mismatch"] += 1
            continue
        unit = getattr(event, "unit", None)
        if not isinstance(unit, str) or unit not in anchors:
            skipped["unit_not_shared_by_both_chains"] += 1
            continue
        anchor = anchors[unit]
        if anchor is None:
            skipped["unit_activation_time_unavailable"] += 1
            continue
        offset = float(timestamp) - anchor
        if classify_activation_window(offset, window_seconds) == "outside_window":
            skipped["outside_activation_window"] += 1
            continue
        signature = (
            unit, str(getattr(event, "name", "journal_message")), str(severity),
            str(getattr(event, "stage", "userspace")),
            normalize_message(getattr(event, "message", "")),
        )
        grouped[signature].append(offset)
        per_unit[unit] += 1
    return dict(grouped), dict(skipped), dict(per_unit)


def _offset_summary(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    ordered = sorted(values)
    return {
        "minimum_seconds": ordered[0],
        "median_seconds": float(median(ordered)),
        "maximum_seconds": ordered[-1],
    }


def compare_journal_evidence(
    baseline: BootRecord,
    candidate: BootRecord,
    chain_comparison: dict[str, Any],
    *,
    window_seconds: float = 15.0,
    minimum_severity: str = "warning",
    max_findings: int = 250,
) -> dict[str, Any]:
    """Compare unit-attributed journal signatures near shared chain-node activation.

    A temporal match is an association only. It is not proof that a log entry or
    dependency caused a boot delay.
    """
    if not _finite_number(window_seconds) or window_seconds < 0:
        raise ValueError("journal correlation window must be finite and non-negative")
    if not isinstance(max_findings, int) or isinstance(max_findings, bool) or not 1 <= max_findings <= 10000:
        raise ValueError("max journal findings must be an integer from 1 to 10000")
    if minimum_severity not in _SEVERITY_ORDER:
        raise ValueError("minimum journal severity must be info, warning, or error")

    baseline_anchors = _chain_anchors(baseline)
    candidate_anchors = _chain_anchors(candidate)
    common_units = sorted(set(baseline_anchors) & set(candidate_anchors))
    baseline_available, baseline_reason = _source_available(baseline, "journal")
    candidate_available, candidate_reason = _source_available(candidate, "journal")
    chain_available = (
        chain_comparison.get("status") == "comparable"
        and bool(baseline_anchors) and bool(candidate_anchors)
        and not _historical(baseline) and not _historical(candidate)
    )
    known_baseline_boot = baseline.boot_id not in {"", "unknown"}
    known_candidate_boot = candidate.boot_id not in {"", "unknown"}
    different_boots = (
        known_baseline_boot and known_candidate_boot
        and baseline.boot_id != candidate.boot_id
    )
    same_host = bool(baseline.hostname and baseline.hostname == candidate.hostname)
    availability = {
        "baseline_journal": {"available": baseline_available, "reason": baseline_reason},
        "candidate_journal": {"available": candidate_available, "reason": candidate_reason},
        "critical_chains": {
            "available": chain_available,
            "reason": None if chain_available else "critical_chain_data_not_comparable",
        },
        "distinct_boots": {
            "available": different_boots,
            "reason": None if different_boots else "same_boot_id",
        },
        "shared_chain_units": {
            "available": bool(common_units),
            "reason": None if common_units else "no_shared_chain_units",
        },
    }
    status = (
        "comparable"
        if baseline_available and candidate_available and chain_available and different_boots and common_units
        else "insufficient_data"
    )
    empty_summary = {
        "shared_units_analyzed": 0,
        "baseline_events_in_window": 0,
        "candidate_events_in_window": 0,
        "changed_signatures": 0,
        "new_error_signatures": 0,
        "new_warning_signatures": 0,
        "findings_total": 0,
        "findings_returned": 0,
        "findings_truncated": False,
    }
    if status != "comparable":
        return {
            "status": status,
            "availability": availability,
            "parameters": {
                "window_seconds": window_seconds,
                "minimum_severity": minimum_severity,
                "max_findings": max_findings,
            },
            "host_relation": "same_host" if same_host else "different_hosts",
            "shared_units": common_units,
            "unit_summary": [],
            "event_deltas": [],
            "findings": [],
            "skipped_events": {"baseline": {}, "candidate": {}},
            "summary": empty_summary,
            "interpretation": (
                "No journal-to-chain comparison was made because required boot, journal or "
                "shared critical-chain evidence was unavailable."
            ),
        }

    baseline_groups, baseline_skipped, baseline_per_unit = _collect_windowed_events(
        baseline, {unit: baseline_anchors[unit] for unit in common_units},
        window_seconds=window_seconds, minimum_severity=minimum_severity,
    )
    candidate_groups, candidate_skipped, candidate_per_unit = _collect_windowed_events(
        candidate, {unit: candidate_anchors[unit] for unit in common_units},
        window_seconds=window_seconds, minimum_severity=minimum_severity,
    )

    signatures = sorted(set(baseline_groups) | set(candidate_groups))
    event_deltas: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    new_error_signatures = 0
    new_warning_signatures = 0
    changed_edge_units: set[str] = set()
    dependency_edges = chain_comparison.get("dependency_edges", {})
    if isinstance(dependency_edges, dict):
        for edge_key in ("added", "removed"):
            for edge in dependency_edges.get(edge_key, []):
                if isinstance(edge, dict):
                    for unit in (edge.get("unit"), edge.get("dependency")):
                        if isinstance(unit, str):
                            changed_edge_units.add(unit)

    for signature in signatures:
        unit, event_name, severity, stage, message = signature
        before_offsets = baseline_groups.get(signature, [])
        after_offsets = candidate_groups.get(signature, [])
        before_count, after_count = len(before_offsets), len(after_offsets)
        if before_count == after_count:
            continue
        delta_count = after_count - before_count
        delta = {
            "unit": unit,
            "event_name": event_name,
            "severity": severity,
            "stage": stage,
            "message_signature": message[:300],
            "baseline_count": before_count,
            "candidate_count": after_count,
            "delta_count": delta_count,
            "baseline_offsets": _offset_summary(before_offsets),
            "candidate_offsets": _offset_summary(after_offsets),
            "chain_context": (
                "changed_dependency_edge_endpoint"
                if unit in changed_edge_units else "shared_chain_unit"
            ),
        }
        event_deltas.append(delta)
        if delta_count <= 0:
            continue
        if severity == "error":
            new_error_signatures += 1
            finding_severity = "warning"
            finding_kind = "journal_error_near_activation"
            description = "error-class"
        else:
            new_warning_signatures += 1
            finding_severity = "info"
            finding_kind = "journal_warning_near_activation"
            description = "warning-class"
        findings.append({
            "kind": finding_kind,
            "severity": finding_severity,
            "confidence": "medium" if same_host else "low",
            "subject": unit,
            "message": (
                f"A {description} journal signature increased by {delta_count} occurrence(s) "
                f"within {window_seconds:.1f}s of {unit} activation "
                f"({before_count} → {after_count}). Temporal association is not causal proof."
            ),
            "evidence": {
                **delta,
                "source": "journal",
                "window_seconds": window_seconds,
                "association": "within_unit_activation_window",
                "baseline_boot_id": baseline.boot_id,
                "candidate_boot_id": candidate.boot_id,
            },
            "recommendation": (
                f"Inspect the surrounding journal records for {unit} and its adjacent chain "
                "dependencies; verify ordering before attributing the boot delay."
            ),
        })

    event_deltas.sort(key=lambda item: (
        item["unit"], item["severity"], item["event_name"], item["message_signature"]
    ))
    findings.sort(key=lambda item: (
        0 if item["severity"] == "warning" else 1,
        item["subject"], item["kind"], item["evidence"]["message_signature"],
    ))
    per_unit = []
    for unit in common_units:
        per_unit.append({
            "unit": unit,
            "baseline_activation_seconds": baseline_anchors[unit],
            "candidate_activation_seconds": candidate_anchors[unit],
            "baseline_events_in_window": baseline_per_unit.get(unit, 0),
            "candidate_events_in_window": candidate_per_unit.get(unit, 0),
            "chain_context": (
                "changed_dependency_edge_endpoint"
                if unit in changed_edge_units else "shared_chain_unit"
            ),
        })

    findings_total = len(findings)
    returned_findings = findings[:max_findings]
    return {
        "status": status,
        "availability": availability,
        "parameters": {
            "window_seconds": window_seconds,
            "minimum_severity": minimum_severity,
            "max_findings": max_findings,
        },
        "host_relation": "same_host" if same_host else "different_hosts",
        "shared_units": common_units,
        "unit_summary": per_unit,
        "event_deltas": event_deltas[:max_findings * 4],
        "findings": returned_findings,
        "skipped_events": {"baseline": baseline_skipped, "candidate": candidate_skipped},
        "summary": {
            "shared_units_analyzed": len(common_units),
            "baseline_events_in_window": sum(baseline_per_unit.values()),
            "candidate_events_in_window": sum(candidate_per_unit.values()),
            "changed_signatures": len(event_deltas),
            "new_error_signatures": new_error_signatures,
            "new_warning_signatures": new_warning_signatures,
            "findings_total": findings_total,
            "findings_returned": len(returned_findings),
            "findings_truncated": findings_total > len(returned_findings),
        },
        "interpretation": (
            "Findings identify journal signatures that increased near activation of an exact "
            "shared systemd unit. Monotonic offsets are measured per boot; messages are normalized "
            "for common volatile fields. Correlation is temporal and unit-attributed, not causal "
            "proof. Parallel jobs, external waits and unobserved dependencies may explain the delay."
        ),
    }
