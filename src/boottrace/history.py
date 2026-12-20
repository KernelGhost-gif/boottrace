"""Robust multi-boot trend analysis with deterministic bootstrap intervals."""

from __future__ import annotations

import hashlib
import json
import math
import random
from collections import Counter, defaultdict
from statistics import median
from typing import Any, Iterable

from boottrace.correlation import normalize_message
from boottrace.model import BootRecord

_SCHEMA_VERSION = 1


def _finite(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except (OverflowError, ValueError):
        return False


def _historical(record: BootRecord) -> bool:
    context = record.platform.get("collection_context", {})
    return bool(context.get("historical_journal_selection")) if isinstance(context, dict) else False


def _configuration(record: BootRecord) -> dict[str, Any]:
    os_release = record.platform.get("os_release", {})
    os_id = os_release.get("ID") if isinstance(os_release, dict) else None
    return {
        "hostname": record.hostname or "unknown",
        "kernel_release": record.kernel.get("release", "unknown"),
        "init_system": record.init_system or "unknown",
        "architecture": record.platform.get("architecture", "unknown"),
        "os_id": os_id or "unknown",
        "boot_parameters": sorted(set(str(x) for x in record.boot_parameters)),
    }


def _configuration_id(configuration: dict[str, Any]) -> str:
    encoded = json.dumps(configuration, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def _percentile(sorted_values: list[float], probability: float) -> float:
    if not sorted_values:
        raise ValueError("percentile requires at least one value")
    position = (len(sorted_values) - 1) * probability
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return sorted_values[lower]
    fraction = position - lower
    return sorted_values[lower] * (1.0 - fraction) + sorted_values[upper] * fraction


def bootstrap_median_difference(
    baseline: list[float],
    candidate: list[float],
    *,
    confidence_level: float = 0.95,
    iterations: int = 1000,
    seed: int = 0,
) -> dict[str, float]:
    """Bootstrap the independent-sample median difference (candidate minus baseline)."""
    if not baseline or not candidate:
        raise ValueError("baseline and candidate samples must both be non-empty")
    if any(not _finite(x) for x in baseline + candidate):
        raise ValueError("bootstrap samples must contain only finite numbers")
    if not _finite(confidence_level) or not 0.5 < confidence_level < 1.0:
        raise ValueError("confidence_level must be greater than 0.5 and less than 1.0")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or not 100 <= iterations <= 100000:
        raise ValueError("iterations must be an integer from 100 to 100000")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an integer")

    rng = random.Random(seed)
    draws: list[float] = []
    for _ in range(iterations):
        old_sample = [baseline[rng.randrange(len(baseline))] for _ in baseline]
        new_sample = [candidate[rng.randrange(len(candidate))] for _ in candidate]
        draws.append(float(median(new_sample)) - float(median(old_sample)))
    draws.sort()
    tail = (1.0 - confidence_level) / 2.0
    return {
        "lower": _percentile(draws, tail),
        "upper": _percentile(draws, 1.0 - tail),
        "iterations": float(iterations),
        "confidence_level": confidence_level,
    }


def _metric_values(record: BootRecord) -> dict[str, dict[str, Any]]:
    values: dict[str, dict[str, Any]] = {}
    for stage, duration in record.stage_durations.items():
        if _finite(duration) and duration >= 0:
            key = f"stage:{stage}"
            values[key] = {"kind": "stage_duration", "subject": stage, "unit": "seconds", "value": float(duration)}

    for unit, details in record.services.items():
        duration = details.get("duration_seconds") if isinstance(details, dict) else None
        if _finite(duration) and duration >= 0:
            key = f"service:{unit}:duration"
            values[key] = {"kind": "service_duration", "subject": unit, "unit": "seconds", "value": float(duration)}

    if not _historical(record) and isinstance(record.critical_chain, list):
        for row in record.critical_chain:
            if not isinstance(row, dict):
                continue
            unit_name = row.get("unit")
            if not isinstance(unit_name, str) or not unit_name:
                continue
            activation = row.get("activated_at_seconds")
            duration = row.get("activation_duration_seconds")
            if _finite(activation) and activation >= 0:
                key = (
                    "critical_chain:target_activation"
                    if row is record.critical_chain[0]
                    else f"critical_chain:{unit_name}:activation"
                )
                values[key] = {
                    "kind": "critical_chain_activation",
                    "subject": unit_name,
                    "unit": "seconds",
                    "value": float(activation),
                }
            if _finite(duration) and duration >= 0:
                key = f"critical_chain:{unit_name}:duration"
                values[key] = {
                    "kind": "critical_chain_unit_duration",
                    "subject": unit_name,
                    "unit": "seconds",
                    "value": float(duration),
                }

    anchors: dict[str, float] = {}
    if not _historical(record) and isinstance(record.critical_chain, list):
        for row in record.critical_chain:
            if isinstance(row, dict):
                name, activation = row.get("unit"), row.get("activated_at_seconds")
                if isinstance(name, str) and name and _finite(activation) and activation >= 0:
                    anchors[name] = float(activation)

    journal_counts: Counter[tuple[str, str, str, str, str]] = Counter()
    for event in record.events:
        if getattr(event, "source", None) != "journal":
            continue
        severity = getattr(event, "severity", "info")
        if severity not in {"warning", "error"}:
            continue
        unit_name = getattr(event, "unit", None)
        timestamp = getattr(event, "timestamp", None)
        if not isinstance(unit_name, str) or unit_name not in anchors or not _finite(timestamp) or timestamp < 0:
            continue
        metadata = getattr(event, "metadata", {})
        metadata = metadata if isinstance(metadata, dict) else {}
        if metadata.get("timestamp_confidence") == "unavailable":
            continue
        event_boot_id = metadata.get("boot_id")
        if record.boot_id not in {"", "unknown"} and event_boot_id != record.boot_id:
            continue
        if abs(float(timestamp) - anchors[unit_name]) > 15.0:
            continue
        signature = (
            unit_name,
            str(getattr(event, "name", "journal_message")),
            severity,
            str(getattr(event, "stage", "userspace")),
            normalize_message(getattr(event, "message", "")),
        )
        journal_counts[signature] += 1

    for signature, count in journal_counts.items():
        encoded = json.dumps(signature, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]
        unit_name, event_name, severity, stage, message = signature
        key = f"journal_signature:{digest}"
        values[key] = {
            "kind": "journal_signature_count",
            "subject": unit_name,
            "unit": "occurrences",
            "value": float(count),
            "signature": {
                "unit": unit_name,
                "event_name": event_name,
                "severity": severity,
                "stage": stage,
                "message": message[:240],
            },
        }
    return values


def _theil_sen_slope(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    slopes = [
        (values[right] - values[left]) / (right - left)
        for left in range(len(values))
        for right in range(left + 1, len(values))
    ]
    return float(median(slopes)) if slopes else None


def _outlier_summary(values: list[float], boot_ids: list[str]) -> dict[str, Any]:
    if not values:
        return {"median": None, "mad": None, "outliers": []}
    centre = float(median(values))
    deviations = [abs(value - centre) for value in values]
    mad = float(median(deviations))
    outliers = []
    for boot_id, value in zip(boot_ids, values):
        score = (0.67448975 * (value - centre) / mad) if mad > 0 else (math.inf if value != centre else 0.0)
        if abs(score) > 3.5:
            outliers.append({
                "boot_id": boot_id,
                "value": value,
                "modified_z_score": score if math.isfinite(score) else None,
                "reason": "zero_mad_deviation" if mad == 0 else "modified_z_score_above_3_5",
            })
    return {"median": centre, "mad": mad, "outliers": outliers}


def _metric_report(
    metric_id: str,
    descriptor: dict[str, Any],
    records: list[BootRecord],
    baseline_window: int,
    candidate_window: int,
    *,
    min_samples: int,
    absolute_threshold: float,
    relative_threshold: float,
    confidence_level: float,
    bootstrap_iterations: int,
    seed: int,
    metric_cache: dict[str, dict[str, dict[str, Any]]],
) -> dict[str, Any]:
    baseline_records = records[-(candidate_window + baseline_window):-candidate_window]
    candidate_records = records[-candidate_window:]
    baseline_values: list[float] = []
    candidate_values: list[float] = []
    baseline_ids: list[str] = []
    candidate_ids: list[str] = []
    for item in baseline_records:
        value = metric_cache.get(item.boot_id, {}).get(metric_id)
        if value is None and descriptor["kind"] == "journal_signature_count":
            source_details = item.sources.get("journal", {})
            if isinstance(source_details, dict) and source_details.get("status") == "collected":
                value = {**descriptor, "value": 0.0}
        if value is not None:
            baseline_values.append(value["value"])
            baseline_ids.append(item.boot_id)
    for item in candidate_records:
        value = metric_cache.get(item.boot_id, {}).get(metric_id)
        if value is None and descriptor["kind"] == "journal_signature_count":
            source_details = item.sources.get("journal", {})
            if isinstance(source_details, dict) and source_details.get("status") == "collected":
                value = {**descriptor, "value": 0.0}
        if value is not None:
            candidate_values.append(value["value"])
            candidate_ids.append(item.boot_id)

    enough = len(baseline_values) >= min_samples and len(candidate_values) >= min_samples
    report: dict[str, Any] = {
        "metric_id": metric_id,
        "kind": descriptor["kind"],
        "subject": descriptor["subject"],
        "unit": descriptor["unit"],
        **({"signature": descriptor["signature"]} if "signature" in descriptor else {}),
        "status": "analyzed" if enough else "insufficient_samples",
        "sample_counts": {
            "baseline": len(baseline_values), "candidate": len(candidate_values),
            "required_per_window": min_samples,
        },
        "baseline": {
            "boot_ids": baseline_ids,
            "median": float(median(baseline_values)) if baseline_values else None,
            "values": baseline_values,
        },
        "candidate": {
            "boot_ids": candidate_ids,
            "median": float(median(candidate_values)) if candidate_values else None,
            "values": candidate_values,
        },
        "change": None,
        "outliers": _outlier_summary(candidate_values, candidate_ids),
        "trend": {
            "candidate_theil_sen_slope_per_boot": _theil_sen_slope(candidate_values),
        },
        "classification": "insufficient_data" if not enough else "stable",
    }
    if not enough:
        return report

    old_median = float(median(baseline_values))
    new_median = float(median(candidate_values))
    delta = new_median - old_median
    relative = delta / old_median if old_median > 0 else None
    material = (
        delta >= absolute_threshold
        and (old_median == 0 or (relative is not None and relative >= relative_threshold))
    )
    key = int(hashlib.sha256(f"{seed}:{metric_id}".encode()).hexdigest()[:16], 16)
    interval = bootstrap_median_difference(
        baseline_values, candidate_values,
        confidence_level=confidence_level,
        iterations=bootstrap_iterations,
        seed=key,
    )
    positive_ci = interval["lower"] > 0
    exceedances = sum(
        value > old_median and (value - old_median) >= absolute_threshold
        for value in candidate_values
    )
    persistence = exceedances / len(candidate_values) if candidate_values else 0.0
    if material and positive_ci and persistence >= (2.0 / 3.0):
        classification = "persistent_regression"
    elif material and positive_ci:
        classification = "possible_regression"
    elif interval["upper"] < 0 and delta < 0:
        classification = "improvement"
    elif interval["lower"] <= 0 <= interval["upper"]:
        classification = "uncertain_change" if delta != 0 else "stable"
    else:
        classification = "below_threshold"
    if len(baseline_values) >= 5 and len(candidate_values) >= 5 and interval["lower"] > 0:
        confidence = "high"
    elif interval["lower"] > 0 and len(baseline_values) >= 3 and len(candidate_values) >= 3:
        confidence = "medium"
    else:
        confidence = "low"
    report["change"] = {
        "baseline_median": old_median,
        "candidate_median": new_median,
        "delta": delta,
        "relative_change": relative,
        "absolute_threshold": absolute_threshold,
        "relative_threshold": relative_threshold,
        "confidence_interval": interval,
        "interval_excludes_zero": positive_ci or interval["upper"] < 0,
        "candidate_persistence_fraction": persistence,
        "confidence": confidence,
    }
    report["classification"] = classification
    return report


def analyze_history(
    records: Iterable[BootRecord],
    *,
    baseline_window: int = 5,
    candidate_window: int = 3,
    min_samples: int = 3,
    absolute_threshold: float = 1.0,
    relative_threshold: float = 0.15,
    confidence_level: float = 0.95,
    bootstrap_iterations: int = 1000,
    seed: int = 0,
    max_metrics_per_cohort: int = 500,
) -> dict[str, Any]:
    """Analyze ordered boot snapshots as configuration-aware repeated measurements."""
    if not isinstance(baseline_window, int) or isinstance(baseline_window, bool) or baseline_window < 1:
        raise ValueError("baseline_window must be a positive integer")
    if not isinstance(candidate_window, int) or isinstance(candidate_window, bool) or candidate_window < 1:
        raise ValueError("candidate_window must be a positive integer")
    if not isinstance(min_samples, int) or isinstance(min_samples, bool) or min_samples < 2:
        raise ValueError("min_samples must be an integer of at least 2")
    for label, value in (("absolute_threshold", absolute_threshold), ("relative_threshold", relative_threshold)):
        if not _finite(value) or value < 0:
            raise ValueError(f"{label} must be finite and non-negative")
    if not _finite(confidence_level) or not 0.5 < confidence_level < 1.0:
        raise ValueError("confidence_level must be greater than 0.5 and less than 1.0")
    if not isinstance(bootstrap_iterations, int) or isinstance(bootstrap_iterations, bool) or not 100 <= bootstrap_iterations <= 100000:
        raise ValueError("bootstrap_iterations must be an integer from 100 to 100000")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an integer")
    if not isinstance(max_metrics_per_cohort, int) or isinstance(max_metrics_per_cohort, bool) or not 1 <= max_metrics_per_cohort <= 10000:
        raise ValueError("max_metrics_per_cohort must be an integer from 1 to 10000")

    input_records = list(records)
    cohorts: dict[str, dict[str, Any]] = {}
    excluded: list[dict[str, str]] = []
    seen_boot_ids: set[str] = set()
    accepted = 0
    for record in input_records:
        if not isinstance(record, BootRecord):
            excluded.append({"boot_id": "unknown", "reason": "invalid_record_type"})
            continue
        if _historical(record):
            excluded.append({"boot_id": record.boot_id, "reason": "historical_journal_selection"})
            continue
        if not record.boot_id or record.boot_id == "unknown":
            excluded.append({"boot_id": record.boot_id or "unknown", "reason": "unknown_boot_id"})
            continue
        if record.boot_id in seen_boot_ids:
            excluded.append({"boot_id": record.boot_id, "reason": "duplicate_boot_id"})
            continue
        seen_boot_ids.add(record.boot_id)
        configuration = _configuration(record)
        cohort_id = _configuration_id(configuration)
        cohort = cohorts.setdefault(cohort_id, {
            "configuration": configuration,
            "records": [],
        })
        cohort["records"].append(record)
        accepted += 1

    cohort_reports: list[dict[str, Any]] = []
    for cohort_id, cohort in sorted(cohorts.items()):
        cohort_records = cohort["records"]
        descriptors: dict[str, dict[str, Any]] = {}
        metric_cache = {record.boot_id: _metric_values(record) for record in cohort_records}
        for record in cohort_records:
            for metric_id, descriptor in metric_cache[record.boot_id].items():
                descriptors.setdefault(metric_id, {
                    "kind": descriptor["kind"],
                    "subject": descriptor["subject"],
                    "unit": descriptor["unit"],
                    **({"signature": descriptor["signature"]} if "signature" in descriptor else {}),
                })
        all_metric_ids = sorted(descriptors)
        metric_ids = all_metric_ids[:max_metrics_per_cohort]
        metric_reports = [
            _metric_report(
                metric_id, descriptors[metric_id], cohort_records,
                baseline_window, candidate_window,
                min_samples=min_samples,
                absolute_threshold=absolute_threshold,
                relative_threshold=relative_threshold,
                confidence_level=confidence_level,
                bootstrap_iterations=bootstrap_iterations,
                seed=seed,
                metric_cache=metric_cache,
            )
            for metric_id in metric_ids
        ]
        regressions = [item for item in metric_reports if item["classification"] == "persistent_regression"]
        possible = [item for item in metric_reports if item["classification"] == "possible_regression"]
        improvements = [item for item in metric_reports if item["classification"] == "improvement"]
        cohort_reports.append({
            "cohort_id": cohort_id,
            "configuration": cohort["configuration"],
            "boot_ids": [record.boot_id for record in cohort_records],
            "sample_count": len(cohort_records),
            "status": (
                "analyzed"
                if len(cohort_records) >= baseline_window + candidate_window
                else "insufficient_boots"
            ),
            "metrics": metric_reports,
            "summary": {
                "metrics_analyzed": sum(item["status"] == "analyzed" for item in metric_reports),
                "metrics_insufficient": sum(item["status"] != "analyzed" for item in metric_reports),
                "metrics_available": len(all_metric_ids),
                "metrics_reported": len(metric_reports),
                "metrics_truncated": len(all_metric_ids) > len(metric_reports),
                "persistent_regressions": len(regressions),
                "possible_regressions": len(possible),
                "improvements": len(improvements),
                "outlier_count": sum(len(item["outliers"]["outliers"]) for item in metric_reports),
            },
        })

    cohort_reports.sort(key=lambda item: (
        -item["summary"]["persistent_regressions"],
        -item["sample_count"],
        item["cohort_id"],
    ))
    return {
        "schema_version": _SCHEMA_VERSION,
        "parameters": {
            "baseline_window": baseline_window,
            "candidate_window": candidate_window,
            "min_samples": min_samples,
            "absolute_threshold": absolute_threshold,
            "relative_threshold": relative_threshold,
            "confidence_level": confidence_level,
            "bootstrap_iterations": bootstrap_iterations,
            "seed": seed,
            "max_metrics_per_cohort": max_metrics_per_cohort,
        },
        "input_count": len(input_records),
        "accepted_count": accepted,
        "excluded": excluded,
        "cohorts": cohort_reports,
        "summary": {
            "cohort_count": len(cohort_reports),
            "analyzed_cohorts": sum(item["status"] == "analyzed" for item in cohort_reports),
            "persistent_regressions": sum(item["summary"]["persistent_regressions"] for item in cohort_reports),
            "possible_regressions": sum(item["summary"]["possible_regressions"] for item in cohort_reports),
            "improvements": sum(item["summary"]["improvements"] for item in cohort_reports),
            "outlier_count": sum(item["summary"]["outlier_count"] for item in cohort_reports),
        },
        "interpretation": (
            "Each configuration cohort is analyzed independently. Confidence intervals are "
            "deterministic percentile bootstrap intervals for the difference in sample medians. "
            "Persistent regressions require a positive interval, configured absolute and relative "
            "thresholds, and an elevated candidate-window observation in at least two thirds of "
            "valid candidate samples. MAD outliers are advisory. Journal signatures are counted "
            "only when a warning/error event names a critical-chain unit and falls within 15 seconds "
            "of its measured activation. Correlation does not establish causation."
        ),
    }
