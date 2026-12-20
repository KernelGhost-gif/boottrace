"""Command-line interface for boottrace."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from boottrace import __version__
from boottrace.analysis import compare, diagnose, fingerprint, timeline
from boottrace.collectors import collect_all
from boottrace.history import analyze_history
from boottrace.report import (
    write_history_html_report, write_history_json_report,
    write_html_report, write_json_report,
)
from boottrace.storage import DEFAULT_STORE, list_snapshots, load_record, store_record


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="boottrace",
        description="Read-only Linux boot observability, diagnostics, and regression analysis.",
        epilog="Boottrace never writes EFI variables, bootloader configuration, or kernel parameters.",
    )
    parser.add_argument("--version", action="version", version=f"boottrace {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="Collect data sources and save a boot snapshot")
    collect.add_argument("--boot", default="0", help="journalctl boot selector (default: current boot, 0)")
    collect.add_argument("--store-dir", type=Path, default=DEFAULT_STORE)
    collect.add_argument("--output", type=Path, help="also write the collected snapshot to this JSON path")
    collect.add_argument("--json", action="store_true", help="print machine-readable JSON")

    for name, help_text in (("inspect", "Inspect one saved boot snapshot"),
                            ("timeline", "Display normalized boot events"),
                            ("fingerprint", "Generate a stable boot configuration fingerprint")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("snapshot", nargs="?", default="latest", help="boot ID, JSON path, or latest")
        command.add_argument("--store-dir", type=Path, default=DEFAULT_STORE)
        command.add_argument("--json", action="store_true")

    diagnostic = sub.add_parser("diagnose", help="Rank evidence-backed boot problems and collection gaps")
    diagnostic.add_argument("snapshot", nargs="?", default="latest", help="boot ID, JSON path, or latest")
    diagnostic.add_argument("--store-dir", type=Path, default=DEFAULT_STORE)
    diagnostic.add_argument("--slow-unit-seconds", type=float, default=5.0, metavar="SECONDS")
    diagnostic.add_argument("--json", action="store_true")

    compare_parser = sub.add_parser("compare", help="Compare two boot snapshots")
    compare_parser.add_argument("boot_a")
    compare_parser.add_argument("boot_b")
    compare_parser.add_argument("--store-dir", type=Path, default=DEFAULT_STORE)
    compare_parser.add_argument("--absolute-threshold", type=float, default=1.0, metavar="SECONDS")
    compare_parser.add_argument("--relative-threshold", type=float, default=0.15, metavar="FRACTION")
    compare_parser.add_argument(
        "--journal-window-seconds", type=float, default=15.0, metavar="SECONDS",
        help="monotonic journal-event window around unit activation (default: 15)",
    )
    compare_parser.add_argument(
        "--journal-min-severity", choices=("info", "warning", "error"), default="warning",
        help="minimum journal severity to correlate (default: warning)",
    )
    compare_parser.add_argument("--json", action="store_true")

    regress = sub.add_parser("regressions", help="Analyze the latest two snapshots or two selected boots")
    regress.add_argument("baseline", nargs="?")
    regress.add_argument("candidate", nargs="?")
    regress.add_argument("--store-dir", type=Path, default=DEFAULT_STORE)
    regress.add_argument("--absolute-threshold", type=float, default=1.0, metavar="SECONDS")
    regress.add_argument("--relative-threshold", type=float, default=0.15, metavar="FRACTION")
    regress.add_argument(
        "--journal-window-seconds", type=float, default=15.0, metavar="SECONDS",
        help="monotonic journal-event window around unit activation (default: 15)",
    )
    regress.add_argument(
        "--journal-min-severity", choices=("info", "warning", "error"), default="warning",
        help="minimum journal severity to correlate (default: warning)",
    )
    regress.add_argument("--json", action="store_true")

    history = sub.add_parser("history", help="Analyze repeated boots with robust trend statistics")
    history.add_argument("--store-dir", type=Path, default=DEFAULT_STORE)
    history.add_argument("--limit", type=int, default=24, help="number of most recent snapshots to analyze")
    history.add_argument("--baseline-window", type=int, default=5, help="older boots in the comparison window")
    history.add_argument("--candidate-window", type=int, default=3, help="newer boots in the comparison window")
    history.add_argument("--min-samples", type=int, default=3, help="minimum valid measurements in each window")
    history.add_argument("--absolute-threshold", type=float, default=1.0, metavar="SECONDS")
    history.add_argument("--relative-threshold", type=float, default=0.15, metavar="FRACTION")
    history.add_argument("--confidence-level", type=float, default=0.95)
    history.add_argument("--bootstrap-iterations", type=int, default=1000)
    history.add_argument("--seed", type=int, default=0, help="deterministic bootstrap seed")
    history.add_argument("--json", action="store_true", help="print machine-readable JSON")
    history.add_argument("--output", type=Path, help="write a standalone history report")
    history.add_argument("--format", choices=("html", "json"), default="html")

    report = sub.add_parser("report", help="Generate a standalone HTML/SVG or JSON report")
    report.add_argument("snapshot", nargs="?", default="latest")
    report.add_argument("--baseline", help="optional baseline boot ID or JSON path for regression section")
    report.add_argument("--store-dir", type=Path, default=DEFAULT_STORE)
    report.add_argument("--format", choices=("html", "json"), default="html")
    report.add_argument("--output", type=Path, default=Path("boottrace-report.html"))

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            record = collect_all(boot=args.boot)
            saved = store_record(record, args.store_dir)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(json.dumps(record.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
                try:
                    args.output.chmod(0o600)
                except OSError:
                    pass
            if args.json:
                _emit(record.to_dict())
            else:
                print(f"Collected boot {record.boot_id} on {record.hostname}")
                print(f"Saved: {saved}")
                print(f"Events: {len(record.events)} · sources: {len(record.sources)} · init: {record.init_system}")
                for warning in record.warnings:
                    print(f"WARNING: {warning}")
            return 0

        if args.command == "inspect":
            record = load_record(args.snapshot, args.store_dir)
            if args.json:
                _emit(record.to_dict())
            else:
                _print_inspect(record)
            return 0

        if args.command == "timeline":
            record = load_record(args.snapshot, args.store_dir)
            data = timeline(record)
            if args.json:
                _emit(data)
            else:
                _print_timeline(data)
            return 0

        if args.command == "fingerprint":
            record = load_record(args.snapshot, args.store_dir)
            data = fingerprint(record)
            if args.json:
                _emit(data)
            else:
                print(f"SHA-256: {data['digest']}")
                print(f"Kernel: {data['kernel'].get('release', 'unknown')} · Init: {data['init_system']}")
                print(f"Drivers: {len(data['drivers'])} · Services: {len(data['services'])}")
            return 0

        if args.command == "diagnose":
            record = load_record(args.snapshot, args.store_dir)
            data = diagnose(record, slow_unit_seconds=args.slow_unit_seconds)
            if args.json:
                _emit(data)
            else:
                _print_diagnosis(data)
            return 1 if data["summary"]["errors"] else 0

        if args.command in {"compare", "regressions"}:
            if args.command == "compare":
                old = load_record(args.boot_a, args.store_dir)
                new = load_record(args.boot_b, args.store_dir)
            elif args.baseline and args.candidate:
                old = load_record(args.baseline, args.store_dir)
                new = load_record(args.candidate, args.store_dir)
            elif not args.baseline and not args.candidate:
                snapshots = list_snapshots(args.store_dir)
                if len(snapshots) < 2:
                    raise FileNotFoundError("At least two snapshots are required; run 'boottrace collect' after separate boots.")
                old = load_record(snapshots[-2])
                new = load_record(snapshots[-1])
            else:
                raise ValueError("Provide both baseline and candidate, or neither.")
            data = compare(
                old, new,
                absolute_threshold=args.absolute_threshold,
                relative_threshold=args.relative_threshold,
                journal_window_seconds=args.journal_window_seconds,
                journal_minimum_severity=args.journal_min_severity,
            )
            if args.json:
                _emit(data)
            else:
                _print_regressions(data)
            return 1 if data["summary"]["errors"] else 0

        if args.command == "history":
            if args.limit < 1:
                raise ValueError("history limit must be at least 1")
            snapshots = list_snapshots(args.store_dir)
            records = [load_record(path) for path in snapshots[-args.limit:]]
            options = {
                "baseline_window": args.baseline_window,
                "candidate_window": args.candidate_window,
                "min_samples": args.min_samples,
                "absolute_threshold": args.absolute_threshold,
                "relative_threshold": args.relative_threshold,
                "confidence_level": args.confidence_level,
                "bootstrap_iterations": args.bootstrap_iterations,
                "seed": args.seed,
            }
            if args.output:
                output = (
                    write_history_html_report(records, args.output, **options)
                    if args.format == "html"
                    else write_history_json_report(records, args.output, **options)
                )
                print(output)
                result = analyze_history(records, **options)
            else:
                result = analyze_history(records, **options)
                if args.json:
                    _emit(result)
                else:
                    _print_history(result)
            return 1 if result["summary"]["persistent_regressions"] else 0

        if args.command == "report":
            record = load_record(args.snapshot, args.store_dir)
            baseline = load_record(args.baseline, args.store_dir) if args.baseline else None
            output = write_html_report(record, args.output, baseline) if args.format == "html" \
                else write_json_report(record, args.output, baseline)
            print(output)
            return 0
    except (OSError, ValueError) as exc:
        print(f"boottrace: error: {exc}", file=sys.stderr)
        return 2
    parser.error("unknown command")
    return 2


def _emit(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))


def _print_inspect(record: Any) -> None:
    print(f"Boot {record.boot_id} · {record.hostname}")
    print(f"Kernel: {record.kernel.get('release', 'unknown')} · Init: {record.init_system}")
    print(f"Captured: {record.captured_at} · Events: {len(record.events)}")
    print(f"Drivers: {len(record.drivers)} · Services: {len(record.services)} · Failed: "
          f"{sum(bool(item.get('failed') or item.get('active') == 'failed') for item in record.services.values())}")
    print("Sources:")
    for source, details in sorted(record.sources.items()):
        print(f"  {source}: {details.get('status', 'unknown')}")
    for warning in record.warnings:
        print(f"WARNING: {warning}")


def _print_timeline(data: dict[str, Any]) -> None:
    print(f"Timeline for boot {data['boot_id']} ({data['hostname']})")
    for event in data["events"]:
        stamp = "   --   " if event.get("timestamp") is None else f"{event['timestamp']:8.3f}s"
        name = event.get("unit") or event.get("name") or "event"
        message = event.get("message", "").replace("\n", " ")
        print(f"{stamp} [{event.get('stage', 'unknown')}] {name}: {message[:140]}")
    if data["critical_chain"]:
        print("Critical dependency chain:")
        for item in data["critical_chain"]:
            print(f"  {item['unit']} @ {item.get('activated_at_seconds')}s "
                  f"+ {item.get('activation_duration_seconds')}s -> {item.get('dependency') or 'root'}")
    for anomaly in data["anomalies"]:
        print(f"ANOMALY: {anomaly}")


def _print_regressions(data: dict[str, Any]) -> None:
    print(f"Baseline {data['baseline']['boot_id']} -> candidate {data['candidate']['boot_id']}")
    print(f"Findings: {data['summary']['count']} ({data['summary']['errors']} errors, "
          f"{data['summary']['warnings']} warnings)")
    for item in data["regressions"]:
        print(f"[{item['severity'].upper()}] {item['kind']}: {item['message']}")
    if not data["regressions"]:
        print("No regressions detected at the configured thresholds.")
    chain = data.get("critical_chain_comparison", {})
    if chain:
        print(f"Critical-chain comparison: {chain.get('status', 'unknown')}")
        if chain.get("status") == "comparable":
            summary = chain.get("summary", {})
            target = chain.get("target", {})
            print(
                f"  Target: {target.get('baseline') or 'unknown'} → "
                f"{target.get('candidate') or 'unknown'}"
            )
            print(
                f"  Units added/removed: {summary.get('added_units', 0)}/"
                f"{summary.get('removed_units', 0)} · dependency edges added/removed: "
                f"{summary.get('added_dependency_edges', 0)}/"
                f"{summary.get('removed_dependency_edges', 0)}"
            )
            target_timing = chain.get("timing", {}).get("target_activation")
            if target_timing:
                print(
                    f"  Target activation: {target_timing['before_seconds']:.2f}s → "
                    f"{target_timing['after_seconds']:.2f}s "
                    f"({target_timing['delta_seconds']:+.2f}s)"
                )
            else:
                print("  Target activation timing: unavailable or target changed")
        else:
            availability = chain.get("availability", {})
            print(
                "  Insufficient comparable data: "
                f"baseline={availability.get('baseline', {}).get('reason')}, "
                f"candidate={availability.get('candidate', {}).get('reason')}"
            )
    journal = data.get("journal_correlation", {})
    if journal:
        print(f"Journal correlation: {journal.get('status', 'unknown')}")
        summary = journal.get("summary", {})
        if journal.get("status") == "comparable":
            print(
                f"  Shared units: {summary.get('shared_units_analyzed', 0)} · "
                f"events in activation windows: "
                f"{summary.get('baseline_events_in_window', 0)} → "
                f"{summary.get('candidate_events_in_window', 0)}"
            )
            print(
                f"  Increased error/warning signatures: "
                f"{summary.get('new_error_signatures', 0)}/"
                f"{summary.get('new_warning_signatures', 0)}"
            )
        else:
            print("  Journal event correlation unavailable for this snapshot pair.")



def _print_history(data: dict[str, Any]) -> None:
    summary = data["summary"]
    print(
        f"History: {data['accepted_count']} accepted / {data['input_count']} input snapshots · "
        f"{summary['cohort_count']} configuration cohort(s)"
    )
    print(
        f"Persistent regressions: {summary['persistent_regressions']} · "
        f"possible: {summary['possible_regressions']} · improvements: {summary['improvements']} · "
        f"MAD outliers: {summary['outlier_count']}"
    )
    for cohort in data["cohorts"]:
        config = cohort["configuration"]
        print(
            f"\n[{cohort['status']}] {config['hostname']} · kernel "
            f"{config['kernel_release']} · init {config['init_system']} · "
            f"{cohort['sample_count']} boot(s)"
        )
        for metric in cohort["metrics"]:
            if metric["classification"] in {"stable", "below_threshold", "insufficient_data"}:
                continue
            change = metric.get("change") or {}
            interval = change.get("confidence_interval") or {}
            print(
                f"  [{metric['classification']}] {metric['metric_id']}: "
                f"{change.get('delta', 0.0):+.3f} {metric['unit']} "
                f"(CI {interval.get('lower', 0.0):+.3f} to {interval.get('upper', 0.0):+.3f})"
            )
        if cohort["summary"]["metrics_insufficient"]:
            print(f"  Metrics with insufficient coverage: {cohort['summary']['metrics_insufficient']}")
    for item in data["excluded"]:
        print(f"EXCLUDED {item['boot_id']}: {item['reason']}")
    print(data["interpretation"])


def _print_diagnosis(data: dict[str, Any]) -> None:
    boot = data["boot"]
    summary = data["summary"]
    print(f"Diagnosis for boot {boot['boot_id']} on {boot['hostname']}")
    print(
        f"Findings: {summary['count']} ({summary['errors']} errors, "
        f"{summary['warnings']} warnings, {summary['info']} informational)"
    )
    if not data["findings"]:
        print("No actionable findings from the available evidence.")
        return
    for finding in data["findings"]:
        print(
            f"[{finding['severity'].upper()} · {finding['confidence']}] "
            f"{finding['kind']} · {finding['subject']}: {finding['message']}"
        )
        print(f"  Recommendation: {finding['recommendation']}")
    print(data["interpretation"])
