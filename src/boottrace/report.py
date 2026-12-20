"""Self-contained HTML and SVG reports."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Iterable

from boottrace.history import analyze_history

from boottrace.analysis import compare, diagnose, fingerprint, timeline
from boottrace.model import BootRecord

MAX_SVG_EVENTS = 2000


def write_json_report(record: BootRecord, output: Path, baseline: BootRecord | None = None) -> Path:
    payload: dict[str, Any] = {
        "boot": record.to_dict(), "timeline": timeline(record), "fingerprint": fingerprint(record),
        "diagnostics": diagnose(record),
    }
    if baseline is not None:
        payload["comparison"] = compare(baseline, record)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8")
    _restrict_file(output)
    return output


def write_html_report(record: BootRecord, output: Path, baseline: BootRecord | None = None) -> Path:
    data = timeline(record)
    events = data["events"]
    timed_events = [event for event in events if event.get("timestamp") is not None]
    untimed_events = [event for event in events if event.get("timestamp") is None]
    visible_events = timed_events[:MAX_SVG_EVENTS]
    known_times = [float(event["timestamp"]) for event in visible_events]
    maximum = max(known_times, default=1.0)
    maximum = max(maximum, 0.001)
    width, left, right = 1000, 170, 30
    axis_width = width - left - right
    rows: list[str] = []
    for index, event in enumerate(visible_events):
        name = html.escape(str(event.get("unit") or event.get("name", "event")))
        message = html.escape(str(event.get("message", "")))
        stage = html.escape(str(event.get("stage", "unknown")))
        stamp = float(event["timestamp"])
        position = left + max(0, min(1, stamp / maximum)) * axis_width
        color = "#c2410c" if event.get("severity") == "error" else "#2563eb"
        y = 46 + index * 27
        rows.append(
            f'<g><title>{message}</title>'
            f'<text x="8" y="{y + 4}" class="label">{name[:28]}</text>'
            f'<line x1="{left}" y1="{y}" x2="{position:.1f}" y2="{y}" stroke="#d1d5db"/>'
            f'<circle cx="{position:.1f}" cy="{y}" r="5" fill="{color}"/>'
            f'<text x="{min(position + 10, width - 155):.1f}" y="{y - 3}" class="label">{stamp:.3f}s · {stage}</text></g>'
        )
    svg_height = max(90, 60 + len(visible_events) * 27)
    svg = (
        f'<svg viewBox="0 0 {width} {svg_height}" role="img" aria-label="Timestamped boot events" '
        f'xmlns="http://www.w3.org/2000/svg"><line x1="{left}" y1="24" x2="{width-right}" y2="24" '
        f'stroke="#6b7280"/><text x="{left}" y="15" class="axis">0s</text>'
        f'<text x="{width-right-45}" y="15" class="axis">{maximum:.2f}s</text>{"".join(rows)}</svg>'
    )
    if not visible_events:
        svg = '<p class="muted">No timestamped events were collected. No positions have been inferred.</p>'
    truncated = len(timed_events) > len(visible_events)
    svg_note = (
        f'<p class="muted">Showing {len(visible_events)} of {len(timed_events)} timestamped events.</p>'
        if truncated else ""
    )

    untimed_rows = "".join(
        f"<tr><td>{html.escape(str(event.get('name', 'event')))}</td>"
        f"<td>{html.escape(str(event.get('stage', 'unknown')))}</td>"
        f"<td>{html.escape(str(event.get('source', 'unknown')))}</td>"
        f"<td>{html.escape(str(event.get('message', '')))}</td></tr>"
        for event in untimed_events
    ) or '<tr><td colspan="4">No untimed observations.</td></tr>'

    failed = [
        name for name, details in record.services.items()
        if details.get("failed") or details.get("active") == "failed"
    ]
    stage_rows = "".join(
        f"<tr><td>{html.escape(stage)}</td><td>{duration:.3f}s</td></tr>"
        for stage, duration in sorted(record.stage_durations.items())
    ) or '<tr><td colspan="2">No explicit stage duration data available.</td></tr>'
    failure_html = "".join(f"<li>{html.escape(name)}</li>" for name in sorted(failed)) or "<li>None reported</li>"
    warning_html = "".join(f"<li>{html.escape(item)}</li>" for item in record.warnings) or "<li>None</li>"
    chain_html = "".join(
        f"<li><code>{html.escape(str(item.get('unit', 'unknown')))}</code>"
        f" — active at {item.get('activated_at_seconds')}s; activation duration "
        f"{item.get('activation_duration_seconds')}s; depends on "
        f"{html.escape(str(item.get('dependency') or 'none'))}</li>"
        for item in record.critical_chain
    ) or "<li>No critical-chain data available.</li>"
    compare_html = ""
    if baseline is not None:
        comparison = compare(baseline, record)
        chain_payload = comparison.get("critical_chain_comparison", {})
        journal_payload = comparison.get("journal_correlation", {})
        compare_html = (
            f"<h2>Regression analysis</h2><p>{comparison['summary']['count']} finding(s); "
            f"{comparison['summary']['errors']} error(s), {comparison['summary']['warnings']} warning(s).</p>"
            f"<h3>Critical-chain comparison</h3>"
            f"<pre>{html.escape(json.dumps(chain_payload, indent=2, sort_keys=True, allow_nan=False))}</pre>"
            f"<h3>Journal-to-dependency correlation</h3>"
            f"<pre>{html.escape(json.dumps(journal_payload, indent=2, sort_keys=True, allow_nan=False))}</pre>"
            f"<h3>Regression findings</h3>"
            f"<pre>{html.escape(json.dumps(comparison['regressions'], indent=2, allow_nan=False))}</pre>"
        )
    fingerprint_data = fingerprint(record)
    diagnostic_data = diagnose(record)
    diagnostic_rows = "".join(
        f"<li><strong>[{html.escape(item['severity'].upper())} · {html.escape(item['confidence'])}] "
        f"{html.escape(item['kind'])} — {html.escape(item['subject'])}</strong>: "
        f"{html.escape(item['message'])}<br><span class=\"muted\">Recommendation: "
        f"{html.escape(item['recommendation'])}</span></li>"
        for item in diagnostic_data["findings"]
    ) or "<li>No actionable findings from the available evidence.</li>"
    diagnostic_summary = diagnostic_data["summary"]
    coverage = record.completeness.get("stage_assessment", {})
    doc = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Boottrace report · {html.escape(record.boot_id)}</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,sans-serif}}body{{max-width:1100px;margin:2rem auto;padding:0 1rem;line-height:1.5}}
header,section{{border:1px solid #8885;border-radius:12px;padding:1rem;margin:1rem 0}}h1{{margin:.2rem 0}}.muted{{opacity:.72}}
svg{{width:100%;height:auto;overflow:visible}}.label{{font:12px system-ui;fill:currentColor}}.axis{{font:11px system-ui;fill:currentColor}}
table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;border-bottom:1px solid #8885;padding:.4rem;vertical-align:top}}
code,pre{{overflow-wrap:anywhere}}pre{{white-space:pre-wrap}}td:nth-child(4){{max-width:55rem}}
</style></head><body>
<header><h1>Boottrace</h1><div class="muted">Read-only boot observation report</div>
<p>Host: <strong>{html.escape(record.hostname)}</strong> · Kernel: <strong>{html.escape(str(record.kernel.get('release','unknown')))}</strong></p>
<p>Boot ID: <code>{html.escape(record.boot_id)}</code> · Init: <strong>{html.escape(record.init_system)}</strong></p>
<p>Captured: {html.escape(record.captured_at)}</p></header>
<section><h2>Boot timeline</h2><p class="muted">Only events with measured source timestamps receive a plotted position.</p>{svg}{svg_note}</section>
<section><h2>Observations without timestamps</h2><p class="muted">These entries are deliberately kept outside the time axis.</p>
<table><thead><tr><th>Event</th><th>Stage</th><th>Source</th><th>Message</th></tr></thead><tbody>{untimed_rows}</tbody></table></section>
<section><h2>Reported stage durations</h2><table><thead><tr><th>Stage</th><th>Duration</th></tr></thead><tbody>{stage_rows}</tbody></table></section>
<section><h2>Evidence-based diagnosis</h2><p>{diagnostic_summary['count']} finding(s): {diagnostic_summary['errors']} errors, {diagnostic_summary['warnings']} warnings, {diagnostic_summary['info']} informational.</p><ul>{diagnostic_rows}</ul>
<p class="muted">{html.escape(diagnostic_data['interpretation'])}</p>
<h2>Failed services</h2><ul>{failure_html}</ul><h2>Critical dependency chain</h2><ol>{chain_html}</ol>
<h2>Collector warnings</h2><ul>{warning_html}</ul></section>
<section><h2>Stage evidence coverage</h2><pre>{html.escape(json.dumps(coverage, indent=2, sort_keys=True))}</pre>
<h2>Collector status</h2><pre>{html.escape(json.dumps(record.sources, indent=2, sort_keys=True))}</pre>
<h2>Measurement caveats</h2><ul><li>Firmware and bootloader timings are shown only when explicitly supplied by a collector.</li>
<li>Journal and dmesg timestamps are relative to boot when the source exposes monotonic time.</li>
<li>Missing sources are unavailable, not assumed to have completed successfully.</li></ul></section>
<section><h2>Boot fingerprint</h2><p><code>{fingerprint_data['digest']}</code></p></section>
{compare_html}
</body></html>"""
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(doc, encoding="utf-8")
    _restrict_file(output)
    return output


def _restrict_file(path: Path) -> None:
    try:
        path.chmod(0o600)
    except OSError:
        pass



def write_history_json_report(
    records: Iterable[BootRecord], output: Path, **options: Any,
) -> Path:
    """Write a private machine-readable multi-boot trend report."""
    payload = analyze_history(records, **options)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    _restrict_file(output)
    return output


def write_history_html_report(
    records: Iterable[BootRecord], output: Path, **options: Any,
) -> Path:
    """Write a standalone HTML report of cohort statistics and regression findings."""
    payload = analyze_history(records, **options)
    rows: list[str] = []
    for cohort in payload["cohorts"]:
        host = html.escape(str(cohort["configuration"].get("hostname", "unknown")))
        for metric in cohort["metrics"]:
            change = metric.get("change") or {}
            interval = change.get("confidence_interval") or {}
            cells = (
                host,
                html.escape(str(metric["metric_id"])),
                html.escape(str(metric["classification"])),
                _history_number(change.get("baseline_median")),
                _history_number(change.get("candidate_median")),
                _history_number(change.get("delta")),
                _history_number(interval.get("lower")) + " to " + _history_number(interval.get("upper")),
            )
            rows.append("<tr>" + "".join("<td>" + cell + "</td>" for cell in cells) + "</tr>")
            if len(rows) >= 2000:
                break
        if len(rows) >= 2000:
            break
    if not rows:
        rows.append('<tr><td colspan="7">No analyzable repeated-boot metrics are available.</td></tr>')

    summary = payload["summary"]
    replacements = {
        "__INPUT_COUNT__": str(payload["input_count"]),
        "__ACCEPTED_COUNT__": str(payload["accepted_count"]),
        "__EXCLUDED_COUNT__": str(len(payload["excluded"])),
        "__COHORT_COUNT__": str(summary["cohort_count"]),
        "__PERSISTENT_COUNT__": str(summary["persistent_regressions"]),
        "__POSSIBLE_COUNT__": str(summary["possible_regressions"]),
        "__IMPROVEMENT_COUNT__": str(summary["improvements"]),
        "__OUTLIER_COUNT__": str(summary["outlier_count"]),
        "__ROWS__": "".join(rows),
        "__BODY__": html.escape(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False)),
        "__INTERPRETATION__": html.escape(payload["interpretation"]),
    }
    document = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Boottrace · Multi-boot history</title>
<style>
:root { color-scheme: light dark; font-family: system-ui, sans-serif; }
body { max-width: 1200px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
section { border: 1px solid #8885; border-radius: 12px; padding: 1rem; margin: 1rem 0; }
table { border-collapse: collapse; width: 100%; font-variant-numeric: tabular-nums; }
td, th { text-align: left; border-bottom: 1px solid #8885; padding: .45rem; vertical-align: top; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; }
.muted { opacity: .7; }
</style></head><body>
<h1>Boottrace · Multi-boot history</h1>
<p class="muted">Repeated observations, configuration-aware cohorts and bootstrap intervals.</p>
<section><h2>Summary</h2>
<p>Snapshots: __INPUT_COUNT__ · accepted: __ACCEPTED_COUNT__ · excluded: __EXCLUDED_COUNT__</p>
<p>Cohorts: __COHORT_COUNT__ · persistent regressions: __PERSISTENT_COUNT__ · possible regressions: __POSSIBLE_COUNT__ · improvements: __IMPROVEMENT_COUNT__ · MAD outliers: __OUTLIER_COUNT__</p></section>
<section><h2>Metric trends</h2>
<table><thead><tr><th>Host</th><th>Metric</th><th>Classification</th><th>Baseline median</th><th>Candidate median</th><th>Delta</th><th>Bootstrap CI</th></tr></thead>
<tbody>__ROWS__</tbody></table>
<p class="muted">Showing at most 2,000 metric rows. The full structured result is included below.</p></section>
<section><h2>Full analysis data</h2><pre>__BODY__</pre></section>
<section><h2>Interpretation</h2><p>__INTERPRETATION__</p></section>
</body></html>"""
    for marker, value in replacements.items():
        document = document.replace(marker, value)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(document, encoding="utf-8")
    _restrict_file(output)
    return output

def _history_number(value: Any) -> str:
    if not isinstance(value, (int, float)):
        return "—"
    return f"{value:.3f}"
