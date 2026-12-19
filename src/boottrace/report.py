"""Self-contained HTML and SVG reports."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from boottrace.analysis import compare, fingerprint, timeline
from boottrace.model import BootRecord


def write_json_report(record: BootRecord, output: Path, baseline: BootRecord | None = None) -> Path:
    payload: dict[str, Any] = {
        "boot": record.to_dict(), "timeline": timeline(record), "fingerprint": fingerprint(record),
    }
    if baseline:
        payload["comparison"] = compare(baseline, record)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _restrict_file(output)
    return output


def write_html_report(record: BootRecord, output: Path, baseline: BootRecord | None = None) -> Path:
    data = timeline(record)
    events = data["events"]
    known_times = [event["timestamp"] for event in events if event.get("timestamp") is not None]
    maximum = max(known_times, default=1.0)
    maximum = max(maximum, 0.001)
    width, left, right = 1000, 170, 30
    axis_width = width - left - right
    rows: list[str] = []
    for index, event in enumerate(events):
        name = html.escape(str(event.get("unit") or event.get("name", "event")))
        message = html.escape(str(event.get("message", "")))
        stage = html.escape(str(event.get("stage", "unknown")))
        stamp = event.get("timestamp")
        if stamp is None:
            position = left
            time_label = "no timestamp"
            dash = ' stroke-dasharray="4 4"'
        else:
            position = left + max(0, min(1, float(stamp) / maximum)) * axis_width
            time_label = f"{float(stamp):.3f}s"
            dash = ""
        color = "#c2410c" if event.get("severity") == "error" else "#2563eb"
        y = 46 + index * 27
        rows.append(
            f'<g><title>{message}</title>'
            f'<text x="8" y="{y + 4}" class="label">{name[:28]}</text>'
            f'<line x1="{left}" y1="{y}" x2="{position:.1f}" y2="{y}" stroke="#d1d5db"/>'
            f'<circle cx="{position:.1f}" cy="{y}" r="5" fill="{color}"{dash}/>'
            f'<text x="{min(position + 10, width - 155):.1f}" y="{y - 3}" class="label">{time_label} · {stage}</text></g>'
        )
    svg_height = max(90, 60 + len(events) * 27)
    svg = (f'<svg viewBox="0 0 {width} {svg_height}" role="img" aria-label="Boot timeline" '
           f'xmlns="http://www.w3.org/2000/svg"><line x1="{left}" y1="24" x2="{width-right}" y2="24" '
           f'stroke="#6b7280"/><text x="{left}" y="15" class="axis">0s</text>'
           f'<text x="{width-right-45}" y="15" class="axis">{maximum:.2f}s</text>{"".join(rows)}</svg>')
    failed = [name for name, details in record.services.items() if details.get("failed") or details.get("active") == "failed"]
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
    if baseline:
        report = compare(baseline, record)
        compare_html = f"<h2>Regression analysis</h2><p>{report['summary']['count']} finding(s); " \
                       f"{report['summary']['errors']} error(s), {report['summary']['warnings']} warning(s).</p>" \
                       f"<pre>{html.escape(json.dumps(report['regressions'], indent=2))}</pre>"
    fingerprint_data = fingerprint(record)
    doc = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Boottrace report · {html.escape(record.boot_id)}</title>
<style>
:root{{color-scheme:light dark;font-family:system-ui,sans-serif}}body{{max-width:1100px;margin:2rem auto;padding:0 1rem;line-height:1.5}}
header,section{{border:1px solid #8885;border-radius:12px;padding:1rem;margin:1rem 0}}h1{{margin:.2rem 0}}.muted{{opacity:.72}}
svg{{width:100%;height:auto;overflow:visible}}.label{{font:12px system-ui;fill:currentColor}}.axis{{font:11px system-ui;fill:currentColor}}
table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;border-bottom:1px solid #8885;padding:.4rem}}
code,pre{{overflow-wrap:anywhere}}pre{{white-space:pre-wrap}}.pill{{display:inline-block;border:1px solid #8888;border-radius:99px;padding:.1rem .55rem;margin:.15rem}}
</style></head><body>
<header><h1>Boottrace</h1><div class="muted">Read-only boot observation report</div>
<p>Host: <strong>{html.escape(record.hostname)}</strong> · Kernel: <strong>{html.escape(str(record.kernel.get('release','unknown')))}</strong></p>
<p>Boot ID: <code>{html.escape(record.boot_id)}</code> · Init: <strong>{html.escape(record.init_system)}</strong></p>
<p>Captured: {html.escape(record.captured_at)}</p></header>
<section><h2>Boot timeline</h2><p class="muted">Dots are timestamped observations; entries without timestamps are anchored at the origin and dashed.</p>{svg}</section>
<section><h2>Reported stage durations</h2><table><thead><tr><th>Stage</th><th>Duration</th></tr></thead><tbody>{stage_rows}</tbody></table></section>
<section><h2>Failed services</h2><ul>{failure_html}</ul><h2>Critical dependency chain</h2><ol>{chain_html}</ol>
<h2>Diagnostics</h2><ul>{warning_html}</ul></section>
<section><h2>Collection coverage</h2><pre>{html.escape(json.dumps(record.sources, indent=2, sort_keys=True))}</pre>
<h2>Measurement caveats</h2><ul><li>Firmware and bootloader timings are shown only when explicitly supplied by a collector.</li>
<li>Journal and dmesg timestamps are relative to boot when the source exposes monotonic time.</li>
<li>Missing sources are unavailable, not assumed to have completed successfully.</li></ul></section>
<section><h2>Boot fingerprint</h2><p><code>{fingerprint_data['digest']}</code></p></section>
{compare_html}
</body></html>'''
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(doc, encoding="utf-8")
    _restrict_file(output)
    return output


def _restrict_file(path: Path) -> None:
    try:
        path.chmod(0o600)
    except OSError:
        pass
