import json
from pathlib import Path

from boottrace.model import BootEvent, BootRecord
from boottrace.report import (
    write_history_html_report, write_history_json_report,
    write_html_report, write_json_report,
)
from boottrace.storage import load_record, store_record


def test_snapshot_roundtrip_and_private_permissions(tmp_path: Path):
    record = BootRecord.empty("boot-123", "host")
    record.events.append(BootEvent("init", 0.1, "kernel", "dmesg"))
    location = store_record(record, tmp_path)
    assert load_record("latest", tmp_path).boot_id == "boot-123"
    assert load_record("boot-123", tmp_path).events[0].name == "init"
    if hasattr(location.stat(), "st_mode"):
        assert location.stat().st_mode & 0o077 == 0
        assert tmp_path.stat().st_mode & 0o077 == 0


def test_invalid_snapshot_identifier_rejected(tmp_path: Path):
    try:
        load_record("../etc/passwd", tmp_path)
    except ValueError:
        pass
    else:
        raise AssertionError("path traversal identifier accepted")


def test_malicious_latest_pointer_rejected(tmp_path: Path):
    (tmp_path / "latest.json").write_text('{"snapshot":"../../etc/passwd.json"}')
    try:
        load_record("latest", tmp_path)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("latest pointer traversal accepted")


def test_html_and_json_reports(tmp_path: Path):
    record = BootRecord.empty("report-1", "machine")
    record.kernel = {"release": "6.8.0"}
    record.stage_durations = {"kernel": 2.5}
    record.critical_chain = [
        {
            "unit": "slow.service", "activated_at_seconds": 1.0,
            "activation_duration_seconds": 6.0, "dependency": None,
        },
    ]
    record.sources["systemd_critical_chain"] = {"status": "collected"}
    record.events = [
        BootEvent("kernel_message", 0.5, "kernel", "dmesg", message="hello <world>"),
        BootEvent("service_failure", None, "services", "systemctl", message="unit failed"),
    ]
    html_file = write_html_report(record, tmp_path / "report.html")
    json_file = write_json_report(record, tmp_path / "report.json")
    html_text = html_file.read_text()
    assert "<svg" in html_text
    assert "hello &lt;world&gt;" in html_text
    assert "Observations without timestamps" in html_text
    assert "Evidence-based diagnosis" in html_text
    assert "unit failed" in html_text
    assert "no timestamp" not in html_text
    assert html_file.stat().st_mode & 0o077 == 0
    payload = json.loads(json_file.read_text())
    assert payload["fingerprint"]["algorithm"] == "sha256"
    assert payload["diagnostics"]["boot"]["boot_id"] == "report-1"
    assert any(
        item["kind"] == "critical_chain_delay_candidate"
        for item in payload["diagnostics"]["findings"]
    )
    assert payload["timeline"]["events"][0]["name"] == "kernel_message"



def test_html_report_renders_cross_boot_critical_chain_comparison(tmp_path: Path):
    baseline = BootRecord.empty("baseline", "machine")
    candidate = BootRecord.empty("candidate", "machine")
    baseline.critical_chain = [
        {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": "network.service"},
        {"unit": "network.service", "activation_duration_seconds": 2.0, "dependency": None},
    ]
    candidate.critical_chain = [
        {"unit": "default.target", "activated_at_seconds": 25.0, "dependency": "network.service"},
        {"unit": "network.service", "activation_duration_seconds": 5.0, "dependency": None},
    ]
    baseline.sources["systemd_critical_chain"] = {"status": "collected"}
    candidate.sources["systemd_critical_chain"] = {"status": "collected"}
    output = write_html_report(candidate, tmp_path / "comparison.html", baseline)
    rendered = output.read_text()
    assert "Critical-chain comparison" in rendered
    assert "critical_chain_target_delay" in rendered
    assert "critical_chain_unit_delay" in rendered



def test_json_report_embeds_journal_correlation_between_boots(tmp_path: Path):
    baseline = BootRecord.empty("old-json-correlation", "host")
    candidate = BootRecord.empty("new-json-correlation", "host")
    for record in (baseline, candidate):
        record.critical_chain = [{"unit": "default.target", "activated_at_seconds": 20.0}]
        record.sources["systemd_critical_chain"] = {"status": "collected"}
        record.sources["journal"] = {"status": "collected"}
    output = write_json_report(candidate, tmp_path / "correlation.json", baseline)
    payload = json.loads(output.read_text())
    assert payload["comparison"]["journal_correlation"]["status"] == "comparable"


def test_html_report_embeds_journal_correlation_between_boots(tmp_path: Path):
    baseline = BootRecord.empty("old-html-correlation", "host")
    candidate = BootRecord.empty("new-html-correlation", "host")
    for record in (baseline, candidate):
        record.critical_chain = [{"unit": "default.target", "activated_at_seconds": 20.0}]
        record.sources["systemd_critical_chain"] = {"status": "collected"}
        record.sources["journal"] = {"status": "collected"}
    output = write_html_report(candidate, tmp_path / "correlation.html", baseline)
    assert "Journal-to-dependency correlation" in output.read_text()



def test_multi_boot_history_report_writers_are_private_and_serializable(tmp_path: Path):
    records = []
    for index, value in enumerate([10.0, 10.0, 10.0, 15.0, 15.0, 15.0]):
        record = BootRecord.empty(f"history-report-{index}", "host")
        record.kernel = {"release": "6.8.1"}
        record.init_system = "systemd"
        record.platform = {"architecture": "x86_64", "os_release": {"ID": "linux"}}
        record.stage_durations["userspace"] = value
        records.append(record)
    html_path = write_history_html_report(
        records, tmp_path / "history.html", baseline_window=3,
        candidate_window=3, bootstrap_iterations=100,
    )
    assert "Persistent regressions" in html_path.read_text()
    assert html_path.stat().st_mode & 0o077 == 0
    json_path = write_history_json_report(
        records, tmp_path / "history.json", baseline_window=3,
        candidate_window=3, bootstrap_iterations=100,
    )
    payload = json.loads(json_path.read_text())
    assert payload["summary"]["persistent_regressions"] == 1
    assert json_path.stat().st_mode & 0o077 == 0
