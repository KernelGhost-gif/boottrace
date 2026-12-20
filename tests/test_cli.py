import json
from pathlib import Path

from boottrace.cli import main
from boottrace.model import BootRecord
from boottrace.storage import store_record

import os


def test_cli_inspect_timeline_and_fingerprint(tmp_path: Path, capsys):
    record = BootRecord.empty("cli-boot", "host")
    record.kernel = {"release": "6.7"}
    store_record(record, tmp_path)
    assert main(["inspect", "latest", "--store-dir", str(tmp_path)]) == 0
    assert "cli-boot" in capsys.readouterr().out
    assert main(["fingerprint", "latest", "--store-dir", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["algorithm"] == "sha256"
    assert main(["timeline", "latest", "--store-dir", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["boot_id"] == "cli-boot"


def test_cli_reports_missing_snapshot(tmp_path: Path, capsys):
    assert main(["inspect", "missing", "--store-dir", str(tmp_path)]) == 2
    assert "Snapshot not found" in capsys.readouterr().err


def test_cli_compare_returns_nonzero_for_new_service_failure(tmp_path: Path, capsys):
    old = BootRecord.empty("old", "host")
    new = BootRecord.empty("new", "host")
    old.services = {"db.service": {"failed": False}}
    new.services = {"db.service": {"failed": True}}
    store_record(old, tmp_path)
    store_record(new, tmp_path)
    assert main(["compare", "old", "new", "--store-dir", str(tmp_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["errors"] == 1



def test_cli_diagnose_supports_text_and_json(tmp_path: Path, capsys):
    record = BootRecord.empty("diagnose-cli", "host")
    record.services = {
        "broken.service": {"active": "failed", "failed": True, "manager": "openrc"},
    }
    record.sources["service_inventory"] = {"status": "collected", "manager": "openrc"}
    store_record(record, tmp_path)

    assert main(["diagnose", "latest", "--store-dir", str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert "service_failure" in output
    assert "Recommendation:" in output

    assert main(["diagnose", "latest", "--store-dir", str(tmp_path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["errors"] == 1
    assert payload["findings"][0]["kind"] == "service_failure"


def test_cli_diagnose_rejects_bad_threshold(tmp_path: Path, capsys):
    record = BootRecord.empty("diagnose-threshold", "host")
    store_record(record, tmp_path)
    assert main(["diagnose", "latest", "--store-dir", str(tmp_path), "--slow-unit-seconds", "-1"]) == 2
    assert "slow-unit threshold" in capsys.readouterr().err



def test_cli_compare_text_includes_critical_chain_delta(tmp_path: Path, capsys):
    old = BootRecord.empty("old-chain", "host")
    new = BootRecord.empty("new-chain", "host")
    old.critical_chain = [
        {"unit": "default.target", "activated_at_seconds": 20.0, "dependency": None}
    ]
    new.critical_chain = [
        {"unit": "default.target", "activated_at_seconds": 25.0, "dependency": None}
    ]
    old.sources["systemd_critical_chain"] = {"status": "collected"}
    new.sources["systemd_critical_chain"] = {"status": "collected"}
    store_record(old, tmp_path)
    store_record(new, tmp_path)
    assert main(["compare", "old-chain", "new-chain", "--store-dir", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "Critical-chain comparison: comparable" in output
    assert "Target activation: 20.00s → 25.00s (+5.00s)" in output


def test_cli_compare_json_exposes_chain_diagnostics(tmp_path: Path, capsys):
    old = BootRecord.empty("old-json", "host")
    new = BootRecord.empty("new-json", "host")
    old.critical_chain = [{"unit": "default.target", "activated_at_seconds": 15.0}]
    new.critical_chain = [{"unit": "default.target", "activated_at_seconds": 19.0}]
    old.sources["systemd_critical_chain"] = {"status": "collected"}
    new.sources["systemd_critical_chain"] = {"status": "collected"}
    store_record(old, tmp_path)
    store_record(new, tmp_path)
    assert main(["compare", "old-json", "new-json", "--store-dir", str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["critical_chain_comparison"]["timing"]["target_activation"]["delta_seconds"] == 4.0



def test_cli_compare_accepts_journal_correlation_options(tmp_path: Path, capsys):
    old = BootRecord.empty("old-correlation", "host")
    new = BootRecord.empty("new-correlation", "host")
    for record in (old, new):
        record.critical_chain = [{"unit": "default.target", "activated_at_seconds": 20.0}]
        record.sources["systemd_critical_chain"] = {"status": "collected"}
        record.sources["journal"] = {"status": "collected"}
    store_record(old, tmp_path)
    store_record(new, tmp_path)
    assert main([
        "compare", "old-correlation", "new-correlation", "--store-dir", str(tmp_path),
        "--journal-window-seconds", "20", "--journal-min-severity", "error", "--json",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["journal_correlation"]["parameters"]["window_seconds"] == 20.0
    assert payload["journal_correlation"]["parameters"]["minimum_severity"] == "error"


def test_cli_regressions_accepts_journal_correlation_options(tmp_path: Path, capsys):
    old = BootRecord.empty("old-regressions", "host")
    new = BootRecord.empty("new-regressions", "host")
    for record in (old, new):
        record.critical_chain = [{"unit": "default.target", "activated_at_seconds": 20.0}]
        record.sources["systemd_critical_chain"] = {"status": "collected"}
        record.sources["journal"] = {"status": "collected"}
    store_record(old, tmp_path)
    store_record(new, tmp_path)
    assert main([
        "regressions", "old-regressions", "new-regressions", "--store-dir", str(tmp_path),
        "--journal-window-seconds", "8", "--journal-min-severity", "info", "--json",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["journal_correlation"]["parameters"]["window_seconds"] == 8.0
    assert payload["journal_correlation"]["parameters"]["minimum_severity"] == "info"



def test_cli_history_json_reports_persistent_regressions(tmp_path: Path, capsys):
    for index, value in enumerate([10.0, 10.0, 10.0, 15.0, 15.0, 15.0]):
        record = BootRecord.empty(f"history-{index}", "host")
        record.kernel = {"release": "6.8.1"}
        record.init_system = "systemd"
        record.platform = {"architecture": "x86_64", "os_release": {"ID": "linux"}}
        record.stage_durations["userspace"] = value
        path = store_record(record, tmp_path)
        os.utime(path, ns=(index * 1_000_000_000, index * 1_000_000_000))
    assert main([
        "history", "--store-dir", str(tmp_path), "--limit", "6",
        "--baseline-window", "3", "--candidate-window", "3",
        "--bootstrap-iterations", "100", "--json",
    ]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["persistent_regressions"] == 1
    assert payload["cohorts"][0]["metrics"][0]["classification"] == "persistent_regression"


def test_cli_history_validates_snapshot_limit(tmp_path: Path, capsys):
    assert main(["history", "--store-dir", str(tmp_path), "--limit", "0"]) == 2
    assert "history limit" in capsys.readouterr().err


def test_cli_history_writes_html_and_json_reports(tmp_path: Path, capsys):
    for index, value in enumerate([10.0, 10.0, 10.0, 12.0, 12.0, 12.0]):
        record = BootRecord.empty(f"history-report-{index}", "host")
        record.kernel = {"release": "6.8.1"}
        record.init_system = "systemd"
        record.platform = {"architecture": "x86_64", "os_release": {"ID": "linux"}}
        record.stage_durations["userspace"] = value
        path = store_record(record, tmp_path)
        os.utime(path, ns=(index * 1_000_000_000, index * 1_000_000_000))
    html_path = tmp_path / "history.html"
    assert main([
        "history", "--store-dir", str(tmp_path), "--limit", "6",
        "--baseline-window", "3", "--candidate-window", "3",
        "--bootstrap-iterations", "100", "--output", str(html_path),
    ]) == 1
    assert "Multi-boot history" in html_path.read_text()
    capsys.readouterr()
    json_path = tmp_path / "history-report.json"
    assert main([
        "history", "--store-dir", str(tmp_path), "--limit", "6",
        "--baseline-window", "3", "--candidate-window", "3",
        "--bootstrap-iterations", "100", "--format", "json", "--output", str(json_path),
    ]) == 1
    assert json.loads(json_path.read_text())["summary"]["persistent_regressions"] == 1
