from pathlib import Path

from boottrace.collectors.linux import _annotate_kernel_issues, parse_dmesg
from boottrace.collectors.systemd import parse_blame, parse_critical_chain, parse_systemd_time
from boottrace.analysis import timeline
from boottrace.model import BootRecord

FIXTURES = Path(__file__).parent / "fixtures"


def test_dmesg_parser_and_stage_classification():
    events = parse_dmesg((FIXTURES / "dmesg-sample.log").read_text())
    assert len(events) == 5
    assert events[1].stage == "kernel"
    assert events[1].metadata["subsystem"] == "efi_kernel_interface"
    assert events[1].metadata["stage_confidence"] == "inferred"
    assert events[1].metadata["timestamp_confidence"] == "measured"
    assert events[3].stage == "initramfs"
    assert events[4].severity == "error"
    assert events[0].timestamp == 0.0


def test_dmesg_rootfs_classification_is_specific():
    events = parse_dmesg(
        "[1.0] EXT4-fs (sda1): mounted filesystem\n"
        "[2.0] VFS: Mounted root (ext4 filesystem) readonly.\n"
        "[3.0] Mounting /sysroot.\n"
    )
    assert [event.stage for event in events] == ["kernel", "rootfs", "rootfs"]


def test_dmesg_timestamp_anomalies_are_preserved():
    events = parse_dmesg("[-1.250000] negative timestamp\n[not-a-time] broken\n[0.200] valid\n")
    assert [event.timestamp for event in events] == [-1.25, 0.2]


def test_dmesg_non_finite_timestamp_becomes_unavailable_not_infinity():
    events = parse_dmesg("[1e999] timestamp overflow\n")
    assert len(events) == 1
    assert events[0].timestamp is None
    assert events[0].metadata["timestamp_anomaly"] == "non_finite"
    record = BootRecord.empty()
    record.events = events
    assert any("Non-finite timestamp" in issue for issue in timeline(record)["anomalies"])


def test_non_finite_error_timestamp_does_not_crash_kernel_annotation():
    record = BootRecord.empty()
    events = parse_dmesg("[1e999] failed to initialize device\n")
    _annotate_kernel_issues(record, events)
    assert record.warnings == ["Kernel diagnostic at unknown time: failed to initialize device"]


def test_systemd_analyze_time_only_reports_explicit_fields():
    data = parse_systemd_time("Startup finished in 3.500s (kernel) + 1.200s (initrd) + 2.000s (userspace) = 6.700s")
    assert data == {"kernel": 3.5, "initramfs": 1.2, "userspace": 2.0, "total_reported": 6.7}
    assert "firmware" not in data


def test_systemd_time_units():
    data = parse_systemd_time("Startup finished in 250ms (kernel) + 1min (userspace) = 60.250s")
    assert data["kernel"] == 0.25
    assert data["userspace"] == 60


def test_blame_parser():
    data = parse_blame("  2.300s NetworkManager.service\n  120ms systemd-udev-settle.service\nnoise")
    assert data["NetworkManager.service"]["duration_seconds"] == 2.3
    assert data["systemd-udev-settle.service"]["duration_seconds"] == 0.12


def test_critical_chain_dependencies():
    data = parse_critical_chain("multi-user.target @4.5s\n└─network.service @2.1s + 800ms\n  └─basic.target @1.0s")
    assert [item["unit"] for item in data] == ["multi-user.target", "network.service", "basic.target"]
    assert data[0]["dependency"] == "network.service"
    assert data[1]["activated_at_seconds"] == 2.1
    assert data[1]["activation_duration_seconds"] == 0.8



def test_systemd_duration_overflow_is_ignored():
    from boottrace.collectors.systemd import parse_blame, parse_critical_chain as systemd_critical_chain, parse_systemd_time

    timing = parse_systemd_time("Startup finished in 1e999999s (kernel) = 1e999999s")
    assert timing == {}
    chain = systemd_critical_chain("network.service @1e999999s")
    assert chain[0]["activated_at_seconds"] is None
    blame = parse_blame("1e999999s broken.service\n2.0s good.service")
    assert "broken.service" not in blame
    assert blame["good.service"]["duration_seconds"] == 2.0



def test_critical_chain_parses_compound_minute_activation_timestamp():
    data = parse_critical_chain(
        "graphical.target @1min 20.123s\n"
        "└─network.service @1min 18.500s + 2.000s\n"
    )
    assert abs(data[0]["activated_at_seconds"] - 80.123) < 1e-9
    assert data[0]["activation_duration_seconds"] is None
    assert abs(data[1]["activated_at_seconds"] - 78.5) < 1e-9
    assert data[1]["activation_duration_seconds"] == 2.0
