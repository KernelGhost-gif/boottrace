# Boottrace

**Boottrace** is a read-only Linux boot observability and regression-analysis tool. It gathers evidence from the kernel, systemd (when present), the system journal, EFI metadata and TPM event-log metadata, then stores normalized snapshots for comparison across boots or machines.

> Boottrace observes what the operating system exposes. It does not claim that userspace can see every firmware operation, and it never invents firmware timestamps.

## Features

- Independent collectors for `/proc`, `dmesg`, `journalctl`, systemd tools, OpenRC, Upstart, runit, s6 and SysV script inventory, plus EFI variable metadata and TPM event-log metadata.
- A unified event timeline using monotonic timestamps when available, retaining untimed observations rather than assigning fabricated positions.
- Correlation of systemd blame durations with critical-chain membership, with chain-local delay candidates kept distinct from off-path slow units.
- `systemd-analyze time`, `blame` and `critical-chain` integration plus service inventory/failure detection.
- Cross-boot critical-chain topology and timing comparison, including target activation shifts, unit activation-duration regressions, dependency-edge changes and path membership.
- Journal-to-dependency correlation for exact systemd unit matches, measured monotonic timestamps and configurable activation windows.
- Multi-boot trend analysis with configuration-aware cohorts, bootstrap confidence intervals, median/MAD outliers and persistent-regression classification.
- Cross-boot stage-duration comparisons, service failure detection, driver inventory changes, command-line changes and initramfs diagnostic flags.
- Evidence-ranked boot diagnosis with source-linked findings, actionable collection checks and explicit confidence levels.
- Stable SHA-256 fingerprints for kernel/build configuration, command line, init system, firmware metadata, drivers, service inventory and reported timings.
- Private local JSON snapshots and standalone HTML/SVG plus JSON reports.
- No third-party runtime dependencies; Python 3.11 or newer.

## Install

```sh
python -m pip install .
# or for development/tests
python -m pip install -e '.[test]'
```

Then run `boottrace --help`.

## Quick start

```sh
boottrace collect
boottrace inspect
boottrace timeline
boottrace fingerprint
boottrace report --output boottrace-report.html
```

Snapshots are stored under `~/.local/share/boottrace/` by default. Override this with `--store-dir` or the `BOOTTRACE_HOME` environment variable. Snapshot files are created with owner-only permissions (directory `0700`, files `0600`) where supported.

Collect again after a later boot, then compare:

```sh
boottrace collect
boottrace compare <older-boot-id> <newer-boot-id>
boottrace regressions
boottrace report <newer-boot-id> --baseline <older-boot-id> --output comparison.html
```

The regression detector defaults to a stage-delay threshold of at least **1 second and 15%**. Tune it with `--absolute-threshold` and `--relative-threshold` (fraction, e.g. `0.10` for 10%). Journal correlation defaults to a 15-second window around each shared unit's activation and warning-or-higher severity; configure it with `--journal-window-seconds` and `--journal-min-severity`. A stage is compared only when both snapshots contain a reported duration. When both snapshots include usable systemd critical-chain data, `compare` also reports units and dependency edges added or removed, target/order changes, target activation shifts and per-unit activation-duration regressions. Timing regressions use the same absolute and relative thresholds; missing timings remain unavailable rather than being treated as zero.

## Commands

| Command | Purpose |
|---|---|
| `boottrace collect` | Collect current boot evidence and save JSON snapshot |
| `boottrace inspect [snapshot]` | Summarize a saved snapshot (`latest` by default) |
| `boottrace timeline [snapshot]` | Display normalized events and timestamp anomalies |
| `boottrace compare <boot-a> <boot-b>` | Compare stage timings, service state, critical-chain topology/timing and journal evidence near unit activation |
| `boottrace fingerprint [snapshot]` | Generate a deterministic SHA-256 fingerprint |
| `boottrace diagnose [snapshot]` | Rank observed failures, timing signals and collector gaps |
| `boottrace regressions [baseline candidate]` | Compare the latest two snapshots or the selected pair |
| `boottrace history` | Analyze repeated boots, confidence intervals, recurring delays and outliers |
| `boottrace report [snapshot]` | Write a self-contained HTML/SVG report |

Use `--json` on collection, inspection, timeline, fingerprint and comparison commands for machine-readable output. The `report` command supports `--format html` (default) and `--format json`.

For a previous journal boot, `boottrace collect --boot -1` selects the previous boot in `journalctl`. When exactly one journal boot ID is present, that ID becomes the snapshot ID; `platform.collection_context.runtime_boot_id` records the currently running kernel boot ID. `/proc`, active modules and EFI/TPM metadata still describe the currently running system, which is stated in the collection context. The live `dmesg` ring buffer, systemd timing tools and service-manager state are deliberately skipped for historical selections because they describe the currently running boot. Do not interpret live host metadata as historical data. For accurate cross-boot comparisons, collect each boot while it is running and retain its snapshot.

## Data sources and confidence

| Source | Data | Typical access | Confidence |
|---|---|---|---|
| `/proc` and `uname` | Boot ID, kernel, command line, uptime, loaded modules | Unprivileged | Directly measured current-kernel metadata |
| `dmesg` | Kernel initialization and driver messages | May require root or `kernel.dmesg_restrict=0` | Directly observed kernel messages; timestamps are kernel-relative when emitted in raw format |
| `journalctl` | Service/system messages and boot-relative monotonic timestamps | Current user must have journal access | Directly observed journal entries |
| `systemd-analyze time` | Stage durations reported by systemd | systemd host | Directly reported by systemd; stage availability varies by firmware/loader |
| `systemd-analyze blame` | Unit startup durations | systemd host | Systemd's accounting, not additive critical-path time |
| `systemd-analyze critical-chain` | Dependency chain and activation ordering | systemd host | Systemd's critical-chain representation |
| `systemctl list-units` | Current service inventory and failed state | systemd host | Current manager state; historical state may be absent |
| EFI variable directory | EFI presence and boot-variable names/counts | May require elevated access | Firmware metadata only; variable values are not dumped |
| TPM event log files | ASCII measurement summaries (record count, PCR/event-type counts, digest lengths) and binary-log metadata | Often requires elevated access | ASCII record metadata is parsed without payloads; binary event interpretation is not implemented |

The values `firmware` and `loader` in `systemd-analyze time` are surfaced only if systemd explicitly reports them. Their absence is not treated as zero. EFI/TPM event-log availability does not by itself provide boot-stage timestamps. The ASCII TPM measurement log is summarized without exposing event payloads; binary log decoding is not yet implemented.

### Non-systemd systems

The kernel, `/proc`, `dmesg` and firmware collectors are independent of systemd. OpenRC (`rc-status`), Upstart (`initctl`), runit (`sv`) and s6 (`s6-svstat`) are queried through their native read-only status commands when present. SysV/BusyBox hosts receive an init-script inventory only; Boottrace does not guess service runtime state where no safe portable status interface exists. On a non-systemd machine, the init-system identity is inferred from `/proc/1/exe` and systemd-specific sources are marked `not_present` or unavailable. No init-specific startup timing is fabricated. Additional init-specific plugins can be added without changing the snapshot format.

## Safety and privacy

Boottrace is read-only. It does not write EFI variables, bootloader configuration, kernel parameters, service state or system configuration. It does not run commands through a shell. Collector subprocesses are restricted to an explicit command allow-list, resolved only from standard system executable directories, and launched with a minimal environment. It does not automatically request root privileges. Some kernel logs, journals, EFI metadata and TPM files may be unavailable to an unprivileged user; that limitation is recorded in the snapshot. If needed, run the individual read-only collectors with an appropriately authorized account rather than granting broad persistent privileges.

Snapshots and reports can contain hostnames, kernel command-line values, service names and log messages. Review and redact them before publishing or sharing. The local store and generated report files use owner-only permissions where supported.

## Data model

Snapshots are versioned JSON (`schema_version`). Events carry a stage, source, confidence, optional monotonic timestamp, severity and optional unit/dependency metadata. Kernel/journal timestamps are marked as measured when supplied by the source; stage attribution from free-form log text is separately marked as inferred. An absent timestamp remains `null`. The snapshot's `completeness.stage_assessment` distinguishes measured timing, observed log evidence, not-observed stages, non-applicable collectors and unavailable sources. The timeline flags negative, non-finite and implausible timestamp ranges without silently rewriting them.

The fingerprint intentionally excludes volatile data such as capture time and boot ID. It includes the kernel, boot command line, init system, firmware metadata, loaded driver inventory, service inventory and available stage durations. Therefore a digest change indicates a changed observed fingerprint, not necessarily a performance regression.

## Multi-boot history analysis

Run `boottrace history` after collecting snapshots from several separate boots. By default it analyzes the 24 most recent stored snapshots, compares the preceding five valid boots with the latest three, requires at least three measurements per window, and uses 1,000 deterministic bootstrap resamples for a 95% percentile confidence interval of the median difference.

```sh
boottrace history
boottrace history --limit 30 --baseline-window 8 --candidate-window 5 --min-samples 4
boottrace history --confidence-level 0.99 --bootstrap-iterations 5000 --seed 42 --json
boottrace history --output history.html
boottrace history --format json --output history.json
```

Boots are split into cohorts by hostname, kernel release, init system, architecture, OS ID and kernel command line. Historical-journal selections, unknown boot IDs and duplicate boot IDs are excluded. Stage durations, service blame durations, systemd critical-chain activation times/durations and recurring unit-attributed journal signatures are analyzed independently. Missing data is not converted to zero except for a journal signature on a boot where journal collection is explicitly marked successful.

A persistent regression requires the configured absolute and relative increase thresholds, a bootstrap interval above zero, and an elevated value in at least two thirds of the candidate window. A possible regression meets the timing and interval tests but not the recurrence requirement. MAD outliers are reported separately. These are repeated-measurement signals, not proof of root cause; configuration changes form separate cohorts and journal associations remain non-causal.

## Journal-to-dependency correlation

The compare and regressions commands correlate warning/error journal signatures only when an event names an exact systemd unit, has a measured monotonic timestamp, belongs to the selected boot and falls within the configured window around that unit's activation in both captured critical-chain snapshots. Dynamic UUIDs, hexadecimal addresses, clock strings, PIDs and duration values are normalized before message-signature comparison.

Use --journal-window-seconds 20 to widen the window or --journal-min-severity info to include informational messages. Results include per-unit event counts, normalized signature deltas, relative-to-activation offsets, skipped-event reasons and bounded finding output. Events without unit attribution, matching boot IDs, usable timestamps or shared activation anchors are excluded and counted. Only exact unit identifiers are correlated; messages are never assigned to a unit by keyword guessing.

A new or more frequent error-class signature near unit activation is a temporal association, not proof that the event or dependency caused the delay. The analysis cannot reconstruct systemd's full parallel job graph, establish external I/O causation, or compare a historical-journal snapshot against current-host systemd state. Review the surrounding journal and dependency records before acting.

## Development and tests

```sh
python -m pytest
python -m boottrace --help
```

Synthetic fixtures validate dmesg/journal parsing, timestamp anomalies, missing collectors, systemd output parsing, incomplete records, cross-boot critical-chain topology/timing comparison, a 100-case journal-correlation matrix, comparison thresholds, evidence-ranked diagnosis and HTML/JSON rendering. CI runs the suite on Ubuntu and Debian with Python 3.11–3.13.

## Limitations

- Hardware-specific firmware telemetry is highly platform-dependent. Boottrace intentionally does not reverse-engineer opaque vendor logs or infer firmware elapsed time from userspace start time.
- `dmesg` access is controlled by kernel policy and may be restricted.
- systemd timing semantics and available `systemd-analyze` fields vary by version and bootloader/firmware implementation.
- Current service inventory describes the current system manager state. Journal events may describe a selected past boot; do not treat these as synchronized sources for a historical boot collection.
- Critical-chain output is retained as parsed dependency evidence. Its first target activation time is exposed as a `critical_path_estimate`; this is a systemd-derived estimate, not a mathematically exact global critical path when source data is incomplete. Units with explicit activation durations on the captured chain are surfaced as chain-local delay candidates; slow `blame` entries outside that chain are not presented as contributors to that target. Neither signal proves a global bottleneck because systemd's displayed chain is not the full parallel job graph.
- Driver additions/removals are observations, not automatic diagnoses. An absent module can be built into the kernel, unloaded intentionally or unavailable by design.


## Runtime validation notes

The implementation was exercised in the available Linux container (x86_64, kernel `6.18.64`, PID 1 `supervisord`). `/proc` metadata and the loaded-module/sysfs inventory were readable. `dmesg` was correctly marked unavailable because the kernel returned `Operation not permitted`; the journal interface returned no entries; PID 1 was correctly identified as non-systemd even though systemd client utilities were present; EFI and TPM interfaces were absent. This environment is not bare-metal firmware validation, so no UEFI timing or TPM event-log availability is claimed. The CI matrix additionally runs the synthetic test suite on Ubuntu and Debian Bookworm.


## Evidence-based diagnosis

Run `boottrace diagnose` to turn a saved snapshot into a ranked list of observed failures, timing signals and collector gaps:

```sh
boottrace diagnose
boottrace diagnose <boot-id> --json
boottrace diagnose --slow-unit-seconds 8
```

Confirmed service-manager failures are reported separately from advisory per-unit startup durations. Kernel and journal warnings retain their source/stage evidence. Missing data sources include a targeted permission or availability check; sources intentionally skipped for a historical journal boot are not reported as collection failures. Slow-unit findings are informational only: `systemd-analyze blame` durations are not additive and do not establish critical-path causality. When systemd critical-chain data is available, Boottrace marks whether a slow unit appears on that observed chain and separately surfaces explicit `+duration` entries as chain-local candidates; a slow unit absent from the chain is not attributed to that target. Compound activation timestamps such as `@1min 20s` are normalized before comparison. These observations do not prove a global bottleneck. Verify the cited evidence before changing system state.
