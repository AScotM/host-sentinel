# Host Sentinel 2.0.0

A Linux terminal utility for host health checks, continuous sampling and
comparison with a saved snapshot. It uses Go 1.27 and the standard library.
The application is in main.go. No daemon or configuration file is required.

## Build and run

```bash
go test ./...
go vet ./...
go build -o host-sentinel .
./host-sentinel
./host-sentinel --filesystems /,/var,/home --watch 2
./host-sentinel --help
```

The first watch sample appears immediately. Press Ctrl+C to stop.
For machine-readable history, redirect JSON Lines to a file.

```bash
./host-sentinel --watch 5 --json > history.jsonl
```

The watch interval accepts 0.1 to 86400 seconds. Zero selects one report.
The tool sees the kernel interfaces and namespaces available to its process.
A container may expose a mix of host and container counters.

## Baselines

```bash
./host-sentinel --baseline before.json
./host-sentinel --compare before.json
./host-sentinel --compare before.json --watch 5
./host-sentinel --compare before.json --json > comparison.json
```

Use --baseline to create the snapshot. A redirected --json report wraps
the snapshot with report fields and cannot be loaded as a baseline.
Use the same host and paths for both runs. The reader accepts versions
1.0.0 and 2.0.0, checks required metadata, rejects trailing JSON and limits
input to 16 MiB. The hostname must match. Baseline writes use a private
temporary file in the same directory, sync it and rename it into place.
An existing regular destination is replaced. Symlink destinations are refused.
Keep baseline files separate from redirected output.

A comparison loads the reference once at startup. Watch mode keeps that
reference fixed. Overall describes current health. Drift is reported separately.

- Changes of 5, 15 and 30 percentage points in memory, swap, filesystem
  or inode usage produce notice, warning and critical drift respectively.
  Decreases of at least five points produce a notice.
- Process and socket counts changing by at least 25%, a transition from
  zero, a kernel change or a load change of 0.5 per CPU produce notices.
- A configured path becoming inaccessible or losing its mount produces
  a warning. A path removed from the monitoring list produces a notice.
  Exact mount detection uses /proc/self/mountinfo when available on both
  snapshots. Version 1 lacks this field. A different volume mounted at the
  same path can still appear mounted.
- SELinux mode changes produce a warning.

## Configure alert thresholds

Each option accepts three positive, increasing values for NOTICE, WARNING and
CRITICAL. Thresholds are inclusive. Percentages cannot exceed 100.

| Option | Default | Measurement |
| --- | --- | --- |
| --load-thresholds | 0.8,1.25,2 | One-minute load divided by logical CPUs |
| --memory-thresholds | 80,90,95 | RAM used, derived from MemAvailable |
| --swap-thresholds | 40,75,90 | Swap used |
| --fs-thresholds | 80,90,97 | Higher of block and inode usage |
| --some-thresholds | 20,50,80 | PSI some avg10 |
| --full-thresholds | 5,10,20 | PSI full avg10 for memory and I/O |

```bash
./host-sentinel --memory-thresholds 75,85,95 --fs-thresholds 70,85,95
./host-sentinel --filesystems /,/var/lib/libvirt/images --exit-status
```

The defaults are starting points. Adjust them for the workload.
Filesystem block usage uses allocated blocks divided by allocated plus
available blocks. Reserved space is excluded from available space.
A failed path has an error field and WARNING status. Ignore its numeric
placeholders. Swap contributes independently to overall severity.

## Interpreting readings

Pressure values are percentages averaged over ten seconds. Missing readings
appear as unavailable in the terminal and null in JSON. System CPU full
is undefined and intentionally omitted from evaluation. Missing expected
pressure readings raise NOTICE. I/O pressure measures task stalls, not
device throughput.

The first sample shows cumulative interface counters. Subsequent samples
calculate RX and TX bytes per second using actual elapsed time and report
new errors and drops. New interfaces and counter decreases skip that interval.
Network severity uses new errors (1, 1000, 10000) and drops (1000, 10000,
100000) per sampling interval, excluding loopback. Longer intervals accumulate
more events. Missing network sources are listed in network.unavailable.
A missing socket table uses -1. Ignore unavailable interface or socket
counter values. Process counts exclude unreadable process records.

## Exit codes

Ordinary successful runs return 0 regardless of health. Runtime failures
return 1. Invalid options return 3. Use --exit-status for a one-shot check
that includes the highest severity across health and drift.

| Code | With --exit-status |
| --- | --- |
| 0 | NORMAL or NOTICE |
| 1 | WARNING |
| 2 | CRITICAL |
| 3 | Invalid options or failed check |

Watch cannot be combined with --exit-status or --baseline.
Use main_test.go for regression tests. Adjust defaults() for persistent
threshold changes and compareSnapshots for drift rules.

GNU GPL version 3. See LICENSE.
