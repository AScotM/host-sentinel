// SPDX-License-Identifier: GPL-3.0-only
// Host Sentinel reads Linux host health counters and compares saved snapshots.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "2.0.0"

type Severity int

const (
	SeverityNormal Severity = iota
	SeverityNotice
	SeverityWarning
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityNormal:
		return "NORMAL"
	case SeverityNotice:
		return "NOTICE"
	case SeverityWarning:
		return "WARNING"
	case SeverityCritical:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var label string
	if err := json.Unmarshal(data, &label); err != nil {
		return err
	}
	for level := SeverityNormal; level <= SeverityCritical; level++ {
		if label == level.String() {
			*s = level
			return nil
		}
	}
	return fmt.Errorf("unknown severity %q", label)
}

// A nil pressure reading means the kernel did not provide a usable value.
type Pressure struct {
	Some *float64 `json:"pressure_some_avg10"`
	Full *float64 `json:"pressure_full_avg10"`
}
type CPUStats struct {
	Pressure
	Load1       float64 `json:"load_1"`
	Load5       float64 `json:"load_5"`
	Load15      float64 `json:"load_15"`
	LogicalCPUs int     `json:"logical_cpus"`
	LoadPerCPU  float64 `json:"load_per_cpu"`

	Severity Severity `json:"severity"`
}

type MemoryStats struct {
	Pressure
	SwapSeverity    Severity `json:"swap_severity"`
	TotalBytes      uint64   `json:"total_bytes"`
	AvailableBytes  uint64   `json:"available_bytes"`
	UsedBytes       uint64   `json:"used_bytes"`
	UsedPercent     float64  `json:"used_percent"`
	SwapTotalBytes  uint64   `json:"swap_total_bytes"`
	SwapFreeBytes   uint64   `json:"swap_free_bytes"`
	SwapUsedBytes   uint64   `json:"swap_used_bytes"`
	SwapUsedPercent float64  `json:"swap_used_percent"`

	Severity Severity `json:"severity"`
}

type FilesystemStats struct {
	MountPoint   *bool    `json:"mount_point"`
	Error        string   `json:"error,omitempty"`
	Path         string   `json:"path"`
	TotalBytes   uint64   `json:"total_bytes"`
	FreeBytes    uint64   `json:"free_bytes"`
	UsedBytes    uint64   `json:"used_bytes"`
	UsedPercent  float64  `json:"used_percent"`
	TotalInodes  uint64   `json:"total_inodes"`
	FreeInodes   uint64   `json:"free_inodes"`
	UsedInodes   uint64   `json:"used_inodes"`
	InodePercent float64  `json:"inode_used_percent"`
	Severity     Severity `json:"severity"`
}

type ProcessStats struct {
	Skipped   int      `json:"skipped"`
	Total     int      `json:"total"`
	Running   int      `json:"running"`
	Sleeping  int      `json:"sleeping"`
	DiskSleep int      `json:"disk_sleep"`
	Stopped   int      `json:"stopped"`
	Zombie    int      `json:"zombie"`
	Other     int      `json:"other"`
	Severity  Severity `json:"severity"`
}

type Rates struct {
	RX     float64 `json:"rx_bytes_per_second"`
	TX     float64 `json:"tx_bytes_per_second"`
	Errors uint64  `json:"new_errors"`
	Drops  uint64  `json:"new_drops"`
}
type NetworkInterface struct {
	Rates       *Rates `json:"interval,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`
	Name        string `json:"name"`
	State       string `json:"state"`
	RXBytes     uint64 `json:"rx_bytes"`
	TXBytes     uint64 `json:"tx_bytes"`
	RXPackets   uint64 `json:"rx_packets"`
	TXPackets   uint64 `json:"tx_packets"`
	RXErrors    uint64 `json:"rx_errors"`
	TXErrors    uint64 `json:"tx_errors"`
	RXDropped   uint64 `json:"rx_dropped"`
	TXDropped   uint64 `json:"tx_dropped"`
}

type NetworkStats struct {
	Missing      []string           `json:"unavailable,omitempty"`
	Interfaces   []NetworkInterface `json:"interfaces"`
	TCPIPv4      int                `json:"tcp_ipv4"`
	TCPIPv6      int                `json:"tcp_ipv6"`
	UDPIPv4      int                `json:"udp_ipv4"`
	UDPIPv6      int                `json:"udp_ipv6"`
	UnixSockets  int                `json:"unix_sockets"`
	Netlink      int                `json:"netlink_sockets"`
	SocketUsed   uint64             `json:"sockets_used"`
	TCPInUse     uint64             `json:"tcp_in_use"`
	TCPTimeWait  uint64             `json:"tcp_time_wait"`
	TCPAllocated uint64             `json:"tcp_allocated"`
	UDPInUse     uint64             `json:"udp_in_use"`
	Severity     Severity           `json:"severity"`
}

type SELinuxStats struct {
	Available bool     `json:"available"`
	Enabled   bool     `json:"enabled"`
	Enforcing bool     `json:"enforcing"`
	Mode      string   `json:"mode"`
	Severity  Severity `json:"severity"`
}

type HostStats struct {
	Hostname     string `json:"hostname"`
	Kernel       string `json:"kernel"`
	Architecture string `json:"architecture"`
	Uptime       uint64 `json:"uptime_seconds"`
	BootTime     string `json:"boot_time"`
}

type Snapshot struct {
	IO          Pressure          `json:"io"`
	IOSeverity  Severity          `json:"io_severity"`
	Version     string            `json:"version"`
	Timestamp   string            `json:"timestamp"`
	Host        HostStats         `json:"host"`
	CPU         CPUStats          `json:"cpu"`
	Memory      MemoryStats       `json:"memory"`
	Filesystems []FilesystemStats `json:"filesystems"`
	Processes   ProcessStats      `json:"processes"`
	Network     NetworkStats      `json:"network"`
	SELinux     SELinuxStats      `json:"selinux"`
	Overall     Severity          `json:"overall"`
}

type Drift struct {
	Metric   string   `json:"metric"`
	Baseline string   `json:"baseline"`
	Current  string   `json:"current"`
	Severity Severity `json:"severity"`
}

type Report struct {
	Snapshot Snapshot `json:"snapshot"`
	Drift    []Drift  `json:"drift,omitempty"`
}

type Config struct {
	ExitStatus   bool
	Limits       Thresholds
	JSON         bool
	Watch        time.Duration
	BaselineFile string
	CompareFile  string
	Filesystems  []string
}

// Each triple is notice, warning and critical, in ascending order.
type Levels [3]float64
type Thresholds struct {
	Load, Memory, Swap, Filesystem, Some, Full Levels
}

func defaults() Thresholds {
	return Thresholds{
		Load: Levels{0.8, 1.25, 2}, Memory: Levels{80, 90, 95}, Swap: Levels{40, 75, 90},
		Filesystem: Levels{80, 90, 97}, Some: Levels{20, 50, 80}, Full: Levels{5, 10, 20},
	}
}

func (l Levels) evaluate(value float64) Severity {
	for i := len(l) - 1; i >= 0; i-- {
		if value >= l[i] {
			return Severity(i + 1)
		}
	}
	return SeverityNormal
}

func thresholdFlag(flags *flag.FlagSet, name string, target *Levels, percent bool) {
	help := fmt.Sprintf("notice,warning,critical (default %g,%g,%g)", target[0], target[1], target[2])
	flags.Func(name, help, func(text string) error {
		parts := strings.Split(text, ",")
		if len(parts) != 3 {
			return errors.New("expected three comma-separated thresholds")
		}
		var levels Levels
		for i, p := range parts {
			value, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
			if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value <= 0 || (percent && value > 100) || (i > 0 && value <= levels[i-1]) {
				return errors.New("thresholds must be positive and increasing, percentages at most 100")
			}
			levels[i] = value
		}
		*target = levels
		return nil
	})
}

func parseFlags(args []string) (Config, error) {
	flags := flag.NewFlagSet("host-sentinel", flag.ContinueOnError)
	c := Config{Limits: defaults()}
	var seconds float64
	var paths string
	var showVersion bool
	flags.BoolVar(&showVersion, "version", false, "print version")
	flags.BoolVar(&c.JSON, "json", false, "JSON report, one line per sample in watch mode")
	flags.BoolVar(&c.ExitStatus, "exit-status", false, "monitoring exit codes for a single report")
	flags.Float64Var(&seconds, "watch", 0, "interval in seconds (0 disables, minimum 0.1)")
	flags.StringVar(&paths, "filesystems", "/,/var,/home", "comma-separated paths to inspect")
	flags.StringVar(&c.BaselineFile, "baseline", "", "save a snapshot atomically")
	flags.StringVar(&c.CompareFile, "compare", "", "compare with a saved snapshot")
	thresholdFlag(flags, "load-thresholds", &c.Limits.Load, false)
	thresholdFlag(flags, "memory-thresholds", &c.Limits.Memory, true)
	thresholdFlag(flags, "swap-thresholds", &c.Limits.Swap, true)
	thresholdFlag(flags, "fs-thresholds", &c.Limits.Filesystem, true)
	thresholdFlag(flags, "some-thresholds", &c.Limits.Some, true)
	thresholdFlag(flags, "full-thresholds", &c.Limits.Full, true)
	if err := flags.Parse(args); err != nil {
		return c, err
	}
	if showVersion {
		fmt.Println("Host Sentinel", version)
		os.Exit(0)
	}
	if flags.NArg() != 0 {
		return c, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 0 || seconds > 86400 || (seconds > 0 && seconds < 0.1) {
		return c, errors.New("watch must be 0 or between 0.1 and 86400 seconds")
	}
	c.Watch = time.Duration(seconds * float64(time.Second))
	if c.Watch > 0 && (c.BaselineFile != "" || c.ExitStatus) {
		return c, errors.New("watch cannot save baselines or use exit-status")
	}
	if c.BaselineFile != "" && c.CompareFile != "" {
		return c, errors.New("choose either baseline or compare")
	}
	for _, path := range strings.Split(paths, ",") {
		if path = strings.TrimSpace(path); path != "" {
			c.Filesystems = append(c.Filesystems, path)
		}
	}
	if len(c.Filesystems) == 0 {
		return c, errors.New("provide at least one filesystem path")
	}
	return c, nil
}

func main() {
	c, err := parseFlags(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Invalid options:", err)
		os.Exit(3)
	}
	code, err := run(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		if c.ExitStatus {
			os.Exit(3)
		}
		os.Exit(1)
	}
	os.Exit(code)
}

func status(report Report) int {
	level := report.Snapshot.Overall
	for _, d := range report.Drift {
		level = max(level, d.Severity)
	}
	switch level {
	case SeverityCritical:
		return 2
	case SeverityWarning:
		return 1
	default:
		return 0
	}
}

func run(c Config) (int, error) {
	var baseline *Snapshot
	if c.CompareFile != "" {
		saved, err := loadBaseline(c.CompareFile)
		if err != nil {
			return 0, err
		}
		baseline = &saved
	}
	var ticker *time.Ticker
	signals := make(chan os.Signal, 1)
	if c.Watch > 0 {
		signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
		defer signal.Stop(signals)
		ticker = time.NewTicker(c.Watch)
		defer ticker.Stop()
	}
	var previous *Snapshot
	var last time.Time
	for {
		snapshot, err := collect(c)
		if err != nil {
			return 0, err
		}
		now := time.Now()
		if previous != nil {
			applyRates(&snapshot.Network, previous.Network, now.Sub(last).Seconds())
		}
		snapshot.Overall = calculateOverall(snapshot)
		report := Report{Snapshot: snapshot}
		if baseline != nil {
			if baseline.Host.Hostname != snapshot.Host.Hostname {
				return 0, errors.New("baseline hostname differs from current host")
			}
			report.Drift = compareSnapshots(*baseline, snapshot)
		}
		if c.BaselineFile != "" {
			if err := saveBaseline(c.BaselineFile, snapshot); err != nil {
				return 0, err
			}
		}
		if c.JSON {
			encoder := json.NewEncoder(os.Stdout)
			if ticker == nil {
				encoder.SetIndent("", "  ")
			}
			if err := encoder.Encode(report); err != nil {
				return 0, err
			}
		} else {
			if ticker != nil {
				fmt.Print("\033[H\033[2J")
			}
			printHuman(report)
			if c.BaselineFile != "" {
				fmt.Println("Baseline written to", c.BaselineFile)
			}
			if baseline != nil && len(report.Drift) == 0 {
				fmt.Println("No drift above thresholds")
			}
		}
		if ticker == nil {
			if c.ExitStatus {
				return status(report), nil
			}
			return 0, nil
		}
		previous = &snapshot
		last = now
		select {
		case <-ticker.C:
		case <-signals:
			return 0, nil
		}
	}
}

func collect(c Config) (Snapshot, error) {
	var s Snapshot
	var err error
	s.Version = version
	if s.Host, err = readHostStats(); err != nil {
		return s, err
	}
	if s.CPU, err = readCPUStats(); err != nil {
		return s, err
	}
	if s.Memory, err = readMemoryStats(); err != nil {
		return s, err
	}
	s.IO = readPressure("/proc/pressure/io", false)
	s.IOSeverity = pressureLevel(s.IO, c.Limits)
	if s.IO.Some == nil || s.IO.Full == nil {
		s.IOSeverity = max(s.IOSeverity, SeverityNotice)
	}
	s.CPU.Severity = max(c.Limits.Load.evaluate(s.CPU.LoadPerCPU), pressureLevel(s.CPU.Pressure, c.Limits))
	s.Memory.Severity = max(c.Limits.Memory.evaluate(s.Memory.UsedPercent), pressureLevel(s.Memory.Pressure, c.Limits))
	if s.CPU.Some == nil {
		s.CPU.Severity = max(s.CPU.Severity, SeverityNotice)
	}
	if s.Memory.Some == nil || s.Memory.Full == nil {
		s.Memory.Severity = max(s.Memory.Severity, SeverityNotice)
	}
	s.Memory.SwapSeverity = c.Limits.Swap.evaluate(s.Memory.SwapUsedPercent)
	s.Filesystems = readFilesystems(c.Filesystems, c.Limits.Filesystem)
	s.Processes = readProcessStats()
	s.Network = readNetworkStats()
	s.SELinux = readSELinuxStats()
	s.Timestamp = time.Now().Format(time.RFC3339Nano)
	return s, nil
}

func readHostStats() (HostStats, error) {
	var stats HostStats

	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	kernelBytes, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return stats, fmt.Errorf("cannot read kernel version: %w", err)
	}

	uptimeBytes, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return stats, fmt.Errorf("cannot read uptime: %w", err)
	}

	uptimeFields := strings.Fields(string(uptimeBytes))
	if len(uptimeFields) == 0 {
		return stats, errors.New("invalid /proc/uptime")
	}

	uptimeFloat, err := strconv.ParseFloat(uptimeFields[0], 64)
	if err != nil {
		return stats, fmt.Errorf("invalid uptime value: %w", err)
	}

	uptime := uint64(uptimeFloat)

	stats = HostStats{
		Hostname:     hostname,
		Kernel:       strings.TrimSpace(string(kernelBytes)),
		Architecture: runtime.GOARCH,
		Uptime:       uptime,
		BootTime:     time.Now().Add(-time.Duration(uptime) * time.Second).Format(time.RFC3339),
	}

	return stats, nil
}

func readCPUStats() (CPUStats, error) {
	var stats CPUStats

	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return stats, fmt.Errorf("cannot read /proc/loadavg: %w", err)
	}

	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return stats, errors.New("invalid /proc/loadavg")
	}

	for i, dest := range []*float64{&stats.Load1, &stats.Load5, &stats.Load15} {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return stats, errors.New("invalid load average")
		}
		*dest = v
	}

	stats.LogicalCPUs = runtime.NumCPU()

	if stats.LogicalCPUs > 0 {
		stats.LoadPerCPU = stats.Load1 / float64(stats.LogicalCPUs)
	}

	stats.Pressure = readPressure("/proc/pressure/cpu", true)

	return stats, nil
}

func readMemoryStats() (MemoryStats, error) {
	var stats MemoryStats

	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return stats, fmt.Errorf("cannot read /proc/meminfo: %w", err)
	}
	defer file.Close()

	values := make(map[string]uint64)
	scanner := bufio.NewScanner(file)

	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		key := strings.TrimSuffix(fields[0], ":")
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}

		values[key] = value * 1024
	}

	if err := scanner.Err(); err != nil {
		return stats, err
	}

	if _, ok := values["MemAvailable"]; !ok || values["MemTotal"] == 0 || values["MemAvailable"] > values["MemTotal"] {
		return stats, errors.New("invalid or unavailable memory counters")
	}
	stats.TotalBytes = values["MemTotal"]
	stats.AvailableBytes = values["MemAvailable"]

	if stats.TotalBytes >= stats.AvailableBytes {
		stats.UsedBytes = stats.TotalBytes - stats.AvailableBytes
	}

	if stats.TotalBytes > 0 {
		stats.UsedPercent = float64(stats.UsedBytes) / float64(stats.TotalBytes) * 100
	}

	stats.SwapTotalBytes = values["SwapTotal"]
	stats.SwapFreeBytes = values["SwapFree"]

	if stats.SwapTotalBytes >= stats.SwapFreeBytes {
		stats.SwapUsedBytes = stats.SwapTotalBytes - stats.SwapFreeBytes
	}

	if stats.SwapTotalBytes > 0 {
		stats.SwapUsedPercent = float64(stats.SwapUsedBytes) / float64(stats.SwapTotalBytes) * 100
	}

	stats.Pressure = readPressure("/proc/pressure/memory", false)

	return stats, nil
}

func readPressure(path string, cpu bool) Pressure {
	var p Pressure
	data, err := os.ReadFile(path)
	if err != nil {
		return p
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, field := range fields[1:] {
			text, ok := strings.CutPrefix(field, "avg10=")
			if !ok {
				continue
			}
			v, err := strconv.ParseFloat(text, 64)
			if err != nil || math.IsNaN(v) || v < 0 || v > 100 {
				continue
			}
			if fields[0] == "some" {
				p.Some = &v
			}
			// System-wide CPU full has no defined interpretation.
			if fields[0] == "full" && !cpu {
				p.Full = &v
			}
		}
	}
	return p
}

func pressureLevel(p Pressure, limits Thresholds) Severity {
	level := SeverityNormal
	if p.Some != nil {
		level = limits.Some.evaluate(*p.Some)
	}
	if p.Full != nil {
		level = max(level, limits.Full.evaluate(*p.Full))
	}
	return level
}

// Distinguish an unmounted volume from its still-existing directory.
func mountPoints() map[string]bool {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	mounts := map[string]bool{}
	decode := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\")
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 5 {
			mounts[decode.Replace(fields[4])] = true
		}
	}
	if len(mounts) == 0 {
		return nil
	}
	return mounts
}

func readFilesystems(paths []string, limits Levels) []FilesystemStats {
	mounts := mountPoints()
	seen := make(map[string]bool)
	var result []FilesystemStats

	for _, path := range paths {
		clean := filepath.Clean(path)

		if seen[clean] {
			continue
		}
		seen[clean] = true

		var stat syscall.Statfs_t
		if err := syscall.Statfs(clean, &stat); err != nil {
			result = append(result, FilesystemStats{Path: clean, Error: err.Error(), Severity: SeverityWarning})
			continue
		}

		blockSize := uint64(stat.Bsize)
		total := stat.Blocks * blockSize
		free := stat.Bavail * blockSize
		var used uint64

		if stat.Blocks >= stat.Bfree {
			used = (stat.Blocks - stat.Bfree) * blockSize
		}

		var usedPercent float64
		if used+free > 0 {
			usedPercent = float64(used) / float64(used+free) * 100
		}

		totalInodes := stat.Files
		freeInodes := stat.Ffree
		var usedInodes uint64

		if totalInodes >= freeInodes {
			usedInodes = totalInodes - freeInodes
		}

		var inodePercent float64
		if totalInodes > 0 {
			inodePercent = float64(usedInodes) / float64(totalInodes) * 100
		}

		fs := FilesystemStats{
			Path:         clean,
			TotalBytes:   total,
			FreeBytes:    free,
			UsedBytes:    used,
			UsedPercent:  usedPercent,
			TotalInodes:  totalInodes,
			FreeInodes:   freeInodes,
			UsedInodes:   usedInodes,
			InodePercent: inodePercent,
		}

		if mounts != nil {
			if path, err := filepath.Abs(clean); err == nil {
				if real, err := filepath.EvalSymlinks(path); err == nil {
					mounted := mounts[real]
					fs.MountPoint = &mounted
				}
			}
		}
		fs.Severity = limits.evaluate(max(fs.UsedPercent, fs.InodePercent))
		result = append(result, fs)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Path < result[j].Path
	})

	return result
}

func readProcessStats() ProcessStats {
	var stats ProcessStats

	entries, err := os.ReadDir("/proc")
	if err != nil {
		stats.Severity = SeverityNotice
		return stats
	}

	for _, entry := range entries {
		if !entry.IsDir() || !isPID(entry.Name()) {
			continue
		}

		data, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "stat"))
		if err != nil {
			if !os.IsNotExist(err) {
				stats.Skipped++
			}
			continue
		}

		state, ok := parseProcessState(string(data))
		if !ok {
			continue
		}

		stats.Total++

		switch state {
		case "R":
			stats.Running++
		case "S", "I":
			stats.Sleeping++
		case "D":
			stats.DiskSleep++
		case "T", "t":
			stats.Stopped++
		case "Z":
			stats.Zombie++
		default:
			stats.Other++
		}
	}

	stats.Severity = evaluateProcesses(stats)
	if stats.Skipped > 0 {
		stats.Severity = max(SeverityNotice, stats.Severity)
	}
	return stats
}

func isPID(value string) bool {
	if value == "" {
		return false
	}

	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}

func parseProcessState(stat string) (string, bool) {
	index := strings.LastIndex(stat, ")")
	if index == -1 || index+2 >= len(stat) {
		return "", false
	}

	rest := strings.TrimSpace(stat[index+1:])
	fields := strings.Fields(rest)

	if len(fields) == 0 {
		return "", false
	}

	return fields[0], true
}

func readNetworkStats() NetworkStats {
	var stats NetworkStats

	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		stats.Missing = append(stats.Missing, "interfaces")
	}
	if err == nil {
		for _, entry := range entries {
			name := entry.Name()
			base := filepath.Join("/sys/class/net", name)

			unavailable := false
			counter := func(path string) uint64 {
				value, err := strconv.ParseUint(readTrimmed(path), 10, 64)
				if err != nil {
					unavailable = true
				}
				return value
			}
			iface := NetworkInterface{
				Name:      name,
				State:     readTrimmed(filepath.Join(base, "operstate")),
				RXBytes:   counter(filepath.Join(base, "statistics", "rx_bytes")),
				TXBytes:   counter(filepath.Join(base, "statistics", "tx_bytes")),
				RXPackets: counter(filepath.Join(base, "statistics", "rx_packets")),
				TXPackets: counter(filepath.Join(base, "statistics", "tx_packets")),
				RXErrors:  counter(filepath.Join(base, "statistics", "rx_errors")),
				TXErrors:  counter(filepath.Join(base, "statistics", "tx_errors")),
				RXDropped: counter(filepath.Join(base, "statistics", "rx_dropped")),
				TXDropped: counter(filepath.Join(base, "statistics", "tx_dropped")),
			}

			iface.Unavailable = unavailable
			stats.Interfaces = append(stats.Interfaces, iface)
		}
	}

	sort.Slice(stats.Interfaces, func(i, j int) bool {
		return stats.Interfaces[i].Name < stats.Interfaces[j].Name
	})

	countProcTable := func(path string) int {
		n := tableCount(path)
		if n < 0 {
			stats.Missing = append(stats.Missing, path)
		}
		return n
	}
	stats.TCPIPv4 = countProcTable("/proc/net/tcp")
	stats.TCPIPv6 = countProcTable("/proc/net/tcp6")
	stats.UDPIPv4 = countProcTable("/proc/net/udp")
	stats.UDPIPv6 = countProcTable("/proc/net/udp6")
	stats.UnixSockets = countProcTable("/proc/net/unix")
	stats.Netlink = countProcTable("/proc/net/netlink")

	readSockstat(&stats)
	if len(stats.Missing) > 0 {
		stats.Severity = SeverityNotice
	}
	for _, iface := range stats.Interfaces {
		if iface.Unavailable {
			stats.Severity = SeverityNotice
		}
	}

	return stats
}

func tableCount(path string) int {
	file, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	count := -1

	for scanner.Scan() {
		count++
	}

	if count < 0 || scanner.Err() != nil {
		return -1
	}

	return count
}

func readSockstat(stats *NetworkStats) {
	file, err := os.Open("/proc/net/sockstat")
	if err != nil {
		stats.Missing = append(stats.Missing, "sockstat")
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}

		switch fields[0] {
		case "sockets:":
			for i := 1; i+1 < len(fields); i += 2 {
				if fields[i] == "used" {
					stats.SocketUsed, _ = strconv.ParseUint(fields[i+1], 10, 64)
				}
			}
		case "TCP:":
			for i := 1; i+1 < len(fields); i += 2 {
				value, _ := strconv.ParseUint(fields[i+1], 10, 64)

				switch fields[i] {
				case "inuse":
					stats.TCPInUse = value
				case "tw":
					stats.TCPTimeWait = value
				case "alloc":
					stats.TCPAllocated = value
				}
			}
		case "UDP:":
			for i := 1; i+1 < len(fields); i += 2 {
				if fields[i] == "inuse" {
					stats.UDPInUse, _ = strconv.ParseUint(fields[i+1], 10, 64)
				}
			}
		}
	}
}

func readSELinuxStats() SELinuxStats {
	var stats SELinuxStats

	enforcePath := "/sys/fs/selinux/enforce"

	if _, err := os.Stat("/sys/fs/selinux"); err != nil {
		stats.Mode = "unavailable"
		stats.Severity = SeverityNotice
		return stats
	}

	stats.Available = true

	data, err := os.ReadFile(enforcePath)
	if err != nil {
		stats.Mode = "unknown"
		stats.Severity = SeverityNotice
		return stats
	}

	stats.Enabled = true

	switch strings.TrimSpace(string(data)) {
	case "1":
		stats.Enforcing = true
		stats.Mode = "enforcing"
		stats.Severity = SeverityNormal
	case "0":
		stats.Enforcing = false
		stats.Mode = "permissive"
		stats.Severity = SeverityNotice
	default:
		stats.Mode = "unknown"
		stats.Severity = SeverityNotice
	}

	return stats
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}

	return strings.TrimSpace(string(data))
}

func evaluateProcesses(stats ProcessStats) Severity {
	switch {
	case stats.Zombie >= 20 || stats.DiskSleep >= 20:
		return SeverityCritical
	case stats.Zombie >= 5 || stats.DiskSleep >= 10:
		return SeverityWarning
	case stats.Zombie > 0 || stats.DiskSleep >= 3:
		return SeverityNotice
	default:
		return SeverityNormal
	}
}

// Only compare counters from adjacent watch samples. A smaller counter
// means a reset or replacement, so suppress the whole interval for that link.
func applyRates(current *NetworkStats, previous NetworkStats, seconds float64) {
	if seconds <= 0 {
		return
	}
	old := make(map[string]NetworkInterface)
	for _, link := range previous.Interfaces {
		old[link.Name] = link
	}
	for i := range current.Interfaces {
		n := &current.Interfaces[i]
		n.Rates = nil
		p, ok := old[n.Name]
		if !ok || n.Unavailable || p.Unavailable || n.RXBytes < p.RXBytes || n.TXBytes < p.TXBytes ||
			n.RXErrors < p.RXErrors || n.TXErrors < p.TXErrors || n.RXDropped < p.RXDropped || n.TXDropped < p.TXDropped {
			continue
		}
		r := &Rates{
			RX:     float64(n.RXBytes-p.RXBytes) / seconds,
			TX:     float64(n.TXBytes-p.TXBytes) / seconds,
			Errors: (n.RXErrors - p.RXErrors) + (n.TXErrors - p.TXErrors),
			Drops:  (n.RXDropped - p.RXDropped) + (n.TXDropped - p.TXDropped),
		}
		n.Rates = r
		if n.Name == "lo" {
			continue
		}
		level := max(Levels{1, 1000, 10000}.evaluate(float64(r.Errors)), Levels{1000, 10000, 100000}.evaluate(float64(r.Drops)))
		current.Severity = max(current.Severity, level)
	}
}

func calculateOverall(snapshot Snapshot) Severity {
	overall := SeverityNormal

	update := func(value Severity) {
		if value > overall {
			overall = value
		}
	}

	update(snapshot.CPU.Severity)
	update(snapshot.Memory.Severity)
	update(snapshot.Memory.SwapSeverity)
	update(snapshot.IOSeverity)
	update(snapshot.Processes.Severity)
	update(snapshot.Network.Severity)
	update(snapshot.SELinux.Severity)

	for _, fs := range snapshot.Filesystems {
		update(fs.Severity)
	}

	return overall
}

const maxBaselineBytes = 16 << 20

func saveBaseline(path string, snapshot Snapshot) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("baseline destination must be a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > maxBaselineBytes {
		return errors.New("baseline exceeds 16 MiB")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".host-sentinel-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(append(data, '\n'))
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}

func loadBaseline(path string) (Snapshot, error) {
	var s Snapshot
	if info, err := os.Stat(path); err != nil {
		return s, err
	} else if !info.Mode().IsRegular() {
		return s, errors.New("baseline must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return s, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBaselineBytes+1))
	if err != nil {
		return s, err
	}
	if len(data) > maxBaselineBytes {
		return s, errors.New("baseline exceeds 16 MiB")
	}
	if err = json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("invalid baseline: %w", err)
	}
	if s.Version != "1.0.0" && s.Version != version {
		return s, fmt.Errorf("unsupported baseline version %q", s.Version)
	}
	if _, err = time.Parse(time.RFC3339Nano, s.Timestamp); err != nil {
		return s, errors.New("invalid baseline timestamp")
	}
	if s.Host.Hostname == "" || s.CPU.LogicalCPUs < 1 || s.Memory.TotalBytes == 0 || s.Memory.UsedPercent < 0 || s.Memory.UsedPercent > 100 {
		return s, errors.New("incomplete or invalid baseline")
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(data, &fields); err != nil {
		return s, err
	}
	for _, key := range []string{"overall", "processes", "network", "selinux", "filesystems"} {
		if fields[key] == nil || (string(fields[key]) == "null" && key != "filesystems") {
			return s, fmt.Errorf("missing baseline field %s", key)
		}
	}
	return s, nil
}

func compareSnapshots(base Snapshot, current Snapshot) []Drift {
	var drift []Drift

	add := func(metric, baseline, now string, severity Severity) {
		drift = append(drift, Drift{
			Metric:   metric,
			Baseline: baseline,
			Current:  now,
			Severity: severity,
		})
	}

	// Drift is separate from health. Normal workload fluctuations are notices.
	compareCount := func(name string, old, now int) {
		if old < 0 || now < 0 || old == now {
			return
		}
		if old == 0 || math.Abs(float64(now)-float64(old)) >= float64(old)*0.25 {
			add(name, strconv.Itoa(old), strconv.Itoa(now), SeverityNotice)
		}
	}
	compareCount("Process count", base.Processes.Total, current.Processes.Total)
	compareCount("TCP IPv4 entries", base.Network.TCPIPv4, current.Network.TCPIPv4)
	compareCount("TCP IPv6 entries", base.Network.TCPIPv6, current.Network.TCPIPv6)
	compareCount("UDP IPv4 entries", base.Network.UDPIPv4, current.Network.UDPIPv4)
	compareCount("UDP IPv6 entries", base.Network.UDPIPv6, current.Network.UDPIPv6)
	compareCount("UNIX sockets", base.Network.UnixSockets, current.Network.UnixSockets)
	if math.Abs(current.CPU.LoadPerCPU-base.CPU.LoadPerCPU) >= 0.5 {
		add("Load per CPU", fmt.Sprintf("%.2f", base.CPU.LoadPerCPU), fmt.Sprintf("%.2f", current.CPU.LoadPerCPU), SeverityNotice)
	}
	baseFS := make(map[string]FilesystemStats)
	for _, fs := range base.Filesystems {
		baseFS[fs.Path] = fs
	}

	compareUsage := func(metric string, old, now float64) {
		level := Levels{5, 15, 30}.evaluate(math.Abs(now - old))
		if now < old && level > SeverityNormal {
			level = SeverityNotice
		}
		if level > SeverityNormal {
			add(metric, fmt.Sprintf("%.1f%%", old), fmt.Sprintf("%.1f%%", now), level)
		}
	}
	compareUsage("Memory usage", base.Memory.UsedPercent, current.Memory.UsedPercent)
	compareUsage("Swap usage", base.Memory.SwapUsedPercent, current.Memory.SwapUsedPercent)
	if base.Host.Kernel != current.Host.Kernel {
		add("Kernel", base.Host.Kernel, current.Host.Kernel, SeverityNotice)
	}
	for _, fs := range current.Filesystems {
		old, found := baseFS[fs.Path]
		delete(baseFS, fs.Path)
		metric := "Filesystem " + fs.Path
		switch {
		case !found:
			add(metric, "untracked", "configured", SeverityNotice)
		case old.Error == "" && fs.Error != "":
			add(metric, "available", "unavailable", SeverityWarning)
		case old.Error != "" && fs.Error == "":
			add(metric, "unavailable", "available", SeverityNotice)
		case fs.Error == "":
			if old.MountPoint != nil && fs.MountPoint != nil && *old.MountPoint != *fs.MountPoint {
				if *old.MountPoint {
					add(metric, "mounted", "mount lost", SeverityWarning)
				} else {
					add(metric, "directory", "mounted", SeverityNotice)
				}
				continue
			}
			compareUsage(metric, old.UsedPercent, fs.UsedPercent)
			compareUsage("Inodes "+fs.Path, old.InodePercent, fs.InodePercent)
		}
	}
	for path := range baseFS {
		add("Filesystem "+path, "configured", "not monitored", SeverityNotice)
	}

	if base.SELinux.Mode != "" &&
		current.SELinux.Mode != "" &&
		base.SELinux.Mode != current.SELinux.Mode {
		add(
			"SELinux mode",
			base.SELinux.Mode,
			current.SELinux.Mode,
			SeverityWarning,
		)
	}

	sort.Slice(drift, func(i, j int) bool {
		if drift[i].Severity != drift[j].Severity {
			return drift[i].Severity > drift[j].Severity
		}
		return drift[i].Metric < drift[j].Metric
	})

	return drift
}

func pressureText(p *float64) string {
	if p == nil {
		return "unavailable"
	}
	return fmt.Sprintf("%.2f%%", *p)
}

func printHuman(report Report) {
	s := report.Snapshot

	fmt.Println("Host Sentinel")
	fmt.Println("=============")
	fmt.Println()
	fmt.Printf("Host:         %s\n", s.Host.Hostname)
	fmt.Printf("Kernel:       %s\n", s.Host.Kernel)
	fmt.Printf("Architecture: %s\n", s.Host.Architecture)
	fmt.Printf("Uptime:       %s\n", formatDuration(s.Host.Uptime))
	fmt.Printf("Boot time:    %s\n", s.Host.BootTime)
	fmt.Printf("Generated:    %s\n", s.Timestamp)

	fmt.Println()
	fmt.Printf("%-12s %-10s %s\n", "Component", "State", "Summary")
	fmt.Printf("%-12s %-10s Load %.2f %.2f %.2f, %.2f per CPU\n",
		"CPU",
		s.CPU.Severity,
		s.CPU.Load1,
		s.CPU.Load5,
		s.CPU.Load15,
		s.CPU.LoadPerCPU,
	)

	fmt.Printf("%-12s %-10s %.1f%% used, %s available\n",
		"Memory",
		s.Memory.Severity,
		s.Memory.UsedPercent,
		formatBytes(s.Memory.AvailableBytes),
	)

	if s.Memory.SwapTotalBytes > 0 {
		fmt.Printf("%-12s %-10s %.1f%% used, %s total\n",
			"Swap",
			s.Memory.SwapSeverity,
			s.Memory.SwapUsedPercent,
			formatBytes(s.Memory.SwapTotalBytes),
		)
	} else {
		fmt.Printf("%-12s %-10s Not configured\n", "Swap", SeverityNormal)
	}

	fmt.Printf("%-12s %-10s %d total, %d zombie, %d disk sleep\n",
		"Processes",
		s.Processes.Severity,
		s.Processes.Total,
		s.Processes.Zombie,
		s.Processes.DiskSleep,
	)

	fmt.Printf("%-12s %-10s TCP %d/%d, UDP %d/%d, UNIX %d\n",
		"Network",
		s.Network.Severity,
		s.Network.TCPIPv4,
		s.Network.TCPIPv6,
		s.Network.UDPIPv4,
		s.Network.UDPIPv6,
		s.Network.UnixSockets,
	)

	fmt.Printf("%-12s %-10s %s\n",
		"SELinux",
		s.SELinux.Severity,
		s.SELinux.Mode,
	)

	fmt.Println()
	fmt.Println("Filesystems")
	fmt.Println("===========")

	if len(s.Filesystems) == 0 {
		fmt.Println("No configured filesystems were available")
	} else {
		for _, fs := range s.Filesystems {
			if fs.Error != "" {
				fmt.Printf("%-16s %-10s unavailable (%s)\n", fs.Path, fs.Severity, fs.Error)
				continue
			}
			fmt.Printf("%-16s %-10s %6.1f%% used  %6.1f%% inodes  %s free\n",
				fs.Path,
				fs.Severity,
				fs.UsedPercent,
				fs.InodePercent,
				formatBytes(fs.FreeBytes),
			)
		}
	}

	fmt.Println()
	fmt.Println("Pressure")
	fmt.Println("========")
	fmt.Println("CPU some avg10:   ", pressureText(s.CPU.Some))
	fmt.Println("Memory some/full: ", pressureText(s.Memory.Some), pressureText(s.Memory.Full))
	fmt.Println("I/O some/full:    ", pressureText(s.IO.Some), pressureText(s.IO.Full), s.IOSeverity)
	if s.Processes.Skipped > 0 {
		fmt.Println("Unreadable processes:", s.Processes.Skipped)
	}
	if len(s.Network.Missing) > 0 {
		fmt.Println("Unavailable network sources:", strings.Join(s.Network.Missing, ", "))
	}
	fmt.Println()

	fmt.Println("Network Interfaces")
	fmt.Println("==================")

	for _, iface := range s.Network.Interfaces {
		if iface.Unavailable {
			fmt.Println(iface.Name, "counters unavailable")
			continue
		}
		if r := iface.Rates; r != nil {
			fmt.Printf("%-12s RX %.1f B/s  TX %.1f B/s  new errors %d  new drops %d\n", iface.Name, r.RX, r.TX, r.Errors, r.Drops)
		}
		fmt.Printf("%-12s %-10s RX %10s  TX %10s  errors %d/%d  drops %d/%d\n",
			iface.Name,
			iface.State,
			formatBytes(iface.RXBytes),
			formatBytes(iface.TXBytes),
			iface.RXErrors,
			iface.TXErrors,
			iface.RXDropped,
			iface.TXDropped,
		)
	}

	fmt.Println()
	fmt.Println("Socket State")
	fmt.Println("============")
	fmt.Printf("Sockets used:   %d\n", s.Network.SocketUsed)
	fmt.Printf("TCP in use:     %d\n", s.Network.TCPInUse)
	fmt.Printf("TCP TIME_WAIT:  %d\n", s.Network.TCPTimeWait)
	fmt.Printf("TCP allocated:  %d\n", s.Network.TCPAllocated)
	fmt.Printf("UDP in use:     %d\n", s.Network.UDPInUse)

	if len(report.Drift) > 0 {
		fmt.Println()
		fmt.Println("Baseline Drift")
		fmt.Println("==============")

		for _, item := range report.Drift {
			fmt.Printf("%-10s %-24s %s -> %s\n",
				item.Severity,
				item.Metric,
				item.Baseline,
				item.Current,
			)
		}

	}

	fmt.Println()
	fmt.Printf("Overall: %s\n", s.Overall)
}

func formatBytes(value uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)

	switch {
	case value >= tib:
		return fmt.Sprintf("%.2f TiB", float64(value)/float64(tib))
	case value >= gib:
		return fmt.Sprintf("%.2f GiB", float64(value)/float64(gib))
	case value >= mib:
		return fmt.Sprintf("%.2f MiB", float64(value)/float64(mib))
	case value >= kib:
		return fmt.Sprintf("%.2f KiB", float64(value)/float64(kib))
	default:
		return fmt.Sprintf("%d B", value)
	}
}

func formatDuration(seconds uint64) string {
	days := seconds / 86400
	seconds %= 86400
	hours := seconds / 3600
	seconds %= 3600
	minutes := seconds / 60
	seconds %= 60

	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm %ds", days, hours, minutes, seconds)
	}

	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, minutes, seconds)
	}

	if minutes > 0 {
		return fmt.Sprintf("%dm %ds", minutes, seconds)
	}

	return fmt.Sprintf("%ds", seconds)
}
