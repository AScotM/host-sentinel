package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sample() Snapshot {
	return Snapshot{Version: version, Timestamp: time.Now().Format(time.RFC3339Nano),
		Host: HostStats{Hostname: "example"}, CPU: CPUStats{LogicalCPUs: 4, Severity: SeverityNotice},
		Memory: MemoryStats{TotalBytes: 8192}, Overall: SeverityNotice}
}

func TestSeverityRoundTrip(t *testing.T) {
	for s := SeverityNormal; s <= SeverityCritical; s++ {
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var got Severity
		if err = json.Unmarshal(data, &got); err != nil || got != s {
			t.Fatalf("%s: %v", data, err)
		}
	}
	var s Severity
	if json.Unmarshal([]byte(`"BAD"`), &s) == nil {
		t.Fatal("accepted invalid severity")
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	for _, v := range []string{"1.0.0", version} {
		s := sample()
		s.Version = v
		if err := saveBaseline(path, s); err != nil {
			t.Fatal(err)
		}
		got, err := loadBaseline(path)
		if err != nil || got.Version != v || got.CPU.Severity != SeverityNotice {
			t.Fatalf("%+v %v", got, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unexpected baseline permissions")
		}
	}
}

func TestRejectInvalidBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad")
	for _, text := range []string{"", "{}", `{"snapshot":{}}`, `{"version":"2.0.0"}`, `{}{}`, `{"overall":"wrong"}`} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadBaseline(path); err == nil {
			t.Fatal(text)
		}
	}
}

func TestFailedSavePreservesBaseline(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state")
	s := sample()
	if err := saveBaseline(file, s); err != nil {
		t.Fatal(err)
	}
	s.CPU.Load1 = math.NaN()
	if saveBaseline(file, s) == nil {
		t.Fatal("saved invalid value")
	}
	if _, err := loadBaseline(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, file+".link"); err != nil {
		t.Fatal(err)
	}
	if saveBaseline(file+".link", sample()) == nil {
		t.Fatal("followed output symlink")
	}
}

func TestCriticalSwap(t *testing.T) {
	s := sample()
	s.Memory.SwapSeverity = defaults().Swap.evaluate(95)
	if calculateOverall(s) != SeverityCritical {
		t.Fatal("critical swap missed")
	}
}

func TestThresholdBoundaries(t *testing.T) {
	for level, v := range []float64{0, 80, 90, 95} {
		if defaults().Memory.evaluate(v) != Severity(level) {
			t.Fatal(v)
		}
	}
}

func TestPressure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "psi")
	if readPressure(path, false).Some != nil {
		t.Fatal("missing pressure reported as zero")
	}
	data := "some avg60=2 avg10=0.00 total=22\nfull avg10=23.00 total=21\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	p := readPressure(path, false)
	if p.Some == nil || *p.Some != 0 || pressureLevel(p, defaults()) != SeverityCritical {
		t.Fatal(p)
	}
	if readPressure(path, true).Full != nil {
		t.Fatal("CPU full should be unavailable")
	}
}

func TestMissingFilesystem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	fs := readFilesystems([]string{path, path}, defaults().Filesystem)
	if len(fs) != 1 || fs[0].Error == "" || fs[0].Severity != SeverityWarning {
		t.Fatal(fs)
	}
}

func TestMountLoss(t *testing.T) {
	a, b := sample(), sample()
	yes, no := true, false
	a.Filesystems = []FilesystemStats{{Path: "/example", MountPoint: &yes}}
	b.Filesystems = []FilesystemStats{{Path: "/example", MountPoint: &no}}
	d := compareSnapshots(a, b)
	if len(d) != 1 || d[0].Current != "mount lost" || d[0].Severity != SeverityWarning {
		t.Fatal(d)
	}
}

func TestRemovedFromConfiguration(t *testing.T) {
	a, b := sample(), sample()
	a.Filesystems = []FilesystemStats{{Path: "/tmp"}}
	d := compareSnapshots(a, b)
	if len(d) != 1 || d[0].Current != "not monitored" {
		t.Fatal(d)
	}
}

func TestRatesAndReset(t *testing.T) {
	previous := NetworkStats{Interfaces: []NetworkInterface{{Name: "eth0", RXBytes: 100, TXBytes: 50, RXErrors: 30000}}}
	current := NetworkStats{Interfaces: []NetworkInterface{{Name: "eth0", RXBytes: 200, TXBytes: 60, RXErrors: 30000}}}
	applyRates(&current, previous, 2)
	r := current.Interfaces[0].Rates
	if r == nil || r.RX != 50 || r.TX != 5 || r.Errors != 0 || current.Severity != SeverityNormal {
		t.Fatal(r)
	}
	current.Interfaces[0].RXBytes = 1
	applyRates(&current, previous, 2)
	if current.Interfaces[0].Rates != nil {
		t.Fatal("counter reset produced rates")
	}
}

func TestNetworkErrorDelta(t *testing.T) {
	a := NetworkStats{Interfaces: []NetworkInterface{{Name: "eth0", RXErrors: 10}}}
	b := NetworkStats{Interfaces: []NetworkInterface{{Name: "eth0", RXErrors: 1010}}}
	applyRates(&b, a, 1)
	if b.Severity != SeverityWarning || b.Interfaces[0].Rates.Errors != 1000 {
		t.Fatal(b)
	}
}

func TestExitCodes(t *testing.T) {
	for level, code := range []int{0, 0, 1, 2} {
		if status(Report{Snapshot: Snapshot{Overall: Severity(level)}}) != code {
			t.Fatal(level)
		}
		if status(Report{Drift: []Drift{{Severity: Severity(level)}}}) != code {
			t.Fatal(level)
		}
	}
}

func TestImprovementIsNotice(t *testing.T) {
	a, b := sample(), sample()
	a.Memory.UsedPercent = 95
	b.Memory.UsedPercent = 25
	d := compareSnapshots(a, b)
	if len(d) != 1 || d[0].Severity != SeverityNotice {
		t.Fatal(d)
	}
}

func TestProcessNameParentheses(t *testing.T) {
	if state, ok := parseProcessState("19 (worker (demo)) Z 1 1"); !ok || state != "Z" {
		t.Fatal(state)
	}
}

func TestFlags(t *testing.T) {
	for _, args := range [][]string{{"--watch", "NaN"}, {"--memory-thresholds", "40,20,60"}, {"--watch", "2", "--baseline", "snapshot"}, {"--fs-thresholds", "80,90,120"}} {
		if _, err := parseFlags(args); err == nil {
			t.Fatal(args)
		}
	}
	config, err := parseFlags([]string{"--swap-thresholds", "20,40,60"})
	if err != nil || config.Limits.Swap.evaluate(60) != SeverityCritical {
		t.Fatal(err)
	}
}
