// Package eval implements Forkbox Stage 7: reproducible benchmarking,
// fork-scaling and idle-memory measurements, security-surface auditing,
// external runtime detection (runc, gVisor runsc, Firecracker), SVG
// chart generation, and docs/evaluation.md report generation.
package eval

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Jsackitey1/forkbox/internal/bench"
	"github.com/Jsackitey1/forkbox/internal/container"
	"github.com/Jsackitey1/forkbox/internal/hostprobe"
	"github.com/Jsackitey1/forkbox/internal/sandbox"
)

// Config controls one evaluation run.
type Config struct {
	RepoRoot     string // repo root for LOC counting (defaults to ".")
	OutDir       string // directory for CSV + host_facts.json outputs
	ChartsDir    string // directory for generated SVG charts
	ReportPath   string // path for generated markdown report (e.g. docs/evaluation.md)
	Iterations   int    // iterations for latency microbenchmarks (default 30)
	ForkScales   []int  // concurrent fork counts (default [1, 8, 32])
	DisableSeccomp bool // passed to container benchmarks on arm64 Linux
}

// HostFacts records the exact environment where numbers were collected.
type HostFacts struct {
	Timestamp   string `json:"timestamp"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Kernel      string `json:"kernel"`
	CPUs        int    `json:"cpus"`
	KVMDevice   bool   `json:"kvm_device"`
	KVMAccess   bool   `json:"kvm_access"`
	VirtFlags   bool   `json:"virt_flags"`
	CgroupV2    bool   `json:"cgroup_v2"`
	StageReady  string `json:"stage_ready"`
	Environment string `json:"environment"` // e.g. "bare-metal" vs "container/linuxkit"
}

// ForkScaleResult measures wall-clock latency to fork N sandboxes in
// parallel and aggregate/per-fork memory cost.
type ForkScaleResult struct {
	Count         int     `json:"count"`
	TotalMS       float64 `json:"total_ms"`
	PerForkMS     float64 `json:"per_fork_ms"`
	AvgRssKB      uint64  `json:"avg_rss_kb"`
	AvgPssKB      uint64  `json:"avg_pss_kb"`
	AvgSharedKB   uint64  `json:"avg_shared_kb"`
	AvgPrivateKB  uint64  `json:"avg_private_kb"`
	AvgDiskBytes  uint64  `json:"avg_disk_bytes"`
}

// IdleCostResult compares memory and wake latency across sandbox states.
type IdleCostResult struct {
	State      string  `json:"state"` // "running" | "paused" | "hibernated"
	RssKB      uint64  `json:"rss_kb"`
	PssKB      uint64  `json:"pss_kb"`
	PrivateKB  uint64  `json:"private_kb"`
	WakeUS     int64   `json:"wake_us"`
	Notes      string  `json:"notes"`
}

// ThroughputResult records sequential I/O throughput in MiB/s.
type ThroughputResult struct {
	Operation string  `json:"operation"`
	Bytes     int64   `json:"bytes"`
	DurationMS float64 `json:"duration_ms"`
	MiBPerSec float64 `json:"mib_per_sec"`
}

// RuntimeStatus records whether comparison runtimes are installed on this host.
type RuntimeStatus struct {
	Name      string `json:"name"`
	Binary    string `json:"binary"`
	Available bool   `json:"available"`
	Version   string `json:"version,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

// SuiteResult aggregates all Stage 7 measurements for one host.
type SuiteResult struct {
	Host        HostFacts          `json:"host"`
	Latencies   []bench.Summary    `json:"latencies"`
	ForkScaling []ForkScaleResult  `json:"fork_scaling"`
	IdleCosts   []IdleCostResult   `json:"idle_costs"`
	Throughput  []ThroughputResult `json:"throughput"`
	Security    SecurityReport     `json:"security"`
	Runtimes    []RuntimeStatus    `json:"runtimes"`
}

// CollectHostFacts probes the current machine and labels virtualized or
// container environments honestly.
func CollectHostFacts() HostFacts {
	r := hostprobe.Probe()
	env := "linux-host"
	if strings.Contains(strings.ToLower(r.Kernel), "linuxkit") {
		env = "docker-desktop-linuxkit (no KVM; not bare metal)"
	} else if _, err := os.Stat("/.dockerenv"); err == nil {
		env = "docker-container (not bare metal)"
	} else if r.KVMAccess {
		env = "linux-kvm-host"
	}
	return HostFacts{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		OS:          r.OS,
		Arch:        r.Arch,
		Kernel:      r.Kernel,
		CPUs:        r.CPUs,
		KVMDevice:   r.KVMDevice,
		KVMAccess:   r.KVMAccess,
		VirtFlags:   r.VirtFlags,
		CgroupV2:    r.CgroupV2,
		StageReady:  r.StageReady,
		Environment: env,
	}
}

// DetectRuntimes checks whether comparison runtimes (runc, gVisor runsc,
// Firecracker) are present on PATH.
func DetectRuntimes() []RuntimeStatus {
	specs := []struct {
		name string
		bin  string
		args []string
	}{
		{"runc", "runc", []string{"--version"}},
		{"gVisor (runsc)", "runsc", []string{"--version"}},
		{"Firecracker", "firecracker", []string{"--version"}},
	}
	out := make([]RuntimeStatus, 0, len(specs))
	for _, sp := range specs {
		path, err := exec.LookPath(sp.bin)
		if err != nil {
			out = append(out, RuntimeStatus{
				Name:      sp.name,
				Binary:    sp.bin,
				Available: false,
				Notes:     "not installed on this host",
			})
			continue
		}
		ver := ""
		if raw, err := exec.Command(path, sp.args...).CombinedOutput(); err == nil {
			ver = strings.TrimSpace(strings.Split(string(raw), "\n")[0])
		}
		out = append(out, RuntimeStatus{
			Name:      sp.name,
			Binary:    path,
			Available: true,
			Version:   ver,
		})
	}
	return out
}

// RunSuite executes all Stage 7 benchmarks, writes CSVs/JSON, renders
// SVG charts, and writes the markdown evaluation report.
func RunSuite(cfg Config) (*SuiteResult, error) {
	if cfg.RepoRoot == "" {
		cfg.RepoRoot = "."
	}
	if cfg.Iterations <= 0 {
		cfg.Iterations = 30
	}
	if len(cfg.ForkScales) == 0 {
		cfg.ForkScales = []int{1, 8, 32}
	}
	if runtime.GOARCH == "arm64" {
		cfg.DisableSeccomp = true
	}

	res := &SuiteResult{
		Host:     CollectHostFacts(),
		Runtimes: DetectRuntimes(),
	}

	// 1. Baseline fork+exec of /bin/true.
	if s, err := timeAndSummarize("exec-true", cfg.Iterations, func() error {
		return exec.Command("/bin/true").Run()
	}); err == nil {
		res.Latencies = append(res.Latencies, s)
	}

	// 2. Stage 1 container cold start (when Linux namespaces are permitted).
	if s, err := timeAndSummarize("container-cold-start", minInt(cfg.Iterations, 20), func() error {
		return container.Run(container.Config{
			Args:           []string{"/bin/true"},
			DisableSeccomp: cfg.DisableSeccomp,
		})
	}); err == nil {
		res.Latencies = append(res.Latencies, s)
	}

	// 3. Stage 2 container pause / resume.
	if pauseSum, resumeSum, err := benchContainerPauseResume(minInt(cfg.Iterations, 20), cfg.DisableSeccomp); err == nil {
		res.Latencies = append(res.Latencies, pauseSum, resumeSum)
	}

	// 4. Syscall & filesystem microbenchmarks (1000 ops per sample).
	if s, err := benchSyscalls(cfg.Iterations); err == nil {
		res.Latencies = append(res.Latencies, s...)
	}

	// 5. Sequential I/O throughput (8 MiB write + read).
	if tp, err := benchThroughput(8 << 20); err == nil {
		res.Throughput = tp
	}

	// 6. Stage 6 sandbox checkout, exec, idle pause/hibernate/wake, and fork scaling.
	sbLatencies, scaling, idleCosts, err := benchSandboxLifecycle(cfg.ForkScales, minInt(cfg.Iterations, 20))
	if err != nil {
		return nil, fmt.Errorf("sandbox benchmarks: %w", err)
	}
	res.Latencies = append(res.Latencies, sbLatencies...)
	res.ForkScaling = scaling
	res.IdleCosts = idleCosts

	// 7. Security surface & live isolation/escape checks.
	res.Security = RunSecurityAudit(cfg.RepoRoot, cfg.DisableSeccomp)

	// Persist CSVs, host_facts.json, SVG charts, and docs/evaluation.md.
	if cfg.OutDir != "" {
		if err := writeOutputs(cfg.OutDir, res); err != nil {
			return nil, err
		}
	}
	if cfg.ChartsDir != "" {
		if err := GenerateCharts(cfg.ChartsDir, res); err != nil {
			return nil, err
		}
	}
	if cfg.ReportPath != "" {
		if err := WriteEvaluationMarkdown(cfg.ReportPath, cfg.ChartsDir, res); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func timeAndSummarize(op string, n int, fn func() error) (bench.Summary, error) {
	samples, err := bench.Time(op, n, fn)
	if err != nil {
		return bench.Summary{}, err
	}
	return bench.Summarize(samples)
}

func benchContainerPauseResume(n int, disableSeccomp bool) (bench.Summary, bench.Summary, error) {
	st, err := container.Start("", container.Config{
		Args:           []string{"/bin/sleep", "300"},
		DisableSeccomp: disableSeccomp,
	})
	if err != nil {
		return bench.Summary{}, bench.Summary{}, err
	}
	defer container.Kill(st.ID)

	var pSamples, rSamples []bench.Sample
	for i := 0; i < n; i++ {
		t0 := time.Now()
		if _, err := container.Pause(st.ID); err != nil {
			return bench.Summary{}, bench.Summary{}, err
		}
		pSamples = append(pSamples, bench.Sample{Operation: "container-pause", Duration: time.Since(t0)})

		t1 := time.Now()
		if _, err := container.Resume(st.ID); err != nil {
			return bench.Summary{}, bench.Summary{}, err
		}
		rSamples = append(rSamples, bench.Sample{Operation: "container-resume", Duration: time.Since(t1)})
	}
	ps, err := bench.Summarize(pSamples)
	if err != nil {
		return bench.Summary{}, bench.Summary{}, err
	}
	rs, err := bench.Summarize(rSamples)
	return ps, rs, err
}

func benchSyscalls(n int) ([]bench.Summary, error) {
	tmpDir, err := os.MkdirTemp("", "forkbox-eval-fs-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	// Prepare 100 files for stat-heavy package-install simulation.
	statFiles := make([]string, 100)
	for i := range statFiles {
		p := filepath.Join(tmpDir, fmt.Sprintf("pkg-%03d.dat", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			return nil, err
		}
		statFiles[i] = p
	}

	var out []bench.Summary
	// 1000 x getpid per sample
	s1, err := timeAndSummarize("syscall-1k-getpid", n, func() error {
		for i := 0; i < 1000; i++ {
			_ = os.Getpid()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out = append(out, s1)

	// open + write 4KiB + read 4KiB + close
	rwPath := filepath.Join(tmpDir, "rw.bin")
	buf := make([]byte, 4096)
	s2, err := timeAndSummarize("io-open-read-write-4k", n, func() error {
		if err := os.WriteFile(rwPath, buf, 0o600); err != nil {
			return err
		}
		_, err := os.ReadFile(rwPath)
		return err
	})
	if err != nil {
		return nil, err
	}
	out = append(out, s2)

	// 100 x stat per sample
	s3, err := timeAndSummarize("fs-100-stat", n, func() error {
		for _, p := range statFiles {
			if _, err := os.Stat(p); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out = append(out, s3)
	return out, nil
}

func benchThroughput(totalBytes int64) ([]ThroughputResult, error) {
	tmpDir, err := os.MkdirTemp("", "forkbox-eval-io-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	path := filepath.Join(tmpDir, "seq.bin")
	chunk := make([]byte, 64<<10)
	for i := range chunk {
		chunk[i] = byte(i)
	}

	// Sequential write
	t0 := time.Now()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	for written := int64(0); written < totalBytes; written += int64(len(chunk)) {
		if _, err := f.Write(chunk); err != nil {
			f.Close()
			return nil, err
		}
	}
	_ = f.Sync()
	f.Close()
	writeDur := time.Since(t0)

	// Sequential read
	t1 := time.Now()
	rf, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(io.Discard, rf)
	rf.Close()
	if err != nil {
		return nil, err
	}
	readDur := time.Since(t1)

	mib := float64(totalBytes) / (1024 * 1024)
	return []ThroughputResult{
		{
			Operation:  "seq-write-sync",
			Bytes:      totalBytes,
			DurationMS: float64(writeDur.Microseconds()) / 1000.0,
			MiBPerSec:  mib / writeDur.Seconds(),
		},
		{
			Operation:  "seq-read",
			Bytes:      totalBytes,
			DurationMS: float64(readDur.Microseconds()) / 1000.0,
			MiBPerSec:  mib / readDur.Seconds(),
		},
	}, nil
}

func benchSandboxLifecycle(scales []int, n int) ([]bench.Summary, []ForkScaleResult, []IdleCostResult, error) {
	stateDir, err := os.MkdirTemp("", "forkbox-eval-sb-*")
	if err != nil {
		return nil, nil, nil, err
	}
	defer os.RemoveAll(stateDir)

	mgr, err := sandbox.NewManager(sandbox.ManagerConfig{
		StateDir:     stateDir,
		WarmPoolSize: 2,
		Backend:      &sandbox.LocalBackend{},
	})
	if err != nil {
		return nil, nil, nil, err
	}
	defer mgr.Close()

	ctx := context.Background()
	var latencies []bench.Summary

	// Warm-pool checkout latency.
	sb, err := mgr.Create(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := mgr.Exec(ctx, sb.ID, "/bin/sh", "-c", "echo eval-base > seed.txt"); err != nil {
		return nil, nil, nil, err
	}

	// Exec latency inside sandbox.
	if s, err := timeAndSummarize("sandbox-exec-true", n, func() error {
		_, err := mgr.Exec(ctx, sb.ID, "/bin/true")
		return err
	}); err == nil {
		latencies = append(latencies, s)
	}

	// Idle state comparison: running vs paused vs hibernated.
	runInfo, _ := mgr.Stats(sb.ID)
	tPause := time.Now()
	_ = mgr.Pause(sb.ID)
	pauseDur := time.Since(tPause)
	pausedInfo, _ := mgr.Stats(sb.ID)
	tResume := time.Now()
	_ = mgr.Resume(sb.ID)
	resumeDur := time.Since(tResume)

	tHib := time.Now()
	_ = mgr.Hibernate(sb.ID)
	hibDur := time.Since(tHib)
	hibInfo, _ := mgr.Stats(sb.ID)
	tWake := time.Now()
	_, _ = mgr.Exec(ctx, sb.ID, "/bin/true")
	wakeDur := time.Since(tWake)

	idleCosts := []IdleCostResult{
		{
			State:     "running",
			RssKB:     runInfo.Accounting.RssKB,
			PssKB:     runInfo.Accounting.PssKB,
			PrivateKB: runInfo.Accounting.PrivateKB,
			WakeUS:    0,
			Notes:     "active sandbox ready for immediate exec",
		},
		{
			State:     "paused",
			RssKB:     pausedInfo.Accounting.RssKB,
			PssKB:     pausedInfo.Accounting.PssKB,
			PrivateKB: pausedInfo.Accounting.PrivateKB,
			WakeUS:    resumeDur.Microseconds(),
			Notes:     fmt.Sprintf("pause took %dus; RAM retained", pauseDur.Microseconds()),
		},
		{
			State:     "hibernated",
			RssKB:     hibInfo.Accounting.RssKB,
			PssKB:     hibInfo.Accounting.PssKB,
			PrivateKB: hibInfo.Accounting.PrivateKB,
			WakeUS:    wakeDur.Microseconds(),
			Notes:     fmt.Sprintf("hibernate (snapshot+kill) took %dus; 0 host process RAM", hibDur.Microseconds()),
		},
	}

	// Parallel fork scaling across requested scales (e.g. 1, 8, 32).
	var scaling []ForkScaleResult
	for _, count := range scales {
		if count <= 0 {
			continue
		}
		t0 := time.Now()
		forks, err := mgr.Fork(ctx, sb.ID, count)
		dur := time.Since(t0)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("fork scale %d: %w", count, err)
		}
		var sumRSS, sumPSS, sumShared, sumPriv, sumDisk uint64
		for _, f := range forks {
			if st, err := mgr.Stats(f.ID); err == nil {
				sumRSS += st.Accounting.RssKB
				sumPSS += st.Accounting.PssKB
				sumShared += st.Accounting.SharedKB
				sumPriv += st.Accounting.PrivateKB
				sumDisk += st.Accounting.DiskBytes
			}
		}
		for _, f := range forks {
			_ = mgr.Destroy(f.ID)
		}
		nForks := uint64(len(forks))
		if nForks == 0 {
			nForks = 1
		}
		totalMS := float64(dur.Microseconds()) / 1000.0
		scaling = append(scaling, ForkScaleResult{
			Count:        count,
			TotalMS:      totalMS,
			PerForkMS:    totalMS / float64(count),
			AvgRssKB:     sumRSS / nForks,
			AvgPssKB:     sumPSS / nForks,
			AvgSharedKB:  sumShared / nForks,
			AvgPrivateKB: sumPriv / nForks,
			AvgDiskBytes: sumDisk / nForks,
		})
	}

	return latencies, scaling, idleCosts, nil
}

func writeOutputs(outDir string, res *SuiteResult) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}

	// 1. host_facts.json (full structured result)
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "results.json"), append(raw, '\n'), 0o644); err != nil {
		return err
	}

	// 2. latencies.csv (with p99_us)
	if err := writeLatenciesCSV(filepath.Join(outDir, "latencies.csv"), res.Latencies); err != nil {
		return err
	}

	// 3. fork_scaling.csv
	if err := writeForkScalingCSV(filepath.Join(outDir, "fork_scaling.csv"), res.ForkScaling); err != nil {
		return err
	}

	// 4. idle_costs.csv
	return writeIdleCostsCSV(filepath.Join(outDir, "idle_costs.csv"), res.IdleCosts)
}

func writeLatenciesCSV(path string, sums []bench.Summary) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	cw := csv.NewWriter(f)
	_ = cw.Write([]string{"operation", "n", "min_us", "p50_us", "p95_us", "p99_us", "max_us", "mean_us"})
	us := func(d time.Duration) string { return strconv.FormatInt(d.Microseconds(), 10) }
	for _, s := range sums {
		_ = cw.Write([]string{s.Operation, strconv.Itoa(s.N), us(s.Min), us(s.P50), us(s.P95), us(s.P99), us(s.Max), us(s.Mean)})
	}
	cw.Flush()
	return cw.Error()
}

func writeForkScalingCSV(path string, rows []ForkScaleResult) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	cw := csv.NewWriter(f)
	_ = cw.Write([]string{"count", "total_ms", "per_fork_ms", "avg_rss_kb", "avg_pss_kb", "avg_shared_kb", "avg_private_kb", "avg_disk_bytes"})
	for _, r := range rows {
		_ = cw.Write([]string{
			strconv.Itoa(r.Count),
			fmt.Sprintf("%.3f", r.TotalMS),
			fmt.Sprintf("%.3f", r.PerForkMS),
			strconv.FormatUint(r.AvgRssKB, 10),
			strconv.FormatUint(r.AvgPssKB, 10),
			strconv.FormatUint(r.AvgSharedKB, 10),
			strconv.FormatUint(r.AvgPrivateKB, 10),
			strconv.FormatUint(r.AvgDiskBytes, 10),
		})
	}
	cw.Flush()
	return cw.Error()
}

func writeIdleCostsCSV(path string, rows []IdleCostResult) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	cw := csv.NewWriter(f)
	_ = cw.Write([]string{"state", "rss_kb", "pss_kb", "private_kb", "wake_us", "notes"})
	for _, r := range rows {
		_ = cw.Write([]string{
			r.State,
			strconv.FormatUint(r.RssKB, 10),
			strconv.FormatUint(r.PssKB, 10),
			strconv.FormatUint(r.PrivateKB, 10),
			strconv.FormatInt(r.WakeUS, 10),
			r.Notes,
		})
	}
	cw.Flush()
	return cw.Error()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
