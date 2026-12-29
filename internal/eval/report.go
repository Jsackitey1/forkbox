package eval

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WriteEvaluationMarkdown renders docs/evaluation.md directly from measured
// SuiteResult data, labeling host facts explicitly and embedding SVG charts.
func WriteEvaluationMarkdown(reportPath, chartsDir string, res *SuiteResult) error {
	if dir := filepath.Dir(reportPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	chartRel := "charts"
	if chartsDir != "" {
		if rel, err := filepath.Rel(filepath.Dir(reportPath), chartsDir); err == nil {
			chartRel = filepath.ToSlash(rel)
		}
	}

	var b strings.Builder
	b.WriteString("# Forkbox Evaluation\n\n")
	b.WriteString("Generated automatically by `forkbox eval`. All numbers below were measured directly on the labeled host.\n\n")

	// 1. Host facts
	b.WriteString("## Host Environment\n\n")
	fmt.Fprintf(&b, "- **Timestamp (UTC):** `%s`\n", res.Host.Timestamp)
	fmt.Fprintf(&b, "- **Environment:** `%s`\n", res.Host.Environment)
	fmt.Fprintf(&b, "- **OS / Arch / Kernel:** `%s/%s`, kernel `%s`, `%d` CPUs\n", res.Host.OS, res.Host.Arch, res.Host.Kernel, res.Host.CPUs)
	fmt.Fprintf(&b, "- **Capabilities:** `kvm_device=%v`, `kvm_access=%v`, `virt_flags=%v`, `cgroup_v2=%v`\n", res.Host.KVMDevice, res.Host.KVMAccess, res.Host.VirtFlags, res.Host.CgroupV2)
	fmt.Fprintf(&b, "- **Stage readiness:** %s\n\n", res.Host.StageReady)
	if !res.Host.KVMAccess {
		b.WriteString("> **Honest limit:** This host does not expose `/dev/kvm`. Container, syscall, I/O, egress-proxy, security-surface, and local-agent sandbox numbers below are live measurements on this machine; bare-metal KVM microVM boot/fork and `runc`/`runsc`/Firecracker comparisons require running `./forkbox eval` and `./scripts/bench-compare.sh` on a bare-metal Linux `x86_64` KVM host.\n\n")
	}

	// 2. Latency summary table + SVG chart
	b.WriteString("## Latency Microbenchmarks\n\n")
	b.WriteString("| Operation | N | Min (us) | p50 (us) | p95 (us) | p99 (us) | Max (us) | Mean (us) |\n")
	b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, s := range res.Latencies {
		fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %d | %d | %d | %d |\n",
			s.Operation, s.N, s.Min.Microseconds(), s.P50.Microseconds(),
			s.P95.Microseconds(), s.P99.Microseconds(), s.Max.Microseconds(), s.Mean.Microseconds())
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "![Latency p50 chart](%s/latencies_p50.svg)\n\n", chartRel)

	// 3. Parallel fork scaling
	b.WriteString("## Concurrent Fork Scaling\n\n")
	b.WriteString("| Concurrent Forks | Total Wall (ms) | Per-Fork (ms) | Avg RSS (KiB) | Avg PSS (KiB) | Avg Shared (KiB) | Avg Private (KiB) | Avg Disk (B) |\n")
	b.WriteString("|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, f := range res.ForkScaling {
		fmt.Fprintf(&b, "| %d | %.2f | %.2f | %d | %d | %d | %d | %d |\n",
			f.Count, f.TotalMS, f.PerForkMS, f.AvgRssKB, f.AvgPssKB, f.AvgSharedKB, f.AvgPrivateKB, f.AvgDiskBytes)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "![Fork scaling chart](%s/fork_scaling.svg)\n\n", chartRel)

	// 4. Idle state comparison
	b.WriteString("## Idle State Cost (Running vs. Paused vs. Hibernated)\n\n")
	b.WriteString("| State | RSS (KiB) | PSS (KiB) | Private (KiB) | Wake Latency (us) | Notes |\n")
	b.WriteString("|---|---:|---:|---:|---:|---|\n")
	for _, ic := range res.IdleCosts {
		fmt.Fprintf(&b, "| `%s` | %d | %d | %d | %d | %s |\n",
			ic.State, ic.RssKB, ic.PssKB, ic.PrivateKB, ic.WakeUS, ic.Notes)
	}
	b.WriteString("\n")

	// 5. Sequential I/O throughput
	if len(res.Throughput) > 0 {
		b.WriteString("## Sequential I/O Throughput\n\n")
		b.WriteString("| Operation | Bytes | Duration (ms) | Throughput (MiB/s) |\n")
		b.WriteString("|---|---:|---:|---:|\n")
		for _, tp := range res.Throughput {
			fmt.Fprintf(&b, "| `%s` | %d | %.2f | %.1f |\n", tp.Operation, tp.Bytes, tp.DurationMS, tp.MiBPerSec)
		}
		b.WriteString("\n")
	}

	// 6. Security surface & escape tests
	b.WriteString("## Security Surface & Isolation Checks\n\n")
	fmt.Fprintf(&b, "- **Emulated VMM devices:** `%d` (%s)\n", res.Security.DeviceCount, strings.Join(res.Security.EmulatedDevices, "; "))
	fmt.Fprintf(&b, "- **Guest NIC by default:** `%v` (egress only via host vsock proxy)\n", res.Security.GuestNIC)
	fmt.Fprintf(&b, "- **External Go dependencies:** `%d` (standard library only)\n", res.Security.ExternalDeps)
	fmt.Fprintf(&b, "- **Seccomp:** %s\n", res.Security.SeccompNote)
	fmt.Fprintf(&b, "- **Total trusted-path code:** `%d` non-test Go LOC\n\n", res.Security.TotalTrustedLOC)

	b.WriteString("### Trusted-Path LOC Breakdown\n\n")
	b.WriteString("| Package | Files | Code LOC |\n")
	b.WriteString("|---|---:|---:|\n")
	for _, r := range res.Security.TrustedPathLOC {
		fmt.Fprintf(&b, "| `%s` | %d | %d |\n", r.Package, r.Files, r.CodeLOC)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "![Trusted-path LOC chart](%s/trusted_loc.svg)\n\n", chartRel)

	b.WriteString("### Live Isolation & Escape Checks\n\n")
	b.WriteString("| Check | Result | Detail |\n")
	b.WriteString("|---|---|---|\n")
	for _, c := range res.Security.EscapeChecks {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "| `%s` | **%s** | %s |\n", c.Name, status, c.Detail)
	}
	b.WriteString("\n")

	// 7. External runtime comparison status
	b.WriteString("## Comparison Runtimes (runc, gVisor, Firecracker)\n\n")
	b.WriteString("| Runtime | Installed on Host | Version / Notes |\n")
	b.WriteString("|---|---|---|\n")
	for _, rt := range res.Runtimes {
		avail := "no"
		info := rt.Notes
		if rt.Available {
			avail = "yes"
			info = rt.Version
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", rt.Name, avail, info)
	}
	b.WriteString("\n")
	b.WriteString("To collect bare-metal KVM + `runc` + `runsc` + Firecracker comparison CSVs on a Linux `x86_64` KVM host:\n\n")
	b.WriteString("```bash\n")
	b.WriteString("./scripts/build-guest-initramfs.sh\n")
	b.WriteString("./forkbox eval --scales 1,8,32,64 --iterations 50 --out bench/results/bare-metal --charts docs/charts --report docs/evaluation.md\n")
	b.WriteString("./scripts/bench-compare.sh bench/results/bare-metal\n")
	b.WriteString("```\n")

	return os.WriteFile(reportPath, []byte(b.String()), 0o644)
}
