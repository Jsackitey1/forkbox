// Command forkbox probes the host, runs the baseline benchmark every
// later stage is compared against, and (Stage 1) runs a workload in
// new namespaces. Usage: forkbox probe | bench [n] |
// run [--rootfs DIR] [--hostname NAME] [--memory-mb N] [--pids-max N] [--cpu-percent N] [--keep-caps] [--no-seccomp] -- cmd [args...] |
// bench-container [n]
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"

	"github.com/Jsackitey1/forkbox/internal/bench"
	"github.com/Jsackitey1/forkbox/internal/container"
	"github.com/Jsackitey1/forkbox/internal/hostprobe"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forkbox probe | bench [n] | run [--rootfs DIR] [--hostname NAME] [--memory-mb N] [--pids-max N] [--cpu-percent N] [--keep-caps] [--no-seccomp] -- cmd [args...] | bench-container [n]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "probe":
		r := hostprobe.Probe()
		fmt.Printf("os=%s arch=%s kernel=%s cpus=%d\n", r.OS, r.Arch, r.Kernel, r.CPUs)
		fmt.Printf("kvm_device=%v kvm_access=%v virt_flags=%v cgroup_v2=%v\n",
			r.KVMDevice, r.KVMAccess, r.VirtFlags, r.CgroupV2)
		fmt.Println(r.StageReady)
	case "bench":
		n := 50
		if len(os.Args) > 2 {
			v, err := strconv.Atoi(os.Args[2])
			if err != nil || v <= 0 {
				fmt.Fprintln(os.Stderr, "bench: n must be a positive integer")
				os.Exit(2)
			}
			n = v
		}
		// Baseline: fork+exec of /bin/true. Container and microVM
		// cold starts are reported as overhead over this number.
		samples, err := bench.Time("exec-true", n, func() error {
			return exec.Command("/bin/true").Run()
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		summary, err := bench.Summarize(samples)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := bench.WriteCSV(os.Stdout, []bench.Summary{summary}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "__child":
		if err := container.ChildMain(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "run":
		cfg, err := parseRun(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := container.Run(cfg); err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				os.Exit(exitErr.ExitCode())
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "bench-container":
		n := 50
		if len(os.Args) > 2 {
			v, err := strconv.Atoi(os.Args[2])
			if err != nil || v <= 0 {
				fmt.Fprintln(os.Stderr, "bench-container: n must be a positive integer")
				os.Exit(2)
			}
			n = v
		}
		// Container cold start: namespaces + init + exec of /bin/true,
		// directly comparable to the bench exec-true baseline.
		samples, err := bench.Time("container-true", n, func() error {
			return container.Run(container.Config{Args: []string{"/bin/true"}})
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		summary, err := bench.Summarize(samples)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := bench.WriteCSV(os.Stdout, []bench.Summary{summary}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

// parseRun parses: run [--rootfs DIR] [--hostname NAME] -- cmd [args...]
func parseRun(args []string) (container.Config, error) {
	var cfg container.Config
	for len(args) > 0 {
		switch args[0] {
		case "--":
			cfg.Args = args[1:]
			return cfg, cfg.Validate()
		case "--rootfs":
			if len(args) < 2 {
				return cfg, fmt.Errorf("run: --rootfs needs a directory")
			}
			cfg.Rootfs, args = args[1], args[2:]
		case "--hostname":
			if len(args) < 2 {
				return cfg, fmt.Errorf("run: --hostname needs a name")
			}
			cfg.Hostname, args = args[1], args[2:]
		case "--memory-mb", "--pids-max", "--cpu-percent":
			if len(args) < 2 {
				return cfg, fmt.Errorf("run: %s needs a number", args[0])
			}
			v, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil || v <= 0 {
				return cfg, fmt.Errorf("run: %s must be a positive integer", args[0])
			}
			switch args[0] {
			case "--memory-mb":
				cfg.MemoryMaxMB = v
			case "--pids-max":
				cfg.PidsMax = v
			case "--cpu-percent":
				cfg.CPUPercent = v
			}
			args = args[2:]
		case "--keep-caps":
			cfg.KeepCapabilities, args = true, args[1:]
		case "--no-seccomp":
			cfg.DisableSeccomp, args = true, args[1:]
		default:
			cfg.Args = args
			return cfg, cfg.Validate()
		}
	}
	return cfg, cfg.Validate()
}
