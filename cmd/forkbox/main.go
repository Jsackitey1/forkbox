// Command forkbox probes the host, runs the baseline benchmark every
// later stage is compared against, (Stage 1) runs a workload in new
// namespaces, and (Stage 3) runs a flat binary guest in a minimal
// KVM VM. Usage: forkbox probe | bench [n] |
// run [--detach [--id ID]] [--rootfs DIR] [--hostname NAME] [--memory-mb N] [--pids-max N] [--cpu-percent N] [--keep-caps] [--no-seccomp] -- cmd [args...] |
// bench-container [n] | ps | pause ID | resume ID |
// checkpoint ID [--out DIR] [--leave-paused] | restore DIR [--id ID] |
// kill ID | bench-pause [n] | vm run IMAGE | vm boot --kernel BZIMAGE [--initrd FILE] [--cmdline STR] [--memory-mb N]
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/Jsackitey1/forkbox/internal/bench"
	"github.com/Jsackitey1/forkbox/internal/container"
	"github.com/Jsackitey1/forkbox/internal/hostprobe"
	"github.com/Jsackitey1/forkbox/internal/kvm"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: forkbox probe | bench [n] | run [--detach [--id ID]] [run flags] -- cmd [args...] | bench-container [n] | ps | pause ID | resume ID | checkpoint ID [--out DIR] [--leave-paused] | restore DIR [--id ID] | kill ID | bench-pause [n] | vm run IMAGE | vm boot --kernel BZIMAGE [--initrd FILE] [--cmdline STR] [--memory-mb N]")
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
		cfg, detach, id, err := parseRun(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if detach {
			state, err := container.Start(id, cfg)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Printf("id=%s pid=%d status=%s log=%s\n", state.ID, state.PID, state.Status, state.LogPath)
			return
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
	case "ps":
		states, err := container.ListStates()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, st := range states {
			fmt.Printf("id=%s pid=%d status=%s cmd=%q\n", st.ID, st.PID, st.Status, st.Config.Args)
		}
	case "pause", "resume":
		if len(os.Args) < 3 {
			fmt.Fprintf(os.Stderr, "usage: forkbox %s ID\n", os.Args[1])
			os.Exit(2)
		}
		fn := container.Pause
		if os.Args[1] == "resume" {
			fn = container.Resume
		}
		state, err := fn(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("id=%s pid=%d status=%s method=%s\n", state.ID, state.PID, state.Status, state.PauseMethod)
	case "checkpoint":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: forkbox checkpoint ID [--out DIR] [--leave-paused]")
			os.Exit(2)
		}
		out, leavePaused := "", false
		for i := 3; i < len(os.Args); i++ {
			switch os.Args[i] {
			case "--out":
				if i+1 >= len(os.Args) {
					fmt.Fprintln(os.Stderr, "checkpoint: --out needs a directory")
					os.Exit(2)
				}
				out, i = os.Args[i+1], i+1
			case "--leave-paused":
				leavePaused = true
			default:
				fmt.Fprintf(os.Stderr, "checkpoint: unknown flag %q\n", os.Args[i])
				os.Exit(2)
			}
		}
		if out == "" {
			out = "forkbox-checkpoint-" + os.Args[2]
		}
		meta, size, err := container.Checkpoint(os.Args[2], out, leavePaused)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("checkpoint=%s processes=%d size_bytes=%d criu_available=%v memory_restored=%v\n",
			out, len(meta.Processes), size, meta.CRIUAvailable, meta.MemoryRestored)
		fmt.Println("note:", meta.Note)
	case "restore":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: forkbox restore DIR [--id ID]")
			os.Exit(2)
		}
		id := ""
		for i := 3; i < len(os.Args); i++ {
			if os.Args[i] == "--id" && i+1 < len(os.Args) {
				id, i = os.Args[i+1], i+1
			} else {
				fmt.Fprintf(os.Stderr, "restore: unknown flag %q\n", os.Args[i])
				os.Exit(2)
			}
		}
		state, meta, err := container.Restore(os.Args[2], id)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("id=%s pid=%d status=%s memory_restored=%v\n", state.ID, state.PID, state.Status, meta.MemoryRestored)
		fmt.Println("note: workload relaunched from checkpoint config; memory state was not restored (no CRIU)")
	case "kill":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: forkbox kill ID")
			os.Exit(2)
		}
		if err := container.Kill(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("id=%s killed\n", os.Args[2])
	case "bench-pause":
		n := 50
		if len(os.Args) > 2 {
			v, err := strconv.Atoi(os.Args[2])
			if err != nil || v <= 0 {
				fmt.Fprintln(os.Stderr, "bench-pause: n must be a positive integer")
				os.Exit(2)
			}
			n = v
		}
		if err := benchPause(n); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "vm":
		// Stage 3: run a flat binary guest (`vm run`) or boot a Linux
		// bzImage (`vm boot`) in a minimal KVM VM. Serial output goes
		// to stdout; the stopping exit is reported on stderr so guest
		// output stays clean.
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: forkbox vm run IMAGE | forkbox vm boot --kernel BZIMAGE [--initrd FILE] [--cmdline STR] [--memory-mb N]")
			os.Exit(2)
		}
		switch os.Args[2] {
		case "run":
			if len(os.Args) != 4 {
				fmt.Fprintln(os.Stderr, "usage: forkbox vm run IMAGE")
				os.Exit(2)
			}
			image, err := os.ReadFile(os.Args[3])
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm:", err)
				os.Exit(1)
			}
			exit, err := kvm.RunImage(image, os.Stdout)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm:", err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "vm: guest stopped: %s\n", exit.Reason)
		case "boot":
			opts, err := parseVMBoot(os.Args[3:])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			kernel, err := os.ReadFile(opts.KernelPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm:", err)
				os.Exit(1)
			}
			var initrd []byte
			if opts.InitrdPath != "" {
				initrd, err = os.ReadFile(opts.InitrdPath)
				if err != nil {
					fmt.Fprintln(os.Stderr, "vm:", err)
					os.Exit(1)
				}
			}
			exit, err := kvm.BootLinux(kvm.LinuxConfig{
				Kernel:     kernel,
				Initrd:     initrd,
				Cmdline:    opts.Cmdline,
				MemorySize: opts.MemoryMB << 20,
				Out:        os.Stdout,
				In:         os.Stdin,
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm:", err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "vm: guest stopped: %s\n", exit.Reason)
		default:
			fmt.Fprintln(os.Stderr, "usage: forkbox vm run IMAGE | forkbox vm boot --kernel BZIMAGE [--initrd FILE] [--cmdline STR] [--memory-mb N]")
			os.Exit(2)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

// parseRun parses: run [--rootfs DIR] [--hostname NAME] -- cmd [args...]
func parseRun(args []string) (container.Config, bool, string, error) {
	var cfg container.Config
	var detach bool
	var id string
	for len(args) > 0 {
		switch args[0] {
		case "--":
			cfg.Args = args[1:]
			return cfg, detach, id, cfg.Validate()
		case "--rootfs":
			if len(args) < 2 {
				return cfg, detach, id, fmt.Errorf("run: --rootfs needs a directory")
			}
			cfg.Rootfs, args = args[1], args[2:]
		case "--hostname":
			if len(args) < 2 {
				return cfg, detach, id, fmt.Errorf("run: --hostname needs a name")
			}
			cfg.Hostname, args = args[1], args[2:]
		case "--memory-mb", "--pids-max", "--cpu-percent":
			if len(args) < 2 {
				return cfg, detach, id, fmt.Errorf("run: %s needs a number", args[0])
			}
			v, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil || v <= 0 {
				return cfg, detach, id, fmt.Errorf("run: %s must be a positive integer", args[0])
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
		case "--detach":
			detach, args = true, args[1:]
		case "--id":
			if len(args) < 2 {
				return cfg, detach, id, fmt.Errorf("run: --id needs a name")
			}
			id, detach, args = args[1], true, args[2:]
		case "--keep-caps":
			cfg.KeepCapabilities, args = true, args[1:]
		case "--no-seccomp":
			cfg.DisableSeccomp, args = true, args[1:]
		default:
			cfg.Args = args
			return cfg, detach, id, cfg.Validate()
		}
	}
	return cfg, detach, id, cfg.Validate()
}

type vmBootOpts struct {
	KernelPath string
	InitrdPath string
	Cmdline    string
	MemoryMB   int
}

func parseVMBoot(args []string) (vmBootOpts, error) {
	opts := vmBootOpts{
		Cmdline:  kvm.DefaultLinuxCmdline,
		MemoryMB: kvm.DefaultLinuxMemorySize >> 20,
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--kernel":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --kernel needs a file path")
			}
			opts.KernelPath, i = args[i+1], i+1
		case "--initrd":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --initrd needs a file path")
			}
			opts.InitrdPath, i = args[i+1], i+1
		case "--cmdline":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --cmdline needs a string")
			}
			opts.Cmdline, i = args[i+1], i+1
		case "--memory-mb":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --memory-mb needs a number")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v < 16 {
				return opts, fmt.Errorf("vm boot: --memory-mb must be an integer >= 16")
			}
			opts.MemoryMB, i = v, i+1
		default:
			return opts, fmt.Errorf("vm boot: unknown flag %q", args[i])
		}
	}
	if opts.KernelPath == "" {
		return opts, fmt.Errorf("vm boot: --kernel is required")
	}
	return opts, nil
}

// benchPause times pause and resume separately on one sleeping
// container, through the same bench harness as the cold-start numbers.
func benchPause(n int) error {
	state, err := container.Start("", container.Config{Args: []string{"/bin/sleep", "3600"}})
	if err != nil {
		return err
	}
	defer container.Kill(state.ID)
	var pauseSamples, resumeSamples []bench.Sample
	for i := 0; i < n; i++ {
		start := time.Now()
		if _, err := container.Pause(state.ID); err != nil {
			return err
		}
		pauseSamples = append(pauseSamples, bench.Sample{Operation: "pause", Duration: time.Since(start)})
		start = time.Now()
		if _, err := container.Resume(state.ID); err != nil {
			return err
		}
		resumeSamples = append(resumeSamples, bench.Sample{Operation: "resume", Duration: time.Since(start)})
	}
	var summaries []bench.Summary
	for _, samples := range [][]bench.Sample{pauseSamples, resumeSamples} {
		summary, err := bench.Summarize(samples)
		if err != nil {
			return err
		}
		summaries = append(summaries, summary)
	}
	return bench.WriteCSV(os.Stdout, summaries)
}
