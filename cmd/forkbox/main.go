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
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Jsackitey1/forkbox/internal/agent"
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
		// Stage 3/4: run a flat binary guest (`vm run`), boot a Linux
		// microVM with virtio-mmio devices (`vm boot`), or control the
		// guest agent over vsock (`vm exec`, `vm health`, `vm push`, `vm pull`).
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: forkbox vm run IMAGE | vm boot --kernel BZIMAGE [--initrd FILE] [--disk FILE] [--disk-ro] [--vsock-sock PATH] [--cmdline STR] [--memory-mb N] | vm exec --socket PATH -- CMD [ARGS...] | vm health --socket PATH | vm push --socket PATH LOCAL REMOTE | vm pull --socket PATH REMOTE LOCAL")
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
				Kernel:       kernel,
				Initrd:       initrd,
				Cmdline:      opts.Cmdline,
				MemorySize:   opts.MemoryMB << 20,
				DiskPath:     opts.DiskPath,
				DiskReadOnly: opts.DiskReadOnly,
				VsockSocket:  opts.VsockSocket,
				CtlSocket:    opts.CtlSocket,
				GuestCID:     opts.GuestCID,
				Out:          os.Stdout,
				In:           os.Stdin,
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm:", err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "vm: guest stopped: %s\n", exit.Reason)
		case "pause", "resume":
			ctlSock, rest, err := parseVMCtlFlag(os.Args[2], os.Args[3:])
			if err != nil || len(rest) != 0 {
				fmt.Fprintf(os.Stderr, "usage: forkbox vm %s --ctl PATH\n", os.Args[2])
				os.Exit(2)
			}
			resp, err := kvm.SendVMCtl(ctlSock, kvm.VMCtlRequest{Op: os.Args[2]})
			if err != nil {
				fmt.Fprintf(os.Stderr, "vm %s: %v\n", os.Args[2], err)
				os.Exit(1)
			}
			fmt.Printf("pid=%d paused=%v\n", resp.PID, resp.Paused)
		case "snapshot":
			opts, err := parseVMSnapshot(os.Args[3:])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			resp, err := kvm.SendVMCtl(opts.CtlSocket, kvm.VMCtlRequest{
				Op:          "snapshot",
				OutDir:      opts.OutDir,
				LeavePaused: opts.LeavePaused,
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm snapshot:", err)
				os.Exit(1)
			}
			fmt.Printf("snapshot=%s memory_bytes=%d sha256=%s paused=%v\n",
				resp.SnapshotDir, resp.MemoryBytes, resp.MemorySHA256, resp.Paused)
		case "restore":
			opts, err := parseVMRestore(os.Args[3:])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			exit, err := kvm.RestoreVM(kvm.RestoreConfig{
				SnapshotDir: opts.SnapshotDir,
				VsockSocket: opts.VsockSocket,
				CtlSocket:   opts.CtlSocket,
				GuestCID:    opts.GuestCID,
				DiskBase:    opts.DiskBase,
				DiskOverlay: opts.DiskOverlay,
				Out:         os.Stdout,
				In:          os.Stdin,
			})
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm restore:", err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "vm: guest stopped: %s\n", exit.Reason)
		case "fork":
			opts, err := parseVMFork(os.Args[3:])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
				fmt.Fprintln(os.Stderr, "vm fork:", err)
				os.Exit(1)
			}
			exe, err := os.Executable()
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm fork:", err)
				os.Exit(1)
			}
			for i := 0; i < opts.Count; i++ {
				cid := opts.StartCID + uint64(i)
				prefix := filepath.Join(opts.OutDir, fmt.Sprintf("fork-%d", i))
				vsockPath := prefix + ".sock"
				ctlPath := prefix + ".ctl"
				overlayPath := prefix + ".overlay"
				logPath := prefix + ".log"

				logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err != nil {
					fmt.Fprintln(os.Stderr, "vm fork:", err)
					os.Exit(1)
				}
				args := []string{
					"vm", "restore", opts.SnapshotDir,
					"--vsock-sock", vsockPath,
					"--ctl-sock", ctlPath,
					"--cid", strconv.FormatUint(cid, 10),
					"--disk-overlay", overlayPath,
				}
				cmd := exec.Command(exe, args...)
				cmd.Stdout = logFile
				cmd.Stderr = logFile
				if err := cmd.Start(); err != nil {
					logFile.Close()
					fmt.Fprintf(os.Stderr, "vm fork %d: %v\n", i, err)
					os.Exit(1)
				}
				logFile.Close()
				fmt.Printf("fork=%d pid=%d cid=%d vsock=%s ctl=%s overlay=%s log=%s\n",
					i, cmd.Process.Pid, cid, vsockPath, ctlPath, overlayPath, logPath)
			}
		case "reseed":
			opts, err := parseVMReseed(os.Args[3:])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			entropy := make([]byte, 64)
			if _, err := rand.Read(entropy); err != nil {
				fmt.Fprintln(os.Stderr, "vm reseed:", err)
				os.Exit(1)
			}
			var unixNano int64
			if opts.SyncClock {
				unixNano = time.Now().UnixNano()
			}
			conn, err := net.DialTimeout("unix", opts.Socket, 5*time.Second)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm reseed:", err)
				os.Exit(1)
			}
			defer conn.Close()
			if err := agent.NewClient(conn).Reseed(opts.Hostname, entropy, unixNano); err != nil {
				fmt.Fprintln(os.Stderr, "vm reseed:", err)
				os.Exit(1)
			}
			fmt.Printf("reseeded entropy_bytes=%d hostname=%q clock_synced=%v\n",
				len(entropy), opts.Hostname, opts.SyncClock)
		case "mem":
			if len(os.Args) < 4 {
				fmt.Fprintln(os.Stderr, "usage: forkbox vm mem PID [PID...]")
				os.Exit(2)
			}
			var totalRSS, totalPSS, totalShared, totalPrivate uint64
			for _, arg := range os.Args[3:] {
				pid, err := strconv.Atoi(arg)
				if err != nil || pid <= 0 {
					fmt.Fprintf(os.Stderr, "vm mem: invalid pid %q\n", arg)
					os.Exit(2)
				}
				m, err := kvm.ReadProcMemory(pid)
				if err != nil {
					fmt.Fprintf(os.Stderr, "vm mem pid %d: %v\n", pid, err)
					os.Exit(1)
				}
				totalRSS += m.RssKB
				totalPSS += m.PssKB
				totalShared += m.SharedKB()
				totalPrivate += m.PrivateKB()
				fmt.Printf("pid=%d rss_kb=%d pss_kb=%d shared_kb=%d private_kb=%d\n",
					m.PID, m.RssKB, m.PssKB, m.SharedKB(), m.PrivateKB())
			}
			if len(os.Args) > 4 {
				fmt.Printf("total count=%d rss_kb=%d pss_kb=%d shared_kb=%d private_kb=%d\n",
					len(os.Args)-3, totalRSS, totalPSS, totalShared, totalPrivate)
			}
		case "exec":
			sock, cmdArgs, err := parseVMExec(os.Args[3:])
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			conn, err := net.DialTimeout("unix", sock, 5*time.Second)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm exec:", err)
				os.Exit(1)
			}
			defer conn.Close()
			resp, err := agent.NewClient(conn).Exec(cmdArgs[0], cmdArgs[1:]...)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm exec:", err)
				os.Exit(1)
			}
			_, _ = os.Stdout.Write(resp.Stdout)
			_, _ = os.Stderr.Write(resp.Stderr)
			if resp.ExitCode != 0 {
				os.Exit(resp.ExitCode)
			}
		case "health":
			sock, rest, err := parseVMSocketFlag("health", os.Args[3:])
			if err != nil || len(rest) != 0 {
				fmt.Fprintln(os.Stderr, "usage: forkbox vm health --socket PATH")
				os.Exit(2)
			}
			conn, err := net.DialTimeout("unix", sock, 5*time.Second)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm health:", err)
				os.Exit(1)
			}
			defer conn.Close()
			h, err := agent.NewClient(conn).Health()
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm health:", err)
				os.Exit(1)
			}
			fmt.Printf("pid=%d hostname=%s uptime_s=%.2f active_execs=%d idle=%v\n",
				h.PID, h.Hostname, h.UptimeSec, h.ActiveExecs, h.Idle)
		case "push":
			sock, rest, err := parseVMSocketFlag("push", os.Args[3:])
			if err != nil || len(rest) != 2 {
				fmt.Fprintln(os.Stderr, "usage: forkbox vm push --socket PATH LOCAL REMOTE")
				os.Exit(2)
			}
			data, err := os.ReadFile(rest[0])
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm push:", err)
				os.Exit(1)
			}
			conn, err := net.DialTimeout("unix", sock, 5*time.Second)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm push:", err)
				os.Exit(1)
			}
			defer conn.Close()
			if err := agent.NewClient(conn).WriteFile(rest[1], data, 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "vm push:", err)
				os.Exit(1)
			}
			fmt.Printf("pushed=%s bytes=%d\n", rest[1], len(data))
		case "pull":
			sock, rest, err := parseVMSocketFlag("pull", os.Args[3:])
			if err != nil || len(rest) != 2 {
				fmt.Fprintln(os.Stderr, "usage: forkbox vm pull --socket PATH REMOTE LOCAL")
				os.Exit(2)
			}
			conn, err := net.DialTimeout("unix", sock, 5*time.Second)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm pull:", err)
				os.Exit(1)
			}
			defer conn.Close()
			data, err := agent.NewClient(conn).ReadFile(rest[0])
			if err != nil {
				fmt.Fprintln(os.Stderr, "vm pull:", err)
				os.Exit(1)
			}
			if err := os.WriteFile(rest[1], data, 0o644); err != nil {
				fmt.Fprintln(os.Stderr, "vm pull:", err)
				os.Exit(1)
			}
			fmt.Printf("pulled=%s bytes=%d\n", rest[1], len(data))
		default:
			fmt.Fprintln(os.Stderr, "usage: forkbox vm run IMAGE | vm boot --kernel BZIMAGE [--initrd FILE] [--disk FILE] [--disk-ro] [--vsock-sock PATH] [--cmdline STR] [--memory-mb N] | vm exec --socket PATH -- CMD [ARGS...] | vm health --socket PATH | vm push --socket PATH LOCAL REMOTE | vm pull --socket PATH REMOTE LOCAL")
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
	KernelPath   string
	InitrdPath   string
	DiskPath     string
	DiskReadOnly bool
	VsockSocket  string
	CtlSocket    string
	GuestCID     uint64
	Cmdline      string
	MemoryMB     int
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
		case "--disk":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --disk needs a file path")
			}
			opts.DiskPath, i = args[i+1], i+1
		case "--disk-ro":
			opts.DiskReadOnly = true
		case "--vsock-sock":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --vsock-sock needs a socket path")
			}
			opts.VsockSocket, i = args[i+1], i+1
		case "--ctl-sock":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --ctl-sock needs a socket path")
			}
			opts.CtlSocket, i = args[i+1], i+1
		case "--cid":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --cid needs a number")
			}
			v, err := strconv.ParseUint(args[i+1], 10, 64)
			if err != nil || v < 3 {
				return opts, fmt.Errorf("vm boot: --cid must be an integer >= 3")
			}
			opts.GuestCID, i = v, i+1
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

func parseVMCtlFlag(subcmd string, args []string) (string, []string, error) {
	ctl := ""
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--ctl" {
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("vm %s: --ctl needs a path", subcmd)
			}
			ctl, i = args[i+1], i+1
			continue
		}
		rest = append(rest, args[i])
	}
	if ctl == "" {
		return "", nil, fmt.Errorf("vm %s: --ctl is required", subcmd)
	}
	return ctl, rest, nil
}

type vmSnapshotOpts struct {
	CtlSocket   string
	OutDir      string
	LeavePaused bool
}

func parseVMSnapshot(args []string) (vmSnapshotOpts, error) {
	var opts vmSnapshotOpts
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--ctl":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm snapshot: --ctl needs a path")
			}
			opts.CtlSocket, i = args[i+1], i+1
		case "--out":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm snapshot: --out needs a directory")
			}
			opts.OutDir, i = args[i+1], i+1
		case "--leave-paused":
			opts.LeavePaused = true
		default:
			return opts, fmt.Errorf("vm snapshot: unknown flag %q", args[i])
		}
	}
	if opts.CtlSocket == "" || opts.OutDir == "" {
		return opts, fmt.Errorf("usage: forkbox vm snapshot --ctl PATH --out DIR [--leave-paused]")
	}
	return opts, nil
}

type vmRestoreOpts struct {
	SnapshotDir string
	VsockSocket string
	CtlSocket   string
	GuestCID    uint64
	DiskBase    string
	DiskOverlay string
}

func parseVMRestore(args []string) (vmRestoreOpts, error) {
	if len(args) < 1 {
		return vmRestoreOpts{}, fmt.Errorf("usage: forkbox vm restore SNAPSHOT_DIR [--vsock-sock PATH] [--ctl-sock PATH] [--cid N] [--disk-base PATH] [--disk-overlay PATH]")
	}
	opts := vmRestoreOpts{SnapshotDir: args[0]}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--vsock-sock":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm restore: --vsock-sock needs a path")
			}
			opts.VsockSocket, i = args[i+1], i+1
		case "--ctl-sock":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm restore: --ctl-sock needs a path")
			}
			opts.CtlSocket, i = args[i+1], i+1
		case "--cid":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm restore: --cid needs a number")
			}
			v, err := strconv.ParseUint(args[i+1], 10, 64)
			if err != nil || v < 3 {
				return opts, fmt.Errorf("vm restore: --cid must be an integer >= 3")
			}
			opts.GuestCID, i = v, i+1
		case "--disk-base":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm restore: --disk-base needs a path")
			}
			opts.DiskBase, i = args[i+1], i+1
		case "--disk-overlay":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm restore: --disk-overlay needs a path")
			}
			opts.DiskOverlay, i = args[i+1], i+1
		default:
			return opts, fmt.Errorf("vm restore: unknown flag %q", args[i])
		}
	}
	return opts, nil
}

type vmForkOpts struct {
	SnapshotDir string
	Count       int
	OutDir      string
	StartCID    uint64
}

func parseVMFork(args []string) (vmForkOpts, error) {
	if len(args) < 1 {
		return vmForkOpts{}, fmt.Errorf("usage: forkbox vm fork SNAPSHOT_DIR --count N --dir OUTDIR [--start-cid N]")
	}
	opts := vmForkOpts{
		SnapshotDir: args[0],
		Count:       1,
		StartCID:    10,
	}
	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--count":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm fork: --count needs a number")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v <= 0 {
				return opts, fmt.Errorf("vm fork: --count must be a positive integer")
			}
			opts.Count, i = v, i+1
		case "--dir":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm fork: --dir needs a directory")
			}
			opts.OutDir, i = args[i+1], i+1
		case "--start-cid":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm fork: --start-cid needs a number")
			}
			v, err := strconv.ParseUint(args[i+1], 10, 64)
			if err != nil || v < 3 {
				return opts, fmt.Errorf("vm fork: --start-cid must be an integer >= 3")
			}
			opts.StartCID, i = v, i+1
		default:
			return opts, fmt.Errorf("vm fork: unknown flag %q", args[i])
		}
	}
	if opts.OutDir == "" {
		return opts, fmt.Errorf("vm fork: --dir is required")
	}
	return opts, nil
}

type vmReseedOpts struct {
	Socket    string
	Hostname  string
	SyncClock bool
}

func parseVMReseed(args []string) (vmReseedOpts, error) {
	var opts vmReseedOpts
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--socket":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm reseed: --socket needs a path")
			}
			opts.Socket, i = args[i+1], i+1
		case "--hostname":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm reseed: --hostname needs a name")
			}
			opts.Hostname, i = args[i+1], i+1
		case "--sync-clock":
			opts.SyncClock = true
		default:
			return opts, fmt.Errorf("vm reseed: unknown flag %q", args[i])
		}
	}
	if opts.Socket == "" {
		return opts, fmt.Errorf("vm reseed: --socket is required")
	}
	return opts, nil
}

func parseVMSocketFlag(subcmd string, args []string) (string, []string, error) {
	sock := ""
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			rest = append(rest, args[i+1:]...)
			break
		}
		if args[i] == "--socket" {
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("vm %s: --socket needs a path", subcmd)
			}
			sock, i = args[i+1], i+1
			continue
		}
		rest = append(rest, args[i])
	}
	if sock == "" {
		return "", nil, fmt.Errorf("vm %s: --socket is required", subcmd)
	}
	return sock, rest, nil
}

func parseVMExec(args []string) (string, []string, error) {
	sock, cmd, err := parseVMSocketFlag("exec", args)
	if err != nil {
		return "", nil, err
	}
	if len(cmd) == 0 {
		return "", nil, fmt.Errorf("vm exec: command is required")
	}
	return sock, cmd, nil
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
