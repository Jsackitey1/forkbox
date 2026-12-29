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
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Jsackitey1/forkbox/internal/agent"
	"github.com/Jsackitey1/forkbox/internal/bench"
	"github.com/Jsackitey1/forkbox/internal/container"
	"github.com/Jsackitey1/forkbox/internal/eval"
	"github.com/Jsackitey1/forkbox/internal/hostprobe"
	"github.com/Jsackitey1/forkbox/internal/kvm"
	"github.com/Jsackitey1/forkbox/internal/proxy"
	"github.com/Jsackitey1/forkbox/internal/sandbox"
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
			var egressProxy *proxy.Proxy
			if len(opts.EgressAllow) > 0 || len(opts.EgressInject) > 0 {
				egressProxy = proxy.New(proxy.Policy{
					AllowedHosts: opts.EgressAllow,
					Credentials:  opts.EgressInject,
				})
				defer egressProxy.Close()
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
				EgressProxy:  egressProxy,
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
			var egressProxy *proxy.Proxy
			if len(opts.EgressAllow) > 0 || len(opts.EgressInject) > 0 {
				egressProxy = proxy.New(proxy.Policy{
					AllowedHosts: opts.EgressAllow,
					Credentials:  opts.EgressInject,
				})
				defer egressProxy.Close()
			}
			exit, err := kvm.RestoreVM(kvm.RestoreConfig{
				SnapshotDir: opts.SnapshotDir,
				VsockSocket: opts.VsockSocket,
				CtlSocket:   opts.CtlSocket,
				EgressProxy: egressProxy,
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
			fmt.Fprintln(os.Stderr, "usage: forkbox vm run IMAGE | vm boot ... | vm restore ... | vm snapshot ... | vm fork ... | vm exec ... | vm health ... | vm push ... | vm pull ... | vm reseed ... | vm mem ...")
			os.Exit(2)
		}
	case "proxy":
		opts, err := parseProxyOpts(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		p := proxy.New(proxy.Policy{
			AllowedHosts:   opts.Allow,
			Credentials:    opts.Inject,
			MaxEgressBytes: opts.MaxBytes,
		})
		var stop func() error
		var bound string
		if strings.HasPrefix(opts.Listen, "/") || strings.HasPrefix(opts.Listen, "./") {
			stop, err = p.ServeUnix(opts.Listen)
			bound = "unix://" + opts.Listen
		} else {
			bound, stop, err = p.ServeTCP(opts.Listen)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "proxy:", err)
			os.Exit(1)
		}
		fmt.Printf("proxy listening=%s allowed=%v credentials=%d\n", bound, opts.Allow, len(opts.Inject))
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		st := p.Stats()
		_ = stop()
		fmt.Printf("proxy stopped allowed=%d blocked=%d sent=%d recv=%d\n",
			st.RequestsAllowed, st.RequestsBlocked, st.BytesSent, st.BytesReceived)
	case "demo-stage6":
		if err := runStage6Demo(); err != nil {
			fmt.Fprintln(os.Stderr, "demo-stage6:", err)
			os.Exit(1)
		}
	case "eval":
		cfg, err := parseEvalOpts(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		res, err := eval.RunSuite(cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "eval:", err)
			os.Exit(1)
		}
		passed := 0
		for _, c := range res.Security.EscapeChecks {
			if c.Passed {
				passed++
			}
		}
		fmt.Printf("eval complete host=%s/%s env=%q latencies=%d fork_scales=%d escape_checks=%d/%d trusted_loc=%d\n",
			res.Host.OS, res.Host.Arch, res.Host.Environment, len(res.Latencies), len(res.ForkScaling),
			passed, len(res.Security.EscapeChecks), res.Security.TotalTrustedLOC)
		if cfg.OutDir != "" {
			fmt.Printf("  csvs=%s\n", cfg.OutDir)
		}
		if cfg.ChartsDir != "" {
			fmt.Printf("  charts=%s\n", cfg.ChartsDir)
		}
		if cfg.ReportPath != "" {
			fmt.Printf("  report=%s\n", cfg.ReportPath)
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
	EgressAllow  []string
	EgressInject []proxy.CredentialRule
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
		case "--egress-allow":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --egress-allow needs comma-separated hosts")
			}
			opts.EgressAllow = append(opts.EgressAllow, splitCSV(args[i+1])...)
			i++
		case "--egress-inject":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm boot: --egress-inject needs host:Header:Value")
			}
			rule, err := proxy.ParseCredentialFlag(args[i+1])
			if err != nil {
				return opts, fmt.Errorf("vm boot: %w", err)
			}
			opts.EgressInject = append(opts.EgressInject, rule)
			i++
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
	SnapshotDir  string
	VsockSocket  string
	CtlSocket    string
	EgressAllow  []string
	EgressInject []proxy.CredentialRule
	GuestCID     uint64
	DiskBase     string
	DiskOverlay  string
}

func parseVMRestore(args []string) (vmRestoreOpts, error) {
	if len(args) < 1 {
		return vmRestoreOpts{}, fmt.Errorf("usage: forkbox vm restore SNAPSHOT_DIR [--vsock-sock PATH] [--ctl-sock PATH] [--cid N] [--disk-base PATH] [--disk-overlay PATH] [--egress-allow HOSTS] [--egress-inject HOST:HDR:VAL]")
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
		case "--egress-allow":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm restore: --egress-allow needs comma-separated hosts")
			}
			opts.EgressAllow = append(opts.EgressAllow, splitCSV(args[i+1])...)
			i++
		case "--egress-inject":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("vm restore: --egress-inject needs host:Header:Value")
			}
			rule, err := proxy.ParseCredentialFlag(args[i+1])
			if err != nil {
				return opts, fmt.Errorf("vm restore: %w", err)
			}
			opts.EgressInject = append(opts.EgressInject, rule)
			i++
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

type proxyOpts struct {
	Listen   string
	Allow    []string
	Inject   []proxy.CredentialRule
	MaxBytes int64
}

func parseProxyOpts(args []string) (proxyOpts, error) {
	opts := proxyOpts{Listen: "127.0.0.1:8080"}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--listen":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("proxy: --listen needs an address or unix socket path")
			}
			opts.Listen, i = args[i+1], i+1
		case "--allow":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("proxy: --allow needs comma-separated hosts")
			}
			opts.Allow = append(opts.Allow, splitCSV(args[i+1])...)
			i++
		case "--inject":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("proxy: --inject needs host:Header:Value")
			}
			rule, err := proxy.ParseCredentialFlag(args[i+1])
			if err != nil {
				return opts, fmt.Errorf("proxy: %w", err)
			}
			opts.Inject = append(opts.Inject, rule)
			i++
		case "--max-bytes":
			if i+1 >= len(args) {
				return opts, fmt.Errorf("proxy: --max-bytes needs an integer")
			}
			v, err := strconv.ParseInt(args[i+1], 10, 64)
			if err != nil || v < 0 {
				return opts, fmt.Errorf("proxy: --max-bytes must be >= 0")
			}
			opts.MaxBytes, i = v, i+1
		default:
			return opts, fmt.Errorf("proxy: unknown flag %q", args[i])
		}
	}
	return opts, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseEvalOpts(args []string) (eval.Config, error) {
	cfg := eval.Config{
		RepoRoot:   ".",
		OutDir:     "bench/results/latest",
		ChartsDir:  "docs/charts",
		ReportPath: "docs/evaluation.md",
		Iterations: 30,
		ForkScales: []int{1, 8, 32},
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--out":
			if i+1 >= len(args) {
				return cfg, fmt.Errorf("eval: --out needs a directory")
			}
			cfg.OutDir, i = args[i+1], i+1
		case "--charts":
			if i+1 >= len(args) {
				return cfg, fmt.Errorf("eval: --charts needs a directory")
			}
			cfg.ChartsDir, i = args[i+1], i+1
		case "--report":
			if i+1 >= len(args) {
				return cfg, fmt.Errorf("eval: --report needs a file path")
			}
			cfg.ReportPath, i = args[i+1], i+1
		case "--iterations":
			if i+1 >= len(args) {
				return cfg, fmt.Errorf("eval: --iterations needs a number")
			}
			v, err := strconv.Atoi(args[i+1])
			if err != nil || v <= 0 {
				return cfg, fmt.Errorf("eval: --iterations must be positive")
			}
			cfg.Iterations, i = v, i+1
		case "--scales":
			if i+1 >= len(args) {
				return cfg, fmt.Errorf("eval: --scales needs comma-separated counts (e.g. 1,8,32,64)")
			}
			var scales []int
			for _, part := range splitCSV(args[i+1]) {
				v, err := strconv.Atoi(part)
				if err != nil || v <= 0 {
					return cfg, fmt.Errorf("eval: invalid scale %q", part)
				}
				scales = append(scales, v)
			}
			if len(scales) == 0 {
				return cfg, fmt.Errorf("eval: --scales cannot be empty")
			}
			cfg.ForkScales, i = scales, i+1
		default:
			return cfg, fmt.Errorf("eval: unknown flag %q", args[i])
		}
	}
	return cfg, nil
}

// runStage6Demo exercises the full Stage 6 exit demo: warm pool checkout,
// untrusted exec, host-side egress allowlist + credential injection,
// idle pause + hibernation, transparent wake, parallel fork attempts,
// per-sandbox accounting, and destroy.
func runStage6Demo() error {
	// Simulated upstream API verifying that the host proxy injected the secret.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "upstream-ok auth=%q", r.Header.Get("Authorization"))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	mgr, err := sandbox.NewManager(sandbox.ManagerConfig{
		WarmPoolSize:       2,
		ShortIdleTimeout:   50 * time.Millisecond,
		LongIdleTimeout:    150 * time.Millisecond,
		DefaultExecTimeout: 5 * time.Second,
		KillOnTimeout:      true,
		EgressPolicy: proxy.Policy{
			AllowedHosts:  []string{upURL.Hostname()},
			AllowLoopback: true, // local demo upstream runs on 127.0.0.1
			Credentials: []proxy.CredentialRule{{
				Host:   upURL.Hostname(),
				Header: "Authorization",
				Value:  "Bearer host-only-secret-token",
			}},
		},
		Backend: &sandbox.LocalBackend{},
	})
	if err != nil {
		return err
	}
	defer mgr.Close()

	fmt.Printf("=== Stage 6 Demo: Warm pool ready (warm=%d) ===\n", mgr.WarmCount())
	ctx := context.Background()
	sb, err := mgr.Create(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("Checked out sandbox=%s state=%s egress_proxy=http://%s\n", sb.ID, sb.State, sb.EgressAddr)

	// Run workload inside the sandbox writing state to its workspace.
	res, err := mgr.Exec(ctx, sb.ID, "/bin/sh", "-c", "echo base-attempt > state.txt && cat state.txt")
	if err != nil {
		return err
	}
	fmt.Printf("Exec output: %s", res.Stdout)

	// Demonstrate egress policy through the sandbox's host proxy:
	// 1) Cloud metadata endpoint blocked (403)
	// 2) Allowed upstream gets host-injected Authorization header
	proxyURL, _ := url.Parse("http://" + sb.EgressAddr)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	metaResp, err := hc.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		return err
	}
	metaResp.Body.Close()
	fmt.Printf("Egress metadata check: status=%d (blocked)\n", metaResp.StatusCode)

	okResp, err := hc.Get(upstream.URL + "/v1/eval")
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(okResp.Body)
	okResp.Body.Close()
	fmt.Printf("Egress allowed check: status=%d body=%s\n", okResp.StatusCode, body)

	// Idle pause -> hibernate -> transparent wake on next Exec.
	mgr.TickIdle(time.Now().Add(80 * time.Millisecond))
	st, _ := mgr.Stats(sb.ID)
	fmt.Printf("After short idle: sandbox=%s state=%s\n", st.ID, st.State)

	mgr.TickIdle(time.Now().Add(200 * time.Millisecond))
	st, _ = mgr.Stats(sb.ID)
	fmt.Printf("After long idle:  sandbox=%s state=%s (VMM killed, snapshot saved)\n", st.ID, st.State)

	// Fork 3 parallel attempts from the checkpointed sandbox.
	forks, err := mgr.Fork(ctx, sb.ID, 3)
	if err != nil {
		return err
	}
	fmt.Printf("=== Forked %d parallel attempts ===\n", len(forks))
	for i, f := range forks {
		cmd := fmt.Sprintf("echo fork-%d >> state.txt && tr '\\n' ' ' < state.txt", i)
		out, err := mgr.Exec(ctx, f.ID, "/bin/sh", "-c", cmd)
		if err != nil {
			return err
		}
		fst, _ := mgr.Stats(f.ID)
		fmt.Printf("  %s -> %q (execs=%d disk=%dB rss=%dKB)\n",
			f.ID, strings.TrimSpace(string(out.Stdout)), fst.Accounting.ExecCount, fst.Accounting.DiskBytes, fst.Accounting.RssKB)
	}

	// Print parent accounting (including proxy egress counters) and destroy all.
	st, _ = mgr.Stats(sb.ID)
	fmt.Printf("Parent accounting: execs=%d egress_allowed=%d egress_blocked=%d egress_recv=%dB\n",
		st.Accounting.ExecCount, st.Accounting.Egress.RequestsAllowed, st.Accounting.Egress.RequestsBlocked, st.Accounting.Egress.BytesReceived)
	fmt.Println("=== Stage 6 Demo complete (destroying sandboxes) ===")
	return nil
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
