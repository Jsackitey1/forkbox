package main

import (
	"fmt"
	"io"
	"runtime"
)

// Build metadata injected via -ldflags at build time.
var (
	version = "0.1.0-dev"
	commit  = "local"
)

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "forkbox %s (%s, %s/%s, %s)\n",
		version, commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
}

func printMainHelp(w io.Writer) {
	fmt.Fprint(w, `forkbox — a forkable microVM and container sandbox runtime in Go

Usage:
  forkbox <command> [flags] [args...]

Host & Diagnostics:
  probe                 Inspect kernel, cgroup v2, and /dev/kvm readiness
  version               Print forkbox version and build metadata
  help [command]        Show help for forkbox or a subcommand

Containers (Linux namespaces, cgroup v2, capabilities, seccomp):
  run                   Run a foreground or detached hardened container
  ps                    List tracked detached containers
  pause <id>            Freeze a detached container (cgroup v2 freezer / SIGSTOP)
  resume <id>           Thaw a paused container
  checkpoint <id>       Capture container config, process tree, and /proc metadata
  restore <dir>         Relaunch a container from a checkpoint directory
  kill <id>             Terminate and remove a detached container

MicroVMs, Virtio & Copy-on-Write Forking (Linux x86_64 KVM):
  vm run <image>        Execute a 16-bit real-mode flat binary guest
  vm boot               Boot a 64-bit Linux bzImage with virtio-mmio devices
  vm pause|resume       Pause or resume a running microVM via --ctl
  vm snapshot           Save a versioned VM snapshot (registers, devices, RAM)
  vm restore <dir>      Restore a microVM with MAP_PRIVATE CoW RAM & disk overlay
  vm fork <dir>         Spawn N copy-on-write microVM clones from a snapshot
  vm exec|health        Run commands or check liveness via the vsock guest agent
  vm push|pull          Transfer files to/from the guest over virtio-vsock
  vm reseed             Mix fresh host entropy, hostname, and clock into a clone
  vm mem <pid...>       Report RSS, PSS, shared, and private KiB from /proc

Egress Proxy, Demos & Evaluation:
  proxy                 Run a host-side allowlisted HTTP proxy with secret injection
  demo-stage6           Run the end-to-end agent sandbox demo (pool, proxy, fork)
  eval                  Run the evaluation suite (CSVs, SVG charts, docs/evaluation.md)
  bench [n]             Benchmark baseline fork+exec of /bin/true
  bench-container [n]   Benchmark hardened container cold start
  bench-pause [n]       Benchmark container pause and resume latency

Run 'forkbox help <command>' (e.g. 'forkbox help vm') for detailed flags.
`)
}

func printVMHelp(w io.Writer) {
	fmt.Fprint(w, `Usage:
  forkbox vm <subcommand> [flags]

Execution:
  run <image>
      Run a flat 16-bit real-mode binary (e.g. guest/hello.bin) with COM1 serial.

  boot --kernel <bzImage> [--initrd <file>] [--disk <file>] [--disk-ro]
       [--vsock-sock <path>] [--ctl-sock <path>] [--cid <n>]
       [--cmdline <str>] [--memory-mb <n>]
       [--egress-allow <host1,host2>] [--egress-inject <host:Header:Value>]
      Direct-boot a 64-bit Linux kernel with virtio-rng, virtio-blk, and virtio-vsock.

Snapshot & Copy-on-Write Forking:
  pause --ctl <path>
  resume --ctl <path>
  snapshot --ctl <path> --out <dir> [--leave-paused]
  restore <snapshot-dir> [--vsock-sock <path>] [--ctl-sock <path>] [--cid <n>]
          [--disk-base <path>] [--disk-overlay <path>]
          [--egress-allow <hosts>] [--egress-inject <host:Header:Value>]
  fork <snapshot-dir> --count <n> --dir <outdir> [--start-cid <n>]
  mem <pid> [pid...]

Guest Agent Control (over virtio-vsock, no guest NIC):
  health --socket <path>
  exec --socket <path> -- <cmd> [args...]
  push --socket <path> <local-file> <remote-path>
  pull --socket <path> <remote-path> <local-file>
  reseed --socket <path> [--hostname <name>] [--sync-clock]
`)
}

func printRunHelp(w io.Writer) {
	fmt.Fprint(w, `Usage:
  forkbox run [flags] -- <cmd> [args...]

Flags:
  --rootfs <dir>        Root filesystem directory to pivot_root into
  --hostname <name>     Isolated UTS hostname inside the container
  --memory-mb <n>       cgroup v2 memory.max ceiling in MiB
  --pids-max <n>        cgroup v2 pids.max process ceiling
  --cpu-percent <n>     cgroup v2 cpu.max quota percentage
  --detach              Run in background and track state under $FORKBOX_STATE_DIR
  --id <name>           Explicit container ID (implies --detach)
  --keep-caps           Retain Linux capabilities (default drops non-essential caps)
  --no-seccomp          Disable the x86_64 seccomp BPF filter (required on arm64)
`)
}

func printProxyHelp(w io.Writer) {
	fmt.Fprint(w, `Usage:
  forkbox proxy [flags]

Host-side HTTP egress proxy enforcing a strict allowlist, blocking private and
cloud-metadata IPs (e.g. 169.254.169.254), and injecting API secrets on the host.

Flags:
  --listen <addr|path>        TCP address (default 127.0.0.1:8080) or Unix socket path
  --allow <host1,host2>       Comma-separated allowed hosts (supports *.example.com)
  --inject <host:Header:Val>  Inject Header=Val on requests to host (repeatable)
  --max-bytes <n>             Maximum total egress bytes allowed (0 = unlimited)
`)
}

func printEvalHelp(w io.Writer) {
	fmt.Fprint(w, `Usage:
  forkbox eval [flags]

Runs the Stage 7 benchmark and security audit suite, writing CSVs, SVG charts,
and a host-labeled markdown report.

Flags:
  --out <dir>         Output directory for CSVs and results.json (default bench/results/latest)
  --charts <dir>      Output directory for SVG charts (default docs/charts)
  --report <path>     Output markdown report path (default docs/evaluation.md)
  --iterations <n>    Samples per latency microbenchmark (default 30)
  --scales <list>     Comma-separated concurrent fork counts (default 1,8,32)
`)
}

func handleHelpCommand(w io.Writer, topic string) bool {
	switch topic {
	case "", "main":
		printMainHelp(w)
		return true
	case "vm":
		printVMHelp(w)
		return true
	case "run":
		printRunHelp(w)
		return true
	case "proxy":
		printProxyHelp(w)
		return true
	case "eval":
		printEvalHelp(w)
		return true
	default:
		return false
	}
}

func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}
