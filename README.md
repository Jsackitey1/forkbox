# Forkbox

A forkable sandbox runtime in Go, built incrementally from Linux containers toward minimal KVM microVMs with copy-on-write snapshot/fork.

> **Note:** Forkbox is under active development and is not intended as a production security boundary. Container stages harden workloads with namespaces, capability drops, seccomp, and cgroup v2 ceilings as defense in depth, while sharing the host kernel until the KVM microVM stages are implemented.

## Status

| Component | Status | Highlights |
| --- | --- | --- |
| Host probe & benchmark harness | Implemented | Host capability probe (`probe`), latency summary & CSV harness (`bench`) |
| Container runtime | Implemented | UTS/PID/mount/IPC/net namespaces, `pivot_root`, `/proc` mount, capability drop, `no_new_privs`, seccomp denylist, cgroup v2 limits (`run`, `bench-container`) |
| Container lifecycle & checkpoint | Implemented | Detached containers (`--detach`, `ps`, `kill`), cgroup v2 freezer / `SIGSTOP` pause & resume (`pause`, `resume`, `bench-pause`), `/proc` metadata checkpoint & config restore (`checkpoint`, `restore`) |
| KVM microVM & virtio devices | Planned | Minimal Go VMM on `/dev/kvm`, virtio-mmio, vsock guest agent |
| VM snapshot, CoW fork & benchmarks | Planned | `MAP_PRIVATE` memory restore, clone reseeding, comparative evaluation |

## Requirements

- **Linux:** Go 1.23+, Linux kernel with namespaces and cgroup v2 (root or sufficient privileges for namespace, mount, and cgroup operations).
- **macOS (or any Docker host):** Docker with the included Linux dev container (`Dockerfile.dev` and `Makefile`), which bundles Go 1.23, an Alpine rootfs at `/opt/alpine-rootfs`, and cgroup v2 subtree delegation.
- **Architecture note:** The current seccomp BPF denylist in `internal/container/hardening.go` targets `x86_64`. On `arm64` Linux, pass `--no-seccomp` (handled automatically by the `Makefile` demos).

## Quick Start

### With Docker (macOS or Linux)

Build the dev image once, then run tests, probes, demos, or benchmarks inside it:

```bash
make dev-build
make test
make probe
make demo-stage1
make demo-stage2
```

Run `make help` to see all available targets (`shell`, `build`, `vet`, `test`, `probe`, `bench`, `bench-container`, `bench-pause`, `demo-stage1`, `demo-stage2`, `clean`).

### Native Linux

```bash
go build -o forkbox ./cmd/forkbox
go vet ./...
go test -v ./...

# Inspect host readiness (kernel, cgroup v2, /dev/kvm)
./forkbox probe

# Run an isolated workload with resource limits
sudo ./forkbox run \
  --rootfs /path/to/alpine-rootfs \
  --hostname sandbox-demo \
  --memory-mb 64 \
  --pids-max 32 \
  --cpu-percent 50 \
  -- /bin/sh -c 'hostname && echo pid=$$ && ps aux'
```

## CLI Reference

```text
forkbox probe
forkbox bench [n]
forkbox run [flags] -- <cmd> [args...]
forkbox bench-container [n]
forkbox ps
forkbox pause <id>
forkbox resume <id>
forkbox checkpoint <id> [--out DIR] [--leave-paused]
forkbox restore <dir> [--id ID]
forkbox kill <id>
forkbox bench-pause [n]
```

### `run` Flags

| Flag | Description |
| --- | --- |
| `--rootfs DIR` | Target directory to `pivot_root` into (omitting keeps host root) |
| `--hostname NAME` | UTS hostname inside the container (default: `forkbox`) |
| `--memory-mb N` | cgroup v2 `memory.max` limit in MiB |
| `--pids-max N` | cgroup v2 `pids.max` process limit |
| `--cpu-percent N` | cgroup v2 `cpu.max` quota (`100` = one full core) |
| `--detach` | Run in the background and record state on disk |
| `--id ID` | Assign a custom container ID (implies `--detach`) |
| `--keep-caps` | Skip dropping Linux capabilities (debugging) |
| `--no-seccomp` | Skip installing the seccomp BPF filter (debugging / arm64) |

### Detached Lifecycle & Checkpoints

Detached container state and logs are stored under `$FORKBOX_STATE_DIR` (defaults to `$XDG_STATE_HOME/forkbox` or `~/.local/state/forkbox`):

```bash
# Start a detached container
./forkbox run --detach --id demo1 -- /bin/sh -c 'i=0; while true; do i=$((i+1)); echo $i; sleep 1; done'
./forkbox ps

# Pause (cgroup v2 freezer when available, otherwise SIGSTOP fallback) and resume
./forkbox pause demo1
./forkbox resume demo1

# Snapshot /proc state and config, then relaunch under a new ID
./forkbox checkpoint demo1 --out ./ckpt-demo1
./forkbox restore ./ckpt-demo1 --id demo2

# Terminate and clean up
./forkbox kill demo1
./forkbox kill demo2
```

> **Checkpoint note:** Without CRIU, `checkpoint` captures the container configuration, environment, process tree, and raw `/proc` snapshots (`status`, `cmdline`, `environ`, `maps`, `stat`, `exe`, `cwd`, and open `fd` targets). Memory and register state are not captured (`memory_restored=false`), and `restore` relaunches the recorded workload in a fresh container.

### Benchmarks

All benchmark subcommands output CSV with `min_us`, `p50_us`, `p95_us`, `max_us`, and `mean_us` (default `n=50`):

- `forkbox bench [n]` — baseline fork+exec of `/bin/true`
- `forkbox bench-container [n]` — container cold start of `/bin/true`
- `forkbox bench-pause [n]` — pause and resume latency on a sleeping container

## Project Layout

```text
cmd/forkbox/            CLI entrypoint
internal/
  bench/                Timing and percentile/CSV benchmark harness
  hostprobe/            Host OS, kernel, cgroup v2, and /dev/kvm detection
  container/            Namespace runtime, hardening, state, pause/resume, checkpoint
scripts/
  dev-entrypoint.sh     Delegates cgroup v2 controllers inside the dev container
Dockerfile.dev          Linux + Go 1.23 + Alpine rootfs dev environment
Makefile                Containerized build, test, demo, and benchmark targets
```

## License

[MIT](LICENSE)

## Author

Joseph Sackitey — Computer Science and Physics, Gettysburg College.
