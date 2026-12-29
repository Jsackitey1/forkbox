# Forkbox

A forkable sandbox runtime in Go, built incrementally from Linux containers toward minimal KVM microVMs with copy-on-write snapshot/fork.

> **Note:** Forkbox is under active development and is not intended as a production security boundary. Container stages harden workloads with namespaces, capability drops, seccomp, and cgroup v2 ceilings as defense in depth, while sharing the host kernel until the KVM microVM stages are implemented.

## Requirements

- **Linux:** Go 1.23+, Linux kernel with namespaces and cgroup v2 (root or sufficient privileges for namespace, mount, and cgroup operations). Running KVM guests (`forkbox vm run`) additionally requires `/dev/kvm` on an `x86_64` host (bare metal or nested virtualization).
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

### Minimal KVM VMM & Virtio Control

Run a flat 16-bit real-mode binary guest or boot a 64-bit Linux `bzImage` with `virtio-mmio` devices (`virtio-rng`, `virtio-blk`, `virtio-vsock`) on a Linux `x86_64` host with `/dev/kvm`:

```bash
# 22-byte flat binary smoke test
./forkbox vm run guest/hello.bin

# Direct 64-bit Linux kernel boot with virtio-blk + virtio-vsock guest agent bridge
./forkbox vm boot \
  --kernel /path/to/bzImage \
  --initrd /path/to/initramfs.cpio.gz \
  --disk /path/to/rootfs.img \
  --vsock-sock /tmp/forkbox-vm.sock \
  --memory-mb 128

# Control the guest agent over vsock (no guest NIC required)
./forkbox vm health --socket /tmp/forkbox-vm.sock
./forkbox vm exec --socket /tmp/forkbox-vm.sock -- uname -a
./forkbox vm push --socket /tmp/forkbox-vm.sock ./local.txt /tmp/remote.txt
./forkbox vm pull --socket /tmp/forkbox-vm.sock /tmp/remote.txt ./downloaded.txt

# Snapshot a running VM and fork copy-on-write clones (MAP_PRIVATE RAM + CoW disk overlays)
./forkbox vm snapshot --ctl /tmp/forkbox-vm.ctl --out ./vm-snap
./forkbox vm fork ./vm-snap --count 16 --dir /tmp/forkbox-forks
./forkbox vm reseed --socket /tmp/forkbox-forks/fork-0.sock --hostname fork-0 --sync-clock
./forkbox vm mem <pid1> <pid2> ...

# Host-side egress proxy with allowlist and host-injected credentials
./forkbox proxy --listen 127.0.0.1:8080 --allow api.example.com --inject api.example.com:Authorization:"Bearer secret"
make demo-stage6
```

Build the static Linux `x86_64` guest agent binary (`cmd/forkbox-agent`) for inclusion in your guest initramfs with `make build-agent`. Without `/dev/kvm`, `forkbox vm run` and `forkbox vm boot` exit cleanly with code `1`.

### Benchmarks & Evaluation

All benchmark subcommands output CSV with `min_us`, `p50_us`, `p95_us`, `max_us`, and `mean_us` (default `n=50`):

- `forkbox bench [n]` — baseline fork+exec of `/bin/true`
- `forkbox bench-container [n]` — container cold start of `/bin/true`
- `forkbox bench-pause [n]` — pause and resume latency on a sleeping container
- `make eval` (`forkbox eval`) — full Stage 7 suite generating CSVs, SVG charts (`docs/charts/`), and [docs/evaluation.md](docs/evaluation.md)

## License

[MIT](LICENSE)

## Author

Joseph Sackitey — Computer Science and Physics.
