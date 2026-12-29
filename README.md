# Forkbox

[![CI](https://github.com/Jsackitey1/forkbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Jsackitey1/forkbox/actions/workflows/ci.yml)
[![Go 1.23+](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-16a34a)](#highlights)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A forkable microVM and container sandbox runtime in Go — standard library only.**

Forkbox combines hardened Linux containers, a minimal raw-ioctl KVM VMM, `virtio-mmio` devices, copy-on-write snapshot/fork (`MAP_PRIVATE` RAM + per-fork disk overlays), a zero-NIC vsock guest agent, and a host-side allowlisted HTTP egress proxy with credential injection.

> **Disclaimer:** Forkbox is a systems engineering and research runtime, not audited for multi-tenant production use. See [SECURITY.md](SECURITY.md) for the threat model and honest limits.

---

## Highlights

- **Zero external dependencies:** Pure Go 1.23 standard library across the entire VMM, virtio stack, container runtime, guest agent, egress proxy, and evaluation harness.
- **Hardened Linux containers:** PID/UTS/mount/IPC/net namespaces, `pivot_root`, capability drops, `no_new_privs`, `x86_64` seccomp BPF denylist, cgroup v2 ceilings (`memory.max`, `pids.max`, `cpu.max`), freezer pause/resume, and `/proc` checkpoints.
- **Minimal KVM VMM (`x86_64`):** Direct 64-bit Linux `bzImage` + initramfs boot, 4-level identity page tables, in-kernel `IRQCHIP` + `PIT2`, host `CPUID`, and interactive COM1 16550A serial console.
- **Tiny 4-device surface (no guest NIC):** `COM1`, `virtio-rng`, `virtio-blk` (with per-fork `COWDisk` overlays), and `virtio-vsock` (host control + egress proxy).
- **Snapshot & CoW forking:** Versioned `v1` snapshot bundles (`manifest.json` + `mem.bin`), `MAP_PRIVATE` copy-on-write RAM sharing, `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET`, and clone entropy/clock reseeding.
- **Agent sandbox layer:** Warm pool, guest-agent idle detection (`running` → `paused` → `hibernated`), parallel fork attempts, per-sandbox CPU/memory/disk/egress accounting, timeouts, and kill switch.
- **Host-side egress proxy:** Default deny-all allowlist, DNS + IP SSRF blocking (including cloud metadata `169.254.169.254`), and host-side header credential injection so secrets never enter the guest.

```text
Host                                      Guest MicroVM (no NIC)
┌──────────────────────────────────┐      ┌──────────────────────────┐
│ Sandbox Manager / Warm Pool      │      │ Linux x86_64 Kernel      │
│ Egress Proxy (allowlist+secrets) │◄────►│ virtio-vsock (:5000/5001)│
│ VMM (KVM + MAP_PRIVATE CoW RAM)  │      │ forkbox-agent            │
│ COWDisk Overlay (RO base rootfs) │◄────►│ virtio-blk / virtio-rng  │
└──────────────────────────────────┘      └──────────────────────────┘
```

For full internals and memory layouts, see [docs/architecture.md](docs/architecture.md).

---

## Requirements

- **macOS or Linux with Docker (fastest way to try):** Docker + included Linux dev container (`Dockerfile.dev` and `Makefile`, bundles Go 1.23, Alpine rootfs at `/opt/alpine-rootfs`, and cgroup v2).
- **Native Linux:** Go 1.23+, Linux kernel with namespaces and cgroup v2.
- **KVM microVM execution (`forkbox vm ...`):** Linux `x86_64` host with `/dev/kvm` (bare metal or nested virtualization).

> **Architecture note:** The container seccomp BPF filter targets `x86_64`. On `arm64` Linux, pass `--no-seccomp` (handled automatically by the `Makefile` demos).

---

## Quick Start

### 1. Docker Dev Environment (macOS or Linux)

```bash
make dev-build      # build Linux dev container once
make test-race      # run go vet + full race test suite
make probe          # inspect host kernel, cgroup v2, and /dev/kvm
make demo-stage1    # isolated container (Alpine rootfs, PID 1, limits, blocked mount)
make demo-stage2    # detached lifecycle (pause, checkpoint, resume, restore, kill)
make demo-stage6    # warm pool, egress proxy + secret injection, hibernate, parallel forks
make eval           # run benchmarks, generate SVG charts and docs/evaluation.md
```

Run `make help` for all targets or `./forkbox --help` for full CLI reference.

### 2. Containers (Native Linux)

```bash
go build -o forkbox ./cmd/forkbox
./forkbox --help
./forkbox probe

# Isolated workload with cgroup v2 ceilings
sudo ./forkbox run \
  --rootfs /path/to/alpine-rootfs \
  --hostname sandbox-demo \
  --memory-mb 64 --pids-max 32 --cpu-percent 50 \
  -- /bin/sh -c 'hostname && echo pid=$$ && ps aux'

# Detached lifecycle (state under $FORKBOX_STATE_DIR)
./forkbox run --detach --id demo1 -- /bin/sh -c 'i=0; while true; do i=$((i+1)); echo $i; sleep 1; done'
./forkbox ps
./forkbox pause demo1 && ./forkbox checkpoint demo1 --out ./ckpt-demo1
./forkbox resume demo1 && ./forkbox restore ./ckpt-demo1 --id demo2
./forkbox kill demo1 && ./forkbox kill demo2
```

### 3. KVM MicroVMs, Snapshots & Copy-on-Write Forking (`x86_64` KVM Host)

```bash
# Build static guest agent & BusyBox initramfs
make build-agent
./scripts/build-guest-initramfs.sh

# 22-byte real-mode smoke test (prints "hello" over COM1 and halts)
./forkbox vm run guest/hello.bin

# Boot a 64-bit Linux kernel with virtio-blk, virtio-vsock, and host egress proxy
./forkbox vm boot \
  --kernel /path/to/bzImage \
  --initrd guest/initramfs.cpio.gz \
  --disk /path/to/rootfs.img \
  --vsock-sock /tmp/vm.sock \
  --ctl-sock /tmp/vm.ctl \
  --egress-allow api.example.com \
  --egress-inject api.example.com:Authorization:"Bearer host-secret" \
  --memory-mb 128

# Control the guest over vsock (no guest NIC)
./forkbox vm health --socket /tmp/vm.sock
./forkbox vm exec --socket /tmp/vm.sock -- uname -a
./forkbox vm push --socket /tmp/vm.sock ./local.txt /tmp/remote.txt
./forkbox vm pull --socket /tmp/vm.sock /tmp/remote.txt ./downloaded.txt

# Snapshot once, fork 16 MAP_PRIVATE CoW clones, reseed, and inspect host RSS/PSS
./forkbox vm snapshot --ctl /tmp/vm.ctl --out ./vm-snap
./forkbox vm fork ./vm-snap --count 16 --dir /tmp/forkbox-forks
./forkbox vm reseed --socket /tmp/forkbox-forks/fork-0.sock --hostname fork-0 --sync-clock
./forkbox vm mem <pid1> <pid2>
```

### 4. Standalone Egress Proxy

```bash
./forkbox proxy \
  --listen 127.0.0.1:8080 \
  --allow api.openai.com,*.github.com \
  --inject api.openai.com:Authorization:"Bearer $OPENAI_API_KEY" \
  --max-bytes 10485760
```

---

## Benchmarks & Documentation

- **[docs/evaluation.md](docs/evaluation.md)** — Host-labeled latency (`p50`/`p95`/`p99`), `1/8/32/64` fork scaling, idle-state memory cost, I/O throughput, trusted-path LOC breakdown, live isolation checks, and SVG charts (`docs/charts/`).
- **[docs/architecture.md](docs/architecture.md)** — Package map, 64-bit guest physical memory layout, virtio-mmio slots, and `v1` snapshot format.
- **[SECURITY.md](SECURITY.md)** — Threat model, defense-in-depth layers, and known limitations.
- **[CONTRIBUTING.md](CONTRIBUTING.md)** — Local dev workflow, testing checklist, and design principles.

## License

[MIT](LICENSE)

## Author

Joseph Sackitey