# Forkbox

A forkable microVM sandbox runtime in Go.

**Status:** Stages 0-2 built (probe/bench, container runtime with
hardening, detached containers with pause/resume and checkpoint
metadata). Stage 3 code is written but not yet verified on a KVM host;
see the Stage 3 section for what is and is not proven. This README is
the plan I am building from, stage by stage.

## What I want to build

A Go sandbox runtime that starts untrusted code in a container first, then
in my own minimal KVM microVM, then adds snapshot/fork with copy-on-write
memory, a vsock-only control and egress path, and benchmarks against runc,
gVisor, and Firecracker.

Containers alone are a known tutorial. A VMM alone is a known exercise.
The combination, plus snapshot/fork and measured isolation tradeoffs, is
the interesting part.

The industry problem behind it: AI agents run code nobody has reviewed.
That needs strong isolation, fast start, cheap idle state, fork for
parallel evaluation, and credentials that never enter the guest.

Every stage below ends in a demo that stands on its own.

## Threat model

- The workload is hostile and may have root inside the sandbox.
- The guest must not reach the host filesystem, other sandboxes, cloud
  metadata endpoints, or credentials.
- Credentials live on the host. If the workload needs an API, a host-side
  proxy injects the credential after checking egress policy.
- I am not claiming production safety. The goal is measured behavior on
  stated hardware under this threat model.

## Research map

Reading order, and what each piece teaches:

1. **Containers and the OCI boundary.** An OCI bundle is `config.json`
   plus a rootfs; a runtime implements state/create/start/kill/delete.
   runc is the reference implementation: namespaces, cgroups, mounts,
   capabilities, seccomp, then exec and leave. Study libcontainer for the
   re-exec init pattern, `pivot_root`, capability bounding sets, and the
   cgroup v2 manager. Plan 9's per-process namespaces are the intellectual
   origin of Linux namespaces; Inferno's Dis VM is an early
   one-OS-instance-per-app sandbox.
2. **gVisor, the user-space kernel.** Sentry implements Linux syscalls in
   Go; Gofer mediates filesystem access. No KVM needed, runs on ordinary
   cloud VMs. Cost: syscall and small-file I/O overhead, incomplete
   syscall surface. Lesson: isolation can come from reimplementing the
   interface, not only from hardware.
3. **Firecracker and microVM specialization (NSDI 2020).** Minimal VMM on
   KVM: direct kernel load, no BIOS, no PCI, virtio-net, virtio-block,
   serial, vsock; about 125 ms boot and under 5 MiB VMM overhead in the
   paper's setup; process-per-VM; a jailer confines the VMM itself.
   Lesson: remove devices, because every emulated device parses
   untrusted guest input.
4. **LightVM and unikernels (SOSP 2017).** "My VM is Lighter (and Safer)
   than your Container" booted unikernel VMs in 2.3 ms and packed
   thousands per host by redesigning Xen's control plane and shrinking
   guests. Lesson: the toolstack is often the bottleneck, and guest size
   dominates density.
5. **Snapshot, checkpoint, fork.** Firecracker snapshot memory is mapped
   `MAP_PRIVATE`: pages load on demand, writes become private, and many
   restores share unmodified pages. Cloning copies RNG state and
   identifiers, so clones need reseeding (VMGenID) and fresh identities.
   CRIU checkpoints process trees and containers in user space, with lazy
   restore through userfaultfd. Live migration is pre-copy with KVM
   dirty-page tracking, or post-copy with pages faulted in on demand.
   The 2026 agent-sandbox pattern: warm snapshot, copy-on-write forks,
   checkpoint while the model thinks, no NIC, vsock-only egress through a
   host proxy. One measured Go/Firecracker build ran 64 idle forks of a
   512 MiB VM at about 3 MiB of host memory each, with 25 ms snapshot
   restore on bare metal.
6. **Adjacent frontiers.** Kata Containers (OCI UX, VM underneath),
   Flintlock and the Firecracker Go SDK (Go orchestration over VMMs),
   E2B's runtime (snapshot resume and fork for agents), WebAssembly/WASI
   capability isolation, and confidential VMs (AMD SEV-SNP, Intel TDX)
   that encrypt guest memory even from the hypervisor.

## Build path

Built continuously, in dependency order. Each stage has an exit demo.

### Stage 0: Host and harness

- Linux host with KVM: check `ls -l /dev/kvm` and
  `grep -E 'vmx|svm' /proc/cpuinfo`. Bare metal or nested virtualization;
  macOS has no KVM, and benchmarks on nested virt do not generalize.
- Repo layout: `cmd/`, `internal/`, `bench/`, `docs/`. CI runs
  `go vet` and `go test`.
- Benchmark harness first: timing helpers, CSV output, host-facts capture
  (CPU, kernel, KVM version) so every number is reproducible.

Exit: empty runtime binary plus a benchmark that times process startup.

### Stage 1: Container runtime (runc-lite)

- Run an Alpine rootfs with UTS/PID/mount/IPC/net/user namespaces via the
  re-exec child pattern.
- `pivot_root`, mount proc/sys/dev, drop capabilities, `no_new_privs`,
  seccomp allowlist profile.
- cgroup v2 limits: `cpu.max`, `memory.max`, `pids.max`. Verify a fork
  bomb and a memory hog are contained.
- OCI-style `config.json` subset; create/start/kill/delete/state
  lifecycle; signal forwarding and zombie reaping as PID 1.

Exit demo: a shell that cannot see host processes, with limits enforced
and escape attempts failing.

### Stage 2: Checkpoint/restore for containers

- Pause/resume via the freezer cgroup first, then CRIU integration.
- Measure checkpoint size and time against memory footprint; try lazy
  restore.

Exit demo: a counter process checkpoints, gets killed, restores, and
keeps counting. This teaches state serialization before VM snapshots.

### Stage 3: Minimal KVM VMM in Go

- Open `/dev/kvm`, create the VM, map guest RAM, create vCPUs, load a
  tiny kernel and BusyBox initramfs, serial console through port I/O
  exits. Handle `KVM_EXIT_IO`, `KVM_EXIT_HLT`, and MMIO exits. One vCPU
  first, then SMP.
- gokvm (about 1.5k lines of Go, standard library only) is a reference
  for how KVM is driven from userland. I am writing my own and noting
  what I read.

Exit demo: Linux boots to a shell prompt in my VMM.

Implemented so far (`internal/kvm`, standard library only, raw ioctls):

- `/dev/kvm` open with `KVM_GET_API_VERSION` check, `KVM_CREATE_VM`,
  one mmap-backed RAM region (16 MiB at guest physical 0) registered
  with `KVM_SET_USER_MEMORY_REGION`, one vCPU with its `kvm_run` page
  mapped, `KVM_RUN` loop.
- Exit decoding for IO, MMIO, HLT, SHUTDOWN, FAIL_ENTRY, and
  INTERNAL_ERROR. Unhandled exits stop the VM with an error naming the
  exit; nothing is silently skipped.
- Flat binary guests loaded at `0x10000` and entered in 16-bit real
  mode (CS `0x1000:0x0000`, interrupts off). COM1 serial emulation:
  writes to port `0x3F8` go to stdout, line-status reads report
  ready. `guest/hello.S` is a 22-byte guest that prints `hello` and
  halts; build `guest/hello.bin` from it with the commands in the
  file header (a test pins the exact bytes).
- CLI: `forkbox vm run guest/hello.bin`. On a host without
  `/dev/kvm` it fails cleanly, e.g. `vm: no usable /dev/kvm: ...`
  with exit code 1.
- Tests that need no KVM cover exit decoding, memory-region
  bookkeeping, kernel struct sizes/offsets, serial handling, image
  loading bounds, and the exact guest bytes: `go vet ./...` and
  `go test ./...` pass.

Not yet verified: an actual guest boot. The development machine has
no `/dev/kvm`, so no guest has run yet. On a KVM host (bare metal or
nested virtualization, check with `forkbox probe`), verify with:

```
go run ./cmd/forkbox vm run guest/hello.bin
```

Expected output: `hello` on stdout, then
`vm: guest stopped: KVM_EXIT_HLT` on stderr, exit code 0.

Still to do in this stage: boot a real Linux kernel with a BusyBox
initramfs (protected/long mode setup and boot parameters), then SMP.
The exit demo above is not met until Linux reaches a shell prompt.

### Stage 4: virtio devices

- virtio-mmio transport and virtqueue implementation: descriptor rings,
  available/used rings, notifications.
- virtio-blk backed by a file, virtio-vsock for host-guest control,
  virtio-rng. virtio-net over TAP only if a stage needs it.
- Guest agent: a small Go binary in the guest listening on vsock for
  exec, file transfer, health, and idle reporting.

Exit demo: exec a command inside the microVM from the host CLI, with no
network interface in the guest.

### Stage 5: Snapshot and fork

- Pause vCPUs; serialize vCPU registers, interrupt controller, and device
  state; write guest memory to a file; restore into a new VMM process
  with memory mapped `MAP_PRIVATE` for copy-on-write sharing.
- Clone uniqueness: reseed the RNG, new vsock path, new MAC/IP if
  networking exists, clock correction.
- Disk: read-only shared rootfs plus a per-fork copy-on-write overlay.

Exit demo: boot once, snapshot, fork 16 copies, run a different command
in each, and show shared versus private memory from `/proc`.

### Stage 6: Agent sandbox layer

- Warm pool of restored VMs; checkout/checkin; idle detection from the
  guest agent (in-flight execs, background processes); pause for short
  idle, hibernate (snapshot plus kill the VMM) for long idle.
- Egress: no NIC by default; HTTP proxy over vsock on the host with an
  allowlist; credentials injected by the proxy, never in the guest.
- Per-sandbox accounting: CPU time, private/shared memory, disk writes,
  egress bytes. Timeouts and a kill switch.

Exit demo: create a sandbox, run untrusted code, checkpoint while idle,
fork for parallel attempts, destroy.

### Stage 7: Evaluation

Compare against runc, gVisor `runsc`, and Firecracker on the same host
and workload:

- Cold start, snapshot restore, and fork latency: p50/p99, scaling at
  1/8/32/64 concurrent forks.
- Memory per idle sandbox: private, shared, total host cost at density.
- Syscall overhead: getpid, open/read/write, stat-heavy package installs.
- I/O throughput, and idle cost: paused versus hibernated versus running.
- Security surface: device count, host syscalls allowed by seccomp,
  lines of code in the trusted path, escape-test results.

Results go in `docs/evaluation.md`, with charts generated from bench CSVs.

## Research questions

1. How much of fork cost is memory dirtying versus VMM/device setup?
2. Does lazy page loading (`MAP_PRIVATE` / userfaultfd) beat eager copy
   at agent-workload working-set sizes, and where is the crossover?
3. Pause versus hibernate: at what idle duration does hibernation win,
   given snapshot write cost?
4. No-NIC plus vsock proxy versus virtio-net plus nftables: latency,
   throughput, and attack-surface difference for package installs?
5. Container versus gVisor versus microVM for the same agent tasks:
   where does each boundary actually cost time?

## Risks and honest limits

- Go and namespaces need the re-exec pattern, and possibly a small C
  bootstrap like runc's nsexec for setns edge cases.
- KVM device emulation bugs are security bugs. Keep the device model
  tiny; fuzz virtqueue parsing if time allows.
- Snapshot formats are version-sensitive. Version the format from day 1.
- Benchmarks must label the host. Nested-virtualization numbers do not
  generalize to bare metal.

## References

- Firecracker, "Lightweight Virtualization for Serverless Applications,"
  NSDI 2020. https://www.usenix.org/conference/nsdi20/presentation/agache
- Manco et al., "My VM is Lighter (and Safer) than your Container,"
  SOSP 2017. https://dl.acm.org/doi/10.1145/3132747.3132763
- gVisor. https://gvisor.dev/
- runc and the OCI Runtime Specification.
  https://github.com/opencontainers/runc
- gokvm, a KVM hypervisor in Go. https://github.com/bobuhiro11/gokvm
- Flintlock, microVM lifecycle management in Go.
  https://github.com/liquidmetal-dev/flintlock
- CRIU checkpoint/restore. https://criu.org/
- E2B runtime. https://github.com/e2b-dev/runtime

## Author

Joseph Sackitey. Computer Science and Physics, Gettysburg College.
