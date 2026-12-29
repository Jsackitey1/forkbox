# Forkbox Evaluation

Generated automatically by `forkbox eval`. All numbers below were measured directly on the labeled host.

## Host Environment

- **Timestamp (UTC):** `2026-12-29T02:35:22Z`
- **Environment:** `docker-desktop-linuxkit (no KVM; not bare metal)`
- **OS / Arch / Kernel:** `linux/arm64`, kernel `7.0.14-linuxkit`, `8` CPUs
- **Capabilities:** `kvm_device=false`, `kvm_access=false`, `virt_flags=false`, `cgroup_v2=true`
- **Stage readiness:** container stage only: no usable /dev/kvm

> **Honest limit:** This host does not expose `/dev/kvm`. Container, syscall, I/O, egress-proxy, security-surface, and local-agent sandbox numbers below are live measurements on this machine; bare-metal KVM microVM boot/fork and `runc`/`runsc`/Firecracker comparisons require running `./forkbox eval` and `./scripts/bench-compare.sh` on a bare-metal Linux `x86_64` KVM host.

## Latency Microbenchmarks

| Operation | N | Min (us) | p50 (us) | p95 (us) | p99 (us) | Max (us) | Mean (us) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `exec-true` | 25 | 187 | 225 | 317 | 1402 | 1402 | 276 |
| `container-cold-start` | 20 | 3629 | 4066 | 4864 | 5089 | 5089 | 4148 |
| `container-pause` | 20 | 97 | 5933 | 6238 | 6319 | 6319 | 5598 |
| `container-resume` | 20 | 70 | 95 | 141 | 191 | 191 | 102 |
| `syscall-1k-getpid` | 25 | 198 | 199 | 215 | 224 | 224 | 203 |
| `io-open-read-write-4k` | 25 | 15 | 16 | 31 | 33 | 33 | 18 |
| `fs-100-stat` | 25 | 68 | 72 | 100 | 140 | 140 | 77 |
| `sandbox-exec-true` | 20 | 253 | 285 | 361 | 384 | 384 | 295 |

![Latency p50 chart](charts/latencies_p50.svg)

## Concurrent Fork Scaling

| Concurrent Forks | Total Wall (ms) | Per-Fork (ms) | Avg RSS (KiB) | Avg PSS (KiB) | Avg Shared (KiB) | Avg Private (KiB) | Avg Disk (B) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.57 | 0.57 | 12584 | 12086 | 992 | 11592 | 42 |
| 8 | 1.73 | 0.22 | 15336 | 14838 | 992 | 14344 | 42 |
| 32 | 5.59 | 0.17 | 15586 | 15088 | 992 | 14594 | 42 |
| 64 | 9.93 | 0.16 | 15929 | 15431 | 992 | 14937 | 42 |

![Fork scaling chart](charts/fork_scaling.svg)

## Idle State Cost (Running vs. Paused vs. Hibernated)

| State | RSS (KiB) | PSS (KiB) | Private (KiB) | Wake Latency (us) | Notes |
|---|---:|---:|---:|---:|---|
| `running` | 12572 | 12074 | 11580 | 0 | active sandbox ready for immediate exec |
| `paused` | 12572 | 12074 | 11580 | 0 | pause took 0us; RAM retained |
| `hibernated` | 0 | 0 | 0 | 310 | hibernate (snapshot+kill) took 196us; 0 host process RAM |

## Sequential I/O Throughput

| Operation | Bytes | Duration (ms) | Throughput (MiB/s) |
|---|---:|---:|---:|
| `seq-write-sync` | 8388608 | 15.32 | 522.0 |
| `seq-read` | 8388608 | 0.88 | 9058.3 |

## Security Surface & Isolation Checks

- **Emulated VMM devices:** `4` (COM1 16550A UART (serial console, 0x3F8-0x3FF); virtio-rng (MMIO, host crypto/rand entropy); virtio-blk (MMIO, file / CoW overlay storage); virtio-vsock (MMIO, host control + egress proxy))
- **Guest NIC by default:** `false` (egress only via host vsock proxy)
- **External Go dependencies:** `0` (standard library only)
- **Seccomp:** x86_64 BPF filter skipped on arm64 host (--no-seccomp)
- **Total trusted-path code:** `7656` non-test Go LOC

### Trusted-Path LOC Breakdown

| Package | Files | Code LOC |
|---|---:|---:|
| `internal/kvm` | 7 | 2096 |
| `internal/virtio` | 7 | 1497 |
| `internal/proxy` | 1 | 347 |
| `internal/agent` | 1 | 274 |
| `internal/container` | 5 | 939 |
| `internal/sandbox` | 2 | 992 |
| `cmd/forkbox` | 2 | 1381 |
| `cmd/forkbox-agent` | 1 | 130 |

![Trusted-path LOC chart](charts/trusted_loc.svg)

### Live Isolation & Escape Checks

| Check | Result | Detail |
|---|---|---|
| `egress-block-cloud-metadata` | **PASS** | http://169.254.169.254 blocked with 403 even if allowlisted |
| `egress-block-unlisted-host` | **PASS** | unlisted domain blocked with 403 |
| `egress-host-credential-injection` | **PASS** | host secret injected on allowed target; forged guest Authorization overwritten |
| `memory-map-private-isolation` | **PASS** | fork A write to page 0 did not mutate fork B or snapshot file |
| `disk-cow-base-integrity` | **PASS** | per-fork sector write isolated to overlay; shared read-only base unchanged |

## Comparison Runtimes (runc, gVisor, Firecracker)

| Runtime | Installed on Host | Version / Notes |
|---|---|---|
| runc | no | not installed on this host |
| gVisor (runsc) | no | not installed on this host |
| Firecracker | no | not installed on this host |

To collect bare-metal KVM + `runc` + `runsc` + Firecracker comparison CSVs on a Linux `x86_64` KVM host:

```bash
./scripts/build-guest-initramfs.sh
./forkbox eval --scales 1,8,32,64 --iterations 50 --out bench/results/bare-metal --charts docs/charts --report docs/evaluation.md
./scripts/bench-compare.sh bench/results/bare-metal
```
