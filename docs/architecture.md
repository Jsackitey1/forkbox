# Forkbox Architecture

Forkbox is a Go sandbox runtime (standard library only, zero external dependencies) that combines hardened Linux containers, a minimal raw-ioctl KVM VMM, `virtio-mmio` devices, copy-on-write snapshot/fork, and a host-side egress proxy with credential injection.

## System Overview

```text
Host (Linux)
┌─────────────────────────────────────────────────────────────────────────┐
│  forkbox CLI / Sandbox Manager (warm pool, idle pause/hibernate, fork)  │
│    ├── Control Socket (--ctl-sock)  ──► pause / resume / snapshot       │
│    ├── Agent Bridge (--vsock-sock)  ──► exec / health / push / pull     │
│    └── Egress Proxy (allowlist + SSRF guard + host secret injection)    │
│                                                                         │
│  VMM Process (internal/kvm + internal/virtio)                           │
│    ├── Guest RAM: anonymous mmap OR MAP_PRIVATE over snapshot mem.bin   │
│    ├── COM1 16550A UART (0x3F8-0x3FF, IRQ 4)                            │
│    └── Virtio-MMIO v2 Bus (0xD0000000+, IRQs 5+)                        │
│          ├── virtio-rng   (host crypto/rand)                            │
│          ├── virtio-blk   (read-only shared rootfs + per-fork COWDisk)  │
│          └── virtio-vsock (host↔guest streams; port 5000 ctrl, 5001 web)│
└──────────────────────────────────┬──────────────────────────────────────┘
                                   │ /dev/kvm (hardware virtualization)
┌──────────────────────────────────▼──────────────────────────────────────┐
│  Guest MicroVM (Linux x86_64 kernel, NO network interface)              │
│    ├── Linux 8250 serial + virtio_mmio + virtio_blk + virtio_vsock      │
│    └── forkbox-agent (AF_VSOCK :5000 — exec, files, health/idle, reseed)│
└─────────────────────────────────────────────────────────────────────────┘
```

## Package Map

| Package | Responsibility |
|---|---|
| `cmd/forkbox` | User-facing CLI (`run`, `vm`, `proxy`, `eval`, `probe`, `bench`) |
| `cmd/forkbox-agent` | Static guest binary listening on `AF_VSOCK` port `5000` |
| `internal/container` | Linux namespaces, `pivot_root`, capability drops, seccomp BPF, cgroup v2, freezer pause, `/proc` checkpoints |
| `internal/kvm` | Raw `/dev/kvm` ioctls, 16-bit real mode & 64-bit long mode, Linux `bzImage` loader, COM1 16550A UART, snapshot/restore, `MAP_PRIVATE` RAM, `/proc` `smaps_rollup` |
| `internal/virtio` | Split virtqueues (with indirect table & cycle checks), Virtio-MMIO v2 bus, `virtio-rng`, `virtio-blk`, `COWDisk` sector overlay, `virtio-vsock` stream multiplexer & transport reset |
| `internal/agent` | Length-prefixed JSON RPC protocol (`health`, `exec`, `write_file`, `read_file`, `reseed`) |
| `internal/proxy` | Host HTTP egress proxy: allowlist, DNS + IP SSRF blocking, credential injection, egress byte budgets |
| `internal/sandbox` | Warm VM pool, idle reaper (pause -> hibernate -> transparent wake), parallel fork, accounting, timeouts, kill switch |
| `internal/bench`, `internal/eval` | Percentile benchmark harness, security/LOC audit, SVG charts, markdown evaluation report |

## Guest Physical Memory Layout (64-bit Direct Linux Boot)

```text
0x0000_0000 .. 0x0000_04FF   Reserved (IVT / BDA)
0x0000_0500 .. 0x0000_051F   Minimal 64-bit GDT (null, CS=0x08, DS/SS=0x10, TR=0x18)
0x0000_7000 .. 0x0000_7FFF   Linux struct boot_params ("zero page") + E820 table
0x0000_8000 .. 0x0000_8FF0   Bootstrap stack (RSP = 0x8FF0)
0x0000_9000 .. 0x0000_EFFF   4-level identity page tables (PML4 + PDPT + 4xPD, 2 MiB pages -> 4 GiB)
0x0002_0000 .. 0x0002_0FFF   NUL-terminated kernel command line (incl. virtio_mmio.device=...)
0x0009_FC00 .. 0x000F_FFFF   EBDA & VGA/BIOS reserved hole (E820 type 2)
0x0010_0000 ..               bzImage protected/64-bit payload (entry RIP = 0x100200, RSI = 0x7000)
<top of RAM - initrd_size>   Page-aligned initramfs (guaranteed above kernel init_size)
0xD000_0000 ..               Virtio-MMIO v2 slots (4 KiB stride, ISA IRQs 5, 6, 7, ...)
0xFFFBC000 / 0xFFFBD000      KVM identity map & Intel VMX TSS pages
```

## Snapshot & Copy-on-Write Forking (`SnapshotFormatVersion = 1`)

A snapshot directory contains:
- `manifest.json` — versioned metadata (`version: 1`), SHA-256 of `mem.bin`, vCPU `regs`/`sregs`/`MPState`/`LAPIC`/architectural MSRs, in-kernel `PIC1`/`PIC2`/`IOAPIC`, `PIT2`, `KVM_CLOCK`, COM1 register state, and every `virtio-mmio` transport/queue state.
- `mem.bin` — full guest RAM image.

On `vm restore` / `vm fork`:
1. `mem.bin` is mapped with `PROT_READ|PROT_WRITE` and **`MAP_PRIVATE`**, so all forks share unmodified physical pages and fault private copies only on write.
2. Any `virtio-blk` device opens the shared rootfs read-only and layers a fresh per-fork **`COWDisk`** (512-byte sector copy-on-write overlay).
3. `virtio-vsock` binds a unique host Unix socket and guest CID, and delivers `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` on queue 2 so the guest drops stale pre-snapshot streams.
4. `virtio-rng` attaches fresh host entropy and `vm reseed` mixes entropy into guest `/dev/urandom`, updates hostname, and syncs the guest clock.
