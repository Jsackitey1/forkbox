# Security Policy

## Scope & Honest Limits

Forkbox is an educational and research systems runtime designed to explore container hardening, minimal KVM microVMs, copy-on-write forking, and zero-NIC egress control. **It is not audited for multi-tenant production use.**

## Threat Model

- Workloads running inside a sandbox are assumed to be untrusted and may have root inside the guest.
- Guests must not reach the host filesystem, other sandboxes, cloud metadata endpoints (`169.254.169.254`), private host networks, or raw API credentials.
- API credentials live exclusively in host memory; the host egress proxy injects them after verifying the request against an explicit host allowlist.

## Defense-in-Depth Controls

| Layer | Mechanism |
|---|---|
| **Container runtime** | PID, UTS, mount, IPC, and network namespaces; `pivot_root`; capability drops; `PR_SET_NO_NEW_PRIVS`; `x86_64` seccomp BPF denylist; cgroup v2 `memory.max`, `pids.max`, `cpu.max` |
| **MicroVM VMM** | Minimal 4-device surface (`COM1`, `virtio-rng`, `virtio-blk`, `virtio-vsock`), no PCI, no BIOS, no guest NIC, strict bounds checking on guest RAM and virtqueue descriptor chains (with indirect-table and cycle protection) |
| **Snapshot / Fork** | Versioned snapshot manifest with SHA-256 check; `MAP_PRIVATE` CoW memory isolation; read-only base disk + per-fork `COWDisk` overlay; clone entropy reseeding |
| **Egress Proxy** | Default deny-all host allowlist; `CONNECT` tunneling disabled; pre-dial IP and DNS-resolution blocking of loopback, link-local / cloud metadata (`169.254.0.0/16`), RFC1918/ULA, CGNAT (`100.64.0.0/10`), and multicast; host-side credential overwrite; per-sandbox byte budgets |

## Known Limitations

- The container seccomp BPF filter in `internal/container/hardening.go` currently targets `x86_64` (`--no-seccomp` is required on `arm64`).
- MicroVM stages target Linux `x86_64` with `/dev/kvm`; VMM process sandboxing (e.g., an external jailer/chroot + seccomp around the VMM process itself) is not yet implemented.
- Container `checkpoint` / `restore` captures `/proc` metadata and config without CRIU memory restoration (`memory_restored=false`).

## Reporting Vulnerabilities

If you find a security bug, please open a private security advisory on GitHub or contact the maintainer directly rather than posting exploit details in a public issue.
