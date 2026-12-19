package container

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Stage 1 hardening: drop every capability, set no_new_privs, install
// a seccomp denylist, and (when limits are set) place the workload in
// its own cgroup v2 with memory, pids, and CPU ceilings.
//
// The workload still runs as uid 0 inside its namespaces, so this is
// defense in depth, not the final boundary: the microVM stage is what
// removes the shared host kernel. What this slice removes is the easy
// escapes a namespaced root would otherwise keep: mount, ptrace, bpf,
// module loading, reboot, and friends, plus unbounded fork/memory.

// prctl options and seccomp constants (linux/prctl.h, linux/seccomp.h).
const (
	prCapBsetDrop     = 24
	prSetNoNewPrivs   = 38
	prSetSeccomp      = 22
	seccompModeFilter = 2

	seccompRetKillProcess = 0x80000000
	seccompRetErrno       = 0x00050000
	seccompRetAllow       = 0x7fff0000

	auditArchX8664 = 0xC000003E
)

// Capability numbers go up to CAP_CHECKPOINT_RESTORE (40) on current
// kernels; dropping a capability the kernel does not know fails with
// EINVAL, which dropCapabilities treats as "past the end".
const capLastCap = 40

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct {
	effective   uint32
	permitted   uint32
	inheritable uint32
}

const linuxCapabilityVersion3 = 0x20080522

// harden runs in the child immediately before exec: no_new_privs
// first (required for unprivileged seccomp, and it stops setuid
// binaries regaining privilege), then capabilities, then seccomp
// last so setup syscalls above are never filtered.
func harden(keepCaps, disableSeccomp bool) error {
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL,
		prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("container: set no_new_privs: %w", errno)
	}
	if !keepCaps {
		if err := dropCapabilities(); err != nil {
			return err
		}
	}
	if !disableSeccomp {
		if err := installSeccomp(); err != nil {
			return err
		}
	}
	return nil
}

// dropCapabilities clears the bounding set and zeroes the effective,
// permitted, and inheritable sets, so exec cannot hand the workload
// any capability back.
func dropCapabilities() error {
	for cap := 0; cap <= capLastCap; cap++ {
		_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL,
			prCapBsetDrop, uintptr(cap), 0, 0, 0, 0)
		if errno == syscall.EINVAL {
			break // kernel knows fewer capabilities than we do
		}
		if errno != 0 {
			return fmt.Errorf("container: drop capability %d: %w", cap, errno)
		}
	}
	header := capHeader{version: linuxCapabilityVersion3}
	var data [2]capData // all zero: nothing effective/permitted/inheritable
	_, _, errno := syscall.Syscall(syscall.SYS_CAPSET,
		uintptr(unsafe.Pointer(&header)),
		uintptr(unsafe.Pointer(&data[0])), 0)
	if errno != 0 {
		return fmt.Errorf("container: capset: %w", errno)
	}
	return nil
}

// blockedSyscalls is the seccomp denylist, x86_64 numbers. A denylist
// is weaker than an allowlist, deliberately: an allowlist tuned for
// arbitrary workloads is its own project, and these are the calls a
// sandboxed root must never reach. The microVM stage removes the
// shared kernel entirely.
var blockedSyscalls = []struct {
	nr   uint32
	name string
}{
	{165, "mount"}, {166, "umount2"}, {155, "pivot_root"},
	{272, "unshare"}, {308, "setns"}, {161, "chroot"},
	{101, "ptrace"}, {310, "process_vm_readv"}, {311, "process_vm_writev"},
	{321, "bpf"}, {298, "perf_event_open"},
	{175, "init_module"}, {313, "finit_module"}, {176, "delete_module"},
	{246, "kexec_load"}, {320, "kexec_file_load"},
	{169, "reboot"}, {167, "swapon"}, {168, "swapoff"},
	{179, "quotactl"}, {173, "iopl"}, {172, "ioperm"},
	{248, "add_key"}, {249, "request_key"}, {250, "keyctl"},
	{304, "open_by_handle_at"}, {163, "acct"},
	{164, "settimeofday"}, {227, "clock_settime"}, {159, "adjtimex"},
	{174, "create_module"}, {177, "get_kernel_syms"}, {178, "query_module"},
	{134, "uselib"}, {210, "lookup_dcookie"}, {214, "epoll_ctl_old"},
	{215, "epoll_wait_old"}, {236, "vserver"}, {312, "kcmp"},
	{323, "userfaultfd"}, {425, "io_uring_setup"},
	{426, "io_uring_enter"}, {427, "io_uring_register"},
}

// Classic BPF opcodes (linux/filter.h).
const (
	bpfLD  = 0x00
	bpfJMP = 0x05
	bpfRET = 0x06
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJEQ = 0x10
	bpfK   = 0x00
)

type sockFilter struct {
	code uint16
	jt   uint8
	jf   uint8
	k    uint32
}

type sockFprog struct {
	len    uint16
	filter *sockFilter
}

// seccompProgram builds the filter: verify the architecture, then
// EPERM for every blocked syscall, allow everything else. Offsets in
// seccomp_data: nr at 0, arch at 4.
func seccompProgram() []sockFilter {
	prog := []sockFilter{
		{code: bpfLD | bpfW | bpfABS, k: 4}, // arch
		{code: bpfJMP | bpfJEQ | bpfK, jt: 1, jf: 0, k: auditArchX8664},
		{code: bpfRET | bpfK, k: seccompRetKillProcess},
		{code: bpfLD | bpfW | bpfABS, k: 0}, // nr
	}
	for _, s := range blockedSyscalls {
		prog = append(prog, sockFilter{
			code: bpfJMP | bpfJEQ | bpfK, jt: 0, jf: 1, k: s.nr,
		}, sockFilter{
			code: bpfRET | bpfK, k: seccompRetErrno | uint32(syscall.EPERM),
		})
	}
	return append(prog, sockFilter{code: bpfRET | bpfK, k: seccompRetAllow})
}

func installSeccomp() error {
	prog := seccompProgram()
	fprog := sockFprog{len: uint16(len(prog)), filter: &prog[0]}
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL,
		prSetSeccomp, seccompModeFilter,
		uintptr(unsafe.Pointer(&fprog)), 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("container: install seccomp filter: %w", errno)
	}
	return nil
}

// cgroupDir creates a cgroup v2 for one run and writes the limits.
// The caller opens the directory and passes its fd via clone3
// (SysProcAttr.CgroupFD), so the workload is limited from its first
// instruction, then removes the directory after the run.
// always forces cgroup creation even without limits: a detached
// container needs its own cgroup for the freezer (pause/resume).
func (c Config) cgroupDir(always bool) (string, error) {
	if !always && c.MemoryMaxMB == 0 && c.PidsMax == 0 && c.CPUPercent == 0 {
		return "", nil
	}
	dir, err := os.MkdirTemp("/sys/fs/cgroup", "forkbox-*")
	if err != nil {
		return "", fmt.Errorf("container: create cgroup: %w", err)
	}
	write := func(file, value string) error {
		path := filepath.Join(dir, file)
		if _, err := os.Stat(path); err != nil {
			// The controller was not delegated to this cgroup
			// subtree (common in VMs/containers), so the limit
			// file does not exist. Fail loudly rather than run
			// unlimited while claiming a ceiling.
			return fmt.Errorf("container: cgroup %s unavailable on this host "+
				"(controller not delegated): %w", file, err)
		}
		if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
			return fmt.Errorf("container: cgroup %s: %w", file, err)
		}
		return nil
	}
	limits := []struct{ file, value string }{}
	if c.MemoryMaxMB > 0 {
		limits = append(limits, struct{ file, value string }{
			"memory.max", fmt.Sprintf("%d", c.MemoryMaxMB<<20)})
	}
	if c.PidsMax > 0 {
		limits = append(limits, struct{ file, value string }{
			"pids.max", fmt.Sprintf("%d", c.PidsMax)})
	}
	if c.CPUPercent > 0 {
		// cpu.max is "quota period" in microseconds.
		limits = append(limits, struct{ file, value string }{
			"cpu.max", fmt.Sprintf("%d 100000", c.CPUPercent*1000)})
	}
	for _, l := range limits {
		if err := write(l.file, l.value); err != nil {
			_ = os.Remove(dir)
			return "", err
		}
	}
	return dir, nil
}
