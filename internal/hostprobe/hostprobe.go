// Package hostprobe reports whether this host can run each Forkbox
// stage, so a benchmark result always carries the facts it ran under.
package hostprobe

import (
	"os"
	"runtime"
	"strings"
)

// Report is the host facts captured with every benchmark run.
type Report struct {
	OS         string
	Arch       string
	Kernel     string
	CPUs       int
	KVMDevice  bool // /dev/kvm exists
	KVMAccess  bool // /dev/kvm can be opened read/write
	VirtFlags  bool // vmx or svm in /proc/cpuinfo
	CgroupV2   bool // unified hierarchy mounted
	StageReady string
}

// Probe inspects the current host. It never fails hard: missing files
// simply report false, which is itself the answer on a non-Linux host.
func Probe() Report {
	r := Report{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		r.Kernel = strings.TrimSpace(string(b))
	}
	if _, err := os.Stat("/dev/kvm"); err == nil {
		r.KVMDevice = true
		if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
			r.KVMAccess = true
			f.Close()
		}
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		s := string(b)
		r.VirtFlags = strings.Contains(s, " vmx") || strings.Contains(s, " svm")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		r.CgroupV2 = true
	}
	switch {
	case r.KVMAccess:
		r.StageReady = "microVM stages can run here"
	case r.CgroupV2:
		r.StageReady = "container stage only: no usable /dev/kvm"
	default:
		r.StageReady = "neither container nor microVM stage is ready here"
	}
	return r
}
