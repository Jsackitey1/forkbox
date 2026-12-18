// Package container is Forkbox Stage 1: a minimal container runtime.
//
// Run re-executes the forkbox binary as a child in new UTS, PID, mount,
// IPC, and network namespaces. The child (ChildMain) sets the hostname,
// makes mounts private, optionally pivot_roots into a rootfs, mounts a
// fresh /proc, and execs the workload, so the workload is PID 1 in its
// own PID namespace and cannot see host processes.
//
// Hardening (hardening.go) drops all capabilities, sets
// no_new_privs, installs a seccomp denylist, and applies optional
// cgroup v2 limits. That is defense in depth, not the final
// boundary: the workload still shares the host kernel until the
// microVM stage.
package container

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// ChildEnv marks the re-executed process as the container init.
const ChildEnv = "FORKBOX_CONTAINER_CHILD"

// Config describes one container run.
type Config struct {
	Hostname string   // UTS hostname; defaults to "forkbox"
	Rootfs   string   // optional; pivot_root target. Empty keeps host root.
	Args     []string // workload argv; Args[0] is resolved before exec

	// Hardening is on by default; these are debugging escape hatches.
	KeepCapabilities bool
	DisableSeccomp   bool

	// Optional cgroup v2 ceilings; zero means unlimited.
	MemoryMaxMB int64
	PidsMax     int64
	CPUPercent  int64 // 100 = one full core
}

// Validate checks a Config without touching the host.
func (c Config) Validate() error {
	if len(c.Args) == 0 || strings.TrimSpace(c.Args[0]) == "" {
		return errors.New("container: no command given")
	}
	if c.Rootfs != "" {
		info, err := os.Stat(c.Rootfs)
		if err != nil {
			return fmt.Errorf("container: rootfs: %w", err)
		}
		if !info.IsDir() {
			return fmt.Errorf("container: rootfs %q is not a directory", c.Rootfs)
		}
	}
	if c.MemoryMaxMB < 0 || c.PidsMax < 0 || c.CPUPercent < 0 {
		return errors.New("container: limits must not be negative")
	}
	if strings.ContainsAny(c.Hostname, " \t/") {
		return fmt.Errorf("container: invalid hostname %q", c.Hostname)
	}
	return nil
}

func (c Config) hostname() string {
	if c.Hostname == "" {
		return "forkbox"
	}
	return c.Hostname
}

// Run starts the workload in new namespaces and waits for it. The
// workload's exit status is returned as an *exec.ExitError, matching
// exec.Cmd.Run, so callers can propagate the exit code.
func Run(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("container: locate self: %w", err)
	}
	// Resolve the workload path in the parent, while the host PATH and
	// root still apply; after pivot_root it may not exist at that path,
	// in which case the caller passes a path inside the rootfs.
	argv := append([]string(nil), cfg.Args...)
	if cfg.Rootfs == "" {
		if resolved, err := exec.LookPath(argv[0]); err == nil {
			argv[0] = resolved
		}
	}

	cmd := exec.Command(self, append([]string{"__child"}, argv...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(),
		ChildEnv+"=1",
		"FORKBOX_HOSTNAME="+cfg.hostname(),
		"FORKBOX_ROOTFS="+cfg.Rootfs,
		fmt.Sprintf("FORKBOX_KEEP_CAPS=%v", cfg.KeepCapabilities),
		fmt.Sprintf("FORKBOX_NO_SECCOMP=%v", cfg.DisableSeccomp),
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUTS |
			syscall.CLONE_NEWPID |
			syscall.CLONE_NEWNS |
			syscall.CLONE_NEWIPC |
			syscall.CLONE_NEWNET,
	}
	if dir, err := cfg.cgroupDir(); err != nil {
		return err
	} else if dir != "" {
		defer os.Remove(dir)
		fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
		if err != nil {
			return fmt.Errorf("container: open cgroup: %w", err)
		}
		defer syscall.Close(fd)
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = fd
	}
	return cmd.Run()
}

// ChildMain is the container init. It runs after the namespaces exist
// and before the workload execs, so every failure here is a setup
// failure, reported on stderr with a non-zero exit by the caller.
func ChildMain(args []string) error {
	if os.Getenv(ChildEnv) != "1" {
		return errors.New("container: __child invoked outside Run")
	}
	if len(args) == 0 {
		return errors.New("container: __child with no command")
	}
	if err := syscall.Sethostname([]byte(os.Getenv("FORKBOX_HOSTNAME"))); err != nil {
		return fmt.Errorf("container: sethostname: %w", err)
	}
	// Keep every mount below from propagating back to the host.
	if err := syscall.Mount("", "/", "", syscall.MS_PRIVATE|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("container: make mounts private: %w", err)
	}
	if rootfs := os.Getenv("FORKBOX_ROOTFS"); rootfs != "" {
		if err := pivotRoot(rootfs); err != nil {
			return err
		}
		// pivotRoot already mounted /proc inside the rootfs: on hosts
		// with masked /proc paths the kernel refuses a fresh proc
		// mount after pivot_root, so it has to happen before.
	} else if err := mountProc("/proc"); err != nil {
		return err
	}
	if err := harden(os.Getenv("FORKBOX_KEEP_CAPS") == "true",
		os.Getenv("FORKBOX_NO_SECCOMP") == "true"); err != nil {
		return err
	}
	argv0 := args[0]
	if !strings.Contains(argv0, "/") {
		resolved, err := exec.LookPath(argv0)
		if err != nil {
			return fmt.Errorf("container: %w", err)
		}
		argv0 = resolved
	}
	return syscall.Exec(argv0, args, os.Environ())
}

// mountProc mounts a fresh procfs for the new PID namespace.
func mountProc(target string) error {
	if err := os.MkdirAll(target, 0o555); err != nil {
		return fmt.Errorf("container: mkdir %s: %w", target, err)
	}
	// nosuid/noexec/nodev: correct hardening for procfs, and required
	// in some host configurations.
	if err := syscall.Mount("proc", target, "proc",
		syscall.MS_NOSUID|syscall.MS_NOEXEC|syscall.MS_NODEV, ""); err != nil {
		return fmt.Errorf("container: mount proc on %s: %w", target, err)
	}
	return nil
}

// pivotRoot switches the mount namespace root to rootfs and detaches
// the old root, so the host filesystem is unreachable by path.
func pivotRoot(rootfs string) error {
	abs, err := filepath.Abs(rootfs)
	if err != nil {
		return fmt.Errorf("container: rootfs path: %w", err)
	}
	// pivot_root requires the new root to be a mount point.
	if err := syscall.Mount(abs, abs, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("container: bind rootfs: %w", err)
	}
	if err := mountProc(filepath.Join(abs, "proc")); err != nil {
		return err
	}
	oldRoot := filepath.Join(abs, ".oldroot")
	if err := os.MkdirAll(oldRoot, 0o700); err != nil {
		return fmt.Errorf("container: mkdir oldroot: %w", err)
	}
	if err := syscall.PivotRoot(abs, oldRoot); err != nil {
		return fmt.Errorf("container: pivot_root: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return fmt.Errorf("container: chdir /: %w", err)
	}
	if err := syscall.Unmount("/.oldroot", syscall.MNT_DETACH); err != nil {
		return fmt.Errorf("container: detach old root: %w", err)
	}
	return os.Remove("/.oldroot")
}
