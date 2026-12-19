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
	"time"
)

// ChildEnv marks the re-executed process as the container init.
const ChildEnv = "FORKBOX_CONTAINER_CHILD"

// Config describes one container run.
type Config struct {
	Hostname string   `json:"hostname,omitempty"` // UTS hostname; defaults to "forkbox"
	Rootfs   string   `json:"rootfs,omitempty"`   // optional; pivot_root target. Empty keeps host root.
	Args     []string `json:"args"`               // workload argv; Args[0] is resolved before exec
	Env      []string `json:"env,omitempty"`      // workload environment; empty inherits forkbox's

	// Hardening is on by default; these are debugging escape hatches.
	KeepCapabilities bool `json:"keep_capabilities,omitempty"`
	DisableSeccomp   bool `json:"disable_seccomp,omitempty"`

	// Optional cgroup v2 ceilings; zero means unlimited.
	MemoryMaxMB int64 `json:"memory_max_mb,omitempty"`
	PidsMax     int64 `json:"pids_max,omitempty"`
	CPUPercent  int64 `json:"cpu_percent,omitempty"` // 100 = one full core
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
	cmd, cgroup, fd, err := prepare(cfg, false)
	if err != nil {
		return err
	}
	if fd >= 0 {
		defer syscall.Close(fd)
	}
	if cgroup != "" {
		defer os.Remove(cgroup)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// Start launches a detached container and records its state, so later
// forkbox invocations can pause, checkpoint, or kill it by ID. The
// workload's stdout/stderr go to a log file in the state directory.
// A cgroup is always created when the host allows it, because the
// freezer is the preferred pause mechanism; if cgroup creation fails
// the container still starts and pause falls back to SIGSTOP, which
// the state record makes visible via PauseMethod after a pause.
func Start(id string, cfg Config) (State, error) {
	if err := cfg.Validate(); err != nil {
		return State{}, err
	}
	if id == "" {
		var err error
		if id, err = newID(); err != nil {
			return State{}, err
		}
	}
	if !validID(id) {
		return State{}, fmt.Errorf("container: invalid id %q", id)
	}
	if _, err := LoadState(id); err == nil {
		return State{}, fmt.Errorf("container: id %s already exists", id)
	}
	cmd, cgroup, fd, err := prepare(cfg, true)
	if err != nil {
		// Cgroup creation is the only prepare step that can fail for
		// host-policy reasons; retry without it rather than refuse
		// to start, and let pause use the signal fallback.
		cmd, cgroup, fd, err = prepare(cfg, false)
		if err != nil {
			return State{}, err
		}
	}
	if fd >= 0 {
		defer syscall.Close(fd) // clone3 has consumed it once Start returns
	}
	logPath := filepath.Join(StateDir(), "containers", id, "output.log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return State{}, fmt.Errorf("container: state dir: %w", err)
	}
	logFile, err := os.Create(logPath)
	if err != nil {
		return State{}, fmt.Errorf("container: create log: %w", err)
	}
	defer logFile.Close()
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		if cgroup != "" {
			os.Remove(cgroup)
		}
		return State{}, fmt.Errorf("container: start: %w", err)
	}
	// Reap in the background so a short-lived workload does not sit
	// as a zombie child of this process; after forkbox exits the
	// workload is reparented and init reaps it.
	go cmd.Wait()
	state := State{
		ID: id, PID: cmd.Process.Pid, Config: cfg, CgroupDir: cgroup,
		Status: "running", CreatedAt: time.Now().UTC(), LogPath: logPath,
	}
	if err := state.save(); err != nil {
		return State{}, err
	}
	return state, nil
}

// Kill terminates a detached container (SIGKILL to the whole tree;
// the PID namespace init dying kills every process in it) and removes
// its state record and cgroup.
func Kill(id string) error {
	state, err := LoadState(id)
	if err != nil {
		return err
	}
	if state.Alive() {
		// Unfreeze first: a frozen process cannot act on signals
		// until thawed (SIGKILL is the exception, but thawing is
		// cheap and keeps behaviour obvious).
		_, _ = Resume(id)
		if err := signalTree(state.PID, syscall.SIGKILL); err != nil {
			return err
		}
		deadline := time.Now().Add(5 * time.Second)
		for state.Alive() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if state.Alive() {
			return fmt.Errorf("container: %s (pid %d) did not die", id, state.PID)
		}
	}
	if state.CgroupDir != "" {
		os.Remove(state.CgroupDir) // fails harmlessly if still populated
	}
	return removeState(id)
}

// prepare builds the re-exec command. alwaysCgroup forces cgroup
// creation for detached containers (freezer pause); foreground runs
// only create one when limits are set.
// The returned fd is the cgroup directory fd for clone3 (-1 if none);
// the caller closes it after the process starts.
func prepare(cfg Config, alwaysCgroup bool) (*exec.Cmd, string, int, error) {
	if err := cfg.Validate(); err != nil {
		return nil, "", -1, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, "", -1, fmt.Errorf("container: locate self: %w", err)
	}
	argv := append([]string(nil), cfg.Args...)
	if cfg.Rootfs == "" {
		if resolved, err := exec.LookPath(argv[0]); err == nil {
			argv[0] = resolved
		}
	}
	cmd := exec.Command(self, append([]string{"__child"}, argv...)...)
	env := cfg.Env
	if len(env) == 0 {
		env = os.Environ()
	}
	cmd.Env = append(append([]string(nil), env...),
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
	dir, err := cfg.cgroupDir(alwaysCgroup)
	if err != nil {
		return nil, "", -1, err
	}
	fd := -1
	if dir != "" {
		var err error
		fd, err = syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			os.Remove(dir)
			return nil, "", -1, fmt.Errorf("container: open cgroup: %w", err)
		}
		cmd.SysProcAttr.UseCgroupFD = true
		cmd.SysProcAttr.CgroupFD = fd
	}
	return cmd, dir, fd, nil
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
