package sandbox

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Jsackitey1/forkbox/internal/agent"
	"github.com/Jsackitey1/forkbox/internal/kvm"
)

// ReadProcCPUTimeMS reads utime+stime from Linux /proc/<pid>/stat and
// converts clock ticks (assumed 100 Hz, Linux USER_HZ) to milliseconds.
func ReadProcCPUTimeMS(pid int) (uint64, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	return ParseProcStatCPUMS(string(raw))
}

// ParseProcStatCPUMS parses /proc/<pid>/stat and returns (utime+stime)*10 ms.
func ParseProcStatCPUMS(line string) (uint64, error) {
	rparen := strings.LastIndexByte(line, ')')
	if rparen < 0 || rparen+2 >= len(line) {
		return 0, fmt.Errorf("malformed /proc/stat line")
	}
	fields := strings.Fields(line[rparen+2:])
	// After ") ", field[0] is state (field 3 overall); utime is field 14 (idx 11), stime is field 15 (idx 12).
	if len(fields) < 13 {
		return 0, fmt.Errorf("/proc/stat has too few fields (%d)", len(fields))
	}
	utime, err := strconv.ParseUint(fields[11], 10, 64)
	if err != nil {
		return 0, err
	}
	stime, err := strconv.ParseUint(fields[12], 10, 64)
	if err != nil {
		return 0, err
	}
	return (utime + stime) * 10, nil
}

// KVMBackend launches and restores real Forkbox KVM microVMs via the
// forkbox CLI (`forkbox vm restore`). Requires a Linux x86_64 KVM host
// and a Stage 5 base snapshot directory.
type KVMBackend struct {
	ForkboxBinary string
	BaseSnapshot  string
	nextCID       atomic.Uint64
}

func NewKVMBackend(forkboxBin, baseSnapshot string) *KVMBackend {
	b := &KVMBackend{
		ForkboxBinary: forkboxBin,
		BaseSnapshot:  baseSnapshot,
	}
	b.nextCID.Store(20)
	return b
}

func (b *KVMBackend) Launch(ctx context.Context, id, sandboxDir, egressAddr string) (Instance, error) {
	return b.Restore(ctx, id, sandboxDir, b.BaseSnapshot, egressAddr)
}

func (b *KVMBackend) Restore(ctx context.Context, id, sandboxDir, snapshotDir, egressAddr string) (Instance, error) {
	cid := b.nextCID.Add(1)
	vsockSock := filepath.Join(sandboxDir, "agent.sock")
	ctlSock := filepath.Join(sandboxDir, "vm.ctl")
	overlayPath := filepath.Join(sandboxDir, "disk.overlay")
	logPath := filepath.Join(sandboxDir, "console.log")

	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(b.ForkboxBinary,
		"vm", "restore", snapshotDir,
		"--vsock-sock", vsockSock,
		"--ctl-sock", ctlSock,
		"--cid", strconv.FormatUint(cid, 10),
		"--disk-overlay", overlayPath,
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return nil, fmt.Errorf("start kvm restore for %s: %w", id, err)
	}
	logFile.Close()

	inst := &kvmInstance{
		id:          id,
		cmd:         cmd,
		vsockSock:   vsockSock,
		ctlSock:     ctlSock,
		overlayPath: overlayPath,
		egressAddr:  egressAddr,
	}
	if err := waitForUnixSocket(ctx, vsockSock, 5*time.Second); err != nil {
		_ = inst.Kill()
		return nil, fmt.Errorf("sandbox %s vsock socket did not become ready: %w", id, err)
	}
	return inst, nil
}

type kvmInstance struct {
	id          string
	cmd         *exec.Cmd
	vsockSock   string
	ctlSock     string
	overlayPath string
	egressAddr  string
}

func (k *kvmInstance) PID() int {
	if k.cmd == nil || k.cmd.Process == nil {
		return 0
	}
	return k.cmd.Process.Pid
}
func (k *kvmInstance) Workspace() string { return filepath.Dir(k.overlayPath) }
func (k *kvmInstance) DiskBytes() uint64 {
	st, err := os.Stat(k.overlayPath)
	if err != nil {
		return 0
	}
	return uint64(st.Size())
}
func (k *kvmInstance) Exec(ctx context.Context, cmd string, args ...string) (agent.Response, error) {
	return execOverUnix(ctx, k.vsockSock, "", k.egressAddr, cmd, args...)
}
func (k *kvmInstance) Health() (agent.HealthInfo, error) {
	conn, err := net.DialTimeout("unix", k.vsockSock, 2*time.Second)
	if err != nil {
		return agent.HealthInfo{}, err
	}
	defer conn.Close()
	return agent.NewClient(conn).Health()
}
func (k *kvmInstance) Reseed(hostname string, entropy []byte, unixNano int64) error {
	conn, err := net.DialTimeout("unix", k.vsockSock, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	return agent.NewClient(conn).Reseed(hostname, entropy, unixNano)
}
func (k *kvmInstance) Pause() error {
	_, err := kvm.SendVMCtl(k.ctlSock, kvm.VMCtlRequest{Op: "pause"})
	return err
}
func (k *kvmInstance) Resume() error {
	_, err := kvm.SendVMCtl(k.ctlSock, kvm.VMCtlRequest{Op: "resume"})
	return err
}
func (k *kvmInstance) Snapshot(outDir string) error {
	_, err := kvm.SendVMCtl(k.ctlSock, kvm.VMCtlRequest{Op: "snapshot", OutDir: outDir})
	return err
}
func (k *kvmInstance) Kill() error {
	if k.cmd == nil || k.cmd.Process == nil {
		return nil
	}
	_ = k.cmd.Process.Signal(syscall.SIGKILL)
	_, _ = k.cmd.Process.Wait()
	return nil
}

// LocalBackend runs real per-sandbox agent instances (either via an
// external forkbox-agent binary or an in-process agent.Server over Unix
// sockets) with isolated workspaces, HTTP_PROXY pointing at the host
// egress proxy, pause/resume, workspace snapshots, and parallel forks.
// Works on macOS/Docker hosts without /dev/kvm for testing and demos.
type LocalBackend struct {
	AgentBinary string // optional: when empty, runs in-process agent.Server over Unix socket
}

func (b *LocalBackend) Launch(ctx context.Context, id, sandboxDir, egressAddr string) (Instance, error) {
	return b.start(ctx, id, sandboxDir, "", egressAddr)
}

func (b *LocalBackend) Restore(ctx context.Context, id, sandboxDir, snapshotDir, egressAddr string) (Instance, error) {
	return b.start(ctx, id, sandboxDir, snapshotDir, egressAddr)
}

func (b *LocalBackend) start(ctx context.Context, id, sandboxDir, snapshotDir, egressAddr string) (Instance, error) {
	ws := filepath.Join(sandboxDir, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		return nil, err
	}
	if snapshotDir != "" {
		if err := copyDir(snapshotDir, ws); err != nil {
			return nil, fmt.Errorf("restore workspace from %s: %w", snapshotDir, err)
		}
	}
	sockPath := filepath.Join(sandboxDir, "agent.sock")
	inst := &localInstance{
		id:         id,
		workspace:  ws,
		sockPath:   sockPath,
		egressAddr: egressAddr,
	}

	if b.AgentBinary != "" {
		cmd := exec.Command(b.AgentBinary, "--unix", sockPath)
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("start local agent %s: %w", b.AgentBinary, err)
		}
		inst.cmd = cmd
		if err := waitForUnixSocket(ctx, sockPath, 3*time.Second); err != nil {
			_ = inst.Kill()
			return nil, err
		}
		return inst, nil
	}

	// In-process agent.Server over a Unix socket (fast, zero external binary needed).
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	srv := agent.NewServer()
	inst.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = srv.ServeConn(conn)
			}(c)
		}
	}()
	return inst, nil
}

type localInstance struct {
	id         string
	workspace  string
	sockPath   string
	egressAddr string
	cmd        *exec.Cmd
	ln         net.Listener

	mu     sync.Mutex
	paused bool
}

func (l *localInstance) PID() int {
	if l.cmd != nil && l.cmd.Process != nil {
		return l.cmd.Process.Pid
	}
	return os.Getpid()
}

func (l *localInstance) Workspace() string { return l.workspace }

func (l *localInstance) DiskBytes() uint64 {
	var total uint64
	_ = filepath.Walk(l.workspace, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += uint64(info.Size())
		}
		return nil
	})
	return total
}

func (l *localInstance) Exec(ctx context.Context, cmd string, args ...string) (agent.Response, error) {
	return execOverUnix(ctx, l.sockPath, l.workspace, l.egressAddr, cmd, args...)
}

func (l *localInstance) Health() (agent.HealthInfo, error) {
	conn, err := net.DialTimeout("unix", l.sockPath, 2*time.Second)
	if err != nil {
		return agent.HealthInfo{}, err
	}
	defer conn.Close()
	return agent.NewClient(conn).Health()
}

func (l *localInstance) Reseed(hostname string, entropy []byte, unixNano int64) error {
	// Record clone entropy marker in workspace without mutating host hostname/clock.
	seedPath := filepath.Join(l.workspace, ".forkbox-reseed")
	return os.WriteFile(seedPath, entropy, 0o600)
}

func (l *localInstance) Pause() error {
	l.mu.Lock()
	l.paused = true
	l.mu.Unlock()
	if l.cmd != nil && l.cmd.Process != nil {
		return l.cmd.Process.Signal(syscall.SIGSTOP)
	}
	return nil
}

func (l *localInstance) Resume() error {
	l.mu.Lock()
	l.paused = false
	l.mu.Unlock()
	if l.cmd != nil && l.cmd.Process != nil {
		return l.cmd.Process.Signal(syscall.SIGCONT)
	}
	return nil
}

func (l *localInstance) Snapshot(outDir string) error {
	return copyDir(l.workspace, outDir)
}

func (l *localInstance) Kill() error {
	if l.ln != nil {
		_ = l.ln.Close()
		_ = os.Remove(l.sockPath)
	}
	if l.cmd != nil && l.cmd.Process != nil {
		_ = l.cmd.Process.Signal(syscall.SIGKILL)
		_, _ = l.cmd.Process.Wait()
	}
	return nil
}

func execOverUnix(ctx context.Context, sockPath, dir, egressAddr, cmd string, args ...string) (agent.Response, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return agent.Response{}, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	req := agent.Request{
		Op:   agent.OpExec,
		Cmd:  cmd,
		Args: args,
		Dir:  dir,
	}
	if egressAddr != "" {
		proxyURL := "http://" + egressAddr
		req.Env = []string{
			"HTTP_PROXY=" + proxyURL,
			"http_proxy=" + proxyURL,
			"HTTPS_PROXY=" + proxyURL,
			"https_proxy=" + proxyURL,
		}
	}
	return agent.NewClient(conn).Call(req)
}

func waitForUnixSocket(ctx context.Context, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if c, err := net.DialTimeout("unix", path, 100*time.Millisecond); err == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for socket %s", path)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func copyDir(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		cerr := out.Close()
		if err != nil {
			return err
		}
		return cerr
	})
}
