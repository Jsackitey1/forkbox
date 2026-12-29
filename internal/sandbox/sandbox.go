// Package sandbox implements Forkbox Stage 6: an agent sandbox manager
// with a warm VM pool, guest-agent idle detection (short-idle pause,
// long-idle hibernation), parallel forks from checkpoints, per-sandbox
// egress proxy + accounting, execution timeouts, and a kill switch.
package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Jsackitey1/forkbox/internal/agent"
	"github.com/Jsackitey1/forkbox/internal/kvm"
	"github.com/Jsackitey1/forkbox/internal/proxy"
)

// State represents the lifecycle state of a managed sandbox.
type State string

const (
	StateWarm       State = "warm"
	StateRunning    State = "running"
	StatePaused     State = "paused"
	StateHibernated State = "hibernated"
	StateDestroyed  State = "destroyed"
)

// Accounting summarizes live per-sandbox resource usage.
type Accounting struct {
	PID         int         `json:"pid"`
	CPUTimeMS   uint64      `json:"cpu_time_ms"`
	RssKB       uint64      `json:"rss_kb"`
	PssKB       uint64      `json:"pss_kb"`
	SharedKB    uint64      `json:"shared_kb"`
	PrivateKB   uint64      `json:"private_kb"`
	DiskBytes   uint64      `json:"disk_bytes"`
	Egress      proxy.Stats `json:"egress"`
	ExecCount   int64       `json:"exec_count"`
	ActiveExecs int64       `json:"active_execs"`
	Idle        bool        `json:"idle"`
}

// Info is a point-in-time snapshot of a sandbox's status and accounting.
type Info struct {
	ID           string     `json:"id"`
	State        State      `json:"state"`
	CreatedAt    time.Time  `json:"created_at"`
	LastActiveAt time.Time  `json:"last_active_at"`
	EgressSocket string     `json:"egress_socket,omitempty"`
	EgressAddr   string     `json:"egress_addr,omitempty"`
	Workspace    string     `json:"workspace,omitempty"`
	Accounting   Accounting `json:"accounting"`
}

// Instance is one live backend worker (either a KVM microVM or a local
// agent sandbox process) managed by Manager.
type Instance interface {
	PID() int
	Workspace() string
	DiskBytes() uint64
	Exec(ctx context.Context, cmd string, args ...string) (agent.Response, error)
	Health() (agent.HealthInfo, error)
	Reseed(hostname string, entropy []byte, unixNano int64) error
	Pause() error
	Resume() error
	Snapshot(outDir string) error
	Kill() error
}

// Backend creates and restores sandbox instances.
type Backend interface {
	Launch(ctx context.Context, id, sandboxDir, egressAddr string) (Instance, error)
	Restore(ctx context.Context, id, sandboxDir, snapshotDir, egressAddr string) (Instance, error)
}

// ManagerConfig configures the Stage 6 sandbox manager.
type ManagerConfig struct {
	StateDir           string
	WarmPoolSize       int
	ShortIdleTimeout   time.Duration // pause after being idle this long (0 = disabled)
	LongIdleTimeout    time.Duration // hibernate (snapshot+kill) after being idle this long (0 = disabled)
	DefaultExecTimeout time.Duration // hard per-exec timeout (0 = 30s)
	KillOnTimeout      bool          // trigger kill switch when an exec times out
	EgressPolicy       proxy.Policy
	Backend            Backend
}

type managedSandbox struct {
	id            string
	dir           string
	state         State
	createdAt     time.Time
	lastActiveAt  time.Time
	execCount     int64
	activeExecs   int64
	hibernateSnap string
	egressProxy   *proxy.Proxy
	egressAddr    string
	egressStop    func() error
	inst          Instance
}

// Manager owns the warm pool, active sandboxes, idle reaper, and kill switch.
type Manager struct {
	cfg ManagerConfig

	mu        sync.Mutex
	sandboxes map[string]*managedSandbox
	warmIDs   []string
	closed    bool
}

// NewManager initializes a sandbox manager and pre-warms cfg.WarmPoolSize
// sandboxes if requested.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.Backend == nil {
		return nil, errors.New("sandbox manager requires a Backend")
	}
	if cfg.StateDir == "" {
		dir, err := os.MkdirTemp("", "forkbox-sandboxes-*")
		if err != nil {
			return nil, err
		}
		cfg.StateDir = dir
	} else if err := os.MkdirAll(cfg.StateDir, 0o755); err != nil {
		return nil, err
	}
	if cfg.DefaultExecTimeout <= 0 {
		cfg.DefaultExecTimeout = 30 * time.Second
	}

	m := &Manager{
		cfg:       cfg,
		sandboxes: make(map[string]*managedSandbox),
	}
	for i := 0; i < cfg.WarmPoolSize; i++ {
		sb, err := m.launchSandbox(context.Background(), "", "")
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("pre-warm sandbox %d: %w", i, err)
		}
		m.mu.Lock()
		sb.state = StateWarm
		m.sandboxes[sb.id] = sb
		m.warmIDs = append(m.warmIDs, sb.id)
		m.mu.Unlock()
	}
	return m, nil
}

func randomID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func (m *Manager) launchSandbox(ctx context.Context, id, snapshotDir string) (*managedSandbox, error) {
	if id == "" {
		id = randomID("sb")
	}
	dir := filepath.Join(m.cfg.StateDir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	// Start a dedicated per-sandbox host egress proxy so traffic accounting
	// and policy enforcement are isolated per sandbox.
	p := proxy.New(m.cfg.EgressPolicy)
	addr, stopProxy, err := p.ServeTCP("127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("start egress proxy for %s: %w", id, err)
	}

	var inst Instance
	if snapshotDir != "" {
		inst, err = m.cfg.Backend.Restore(ctx, id, dir, snapshotDir, addr)
	} else {
		inst, err = m.cfg.Backend.Launch(ctx, id, dir, addr)
	}
	if err != nil {
		_ = stopProxy()
		return nil, err
	}

	now := time.Now()
	return &managedSandbox{
		id:           id,
		dir:          dir,
		state:        StateRunning,
		createdAt:    now,
		lastActiveAt: now,
		egressProxy:  p,
		egressAddr:   addr,
		egressStop:   stopProxy,
		inst:         inst,
	}, nil
}

// Create checks out a sandbox from the warm pool (replenishing it in the
// background) or launches a fresh sandbox if the pool is empty.
func (m *Manager) Create(ctx context.Context) (Info, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return Info{}, errors.New("sandbox manager is closed")
	}
	if len(m.warmIDs) > 0 {
		id := m.warmIDs[0]
		m.warmIDs = m.warmIDs[1:]
		sb := m.sandboxes[id]
		sb.state = StateRunning
		sb.lastActiveAt = time.Now()
		info := m.snapshotInfoLocked(sb)
		needWarm := len(m.warmIDs) < m.cfg.WarmPoolSize
		m.mu.Unlock()

		if needWarm {
			go m.replenishOne()
		}
		return info, nil
	}
	m.mu.Unlock()

	sb, err := m.launchSandbox(ctx, "", "")
	if err != nil {
		return Info{}, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = sb.inst.Kill()
		_ = sb.egressStop()
		return Info{}, errors.New("sandbox manager is closed")
	}
	m.sandboxes[sb.id] = sb
	info := m.snapshotInfoLocked(sb)
	m.mu.Unlock()
	return info, nil
}

func (m *Manager) replenishOne() {
	m.mu.Lock()
	if m.closed || len(m.warmIDs) >= m.cfg.WarmPoolSize {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sb, err := m.launchSandbox(ctx, "", "")
	if err != nil {
		return
	}
	m.mu.Lock()
	if m.closed || len(m.warmIDs) >= m.cfg.WarmPoolSize {
		m.mu.Unlock()
		_ = sb.inst.Kill()
		_ = sb.egressStop()
		_ = os.RemoveAll(sb.dir)
		return
	}
	sb.state = StateWarm
	m.sandboxes[sb.id] = sb
	m.warmIDs = append(m.warmIDs, sb.id)
	m.mu.Unlock()
}

// Checkin returns an idle sandbox to the warm pool if capacity remains,
// otherwise destroys it.
func (m *Manager) Checkin(id string) error {
	m.mu.Lock()
	sb, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("sandbox %q not found", id)
	}
	if sb.state == StateRunning && len(m.warmIDs) < m.cfg.WarmPoolSize {
		sb.state = StateWarm
		sb.lastActiveAt = time.Now()
		m.warmIDs = append(m.warmIDs, sb.id)
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	return m.Destroy(id)
}

// WarmCount returns the number of sandboxes currently waiting in the warm pool.
func (m *Manager) WarmCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.warmIDs)
}

// Exec runs a command inside sandbox id, transparently waking it if
// paused or hibernated, and enforcing execution timeouts.
func (m *Manager) Exec(ctx context.Context, id, cmd string, args ...string) (agent.Response, error) {
	sb, err := m.ensureRunning(ctx, id)
	if err != nil {
		return agent.Response{}, err
	}

	m.mu.Lock()
	sb.activeExecs++
	sb.execCount++
	sb.lastActiveAt = time.Now()
	inst := sb.inst
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		sb.activeExecs--
		sb.lastActiveAt = time.Now()
		m.mu.Unlock()
	}()

	execCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && m.cfg.DefaultExecTimeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, m.cfg.DefaultExecTimeout)
		defer cancel()
	}

	resp, err := inst.Exec(execCtx, cmd, args...)
	if err != nil && (errors.Is(execCtx.Err(), context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)) {
		if m.cfg.KillOnTimeout {
			_ = m.Kill(id)
		}
		return agent.Response{}, fmt.Errorf("sandbox %s exec timed out: %w", id, context.DeadlineExceeded)
	}
	return resp, err
}

func (m *Manager) ensureRunning(ctx context.Context, id string) (*managedSandbox, error) {
	m.mu.Lock()
	sb, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("sandbox %q not found", id)
	}
	state := sb.state
	inst := sb.inst
	snapDir := sb.hibernateSnap
	egressAddr := sb.egressAddr
	sbDir := sb.dir
	m.mu.Unlock()

	switch state {
	case StateRunning:
		return sb, nil
	case StatePaused:
		if err := inst.Resume(); err != nil {
			return nil, fmt.Errorf("resume sandbox %s: %w", id, err)
		}
		m.mu.Lock()
		sb.state = StateRunning
		sb.lastActiveAt = time.Now()
		m.mu.Unlock()
		return sb, nil
	case StateHibernated:
		restored, err := m.cfg.Backend.Restore(ctx, id, sbDir, snapDir, egressAddr)
		if err != nil {
			return nil, fmt.Errorf("wake hibernated sandbox %s: %w", id, err)
		}
		m.mu.Lock()
		sb.inst = restored
		sb.state = StateRunning
		sb.lastActiveAt = time.Now()
		m.mu.Unlock()
		return sb, nil
	default:
		return nil, fmt.Errorf("sandbox %s is in state %s", id, state)
	}
}

// Pause freezes a running sandbox without destroying its memory.
func (m *Manager) Pause(id string) error {
	m.mu.Lock()
	sb, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("sandbox %q not found", id)
	}
	if sb.state == StatePaused {
		m.mu.Unlock()
		return nil
	}
	if sb.state != StateRunning {
		st := sb.state
		m.mu.Unlock()
		return fmt.Errorf("cannot pause sandbox %s in state %s", id, st)
	}
	inst := sb.inst
	m.mu.Unlock()

	if err := inst.Pause(); err != nil {
		return err
	}
	m.mu.Lock()
	sb.state = StatePaused
	m.mu.Unlock()
	return nil
}

// Resume unpauses a paused sandbox.
func (m *Manager) Resume(id string) error {
	_, err := m.ensureRunning(context.Background(), id)
	return err
}

// Checkpoint saves sandbox id's state into outDir.
func (m *Manager) Checkpoint(id, outDir string) error {
	m.mu.Lock()
	sb, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("sandbox %q not found", id)
	}
	if sb.state == StateHibernated && sb.hibernateSnap != "" {
		src := sb.hibernateSnap
		m.mu.Unlock()
		return copyDir(src, outDir)
	}
	inst := sb.inst
	m.mu.Unlock()
	if inst == nil {
		return fmt.Errorf("sandbox %s has no active instance", id)
	}
	return inst.Snapshot(outDir)
}

// Hibernate snapshots sandbox id to disk and kills the VMM process to
// release host memory while allowing transparent wake on the next Exec.
func (m *Manager) Hibernate(id string) error {
	m.mu.Lock()
	sb, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("sandbox %q not found", id)
	}
	if sb.state == StateHibernated {
		m.mu.Unlock()
		return nil
	}
	if sb.state != StateRunning && sb.state != StatePaused {
		st := sb.state
		m.mu.Unlock()
		return fmt.Errorf("cannot hibernate sandbox %s in state %s", id, st)
	}
	inst := sb.inst
	snapDir := filepath.Join(sb.dir, "hibernate-snap")
	m.mu.Unlock()

	if err := inst.Snapshot(snapDir); err != nil {
		return fmt.Errorf("hibernate snapshot %s: %w", id, err)
	}
	if err := inst.Kill(); err != nil {
		return fmt.Errorf("hibernate kill %s: %w", id, err)
	}
	m.mu.Lock()
	sb.inst = nil
	sb.hibernateSnap = snapDir
	sb.state = StateHibernated
	m.mu.Unlock()
	return nil
}

// Fork checkpoints sandbox id and spawns count parallel independent
// clones from the snapshot, each with a fresh ID, egress proxy, and
// reseeded entropy.
func (m *Manager) Fork(ctx context.Context, id string, count int) ([]Info, error) {
	if count <= 0 {
		return nil, errors.New("fork count must be positive")
	}
	snapDir := filepath.Join(m.cfg.StateDir, "fork-src-"+randomID(id))
	if err := m.Checkpoint(id, snapDir); err != nil {
		return nil, fmt.Errorf("fork checkpoint %s: %w", id, err)
	}

	type result struct {
		info Info
		err  error
	}
	resCh := make(chan result, count)
	for i := 0; i < count; i++ {
		forkID := fmt.Sprintf("%s-fork-%d-%s", id, i, randomID("c")[2:])
		go func(fid string) {
			sb, err := m.launchSandbox(ctx, fid, snapDir)
			if err != nil {
				resCh <- result{err: err}
				return
			}
			// Reseed clone entropy so forks diverge cryptographically.
			seed := make([]byte, 32)
			_, _ = rand.Read(seed)
			_ = sb.inst.Reseed("", seed, 0)

			m.mu.Lock()
			m.sandboxes[sb.id] = sb
			info := m.snapshotInfoLocked(sb)
			m.mu.Unlock()
			resCh <- result{info: info}
		}(forkID)
	}

	var out []Info
	var firstErr error
	for i := 0; i < count; i++ {
		r := <-resCh
		if r.err != nil && firstErr == nil {
			firstErr = r.err
			continue
		}
		if r.err == nil {
			out = append(out, r.info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, firstErr
}

// TickIdle inspects all running and paused sandboxes against
// ShortIdleTimeout (pause) and LongIdleTimeout (hibernate).
func (m *Manager) TickIdle(now time.Time) {
	type candidate struct {
		id           string
		state        State
		lastActiveAt time.Time
		activeExecs  int64
		inst         Instance
	}

	m.mu.Lock()
	var cands []candidate
	for _, sb := range m.sandboxes {
		if sb.state == StateRunning || sb.state == StatePaused {
			cands = append(cands, candidate{
				id:           sb.id,
				state:        sb.state,
				lastActiveAt: sb.lastActiveAt,
				activeExecs:  sb.activeExecs,
				inst:         sb.inst,
			})
		}
	}
	m.mu.Unlock()

	for _, c := range cands {
		if c.activeExecs > 0 {
			continue
		}
		// Check guest agent idle status when running.
		if c.state == StateRunning && c.inst != nil {
			if h, err := c.inst.Health(); err == nil && !h.Idle {
				continue
			}
		}
		idleFor := now.Sub(c.lastActiveAt)
		if m.cfg.LongIdleTimeout > 0 && idleFor >= m.cfg.LongIdleTimeout {
			_ = m.Hibernate(c.id)
			continue
		}
		if c.state == StateRunning && m.cfg.ShortIdleTimeout > 0 && idleFor >= m.cfg.ShortIdleTimeout {
			_ = m.Pause(c.id)
		}
	}
}

// StartIdleReaper runs TickIdle every interval until ctx is cancelled.
func (m *Manager) StartIdleReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				m.TickIdle(now)
			}
		}
	}()
}

// Kill is the immediate kill switch: terminates the sandbox process and
// stops its egress proxy without waiting for graceful shutdown.
func (m *Manager) Kill(id string) error {
	return m.Destroy(id)
}

// Destroy terminates sandbox id, stops its egress proxy, and removes
// its working directory.
func (m *Manager) Destroy(id string) error {
	m.mu.Lock()
	sb, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("sandbox %q not found", id)
	}
	delete(m.sandboxes, id)
	for i, wid := range m.warmIDs {
		if wid == id {
			m.warmIDs = append(m.warmIDs[:i], m.warmIDs[i+1:]...)
			break
		}
	}
	sb.state = StateDestroyed
	inst := sb.inst
	stopProxy := sb.egressStop
	dir := sb.dir
	m.mu.Unlock()

	var firstErr error
	if inst != nil {
		if err := inst.Kill(); err != nil {
			firstErr = err
		}
	}
	if stopProxy != nil {
		_ = stopProxy()
	}
	_ = os.RemoveAll(dir)
	return firstErr
}

// Close destroys all managed sandboxes (including warm pool entries).
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	ids := make([]string, 0, len(m.sandboxes))
	for id := range m.sandboxes {
		ids = append(ids, id)
	}
	m.mu.Unlock()

	var firstErr error
	for _, id := range ids {
		if err := m.Destroy(id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Stats returns live status and accounting for sandbox id.
func (m *Manager) Stats(id string) (Info, error) {
	m.mu.Lock()
	sb, ok := m.sandboxes[id]
	if !ok {
		m.mu.Unlock()
		return Info{}, fmt.Errorf("sandbox %q not found", id)
	}
	info := m.snapshotInfoLocked(sb)
	m.mu.Unlock()
	return info, nil
}

// List returns Info for all managed sandboxes sorted by ID.
func (m *Manager) List() []Info {
	m.mu.Lock()
	out := make([]Info, 0, len(m.sandboxes))
	for _, sb := range m.sandboxes {
		out = append(out, m.snapshotInfoLocked(sb))
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *Manager) snapshotInfoLocked(sb *managedSandbox) Info {
	acc := Accounting{
		ExecCount:   sb.execCount,
		ActiveExecs: sb.activeExecs,
		Idle:        sb.activeExecs == 0,
	}
	if sb.egressProxy != nil {
		acc.Egress = sb.egressProxy.Stats()
	}
	var ws string
	if sb.inst != nil {
		pid := sb.inst.PID()
		acc.PID = pid
		acc.DiskBytes = sb.inst.DiskBytes()
		ws = sb.inst.Workspace()
		if pid > 0 {
			if pm, err := kvm.ReadProcMemory(pid); err == nil {
				acc.RssKB = pm.RssKB
				acc.PssKB = pm.PssKB
				acc.SharedKB = pm.SharedKB()
				acc.PrivateKB = pm.PrivateKB()
			}
			if cpu, err := ReadProcCPUTimeMS(pid); err == nil {
				acc.CPUTimeMS = cpu
			}
		}
	}
	return Info{
		ID:           sb.id,
		State:        sb.state,
		CreatedAt:    sb.createdAt,
		LastActiveAt: sb.lastActiveAt,
		EgressAddr:   sb.egressAddr,
		Workspace:    ws,
		Accounting:   acc,
	}
}
