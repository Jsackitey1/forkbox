package sandbox

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSandboxWarmPoolCheckoutCheckin(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{
		StateDir:     t.TempDir(),
		WarmPoolSize: 2,
		Backend:      &LocalBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	if mgr.WarmCount() != 2 {
		t.Fatalf("initial WarmCount = %d, want 2", mgr.WarmCount())
	}

	sb, err := mgr.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sb.State != StateRunning {
		t.Errorf("checked out state = %s, want running", sb.State)
	}

	// Wait briefly for background warm pool replenishment.
	deadline := time.Now().Add(2 * time.Second)
	for mgr.WarmCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if mgr.WarmCount() != 2 {
		t.Errorf("replenished WarmCount = %d, want 2", mgr.WarmCount())
	}

	if err := mgr.Checkin(sb.ID); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxIdlePauseHibernateAndTransparentWake(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{
		StateDir:         t.TempDir(),
		ShortIdleTimeout: 50 * time.Millisecond,
		LongIdleTimeout:  150 * time.Millisecond,
		Backend:          &LocalBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	sb, err := mgr.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Exec(ctx, sb.ID, "/bin/sh", "-c", "echo persisted-state > data.txt"); err != nil {
		t.Fatal(err)
	}

	// Short idle -> paused.
	mgr.TickIdle(time.Now().Add(80 * time.Millisecond))
	st, err := mgr.Stats(sb.ID)
	if err != nil || st.State != StatePaused {
		t.Fatalf("after short idle: state=%s err=%v, want paused", st.State, err)
	}

	// Long idle -> hibernated (instance killed, snapshot saved).
	mgr.TickIdle(time.Now().Add(200 * time.Millisecond))
	st, err = mgr.Stats(sb.ID)
	if err != nil || st.State != StateHibernated {
		t.Fatalf("after long idle: state=%s err=%v, want hibernated", st.State, err)
	}

	// Next Exec transparently restores from hibernation snapshot.
	res, err := mgr.Exec(ctx, sb.ID, "/bin/sh", "-c", "cat data.txt")
	if err != nil {
		t.Fatalf("wake exec failed: %v", err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "persisted-state" {
		t.Errorf("woken sandbox lost state: got %q", res.Stdout)
	}
	st, _ = mgr.Stats(sb.ID)
	if st.State != StateRunning || st.Accounting.ExecCount != 2 {
		t.Errorf("post-wake state=%s execs=%d", st.State, st.Accounting.ExecCount)
	}
}

func TestSandboxParallelForkIsolation(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{
		StateDir: t.TempDir(),
		Backend:  &LocalBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	parent, err := mgr.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Exec(ctx, parent.ID, "/bin/sh", "-c", "echo base > work.txt"); err != nil {
		t.Fatal(err)
	}

	forks, err := mgr.Fork(ctx, parent.ID, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(forks) != 4 {
		t.Fatalf("len(forks) = %d, want 4", len(forks))
	}

	for i, f := range forks {
		cmd := "echo branch-" + string(rune('A'+i)) + " >> work.txt && tr '\\n' ':' < work.txt"
		res, err := mgr.Exec(ctx, f.ID, "/bin/sh", "-c", cmd)
		if err != nil {
			t.Fatalf("fork %d exec: %v", i, err)
		}
		want := "base:branch-" + string(rune('A'+i)) + ":"
		if string(res.Stdout) != want {
			t.Errorf("fork %d output = %q, want %q", i, res.Stdout, want)
		}
	}

	// Parent workspace must be untouched by forks.
	res, err := mgr.Exec(ctx, parent.ID, "/bin/sh", "-c", "cat work.txt")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "base" {
		t.Errorf("parent workspace mutated: %q", res.Stdout)
	}
}

func TestSandboxTimeoutKillSwitch(t *testing.T) {
	mgr, err := NewManager(ManagerConfig{
		StateDir:           t.TempDir(),
		DefaultExecTimeout: 120 * time.Millisecond,
		KillOnTimeout:      true,
		Backend:            &LocalBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := context.Background()
	sb, err := mgr.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Exec(ctx, sb.ID, "/bin/sleep", "5"); err == nil {
		t.Fatal("expected timeout error from slow exec")
	}
	if _, err := mgr.Stats(sb.ID); err == nil {
		t.Error("expected KillOnTimeout kill switch to destroy timed-out sandbox")
	}
}

func TestParseProcStatCPUMS(t *testing.T) {
	// Process name intentionally contains spaces and parentheses.
	line := "4242 (forkbox (vm) 0) S 1 4242 4242 0 -1 4194304 100 0 0 0 15 25 0 0 20 0 1 0 1000 10000 500"
	got, err := ParseProcStatCPUMS(line)
	if err != nil {
		t.Fatal(err)
	}
	if got != 400 { // (15 + 25) * 10ms
		t.Errorf("ParseProcStatCPUMS = %d ms, want 400", got)
	}
}
