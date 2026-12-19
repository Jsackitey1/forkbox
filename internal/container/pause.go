package container

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Pause/resume, Stage 2 slice 1. Preferred mechanism is the cgroup v2
// freezer: writing 1 to cgroup.freeze stops every process in the
// cgroup atomically, including ones forked after the pause starts,
// which signals cannot guarantee. When the container has no cgroup
// (host would not let us create one), Pause falls back to SIGSTOP on
// the whole process tree and says so in State.PauseMethod. The two
// are not equivalent and the record never pretends otherwise.

// procRoot is /proc, overridable in tests.
var procRoot = "/proc"

// Pause freezes a detached container and returns its updated state.
func Pause(id string) (State, error) {
	state, err := LoadState(id)
	if err != nil {
		return State{}, err
	}
	if !state.Alive() {
		return State{}, fmt.Errorf("container: %s is not running", id)
	}
	if state.liveStatus() == "paused" {
		return state, nil
	}
	method, err := pauseProcess(state)
	if err != nil {
		return State{}, err
	}
	state.Status, state.PauseMethod = "paused", method
	if err := state.save(); err != nil {
		return State{}, err
	}
	return state, nil
}

// Resume thaws a paused container.
func Resume(id string) (State, error) {
	state, err := LoadState(id)
	if err != nil {
		return State{}, err
	}
	if !state.Alive() {
		return State{}, fmt.Errorf("container: %s is not running", id)
	}
	if state.CgroupDir != "" && cgroupFrozen(state.CgroupDir) {
		if err := writeFreeze(state.CgroupDir, false); err != nil {
			return State{}, err
		}
	} else if err := signalTree(state.PID, syscall.SIGCONT); err != nil {
		return State{}, err
	}
	state.Status, state.PauseMethod = "running", ""
	if err := state.save(); err != nil {
		return State{}, err
	}
	return state, nil
}

func pauseProcess(state State) (string, error) {
	if state.CgroupDir != "" {
		if err := writeFreeze(state.CgroupDir, true); err == nil {
			return "cgroup-freezer", nil
		}
		// Freezer unavailable despite a cgroup (old kernel, odd
		// delegation): fall through to signals, labelled as such.
	}
	if err := signalTree(state.PID, syscall.SIGSTOP); err != nil {
		return "", err
	}
	// Verify the init actually stopped; a pause that only claims to
	// have worked is worse than an error.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := procState(state.PID); err == nil && (st == 'T' || st == 't') {
			return "sigstop", nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return "", fmt.Errorf("container: pid %d did not stop after SIGSTOP", state.PID)
}

// writeFreeze sets cgroup.freeze and waits for cgroup.events to agree.
func writeFreeze(dir string, freeze bool) error {
	value := "0"
	if freeze {
		value = "1"
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte(value), 0o644); err != nil {
		return fmt.Errorf("container: cgroup freeze: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cgroupFrozen(dir) == freeze {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("container: cgroup %s did not reach frozen=%v", dir, freeze)
}

func cgroupFrozen(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "cgroup.events"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "frozen 1" {
			return true
		}
	}
	return false
}

// signalTree signals root and every descendant. For SIGSTOP the
// descendants go first so a parent cannot fork new work between the
// signal and its own stop; the freezer has no such race, which is
// why it is preferred.
func signalTree(root int, sig syscall.Signal) error {
	pids, err := processTree(root)
	if err != nil {
		return err
	}
	if sig == syscall.SIGSTOP {
		for i, j := 0, len(pids)-1; i < j; i, j = i+1, j-1 {
			pids[i], pids[j] = pids[j], pids[i]
		}
	}
	var firstErr error
	for _, pid := range pids {
		if err := syscall.Kill(pid, sig); err != nil && err != syscall.ESRCH && firstErr == nil {
			firstErr = fmt.Errorf("container: signal %d to pid %d: %w", sig, pid, err)
		}
	}
	return firstErr
}

// processTree returns root plus all descendants, root first, by
// scanning /proc parent links.
func processTree(root int) ([]int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, fmt.Errorf("container: read %s: %w", procRoot, err)
	}
	children := map[int][]int{}
	seen := map[int]bool{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		ppid, err := procPPID(pid)
		if err != nil {
			continue // exited mid-scan
		}
		seen[pid] = true
		children[ppid] = append(children[ppid], pid)
	}
	if !seen[root] {
		return nil, fmt.Errorf("container: pid %d not found", root)
	}
	var out []int
	var walk func(int)
	walk = func(pid int) {
		out = append(out, pid)
		for _, child := range children[pid] {
			walk(child)
		}
	}
	walk(root)
	return out, nil
}

// parseStatPPID extracts ppid and state from /proc/<pid>/stat. comm
// is parenthesised and may contain spaces and parens, so fields are
// counted from the last ')'.
func parseStat(stat string) (state byte, ppid int, err error) {
	close := strings.LastIndex(stat, ")")
	if close < 0 || close+2 >= len(stat) {
		return 0, 0, fmt.Errorf("container: malformed stat %q", stat)
	}
	fields := strings.Fields(stat[close+2:])
	if len(fields) < 2 || len(fields[0]) != 1 {
		return 0, 0, fmt.Errorf("container: malformed stat %q", stat)
	}
	ppid, err = strconv.Atoi(fields[1])
	return fields[0][0], ppid, err
}

func procStat(pid int) (byte, int, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, 0, err
	}
	return parseStat(string(data))
}

func procState(pid int) (byte, error) {
	state, _, err := procStat(pid)
	return state, err
}

func procPPID(pid int) (int, error) {
	_, ppid, err := procStat(pid)
	return ppid, err
}
