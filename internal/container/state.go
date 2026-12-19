package container

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Stage 2 needs containers that outlive one forkbox invocation, so a
// detached run records its state on disk: host PID of the container
// init (which execs the workload, so it is the workload), the config
// it was started with, and its cgroup directory when one exists.
// pause/resume/checkpoint/kill all address a container by this ID.

// State is the on-disk record of one detached container.
type State struct {
	ID          string    `json:"id"`
	PID         int       `json:"pid"` // host PID of container init/workload
	Config      Config    `json:"config"`
	CgroupDir   string    `json:"cgroup_dir,omitempty"`
	Status      string    `json:"status"` // running | paused | exited
	PauseMethod string    `json:"pause_method,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	LogPath     string    `json:"log_path,omitempty"`
}

// StateDir is where detached container records live. FORKBOX_STATE_DIR
// overrides it (tests, demos); the default follows XDG state dirs.
func StateDir() string {
	if dir := os.Getenv("FORKBOX_STATE_DIR"); dir != "" {
		return dir
	}
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "forkbox")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "forkbox-state")
	}
	return filepath.Join(home, ".local", "state", "forkbox")
}

func statePath(id string) string {
	return filepath.Join(StateDir(), "containers", id, "state.json")
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func newID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("container: generate id: %w", err)
	}
	return "fb-" + hex.EncodeToString(b[:]), nil
}

func (s State) save() error {
	path := statePath(s.ID)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("container: state dir: %w", err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("container: write state: %w", err)
	}
	return os.Rename(tmp, path)
}

// LoadState reads one container record by ID.
func LoadState(id string) (State, error) {
	if !validID(id) {
		return State{}, fmt.Errorf("container: invalid id %q", id)
	}
	data, err := os.ReadFile(statePath(id))
	if err != nil {
		return State{}, fmt.Errorf("container: load %s: %w", id, err)
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return State{}, fmt.Errorf("container: parse state %s: %w", id, err)
	}
	return s, nil
}

// ListStates returns every recorded container, refreshing Status from
// /proc so an exited workload does not report as running forever.
func ListStates() ([]State, error) {
	entries, err := os.ReadDir(filepath.Join(StateDir(), "containers"))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("container: list state: %w", err)
	}
	var states []State
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		s, err := LoadState(e.Name())
		if err != nil {
			continue
		}
		s.Status = s.liveStatus()
		states = append(states, s)
	}
	sort.Slice(states, func(i, j int) bool {
		return states[i].CreatedAt.Before(states[j].CreatedAt)
	})
	return states, nil
}

// liveStatus derives status from the kernel, not the record: the
// record cannot know the workload exited after forkbox returned.
func (s State) liveStatus() string {
	st, err := procState(s.PID)
	if err != nil {
		return "exited"
	}
	if st == 'T' || st == 't' {
		return "paused"
	}
	if s.CgroupDir != "" && cgroupFrozen(s.CgroupDir) {
		return "paused"
	}
	return "running"
}

// Alive reports whether the container init still exists.
func (s State) Alive() bool {
	_, err := procState(s.PID)
	return err == nil
}

func removeState(id string) error {
	return os.RemoveAll(filepath.Dir(statePath(id)))
}
