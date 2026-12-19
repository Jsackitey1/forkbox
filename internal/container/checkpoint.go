package container

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Checkpoint/restore, Stage 2 slice 2, without CRIU.
//
// What this captures: the container config, the process tree, and a
// /proc snapshot per process (status, cmdline, environ, maps, stat,
// cwd/exe links, open fd targets) into a checkpoint directory with a
// metadata.json. The container is paused while the snapshot is taken
// so the pieces describe one moment, then resumed unless the caller
// asks to leave it paused.
//
// What this does NOT capture: memory contents, register state, open
// file offsets, sockets. That needs CRIU (checked at checkpoint time
// and recorded in the metadata) or the microVM snapshot stage.
// Restore therefore relaunches the workload command in a fresh
// container with the recorded config and environment. A counter
// workload restarts from zero; the metadata says memory_restored:
// false so nothing downstream can mistake this for a true restore.

// ProcessSnapshot is one process's captured /proc state. The raw
// files live beside metadata.json under proc/<pid>/.
type ProcessSnapshot struct {
	PID     int      `json:"pid"`
	PPID    int      `json:"ppid"`
	State   string   `json:"state"`
	Cmdline []string `json:"cmdline"`
	Exe     string   `json:"exe,omitempty"`
	Cwd     string   `json:"cwd,omitempty"`
	FDs     []string `json:"fds,omitempty"` // "3 -> /path" entries
}

// CheckpointMeta is metadata.json in a checkpoint directory.
type CheckpointMeta struct {
	Version        int               `json:"version"`
	ContainerID    string            `json:"container_id"`
	CreatedAt      time.Time         `json:"created_at"`
	Config         Config            `json:"config"`
	Processes      []ProcessSnapshot `json:"processes"`
	Environ        []string          `json:"environ,omitempty"` // init's, FORKBOX_* filtered out
	CRIUAvailable  bool              `json:"criu_available"`
	MemoryRestored bool              `json:"memory_restored"` // always false without CRIU
	Note           string            `json:"note"`
}

// CRIUAvailable reports whether a criu binary is on PATH.
func CRIUAvailable() bool {
	_, err := exec.LookPath("criu")
	return err == nil
}

// Checkpoint snapshots a detached container into dir (created if
// needed, must be empty or not exist). It returns the metadata and
// the total checkpoint size in bytes.
func Checkpoint(id, dir string, leavePaused bool) (CheckpointMeta, int64, error) {
	state, err := LoadState(id)
	if err != nil {
		return CheckpointMeta{}, 0, err
	}
	if !state.Alive() {
		return CheckpointMeta{}, 0, fmt.Errorf("container: %s is not running", id)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return CheckpointMeta{}, 0, fmt.Errorf("container: checkpoint dir %s is not empty", dir)
	}
	wasPaused := state.liveStatus() == "paused"
	if !wasPaused {
		if _, err := Pause(id); err != nil {
			return CheckpointMeta{}, 0, err
		}
	}
	if !leavePaused && !wasPaused {
		defer Resume(id)
	}

	pids, err := processTree(state.PID)
	if err != nil {
		return CheckpointMeta{}, 0, err
	}
	meta := CheckpointMeta{
		Version:       1,
		ContainerID:   id,
		CreatedAt:     time.Now().UTC(),
		Config:        state.Config,
		CRIUAvailable: CRIUAvailable(),
		Note: "metadata/proc snapshot only; memory state is not captured " +
			"without CRIU, restore relaunches the workload command",
	}
	for _, pid := range pids {
		snap, err := snapshotProcess(pid, filepath.Join(dir, "proc", strconv.Itoa(pid)))
		if err != nil {
			return CheckpointMeta{}, 0, err
		}
		meta.Processes = append(meta.Processes, snap)
		if pid == state.PID {
			meta.Environ = filterEnviron(readEnviron(pid))
		}
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return CheckpointMeta{}, 0, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return CheckpointMeta{}, 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), append(data, '\n'), 0o600); err != nil {
		return CheckpointMeta{}, 0, fmt.Errorf("container: write checkpoint metadata: %w", err)
	}
	size, err := dirSize(dir)
	return meta, size, err
}

func snapshotProcess(pid int, outDir string) (ProcessSnapshot, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return ProcessSnapshot{}, err
	}
	// Copy the raw /proc files verbatim: they are the evidence, and
	// maps in particular is what a future CRIU/lazy-restore slice
	// will be measured against.
	for _, name := range []string{"status", "cmdline", "environ", "maps", "stat"} {
		data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), name))
		if err != nil {
			if name == "maps" {
				continue // kernel threads / races; not fatal
			}
			return ProcessSnapshot{}, fmt.Errorf("container: snapshot pid %d %s: %w", pid, name, err)
		}
		if err := os.WriteFile(filepath.Join(outDir, name), data, 0o600); err != nil {
			return ProcessSnapshot{}, err
		}
	}
	state, ppid, err := procStat(pid)
	if err != nil {
		return ProcessSnapshot{}, err
	}
	snap := ProcessSnapshot{
		PID: pid, PPID: ppid, State: string(state),
		Cmdline: readCmdline(pid),
	}
	snap.Exe, _ = os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "exe"))
	snap.Cwd, _ = os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "cwd"))
	if fds, err := os.ReadDir(filepath.Join(procRoot, strconv.Itoa(pid), "fd")); err == nil {
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "fd", fd.Name()))
			if err == nil {
				snap.FDs = append(snap.FDs, fd.Name()+" -> "+target)
			}
		}
		sort.Strings(snap.FDs)
	}
	return snap, nil
}

func readCmdline(pid int) []string {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return nil
	}
	return splitNul(data)
}

func readEnviron(pid int) []string {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "environ"))
	if err != nil {
		return nil
	}
	return splitNul(data)
}

func splitNul(data []byte) []string {
	var out []string
	for _, part := range strings.Split(string(data), "\x00") {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// filterEnviron drops forkbox's own child markers so a restored
// container does not inherit stale setup variables.
func filterEnviron(env []string) []string {
	var out []string
	for _, e := range env {
		if strings.HasPrefix(e, "FORKBOX_") {
			continue
		}
		out = append(out, e)
	}
	return out
}

// LoadCheckpoint reads metadata.json from a checkpoint directory.
func LoadCheckpoint(dir string) (CheckpointMeta, error) {
	data, err := os.ReadFile(filepath.Join(dir, "metadata.json"))
	if err != nil {
		return CheckpointMeta{}, fmt.Errorf("container: load checkpoint: %w", err)
	}
	var meta CheckpointMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return CheckpointMeta{}, fmt.Errorf("container: parse checkpoint: %w", err)
	}
	if meta.Version != 1 {
		return CheckpointMeta{}, fmt.Errorf("container: unsupported checkpoint version %d", meta.Version)
	}
	return meta, nil
}

// Restore relaunches the checkpointed workload in a fresh detached
// container under newID (generated if empty), with the recorded
// config and environment. Memory state is NOT restored; see the
// package note above. The original container is untouched.
func Restore(dir, newID string) (State, CheckpointMeta, error) {
	meta, err := LoadCheckpoint(dir)
	if err != nil {
		return State{}, CheckpointMeta{}, err
	}
	cfg := meta.Config
	if len(meta.Environ) > 0 {
		cfg.Env = meta.Environ
	}
	state, err := Start(newID, cfg)
	return state, meta, err
}

func dirSize(dir string) (int64, error) {
	var total int64
	err := filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return err
	})
	return total, err
}
