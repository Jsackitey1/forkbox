package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseStat(t *testing.T) {
	// comm with spaces and parens: fields count from the last ')'.
	state, ppid, err := parseStat("123 (my (weird) proc) T 45 123 123 0 -1 4194560")
	if err != nil {
		t.Fatal(err)
	}
	if state != 'T' || ppid != 45 {
		t.Fatalf("state=%c ppid=%d, want T/45", state, ppid)
	}
	if _, _, err := parseStat("garbage"); err == nil {
		t.Fatal("malformed stat accepted")
	}
}

func TestValidID(t *testing.T) {
	for _, id := range []string{"fb-abc123", "counter-1", "A_b"} {
		if !validID(id) {
			t.Fatalf("valid id %q rejected", id)
		}
	}
	for _, id := range []string{"", "../etc", "a/b", "a b", strings.Repeat("x", 65)} {
		if validID(id) {
			t.Fatalf("invalid id %q accepted", id)
		}
	}
}

func TestStateSaveLoad(t *testing.T) {
	t.Setenv("FORKBOX_STATE_DIR", t.TempDir())
	want := State{ID: "test-1", PID: 4242, Status: "running",
		Config: Config{Args: []string{"/bin/sleep", "5"}}}
	if err := want.save(); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState("test-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != 4242 || got.Config.Args[0] != "/bin/sleep" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if _, err := LoadState("../escape"); err == nil {
		t.Fatal("path traversal id accepted")
	}
}

func TestFilterEnviron(t *testing.T) {
	got := filterEnviron([]string{"PATH=/bin", "FORKBOX_HOSTNAME=x", "HOME=/root"})
	if len(got) != 2 || got[0] != "PATH=/bin" || got[1] != "HOME=/root" {
		t.Fatalf("filterEnviron = %v", got)
	}
}

func TestSplitNul(t *testing.T) {
	got := splitNul([]byte("/bin/sh\x00-c\x00echo hi\x00"))
	if len(got) != 3 || got[2] != "echo hi" {
		t.Fatalf("splitNul = %v", got)
	}
}

func TestCheckpointMetaRoundTrip(t *testing.T) {
	dir := t.TempDir()
	meta := CheckpointMeta{Version: 1, ContainerID: "c1",
		Config: Config{Args: []string{"/bin/true"}}}
	data := []byte(`{"version":1,"container_id":"c1","config":{"args":["/bin/true"]},"processes":[],"criu_available":false,"memory_restored":false,"note":"x"}`)
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCheckpoint(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.ContainerID != meta.ContainerID || got.MemoryRestored {
		t.Fatalf("meta mismatch: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"),
		[]byte(`{"version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCheckpoint(dir); err == nil {
		t.Fatal("future checkpoint version accepted")
	}
}

// TestProcessTreeSelf checks the /proc scan finds this test process
// and reports no error for a leaf.
func TestProcessTreeSelf(t *testing.T) {
	pids, err := processTree(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if len(pids) == 0 || pids[0] != os.Getpid() {
		t.Fatalf("tree = %v", pids)
	}
	if _, err := processTree(1 << 30); err == nil {
		t.Fatal("nonexistent pid accepted")
	}
}
