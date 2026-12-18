package container

import "testing"

func TestValidate(t *testing.T) {
	if err := (Config{}).Validate(); err == nil {
		t.Fatal("empty command accepted")
	}
	if err := (Config{Args: []string{"/bin/true"}}).Validate(); err != nil {
		t.Fatalf("plain command rejected: %v", err)
	}
	if err := (Config{Args: []string{"/bin/true"}, Hostname: "bad name"}).Validate(); err == nil {
		t.Fatal("hostname with space accepted")
	}
	if err := (Config{Args: []string{"/bin/true"}, Rootfs: "/nonexistent-forkbox-rootfs"}).Validate(); err == nil {
		t.Fatal("missing rootfs accepted")
	}
	if got := (Config{}).hostname(); got != "forkbox" {
		t.Fatalf("default hostname = %q", got)
	}
}

func TestChildMainRefusesOutsideRun(t *testing.T) {
	t.Setenv(ChildEnv, "")
	if err := ChildMain([]string{"/bin/true"}); err == nil {
		t.Fatal("__child ran outside Run")
	}
}

func TestValidateLimits(t *testing.T) {
	if err := (Config{Args: []string{"/bin/true"}, PidsMax: -1}).Validate(); err == nil {
		t.Fatal("negative pids limit accepted")
	}
	if err := (Config{Args: []string{"/bin/true"}, MemoryMaxMB: 64, PidsMax: 32, CPUPercent: 50}).Validate(); err != nil {
		t.Fatalf("valid limits rejected: %v", err)
	}
}

func TestSeccompProgram(t *testing.T) {
	prog := seccompProgram()
	// arch check (3) + nr load (1) + 2 per blocked syscall + allow (1)
	if want := 5 + 2*len(blockedSyscalls); len(prog) != want {
		t.Fatalf("program length = %d, want %d", len(prog), want)
	}
	if prog[1].k != auditArchX8664 || prog[2].k != seccompRetKillProcess {
		t.Fatal("arch guard missing or wrong")
	}
	if last := prog[len(prog)-1]; last.k != seccompRetAllow {
		t.Fatal("program does not end in allow")
	}
	seen := map[uint32]string{}
	for _, s := range blockedSyscalls {
		if prev, dup := seen[s.nr]; dup {
			t.Fatalf("syscall %d listed twice (%s, %s)", s.nr, prev, s.name)
		}
		seen[s.nr] = s.name
	}
	for _, must := range []string{"mount", "ptrace", "bpf", "unshare", "reboot"} {
		found := false
		for _, s := range blockedSyscalls {
			found = found || s.name == must
		}
		if !found {
			t.Fatalf("%s not in denylist", must)
		}
	}
}
