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
