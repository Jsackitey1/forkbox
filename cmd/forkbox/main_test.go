package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Jsackitey1/forkbox/internal/kvm"
)

func TestParseVMBoot(t *testing.T) {
	opts, err := parseVMBoot([]string{"--kernel", "/boot/bzImage"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.KernelPath != "/boot/bzImage" || opts.InitrdPath != "" ||
		opts.Cmdline != kvm.DefaultLinuxCmdline || opts.MemoryMB != kvm.DefaultLinuxMemorySize>>20 {
		t.Errorf("unexpected defaults: %+v", opts)
	}

	opts, err = parseVMBoot([]string{
		"--kernel", "vmlinuz",
		"--initrd", "initramfs.cpio.gz",
		"--disk", "rootfs.img",
		"--disk-ro",
		"--vsock-sock", "/tmp/vm.sock",
		"--cid", "7",
		"--cmdline", "console=ttyS0 rdinit=/bin/sh",
		"--memory-mb", "256",
	})
	if err != nil {
		t.Fatal(err)
	}
	if opts.KernelPath != "vmlinuz" || opts.InitrdPath != "initramfs.cpio.gz" ||
		opts.DiskPath != "rootfs.img" || !opts.DiskReadOnly ||
		opts.VsockSocket != "/tmp/vm.sock" || opts.GuestCID != 7 ||
		opts.Cmdline != "console=ttyS0 rdinit=/bin/sh" || opts.MemoryMB != 256 {
		t.Errorf("unexpected parsed opts: %+v", opts)
	}

	for _, bad := range [][]string{
		nil,
		{"--initrd", "only-initrd"},
		{"--kernel"},
		{"--kernel", "bzImage", "--memory-mb", "8"},
		{"--kernel", "bzImage", "--cid", "2"},
		{"--kernel", "bzImage", "--bogus"},
	} {
		if _, err := parseVMBoot(bad); err == nil {
			t.Errorf("parseVMBoot(%v) succeeded, want error", bad)
		}
	}
}

func TestParseVMExec(t *testing.T) {
	sock, cmd, err := parseVMExec([]string{"--socket", "/tmp/vm.sock", "--", "uname", "-a"})
	if err != nil {
		t.Fatal(err)
	}
	if sock != "/tmp/vm.sock" || len(cmd) != 2 || cmd[0] != "uname" || cmd[1] != "-a" {
		t.Errorf("got sock=%q cmd=%v", sock, cmd)
	}
	if _, _, err := parseVMExec([]string{"--", "uname"}); err == nil {
		t.Error("expected error when --socket is missing")
	}
	if _, _, err := parseVMExec([]string{"--socket", "/tmp/vm.sock"}); err == nil {
		t.Error("expected error when command is missing")
	}
}

func TestParseStage5VMFlags(t *testing.T) {
	snap, err := parseVMSnapshot([]string{"--ctl", "/tmp/vm.ctl", "--out", "/tmp/snap", "--leave-paused"})
	if err != nil || snap.CtlSocket != "/tmp/vm.ctl" || snap.OutDir != "/tmp/snap" || !snap.LeavePaused {
		t.Fatalf("parseVMSnapshot: %+v err=%v", snap, err)
	}
	if _, err := parseVMSnapshot([]string{"--ctl", "/tmp/vm.ctl"}); err == nil {
		t.Error("expected error when --out is missing")
	}

	rest, err := parseVMRestore([]string{
		"/tmp/snap", "--vsock-sock", "/tmp/f0.sock", "--ctl-sock", "/tmp/f0.ctl",
		"--cid", "12", "--disk-base", "/tmp/base.img", "--disk-overlay", "/tmp/f0.ovl",
	})
	if err != nil || rest.SnapshotDir != "/tmp/snap" || rest.GuestCID != 12 || rest.DiskOverlay != "/tmp/f0.ovl" {
		t.Fatalf("parseVMRestore: %+v err=%v", rest, err)
	}

	fk, err := parseVMFork([]string{"/tmp/snap", "--count", "16", "--dir", "/tmp/forks", "--start-cid", "20"})
	if err != nil || fk.Count != 16 || fk.OutDir != "/tmp/forks" || fk.StartCID != 20 {
		t.Fatalf("parseVMFork: %+v err=%v", fk, err)
	}
	if _, err := parseVMFork([]string{"/tmp/snap", "--count", "0", "--dir", "/tmp/forks"}); err == nil {
		t.Error("expected error for --count 0")
	}

	rs, err := parseVMReseed([]string{"--socket", "/tmp/f0.sock", "--hostname", "fork-0", "--sync-clock"})
	if err != nil || rs.Socket != "/tmp/f0.sock" || rs.Hostname != "fork-0" || !rs.SyncClock {
		t.Fatalf("parseVMReseed: %+v err=%v", rs, err)
	}

	px, err := parseProxyOpts([]string{
		"--listen", "127.0.0.1:9090",
		"--allow", "api.openai.com,*.github.com",
		"--inject", "api.openai.com:Authorization:Bearer sk-test",
		"--max-bytes", "1048576",
	})
	if err != nil || px.Listen != "127.0.0.1:9090" || len(px.Allow) != 2 || len(px.Inject) != 1 || px.MaxBytes != 1048576 {
		t.Fatalf("parseProxyOpts: %+v err=%v", px, err)
	}

	ev, err := parseEvalOpts([]string{"--out", "/tmp/out", "--charts", "/tmp/c", "--report", "/tmp/r.md", "--iterations", "10", "--scales", "1,8,32,64"})
	if err != nil || ev.OutDir != "/tmp/out" || ev.Iterations != 10 || len(ev.ForkScales) != 4 || ev.ForkScales[3] != 64 {
		t.Fatalf("parseEvalOpts: %+v err=%v", ev, err)
	}
	if _, err := parseEvalOpts([]string{"--scales", "0"}); err == nil {
		t.Error("expected error for invalid scale 0")
	}
}

func TestHelpAndVersionOutput(t *testing.T) {
	var buf bytes.Buffer
	printVersion(&buf)
	if !strings.Contains(buf.String(), "forkbox ") {
		t.Errorf("unexpected version output: %q", buf.String())
	}
	for _, topic := range []string{"", "vm", "run", "proxy", "eval"} {
		buf.Reset()
		if !handleHelpCommand(&buf, topic) || buf.Len() == 0 {
			t.Errorf("handleHelpCommand(%q) failed", topic)
		}
	}
	if handleHelpCommand(&buf, "nonexistent") {
		t.Error("expected unknown help topic to return false")
	}
}
