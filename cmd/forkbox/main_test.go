package main

import (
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
