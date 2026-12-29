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
		"--cmdline", "console=ttyS0 rdinit=/bin/sh",
		"--memory-mb", "256",
	})
	if err != nil {
		t.Fatal(err)
	}
	if opts.KernelPath != "vmlinuz" || opts.InitrdPath != "initramfs.cpio.gz" ||
		opts.Cmdline != "console=ttyS0 rdinit=/bin/sh" || opts.MemoryMB != 256 {
		t.Errorf("unexpected parsed opts: %+v", opts)
	}

	for _, bad := range [][]string{
		nil,
		{"--initrd", "only-initrd"},
		{"--kernel"},
		{"--kernel", "bzImage", "--memory-mb", "8"},
		{"--kernel", "bzImage", "--bogus"},
	} {
		if _, err := parseVMBoot(bad); err == nil {
			t.Errorf("parseVMBoot(%v) succeeded, want error", bad)
		}
	}
}
