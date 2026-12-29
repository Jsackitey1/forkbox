package kvm

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/Jsackitey1/forkbox/internal/virtio"
)

func TestSnapshotKVMUAPIStructSizes(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"kvm_irqchip", unsafe.Sizeof(irqChip{}), 520},
		{"kvm_clock_data", unsafe.Sizeof(clockData{}), 48},
		{"kvm_pit_channel_state", unsafe.Sizeof(pitChannelState{}), 24},
		{"kvm_pit_state2", unsafe.Sizeof(pitState2{}), 112},
		{"kvm_lapic_state", unsafe.Sizeof(lapicState{}), 1024},
		{"kvm_mp_state", unsafe.Sizeof(mpState{}), 4},
		{"kvm_msrs header", unsafe.Sizeof(msrHeader{}), 8},
		{"kvm_msr_entry", unsafe.Sizeof(msrEntry{}), 16},
	} {
		if tc.got != tc.want {
			t.Errorf("sizeof %s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestWriteReadSnapshotDirAndVersioning(t *testing.T) {
	dir := t.TempDir()
	mem := make([]byte, 64<<10)
	copy(mem[0x1000:], "forkbox-snapshot-ram")

	orig := SnapshotManifest{
		Version:  SnapshotFormatVersion,
		Arch:     "amd64",
		DiskPath: "/var/lib/forkbox/rootfs.img",
		VCPU: VCPUSnapshot{
			Regs:    regs{RIP: 0xFFFFFFFF81000000, RSP: 0xFFFF888000100000, RFLAGS: 0x246},
			SRegs:   sregs{CR3: PML4Addr, EFER: eferLME | eferLMA},
			MPState: 0,
			LAPIC:   bytes.Repeat([]byte{0x11}, 1024),
			MSRs:    []msrEntry{{Index: 0x10, Data: 123456}},
		},
		IRQChips: []IRQChipSnapshot{
			{ChipID: 0, State: bytes.Repeat([]byte{1}, 512)},
			{ChipID: 1, State: bytes.Repeat([]byte{2}, 512)},
			{ChipID: 2, State: bytes.Repeat([]byte{3}, 512)},
		},
		PIT:    PITSnapshot{Flags: pitSpeakerDummy},
		Clock:  ClockSnapshot{Clock: 987654321},
		Serial: SerialState{IER: 0x01, LCR: 0x03, SCR: 0x42, FIFOEnabled: true},
		Virtio: []virtio.TransportState{{BaseAddr: virtio.DefaultMMIOBase, IRQ: 5, DeviceID: virtio.DeviceIDRng}},
	}

	if err := WriteSnapshotDir(dir, orig, mem); err != nil {
		t.Fatal(err)
	}
	got, memPath, err := ReadSnapshotDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != SnapshotFormatVersion || got.MemorySize != len(mem) || got.MemorySHA256 == "" {
		t.Fatalf("unexpected manifest header: %+v", got)
	}
	if got.VCPU.Regs.RIP != orig.VCPU.Regs.RIP || got.Clock.Clock != 987654321 || got.Serial.SCR != 0x42 {
		t.Errorf("restored fields mismatch: rip=%#x clock=%d scr=%#x", got.VCPU.Regs.RIP, got.Clock.Clock, got.Serial.SCR)
	}
	if got.DiskPath != orig.DiskPath || len(got.Virtio) != 1 || got.Virtio[0].DeviceID != virtio.DeviceIDRng {
		t.Errorf("restored disk/virtio mismatch: %+v", got.Virtio)
	}
	if _, err := os.Stat(memPath); err != nil {
		t.Fatalf("mem.bin missing: %v", err)
	}

	// Unsupported version must fail cleanly.
	badDir := filepath.Join(t.TempDir(), "badver")
	if err := WriteSnapshotDir(badDir, orig, mem); err != nil {
		t.Fatal(err)
	}
	got.Version = 99
	raw, _ := json.Marshal(got)
	if err := os.WriteFile(filepath.Join(badDir, snapshotManifestFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadSnapshotDir(badDir); err == nil {
		t.Error("expected unsupported snapshot version error")
	}

	// Truncated mem.bin must fail size check.
	if err := os.WriteFile(memPath, mem[:4096], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadSnapshotDir(dir); err == nil {
		t.Error("expected memory size mismatch error")
	}
}

func TestMapMemoryPrivateCopyOnWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mem.bin")
	orig := bytes.Repeat([]byte{0x42}, 8192)
	if err := os.WriteFile(path, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	f1, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f1.Close()
	f2, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()

	m1, err := MapMemoryPrivate(f1, len(orig))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(m1)
	m2, err := MapMemoryPrivate(f2, len(orig))
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(m2)

	// Mutate fork 1's first page; fork 2 and backing file must remain unmodified.
	m1[0] = 0x99
	m1[4095] = 0xAA
	if m2[0] != 0x42 || m2[4095] != 0x42 {
		t.Fatalf("MAP_PRIVATE write leaked across forks: m2[0]=%#x m2[4095]=%#x", m2[0], m2[4095])
	}
	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if onDisk[0] != 0x42 {
		t.Fatalf("MAP_PRIVATE write mutated snapshot file: disk[0]=%#x", onDisk[0])
	}
}

func TestSerialSnapshotRestore(t *testing.T) {
	s1 := &Serial{Out: &bytes.Buffer{}}
	for _, tc := range []struct {
		port uint16
		val  byte
	}{
		{0x3FB, 0x80}, // DLAB=1
		{0x3F8, 0x0C}, // DLL
		{0x3F9, 0x01}, // DLM
		{0x3FB, 0x03}, // 8N1, DLAB=0
		{0x3F9, 0x01}, // IER=RDA
		{0x3FA, 0x01}, // FCR=FIFO
		{0x3FF, 0x77}, // SCR
	} {
		if err := s1.Handle(Exit{Reason: ExitIO, IODirection: 1, IOSize: 1, IOPort: tc.port, IOCount: 1, IOData: []byte{tc.val}}); err != nil {
			t.Fatal(err)
		}
	}

	st := s1.Snapshot()
	s2 := &Serial{Out: &bytes.Buffer{}}
	s2.Restore(st)
	if s2.Snapshot() != st {
		t.Errorf("restored serial state %+v != %+v", s2.Snapshot(), st)
	}
}

func TestVMCtlPauseResumeStatus(t *testing.T) {
	ctl := newVCPUController(nil, nil, nil, nil, "")
	stop := make(chan struct{})
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		defer ctl.markExited()
		for {
			ctl.waitIfPaused()
			select {
			case <-stop:
				return
			default:
				time.Sleep(time.Millisecond)
			}
		}
	}()

	sock := filepath.Join(t.TempDir(), "vm.ctl")
	cleanup, err := ServeVMCtl(sock, ctl)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	st, err := SendVMCtl(sock, VMCtlRequest{Op: "status"})
	if err != nil || st.Paused {
		t.Fatalf("initial status: %+v err=%v", st, err)
	}
	st, err = SendVMCtl(sock, VMCtlRequest{Op: "pause"})
	if err != nil || !st.Paused {
		t.Fatalf("pause: %+v err=%v", st, err)
	}
	st, err = SendVMCtl(sock, VMCtlRequest{Op: "status"})
	if err != nil || !st.Paused {
		t.Fatalf("status while paused: %+v err=%v", st, err)
	}
	st, err = SendVMCtl(sock, VMCtlRequest{Op: "resume"})
	if err != nil || st.Paused {
		t.Fatalf("resume: %+v err=%v", st, err)
	}

	close(stop)
	<-loopDone
}

func TestParseSmapsRollupAndSelf(t *testing.T) {
	sample := `00400000-7ffd00000000 ---p 00000000 00:00 0 [rollup]
Rss:               65536 kB
Pss:                8192 kB
Shared_Clean:      60000 kB
Shared_Dirty:        536 kB
Private_Clean:      1000 kB
Private_Dirty:      4000 kB
`
	m, err := ParseSmapsRollup(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if m.RssKB != 65536 || m.PssKB != 8192 || m.SharedKB() != 60536 || m.PrivateKB() != 5000 {
		t.Errorf("unexpected parsed smaps: %+v", m)
	}

	// On Linux, reading our own /proc/self/smaps_rollup should succeed.
	if _, err := os.Stat("/proc/self/smaps_rollup"); err == nil {
		self, err := ReadProcMemory(os.Getpid())
		if err != nil {
			t.Fatalf("ReadProcMemory(self): %v", err)
		}
		if self.RssKB == 0 {
			t.Errorf("expected non-zero self RSS, got %+v", self)
		}
	}
}
