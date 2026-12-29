package kvm

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"unsafe"
)

// The ioctl numbers encode struct sizes, so a layout drift silently
// breaks every call. Pin the sizes to the kernel structs in
// include/uapi/linux/kvm.h and arch/x86/include/uapi/asm/kvm.h.
func TestKernelStructSizes(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"kvm_userspace_memory_region", unsafe.Sizeof(userMemoryRegion{}), 32},
		{"kvm_regs", unsafe.Sizeof(regs{}), 144},
		{"kvm_segment", unsafe.Sizeof(segment{}), 24},
		{"kvm_dtable", unsafe.Sizeof(dtable{}), 16},
		{"kvm_sregs", unsafe.Sizeof(sregs{}), 312},
	} {
		if tc.got != tc.want {
			t.Errorf("sizeof %s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	// Offsets the exit parser depends on.
	if off := unsafe.Offsetof(sregs{}.CR0); off != 224 {
		t.Errorf("kvm_sregs.cr0 offset = %d, want 224", off)
	}
	if off := unsafe.Offsetof(regs{}.RIP); off != 128 {
		t.Errorf("kvm_regs.rip offset = %d, want 128", off)
	}
}

func makeRunPage(reason ExitReason) []byte {
	run := make([]byte, 4096)
	binary.LittleEndian.PutUint32(run[runExitReasonOffset:], uint32(reason))
	return run
}

func TestParseExitIO(t *testing.T) {
	run := makeRunPage(ExitIO)
	u := run[runUnionOffset:]
	u[0] = 1 // out
	u[1] = 1 // 1 byte
	binary.LittleEndian.PutUint16(u[2:], 0x3F8)
	binary.LittleEndian.PutUint32(u[4:], 5)
	binary.LittleEndian.PutUint64(u[8:], 1024) // data offset
	copy(run[1024:], "hello")

	exit, err := parseExit(run)
	if err != nil {
		t.Fatal(err)
	}
	if exit.Reason != ExitIO || exit.IOPort != 0x3F8 || exit.IODirection != 1 ||
		exit.IOSize != 1 || exit.IOCount != 5 || string(exit.IOData) != "hello" {
		t.Errorf("parsed %+v data %q", exit, exit.IOData)
	}
}

func TestParseExitIODataOutOfBounds(t *testing.T) {
	run := makeRunPage(ExitIO)
	u := run[runUnionOffset:]
	u[1] = 1
	binary.LittleEndian.PutUint32(u[4:], 100)
	binary.LittleEndian.PutUint64(u[8:], 4050) // 4050+100 > 4096
	if _, err := parseExit(run); err == nil {
		t.Error("expected out-of-bounds IO data to be rejected")
	}
}

func TestParseExitMMIOAndFailEntry(t *testing.T) {
	run := makeRunPage(ExitMMIO)
	u := run[runUnionOffset:]
	binary.LittleEndian.PutUint64(u[0:], 0xFEE00000)
	copy(u[8:], []byte{1, 2, 3, 4})
	binary.LittleEndian.PutUint32(u[16:], 4)
	u[20] = 1
	exit, err := parseExit(run)
	if err != nil {
		t.Fatal(err)
	}
	if exit.MMIOAddr != 0xFEE00000 || exit.MMIOLen != 4 || !exit.MMIOWrite ||
		!bytes.Equal(exit.MMIOData[:4], []byte{1, 2, 3, 4}) {
		t.Errorf("parsed %+v", exit)
	}

	run = makeRunPage(ExitFailEntry)
	binary.LittleEndian.PutUint64(run[runUnionOffset:], 0x80000021)
	exit, err = parseExit(run)
	if err != nil {
		t.Fatal(err)
	}
	if exit.Reason != ExitFailEntry || exit.HardwareReason != 0x80000021 {
		t.Errorf("parsed %+v", exit)
	}

	run = makeRunPage(ExitInternalError)
	binary.LittleEndian.PutUint32(run[runUnionOffset:], 7)
	exit, err = parseExit(run)
	if err != nil {
		t.Fatal(err)
	}
	if exit.Suberror != 7 {
		t.Errorf("parsed %+v", exit)
	}
}

func TestExitReasonString(t *testing.T) {
	if ExitHLT.String() != "KVM_EXIT_HLT" || ExitReason(99).String() != "KVM_EXIT_99" {
		t.Errorf("unexpected strings: %s %s", ExitHLT, ExitReason(99))
	}
}

func TestRegionSet(t *testing.T) {
	var s regionSet
	if err := s.add(userMemoryRegion{Slot: 0, GuestPhysAddr: 0, MemorySize: 16 << 20}); err != nil {
		t.Fatal(err)
	}
	if err := s.add(userMemoryRegion{Slot: 1, GuestPhysAddr: 16 << 20, MemorySize: 4096}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []userMemoryRegion{
		{Slot: 0, GuestPhysAddr: 32 << 20, MemorySize: 4096},   // duplicate slot
		{Slot: 2, GuestPhysAddr: 4096, MemorySize: 4096},       // overlaps slot 0
		{Slot: 2, GuestPhysAddr: 32 << 20, MemorySize: 1000},   // size not page multiple
		{Slot: 2, GuestPhysAddr: 32<<20 + 1, MemorySize: 4096}, // unaligned address
		{Slot: 2, GuestPhysAddr: 32 << 20, MemorySize: 0},      // empty
	} {
		if err := s.add(bad); err == nil {
			t.Errorf("add(%+v) succeeded, want error", bad)
		}
	}
}

func TestGuestMemoryLoad(t *testing.T) {
	mem := make(GuestMemory, DefaultMemorySize)
	image := []byte{0xF4} // hlt
	if err := mem.Load(LoadAddr, image); err != nil {
		t.Fatal(err)
	}
	if mem[LoadAddr] != 0xF4 {
		t.Errorf("byte at load addr = %#x, want 0xf4", mem[LoadAddr])
	}
	if err := mem.Load(LoadAddr, nil); err == nil {
		t.Error("empty image accepted")
	}
	if err := mem.Load(uint64(len(mem))-1, []byte{1, 2}); err == nil {
		t.Error("image overflowing RAM accepted")
	}
	if err := mem.Load(uint64(len(mem)), image); err == nil {
		t.Error("image at end of RAM accepted")
	}
}

// The checked-in guest must stay the 22 bytes guest/hello.S assembles
// to: mov dx,0x3f8; then mov al,c / out dx,al per byte of "hello\n";
// then hlt. If this fails, rebuild hello.bin per the .S header.
func TestHelloGuestBinary(t *testing.T) {
	image, err := os.ReadFile("../../guest/hello.bin")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0xBA, 0xF8, 0x03, // mov dx, 0x3f8
		0xB0, 'h', 0xEE, // mov al,'h'; out dx,al
		0xB0, 'e', 0xEE,
		0xB0, 'l', 0xEE,
		0xB0, 'l', 0xEE,
		0xB0, 'o', 0xEE,
		0xB0, '\n', 0xEE,
		0xF4, // hlt
	}
	if !bytes.Equal(image, want) {
		t.Errorf("hello.bin = % x, want % x", image, want)
	}
}

func TestSerialHandle(t *testing.T) {
	var out bytes.Buffer
	s := &Serial{Out: &out}

	// THR write prints.
	err := s.Handle(Exit{Reason: ExitIO, IODirection: 1, IOSize: 1,
		IOPort: 0x3F8, IOCount: 1, IOData: []byte{'h'}})
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != "h" {
		t.Errorf("serial output %q, want %q", out.String(), "h")
	}

	// Config register write is ignored, not printed.
	if err := s.Handle(Exit{Reason: ExitIO, IODirection: 1, IOSize: 1,
		IOPort: 0x3FB, IOCount: 1, IOData: []byte{0x80}}); err != nil {
		t.Fatal(err)
	}
	if out.String() != "h" {
		t.Errorf("config write leaked to output: %q", out.String())
	}

	// LSR read reports ready to transmit.
	data := []byte{0xFF}
	if err := s.Handle(Exit{Reason: ExitIO, IODirection: 0, IOSize: 1,
		IOPort: 0x3FD, IOCount: 1, IOData: data}); err != nil {
		t.Fatal(err)
	}
	if data[0] != 0x60 {
		t.Errorf("LSR = %#x, want 0x60", data[0])
	}

	// Other COM1 reads return 0; ports outside COM1 are an error.
	data[0] = 0xFF
	if err := s.Handle(Exit{Reason: ExitIO, IODirection: 0, IOSize: 1,
		IOPort: 0x3F9, IOCount: 1, IOData: data}); err != nil {
		t.Fatal(err)
	}
	if data[0] != 0 {
		t.Errorf("IER read = %#x, want 0", data[0])
	}
	if err := s.Handle(Exit{Reason: ExitIO, IODirection: 1, IOSize: 1,
		IOPort: 0x80, IOCount: 1, IOData: []byte{0}}); err == nil {
		t.Error("non-COM1 port write accepted")
	}
	if err := s.Handle(Exit{Reason: ExitHLT}); err == nil {
		t.Error("non-IO exit accepted")
	}
}

func TestApplyRealMode(t *testing.T) {
	s, r, err := applyRealMode(LoadAddr, sregs{CR0: 1}, regs{RIP: 0x1234})
	if err != nil {
		t.Fatal(err)
	}
	if s.CS.Base != LoadAddr || s.CS.Selector != 0x1000 || s.CS.Type != 0xB {
		t.Errorf("unexpected CS: %+v", s.CS)
	}
	if s.SS.Base != LoadAddr || s.SS.Selector != 0x1000 || s.SS.Type != 0x3 {
		t.Errorf("unexpected SS (must be writable data segment): %+v", s.SS)
	}
	if s.DS.Type != 0x3 || s.DS.Base != 0 {
		t.Errorf("unexpected DS: %+v", s.DS)
	}
	if s.CR0&1 != 0 {
		t.Errorf("CR0.PE still set: %#x", s.CR0)
	}
	if r.RIP != 0 || r.RSP != 0xFFFE || r.RFLAGS != 0x2 {
		t.Errorf("unexpected regs: %+v", r)
	}
	if _, _, err := applyRealMode(0x10001, sregs{}, regs{}); err == nil {
		t.Error("unaligned entry accepted")
	}
	if _, _, err := applyRealMode(0x100000, sregs{}, regs{}); err == nil {
		t.Error("entry above 16-bit real-mode range accepted")
	}
}
