package kvm

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

// makeSyntheticBZImage builds a valid minimal Linux x86-64 bzImage for
// unit tests without checking in a multi-megabyte kernel binary.
func makeSyntheticBZImage(payload []byte, setupSects byte, initSize uint32) []byte {
	actualSects := int(setupSects)
	if actualSects == 0 {
		actualSects = 4
	}
	payloadOff := (actualSects + 1) * 512
	img := make([]byte, payloadOff+len(payload))
	img[bpSetupHeaderOff] = setupSects
	binary.LittleEndian.PutUint16(img[bpBootFlagOff:], bootFlagMagic)
	img[bpJumpOff] = 0xEB
	img[bpJumpOff+1] = 0x66 // header ends at 0x268 (> bpInitSizeOff+4)
	binary.LittleEndian.PutUint32(img[bpHeaderMagicOff:], hdrSMagic)
	binary.LittleEndian.PutUint16(img[bpVersionOff:], 0x020F) // protocol 2.15
	binary.LittleEndian.PutUint32(img[bpInitrdMaxOff:], 0x7FFF_FFFF)
	binary.LittleEndian.PutUint16(img[bpXLoadFlagsOff:], xlfKernel64)
	binary.LittleEndian.PutUint32(img[bpCmdlineSizeOff:], 2048)
	binary.LittleEndian.PutUint32(img[bpInitSizeOff:], initSize)
	copy(img[payloadOff:], payload)
	return img
}

func TestLinuxKVMUAPIStructSizes(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"kvm_irq_level", unsafe.Sizeof(irqLevel{}), 8},
		{"kvm_pit_config", unsafe.Sizeof(pitConfig{}), 64},
		{"kvm_cpuid2 header", unsafe.Sizeof(cpuidHeader{}), 8},
		{"kvm_cpuid_entry2", unsafe.Sizeof(cpuidEntry2{}), 40},
	} {
		if tc.got != tc.want {
			t.Errorf("sizeof %s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestFilterCPUID(t *testing.T) {
	entries := []cpuidEntry2{
		{Function: 0, EAX: 0xD},
		{Function: 1, EBX: 0x00010800, ECX: 0x00000001},
	}
	filterCPUID(entries, 3)
	if entries[1].ECX&(1<<31) == 0 {
		t.Errorf("hypervisor bit not set in ECX: %#x", entries[1].ECX)
	}
	if apicID := entries[1].EBX >> 24; apicID != 3 {
		t.Errorf("APIC ID = %d, want 3 (EBX=%#x)", apicID, entries[1].EBX)
	}
	if entries[1].EBX&0x00FFFFFF != 0x00010800 {
		t.Errorf("lower EBX clobbered: %#x", entries[1].EBX)
	}
}

func TestWriteLongModeTables(t *testing.T) {
	mem := make(GuestMemory, 1<<20)
	if err := writeLongModeTables(mem); err != nil {
		t.Fatal(err)
	}

	// Verify GDT descriptors.
	for i, want := range []uint64{gdtNull, gdtCode64, gdtData, gdtTSS} {
		got := binary.LittleEndian.Uint64(mem[GDTAddr+i*8:])
		if got != want {
			t.Errorf("GDT[%d] = %#016x, want %#016x", i, got, want)
		}
	}

	// PML4[0] -> PDPT.
	if got := binary.LittleEndian.Uint64(mem[PML4Addr:]); got != PDPTAddr|ptePresent|pteWrite {
		t.Errorf("PML4[0] = %#x, want %#x", got, PDPTAddr|ptePresent|pteWrite)
	}
	// PDPT[0..3] -> PD[0..3], and check first + last 2 MiB identity entries.
	for gb := uint64(0); gb < 4; gb++ {
		wantPD := (PDAddr + gb*4096) | ptePresent | pteWrite
		if got := binary.LittleEndian.Uint64(mem[PDPTAddr+gb*8:]); got != wantPD {
			t.Errorf("PDPT[%d] = %#x, want %#x", gb, got, wantPD)
		}
	}
	if got := binary.LittleEndian.Uint64(mem[PDAddr:]); got != ptePresent|pteWrite|ptePageSize {
		t.Errorf("PD[0][0] = %#x, want %#x", got, ptePresent|pteWrite|ptePageSize)
	}
	lastPTE := PDAddr + 3*4096 + 511*8
	wantLast := ((uint64(3) << 30) | (uint64(511) << 21)) | ptePresent | pteWrite | ptePageSize
	if got := binary.LittleEndian.Uint64(mem[lastPTE:]); got != wantLast {
		t.Errorf("PD[3][511] = %#x, want %#x", got, wantLast)
	}

	if err := writeLongModeTables(make(GuestMemory, 4096)); err == nil {
		t.Error("expected error for RAM too small to hold page tables")
	}
}

func TestApplyLongMode(t *testing.T) {
	s, r := applyLongMode(KernelEntry64, BootParamsAddr, sregs{}, regs{})
	if s.CS.L != 1 || s.CS.DB != 0 || s.CS.Type != 0xB || s.CS.Selector != 0x08 {
		t.Errorf("unexpected 64-bit CS: %+v", s.CS)
	}
	if s.SS.Type != 0x3 || s.SS.Selector != 0x10 || s.DS.Selector != 0x10 {
		t.Errorf("unexpected data/stack segments: SS=%+v DS=%+v", s.SS, s.DS)
	}
	if s.TR.Type != 0xB || s.TR.Present != 1 || s.TR.S != 0 {
		t.Errorf("unexpected TR (must be busy 64-bit TSS): %+v", s.TR)
	}
	if s.CR0&(cr0PE|cr0PG) != cr0PE|cr0PG || s.CR3 != PML4Addr || s.CR4&cr4PAE == 0 {
		t.Errorf("unexpected CRs: CR0=%#x CR3=%#x CR4=%#x", s.CR0, s.CR3, s.CR4)
	}
	if s.EFER&(eferLME|eferLMA) != eferLME|eferLMA {
		t.Errorf("unexpected EFER: %#x", s.EFER)
	}
	if r.RIP != KernelEntry64 || r.RSI != BootParamsAddr || r.RSP != BootStackAddr || r.RFLAGS != 0x2 {
		t.Errorf("unexpected regs: %+v", r)
	}
}

func TestParseBZImage(t *testing.T) {
	payload := []byte("KERNEL64PAYLOAD")
	img := makeSyntheticBZImage(payload, 0, 2<<20) // setup_sects=0 -> defaults to 4
	info, err := parseBZImage(img)
	if err != nil {
		t.Fatal(err)
	}
	if info.SetupSects != 4 || info.PayloadOffset != 5*512 {
		t.Errorf("got setup_sects=%d payloadOff=%d, want 4 and %d", info.SetupSects, info.PayloadOffset, 5*512)
	}
	if info.InitSize != 2<<20 || info.CmdlineSize != 2048 {
		t.Errorf("got init_size=%d cmdline_size=%d", info.InitSize, info.CmdlineSize)
	}

	// Reject malformed images.
	badMagic := append([]byte(nil), img...)
	badMagic[bpHeaderMagicOff] = 0
	if _, err := parseBZImage(badMagic); err == nil {
		t.Error("accepted bzImage with bad HdrS magic")
	}

	badFlag := append([]byte(nil), img...)
	badFlag[bpBootFlagOff] = 0
	if _, err := parseBZImage(badFlag); err == nil {
		t.Error("accepted bzImage without 0xAA55 boot flag")
	}

	not64 := append([]byte(nil), img...)
	binary.LittleEndian.PutUint16(not64[bpXLoadFlagsOff:], 0)
	if _, err := parseBZImage(not64); err == nil {
		t.Error("accepted 2.12+ bzImage without XLF_KERNEL_64")
	}

	if _, err := parseBZImage([]byte{1, 2, 3}); err == nil {
		t.Error("accepted tiny bzImage")
	}
}

func TestLoadLinux(t *testing.T) {
	mem := make(GuestMemory, 16<<20)
	payload := bytes.Repeat([]byte{0x90}, 4096)
	initrd := []byte("070701cpio-initramfs")
	img := makeSyntheticBZImage(payload, 8, 4<<20)

	res, err := loadLinux(mem, img, initrd, DefaultLinuxCmdline)
	if err != nil {
		t.Fatal(err)
	}
	if res.EntryAddr != KernelEntry64 || res.BootParamsAddr != BootParamsAddr {
		t.Errorf("unexpected entry/boot_params: %+v", res)
	}
	if !bytes.Equal(mem[KernelLoadAddr:KernelLoadAddr+uint64(len(payload))], payload) {
		t.Error("kernel payload mismatch in guest RAM")
	}
	gotCmd := mem[CmdlineAddr : CmdlineAddr+uint64(len(DefaultLinuxCmdline)+1)]
	if string(gotCmd) != DefaultLinuxCmdline+"\x00" {
		t.Errorf("cmdline = %q", gotCmd)
	}

	// Initrd is page-aligned near the top of RAM and above KernelLoadAddr + init_size.
	if res.InitrdAddr%4096 != 0 {
		t.Errorf("initrd address %#x is not page aligned", res.InitrdAddr)
	}
	if res.InitrdAddr < KernelLoadAddr+(4<<20) {
		t.Errorf("initrd at %#x overlaps kernel init_size", res.InitrdAddr)
	}
	if !bytes.Equal(mem[res.InitrdAddr:res.InitrdAddr+res.InitrdSize], initrd) {
		t.Error("initrd bytes mismatch in guest RAM")
	}

	// Verify boot_params fields and 20-byte packed E820 entries.
	bp := mem[BootParamsAddr : BootParamsAddr+bootParamsSize]
	if bp[bpTypeOfLoaderOff] != loaderUndefined {
		t.Errorf("type_of_loader = %#x, want 0xFF", bp[bpTypeOfLoaderOff])
	}
	if got := binary.LittleEndian.Uint32(bp[bpCmdLinePtrOff:]); got != CmdlineAddr {
		t.Errorf("cmd_line_ptr = %#x, want %#x", got, CmdlineAddr)
	}
	if got := binary.LittleEndian.Uint32(bp[bpRamdiskImageOff:]); uint64(got) != res.InitrdAddr {
		t.Errorf("ramdisk_image = %#x, want %#x", got, res.InitrdAddr)
	}
	if got := binary.LittleEndian.Uint32(bp[bpRamdiskSizeOff:]); uint64(got) != res.InitrdSize {
		t.Errorf("ramdisk_size = %d, want %d", got, res.InitrdSize)
	}
	if bp[bpE820EntriesOff] != 3 {
		t.Fatalf("e820_entries = %d, want 3", bp[bpE820EntriesOff])
	}
	// Check third E820 entry: extended RAM starting at 1 MiB.
	e2 := bp[bpE820TableOff+2*e820EntrySize:]
	addr := binary.LittleEndian.Uint64(e2[0:])
	size := binary.LittleEndian.Uint64(e2[8:])
	typ := binary.LittleEndian.Uint32(e2[16:])
	if addr != KernelLoadAddr || size != uint64(len(mem))-KernelLoadAddr || typ != e820TypeRAM {
		t.Errorf("e820[2] = (%#x, %#x, %d)", addr, size, typ)
	}

	// Overlap between initrd and kernel init_size must be rejected.
	hugeInit := makeSyntheticBZImage(payload, 8, 15<<20)
	if _, err := loadLinux(mem, hugeInit, initrd, DefaultLinuxCmdline); err == nil {
		t.Error("expected initrd/init_size overlap error")
	}
}

func TestHandleLinuxIO(t *testing.T) {
	var out bytes.Buffer
	s := &Serial{Out: &out}

	// COM1 write prints.
	shutdown, err := handleLinuxIO(s, Exit{
		Reason: ExitIO, IODirection: 1, IOSize: 1, IOPort: 0x3F8, IOCount: 1, IOData: []byte{'A'},
	})
	if err != nil || shutdown || out.String() != "A" {
		t.Errorf("COM1 write: shutdown=%v err=%v out=%q", shutdown, err, out.String())
	}

	// i8042 reboot=k reset command triggers clean shutdown.
	shutdown, err = handleLinuxIO(s, Exit{
		Reason: ExitIO, IODirection: 1, IOSize: 1, IOPort: 0x64, IOCount: 1, IOData: []byte{0xFE},
	})
	if err != nil || !shutdown {
		t.Errorf("i8042 reset: shutdown=%v err=%v", shutdown, err)
	}

	// Unattached legacy port read returns 0xFF.
	buf := []byte{0x00, 0x00}
	shutdown, err = handleLinuxIO(s, Exit{
		Reason: ExitIO, IODirection: 0, IOSize: 2, IOPort: 0xCF8, IOCount: 1, IOData: buf,
	})
	if err != nil || shutdown || buf[0] != 0xFF || buf[1] != 0xFF {
		t.Errorf("legacy probe read: shutdown=%v err=%v buf=%x", shutdown, err, buf)
	}
}

func TestSerial16550ARXAndIRQs(t *testing.T) {
	var out bytes.Buffer
	irqCount := 0
	s := &Serial{
		Out:   &out,
		OnIRQ: func() { irqCount++ },
	}

	ioWrite := func(port uint16, v byte) {
		t.Helper()
		if err := s.Handle(Exit{Reason: ExitIO, IODirection: 1, IOSize: 1, IOPort: port, IOCount: 1, IOData: []byte{v}}); err != nil {
			t.Fatal(err)
		}
	}
	ioRead := func(port uint16) byte {
		t.Helper()
		b := []byte{0}
		if err := s.Handle(Exit{Reason: ExitIO, IODirection: 0, IOSize: 1, IOPort: port, IOCount: 1, IOData: b}); err != nil {
			t.Fatal(err)
		}
		return b[0]
	}

	// Scratch register round-trip (used by Linux 8250 probe).
	ioWrite(0x3FF, 0x5A)
	if got := ioRead(0x3FF); got != 0x5A {
		t.Errorf("SCR = %#x, want 0x5A", got)
	}

	// FCR enables FIFO reporting bits in IIR.
	ioWrite(0x3FA, 0x01)
	if got := ioRead(0x3FA); got != iirFIFOEnabled|iirNoPending {
		t.Errorf("IIR idle = %#x, want %#x", got, iirFIFOEnabled|iirNoPending)
	}

	// Enable RX interrupts in IER, enqueue host input -> IRQ fires, LSR reports Data Ready, RBR drains bytes.
	ioWrite(0x3F9, ierDataAvail)
	s.EnqueueInput([]byte("ls\n"))
	if irqCount != 1 {
		t.Errorf("irqCount = %d, want 1", irqCount)
	}
	if lsr := ioRead(0x3FD); lsr&lsrDataReady == 0 {
		t.Errorf("LSR missing Data Ready bit: %#x", lsr)
	}
	if iir := ioRead(0x3FA); iir != iirFIFOEnabled|iirRDA {
		t.Errorf("IIR with RX data = %#x, want %#x", iir, iirFIFOEnabled|iirRDA)
	}
	got := []byte{ioRead(0x3F8), ioRead(0x3F8), ioRead(0x3F8)}
	if string(got) != "ls\n" {
		t.Errorf("RBR drained %q, want %q", got, "ls\n")
	}
	if lsr := ioRead(0x3FD); lsr&lsrDataReady != 0 {
		t.Errorf("LSR still has Data Ready after drain: %#x", lsr)
	}

	// Loopback mode in MCR maps RTS/DTR/OUT1/OUT2 onto MSR.
	ioWrite(0x3FC, mcrLoop|0x0F)
	if msr := ioRead(0x3FE); msr != 0xF0 {
		t.Errorf("MSR loopback = %#x, want 0xF0", msr)
	}
}

func TestBootLinuxRejectsMalformedKernelWithoutKVM(t *testing.T) {
	if _, err := BootLinux(LinuxConfig{Kernel: []byte("not-a-bzimage")}); err == nil {
		t.Error("expected malformed kernel to fail before opening /dev/kvm")
	}
}
