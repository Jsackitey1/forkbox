package kvm

import (
	"encoding/binary"
	"fmt"
)

// Guest physical memory layout for 64-bit Linux direct boot.
// Kept below 1 MiB for boot structures so the kernel sits at 1 MiB
// (KernelLoadAddr) with zero overlap.
const (
	GDTAddr        = 0x0000_0500 // 32 bytes (4 x 8-byte descriptors)
	BootParamsAddr = 0x0000_7000 // 4 KiB Linux zero page (struct boot_params)
	BootStackAddr  = 0x0000_8FF0 // 4 KiB bootstrap stack growing down into 0x8000
	PML4Addr       = 0x0000_9000 // 4 KiB PML4
	PDPTAddr       = 0x0000_A000 // 4 KiB PDPT
	PDAddr         = 0x0000_B000 // 16 KiB (4 x 4 KiB PDs, identity-mapping 4 GiB)
	CmdlineAddr    = 0x0002_0000 // 4 KiB NUL-terminated kernel command line
	MaxCmdlineSize = 4096
	EBDAStart      = 0x0009_FC00 // Extended BIOS Data Area / VGA hole start
	KernelLoadAddr = 0x0010_0000 // 1 MiB: standard protected/64-bit kernel load address
	KernelEntry64  = KernelLoadAddr + 0x200
)

// x86-64 control register and page table flags.
const (
	cr0PE = 1 << 0  // Protected Mode Enable
	cr0MP = 1 << 1  // Monitor Co-Processor
	cr0ET = 1 << 4  // Extension Type
	cr0NE = 1 << 5  // Numeric Error
	cr0WP = 1 << 16 // Write Protect
	cr0AM = 1 << 18 // Alignment Mask
	cr0PG = 1 << 31 // Paging

	cr4PAE = 1 << 5 // Physical Address Extension

	eferLME = 1 << 8  // Long Mode Enable
	eferLMA = 1 << 10 // Long Mode Active

	ptePresent  = 1 << 0
	pteWrite    = 1 << 1
	ptePageSize = 1 << 7 // 2 MiB huge page in PD entry
)

// GDT descriptors matching CS (0x08), DS/SS (0x10), and 64-bit busy TSS (0x18).
const (
	gdtNull   uint64 = 0x0000_0000_0000_0000
	gdtCode64 uint64 = 0x00AF_9B00_0000_FFFF // 64-bit code, L=1, D=0, G=1, P=1, S=1, Type=0xB
	gdtData   uint64 = 0x00CF_9300_0000_FFFF // flat data,   L=0, D=1, G=1, P=1, S=1, Type=0x3
	gdtTSS    uint64 = 0x0000_8B00_0000_FFFF // busy 64-bit TSS, P=1, S=0, Type=0xB
)

const (
	pageTableBytes = 6 * 4096 // PML4 + PDPT + 4 PDs
	gdtEntries     = 4
)

// writeLongModeTables writes a minimal GDT at GDTAddr and 4-level
// identity page tables at PML4Addr..PDAddr+16KiB covering [0, 4 GiB)
// using 2 MiB pages.
func writeLongModeTables(mem GuestMemory) error {
	need := uint64(PML4Addr + pageTableBytes)
	if uint64(len(mem)) < need {
		return fmt.Errorf("guest RAM too small for long-mode tables: %d bytes, need at least %d", len(mem), need)
	}

	// Minimal GDT.
	gdt := [gdtEntries]uint64{gdtNull, gdtCode64, gdtData, gdtTSS}
	for i, desc := range gdt {
		binary.LittleEndian.PutUint64(mem[GDTAddr+i*8:], desc)
	}

	// Zero page-table region before populating.
	clear(mem[PML4Addr : PML4Addr+pageTableBytes])

	// PML4[0] -> PDPT.
	binary.LittleEndian.PutUint64(mem[PML4Addr:], PDPTAddr|ptePresent|pteWrite)

	// PDPT[0..3] -> 4 PDs, each mapping 1 GiB via 512 x 2 MiB huge pages.
	for gb := uint64(0); gb < 4; gb++ {
		pdPhys := PDAddr + gb*4096
		binary.LittleEndian.PutUint64(mem[PDPTAddr+gb*8:], pdPhys|ptePresent|pteWrite)
		for i := uint64(0); i < 512; i++ {
			phys := (gb << 30) | (i << 21)
			binary.LittleEndian.PutUint64(mem[pdPhys+i*8:], phys|ptePresent|pteWrite|ptePageSize)
		}
	}
	return nil
}

// applyLongMode configures sregs and regs for Linux's 64-bit boot
// protocol entry: IA-32e paging active, flat 64-bit CS/data segments,
// RIP = entryAddr, RSI = bootParamsAddr, interrupts disabled.
func applyLongMode(entryAddr, bootParamsAddr uint64, s sregs, r regs) (sregs, regs) {
	code := segment{
		Base:     0,
		Limit:    0xFFFF_FFFF,
		Selector: 0x08,
		Type:     0xB, // execute/read, accessed
		Present:  1,
		S:        1,
		L:        1, // 64-bit mode
		G:        1, // 4 KiB granularity
	}
	data := segment{
		Base:     0,
		Limit:    0xFFFF_FFFF,
		Selector: 0x10,
		Type:     0x3, // read/write, accessed
		Present:  1,
		S:        1,
		DB:       1,
		G:        1,
	}
	tr := segment{
		Base:     0,
		Limit:    0xFFFF,
		Selector: 0x18,
		Type:     0xB, // 64-bit busy TSS (required usable by Intel VMX)
		Present:  1,
		S:        0,
	}

	s.CS = code
	s.DS, s.ES, s.FS, s.GS, s.SS = data, data, data, data, data
	s.TR = tr
	s.LDT = segment{Unusable: 1}
	s.GDT = dtable{Base: GDTAddr, Limit: gdtEntries*8 - 1}
	s.IDT = dtable{}

	s.CR0 = cr0PE | cr0MP | cr0ET | cr0NE | cr0WP | cr0AM | cr0PG
	s.CR3 = PML4Addr
	s.CR4 = cr4PAE
	s.EFER = eferLME | eferLMA

	r = regs{
		RIP:    entryAddr,
		RSI:    bootParamsAddr,
		RSP:    BootStackAddr,
		RFLAGS: 0x2, // reserved bit 1 set, IF clear
	}
	return s, r
}

// SetupLongMode writes the GDT and identity page tables into guest RAM
// and places the vCPU into 64-bit long mode ready to enter entryAddr
// with RSI = bootParamsAddr.
func (v *VCPU) SetupLongMode(mem GuestMemory, entryAddr, bootParamsAddr uint64) error {
	if err := writeLongModeTables(mem); err != nil {
		return err
	}
	s, err := v.getSRegs()
	if err != nil {
		return fmt.Errorf("KVM_GET_SREGS: %w", err)
	}
	r, err := v.getRegs()
	if err != nil {
		return fmt.Errorf("KVM_GET_REGS: %w", err)
	}
	s, r = applyLongMode(entryAddr, bootParamsAddr, s, r)
	if err := v.setSRegs(s); err != nil {
		return fmt.Errorf("KVM_SET_SREGS: %w", err)
	}
	if err := v.setRegs(r); err != nil {
		return fmt.Errorf("KVM_SET_REGS: %w", err)
	}
	return nil
}
