// Package kvm is Forkbox Stage 3: a minimal KVM VMM in Go, standard
// library only. It opens /dev/kvm, creates one VM with mmap-backed
// guest RAM and one vCPU, loads a flat binary at a fixed address, and
// runs it in 16-bit real mode, emulating just enough of a COM1 serial
// port for the guest to print. Linux kernel booting (protected/long
// mode setup, boot params, initramfs) is later work; this stage proves
// the ioctl path end to end with a 22-byte guest.
package kvm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"unsafe"
)

// KVM ioctl numbers, from include/uapi/linux/kvm.h (KVMIO = 0xAE).
// _IO(nr) = 0xAE<<8|nr; _IOR/_IOW/_IOWR add direction and struct size.
const (
	ioctlGetAPIVersion       = 0xAE00     // _IO(KVMIO, 0x00)
	ioctlCreateVM            = 0xAE01     // _IO(KVMIO, 0x01)
	ioctlGetVCPUMapSize      = 0xAE04     // _IO(KVMIO, 0x04)
	ioctlGetSupportedCPUID   = 0xC008AE05 // _IOWR(KVMIO, 0x05, 8 bytes)
	ioctlCreateVCPU          = 0xAE41     // _IO(KVMIO, 0x41) on VM fd
	ioctlSetUserMemoryRegion = 0x4020AE46 // _IOW(KVMIO, 0x46, 32 bytes)
	ioctlSetTSSAddr          = 0xAE47     // _IO(KVMIO, 0x47) on VM fd
	ioctlSetIdentityMapAddr  = 0x4008AE48 // _IOW(KVMIO, 0x48, 8 bytes) on VM fd
	ioctlCreateIRQChip       = 0xAE60     // _IO(KVMIO, 0x60) on VM fd
	ioctlIRQLine             = 0x4008AE61 // _IOW(KVMIO, 0x61, 8 bytes) on VM fd
	ioctlGetIRQChip          = 0xC208AE62 // _IOWR(KVMIO, 0x62, 520 bytes) on VM fd
	ioctlSetIRQChip          = 0x8208AE63 // _IOR(KVMIO, 0x63, 520 bytes) on VM fd (historic Linux quirk)
	ioctlCreatePIT2          = 0x4040AE77 // _IOW(KVMIO, 0x77, 64 bytes) on VM fd
	ioctlSetClock            = 0x4030AE7B // _IOW(KVMIO, 0x7B, 48 bytes) on VM fd
	ioctlGetClock            = 0x8030AE7C // _IOR(KVMIO, 0x7C, 48 bytes) on VM fd
	ioctlRun                 = 0xAE80     // _IO(KVMIO, 0x80) on vCPU fd
	ioctlGetRegs             = 0x8090AE81 // _IOR(KVMIO, 0x81, 144 bytes)
	ioctlSetRegs             = 0x4090AE82 // _IOW(KVMIO, 0x82, 144 bytes)
	ioctlGetSRegs            = 0x8138AE83 // _IOR(KVMIO, 0x83, 312 bytes)
	ioctlSetSRegs            = 0x4138AE84 // _IOW(KVMIO, 0x84, 312 bytes)
	ioctlGetMSRs             = 0xC008AE88 // _IOWR(KVMIO, 0x88, 8 bytes) on vCPU fd
	ioctlSetMSRs             = 0x4008AE89 // _IOW(KVMIO, 0x89, 8 bytes) on vCPU fd
	ioctlGetLAPIC            = 0x8400AE8E // _IOR(KVMIO, 0x8E, 1024 bytes) on vCPU fd
	ioctlSetLAPIC            = 0x4400AE8F // _IOW(KVMIO, 0x8F, 1024 bytes) on vCPU fd
	ioctlSetCPUID2           = 0x4008AE90 // _IOW(KVMIO, 0x90, 8 bytes) on vCPU fd
	ioctlGetMPState          = 0x8004AE98 // _IOR(KVMIO, 0x98, 4 bytes) on vCPU fd
	ioctlSetMPState          = 0x4004AE99 // _IOW(KVMIO, 0x99, 4 bytes) on vCPU fd
	ioctlGetPIT2             = 0x8070AE9F // _IOR(KVMIO, 0x9F, 112 bytes) on VM fd
	ioctlSetPIT2             = 0x4070AEA0 // _IOW(KVMIO, 0xA0, 112 bytes) on VM fd
)

// x86 KVM special physical addresses in the PCI/MMIO hole below 4 GiB.
const (
	identityMapAddr = 0xFFFBC000
	tssAddr         = 0xFFFBD000
	maxLowMemSize   = 0xE0000000 // 3.5 GiB ceiling below the MMIO/APIC hole
)

// pitSpeakerDummy disables the legacy PC speaker in KVM_CREATE_PIT2.
const pitSpeakerDummy = 1

// maxCPUIDEntries is the capacity allocated for KVM_GET_SUPPORTED_CPUID.
const maxCPUIDEntries = 256

// apiVersion is the only KVM API version that exists; anything else
// means the device is not KVM as we know it.
const apiVersion = 12

// LoadAddr is where flat guest images are loaded and entered. 64 KiB
// keeps the image clear of the real-mode interrupt vector table and
// BIOS data area at the bottom of memory, and segment:offset entry is
// simply 0x1000:0x0000.
const LoadAddr = 0x10000

// DefaultMemorySize is the guest RAM size for `forkbox vm run`.
const DefaultMemorySize = 16 << 20

// ErrNoKVM is returned when /dev/kvm cannot be opened. The microVM
// stages need bare metal or nested virtualization; the container
// stages do not.
var ErrNoKVM = errors.New("no usable /dev/kvm")

func ioctl(fd int, req uintptr, arg uintptr) (uintptr, error) {
	r, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg)
	if errno != 0 {
		return r, errno
	}
	return r, nil
}

// KVM is an open /dev/kvm handle.
type KVM struct {
	f           *os.File
	vcpuMapSize int
}

// Open opens /dev/kvm and checks the API version.
func Open() (*KVM, error) {
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %v (microVM stage needs a KVM host: bare metal or nested virtualization; run `forkbox probe`)", ErrNoKVM, err)
	}
	k := &KVM{f: f}
	version, err := ioctl(int(f.Fd()), ioctlGetAPIVersion, 0)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("KVM_GET_API_VERSION: %w", err)
	}
	if version != apiVersion {
		f.Close()
		return nil, fmt.Errorf("KVM API version %d, want %d", version, apiVersion)
	}
	size, err := ioctl(int(f.Fd()), ioctlGetVCPUMapSize, 0)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("KVM_GET_VCPU_MMAP_SIZE: %w", err)
	}
	k.vcpuMapSize = int(size)
	return k, nil
}

// Close releases the /dev/kvm handle.
func (k *KVM) Close() error { return k.f.Close() }

// userMemoryRegion mirrors struct kvm_userspace_memory_region (32 bytes).
type userMemoryRegion struct {
	Slot          uint32
	Flags         uint32
	GuestPhysAddr uint64
	MemorySize    uint64
	UserspaceAddr uint64
}

// regionSet is the bookkeeping for guest memory slots. KVM rejects
// overlapping regions with EINVAL; checking here first gives an error
// that says which regions collide, and is testable without KVM.
type regionSet struct {
	regions []userMemoryRegion
}

func (s *regionSet) add(r userMemoryRegion) error {
	if r.MemorySize == 0 || r.MemorySize%4096 != 0 {
		return fmt.Errorf("memory region slot %d: size %d is not a positive multiple of 4096", r.Slot, r.MemorySize)
	}
	if r.GuestPhysAddr%4096 != 0 {
		return fmt.Errorf("memory region slot %d: guest address %#x is not page aligned", r.Slot, r.GuestPhysAddr)
	}
	for _, o := range s.regions {
		if r.Slot == o.Slot {
			return fmt.Errorf("memory region slot %d already registered", r.Slot)
		}
		if r.GuestPhysAddr < o.GuestPhysAddr+o.MemorySize &&
			o.GuestPhysAddr < r.GuestPhysAddr+r.MemorySize {
			return fmt.Errorf("memory region slot %d [%#x, %#x) overlaps slot %d [%#x, %#x)",
				r.Slot, r.GuestPhysAddr, r.GuestPhysAddr+r.MemorySize,
				o.Slot, o.GuestPhysAddr, o.GuestPhysAddr+o.MemorySize)
		}
	}
	s.regions = append(s.regions, r)
	return nil
}

// GuestMemory is mmap-backed guest RAM. It is a plain []byte so image
// loading and bounds checks work (and are tested) without KVM.
type GuestMemory []byte

// Load copies a flat image into guest RAM at addr.
func (m GuestMemory) Load(addr uint64, image []byte) error {
	if len(image) == 0 {
		return errors.New("guest image is empty")
	}
	if addr > uint64(len(m)) || uint64(len(image)) > uint64(len(m))-addr {
		return fmt.Errorf("guest image of %d bytes does not fit at %#x in %d bytes of RAM",
			len(image), addr, len(m))
	}
	copy(m[addr:], image)
	return nil
}

// VM is one KVM virtual machine with a single RAM region at guest
// physical address 0.
type VM struct {
	kvm     *KVM
	f       *os.File
	Memory  GuestMemory
	regions regionSet
}

// CreateVM creates a VM with memSize bytes of anonymous guest RAM.
func (k *KVM) CreateVM(memSize int) (*VM, error) {
	return k.createVM(memSize, nil)
}

// CreateVMFromMemoryFile creates a VM whose guest RAM is mapped
// MAP_PRIVATE from memFile (copy-on-write snapshot restore). Unmodified
// pages are shared across all restored forks; guest writes fault in
// private pages on demand.
func (k *KVM) CreateVMFromMemoryFile(memFile *os.File, memSize int) (*VM, error) {
	if memFile == nil {
		return nil, errors.New("memory snapshot file is nil")
	}
	return k.createVM(memSize, memFile)
}

func (k *KVM) createVM(memSize int, memFile *os.File) (*VM, error) {
	if memSize <= 0 || memSize%4096 != 0 {
		return nil, fmt.Errorf("guest RAM size %d is not a positive multiple of 4096", memSize)
	}
	if uint64(memSize) > maxLowMemSize {
		return nil, fmt.Errorf("guest RAM size %d exceeds 3.5 GiB low-memory limit (%d)", memSize, maxLowMemSize)
	}
	fd, err := ioctl(int(k.f.Fd()), ioctlCreateVM, 0)
	if err != nil {
		return nil, fmt.Errorf("KVM_CREATE_VM: %w", err)
	}
	vm := &VM{kvm: k, f: os.NewFile(fd, "kvm-vm")}

	var mem []byte
	if memFile != nil {
		mem, err = MapMemoryPrivate(memFile, memSize)
	} else {
		mem, err = syscall.Mmap(-1, 0, memSize,
			syscall.PROT_READ|syscall.PROT_WRITE,
			syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	}
	if err != nil {
		vm.f.Close()
		return nil, fmt.Errorf("mmap guest RAM: %w", err)
	}
	vm.Memory = mem
	region := userMemoryRegion{
		Slot:          0,
		GuestPhysAddr: 0,
		MemorySize:    uint64(memSize),
		UserspaceAddr: uint64(uintptr(unsafe.Pointer(&mem[0]))),
	}
	if err := vm.regions.add(region); err != nil {
		vm.Close()
		return nil, err
	}
	if _, err := ioctl(int(vm.f.Fd()), ioctlSetUserMemoryRegion,
		uintptr(unsafe.Pointer(&region))); err != nil {
		vm.Close()
		return nil, fmt.Errorf("KVM_SET_USER_MEMORY_REGION: %w", err)
	}
	return vm, nil
}

// MapMemoryPrivate maps size bytes of file with PROT_READ|PROT_WRITE and
// MAP_PRIVATE so unmodified pages are shared across processes while
// writes remain private (copy-on-write).
func MapMemoryPrivate(f *os.File, size int) ([]byte, error) {
	if size <= 0 || size%4096 != 0 {
		return nil, fmt.Errorf("map size %d is not a positive multiple of 4096", size)
	}
	return syscall.Mmap(int(f.Fd()), 0, size,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_PRIVATE)
}

// irqLevel mirrors struct kvm_irq_level (8 bytes).
type irqLevel struct {
	IRQ   uint32
	Level uint32
}

// pitConfig mirrors struct kvm_pit_config (64 bytes).
type pitConfig struct {
	Flags uint32
	Pad   [15]uint32
}

// cpuidHeader mirrors the fixed header of struct kvm_cpuid2 (8 bytes).
type cpuidHeader struct {
	Nent    uint32
	Padding uint32
}

// cpuidEntry2 mirrors struct kvm_cpuid_entry2 (40 bytes).
type cpuidEntry2 struct {
	Function uint32
	Index    uint32
	Flags    uint32
	EAX      uint32
	EBX      uint32
	ECX      uint32
	EDX      uint32
	Padding  [3]uint32
}

// cpuid2 is the fixed-capacity ioctl buffer for KVM_GET_SUPPORTED_CPUID
// and KVM_SET_CPUID2.
type cpuid2 struct {
	cpuidHeader
	Entries [maxCPUIDEntries]cpuidEntry2
}

// SetupIRQChipAndPIT configures the in-kernel x86 interrupt controller
// (PIC, IOAPIC, LAPIC), PIT timer, and required Intel VMX TSS/identity
// map pages. Must be called before CreateVCPU.
func (vm *VM) SetupIRQChipAndPIT() error {
	idAddr := uint64(identityMapAddr)
	if _, err := ioctl(int(vm.f.Fd()), ioctlSetIdentityMapAddr, uintptr(unsafe.Pointer(&idAddr))); err != nil {
		return fmt.Errorf("KVM_SET_IDENTITY_MAP_ADDR: %w", err)
	}
	if _, err := ioctl(int(vm.f.Fd()), ioctlSetTSSAddr, uintptr(tssAddr)); err != nil {
		return fmt.Errorf("KVM_SET_TSS_ADDR: %w", err)
	}
	if _, err := ioctl(int(vm.f.Fd()), ioctlCreateIRQChip, 0); err != nil {
		return fmt.Errorf("KVM_CREATE_IRQCHIP: %w", err)
	}
	pit := pitConfig{Flags: pitSpeakerDummy}
	if _, err := ioctl(int(vm.f.Fd()), ioctlCreatePIT2, uintptr(unsafe.Pointer(&pit))); err != nil {
		return fmt.Errorf("KVM_CREATE_PIT2: %w", err)
	}
	return nil
}

// SetIRQLine sets the level (0 or 1) of an ISA/IOAPIC IRQ line.
func (vm *VM) SetIRQLine(irq uint32, level uint32) error {
	l := irqLevel{IRQ: irq, Level: level}
	if _, err := ioctl(int(vm.f.Fd()), ioctlIRQLine, uintptr(unsafe.Pointer(&l))); err != nil {
		return fmt.Errorf("KVM_IRQ_LINE(%d, %d): %w", irq, level, err)
	}
	return nil
}

// PulseIRQ triggers an edge-triggered ISA interrupt (assert high then low).
func (vm *VM) PulseIRQ(irq uint32) error {
	if err := vm.SetIRQLine(irq, 1); err != nil {
		return err
	}
	return vm.SetIRQLine(irq, 0)
}

// irqChip mirrors struct kvm_irqchip (520 bytes: chip_id + pad + 512B union).
type irqChip struct {
	ChipID uint32
	Pad    uint32
	Chip   [512]byte
}

// clockData mirrors struct kvm_clock_data (48 bytes).
type clockData struct {
	Clock uint64
	Flags uint32
	Pad   [9]uint32
}

// pitChannelState mirrors struct kvm_pit_channel_state (24 bytes).
type pitChannelState struct {
	Count         uint32
	LatchedCount  uint16
	CountLatched  uint8
	StatusLatched uint8
	Status        uint8
	ReadState     uint8
	WriteState    uint8
	WriteLatch    uint8
	RWMode        uint8
	Mode          uint8
	BCD           uint8
	Gate          uint8
	CountLoadTime int64
}

// pitState2 mirrors struct kvm_pit_state2 (112 bytes).
type pitState2 struct {
	Channels [3]pitChannelState
	Flags    uint32
	Reserved [9]uint32
}

// lapicState mirrors struct kvm_lapic_state (1024 bytes).
type lapicState struct {
	Regs [1024]byte
}

// mpState mirrors struct kvm_mp_state (4 bytes).
type mpState struct {
	State uint32
}

// msrHeader mirrors struct kvm_msrs fixed header (8 bytes).
type msrHeader struct {
	NMSRs uint32
	Pad   uint32
}

// msrEntry mirrors struct kvm_msr_entry (16 bytes).
type msrEntry struct {
	Index    uint32
	Reserved uint32
	Data     uint64
}

// savedMSRIndices lists the architectural x86-64 MSRs required to
// resume a Linux 64-bit guest across snapshot/restore.
var savedMSRIndices = []uint32{
	0x00000010, // IA32_TSC
	0x00000174, // IA32_SYSENTER_CS
	0x00000175, // IA32_SYSENTER_ESP
	0x00000176, // IA32_SYSENTER_EIP
	0x00000277, // IA32_PAT
	0xC0000080, // IA32_EFER
	0xC0000081, // IA32_STAR
	0xC0000082, // IA32_LSTAR
	0xC0000083, // IA32_CSTAR
	0xC0000084, // IA32_FMASK
	0xC0000100, // IA32_FS_BASE
	0xC0000101, // IA32_GS_BASE
	0xC0000102, // IA32_KERNEL_GS_BASE
}

const maxSavedMSRs = 32

type msrList struct {
	msrHeader
	Entries [maxSavedMSRs]msrEntry
}

func (vm *VM) getIRQChip(chipID uint32) (irqChip, error) {
	c := irqChip{ChipID: chipID}
	_, err := ioctl(int(vm.f.Fd()), ioctlGetIRQChip, uintptr(unsafe.Pointer(&c)))
	return c, err
}

func (vm *VM) setIRQChip(c irqChip) error {
	_, err := ioctl(int(vm.f.Fd()), ioctlSetIRQChip, uintptr(unsafe.Pointer(&c)))
	return err
}

func (vm *VM) getClock() (clockData, error) {
	var c clockData
	_, err := ioctl(int(vm.f.Fd()), ioctlGetClock, uintptr(unsafe.Pointer(&c)))
	return c, err
}

func (vm *VM) setClock(c clockData) error {
	_, err := ioctl(int(vm.f.Fd()), ioctlSetClock, uintptr(unsafe.Pointer(&c)))
	return err
}

func (vm *VM) getPIT2() (pitState2, error) {
	var p pitState2
	_, err := ioctl(int(vm.f.Fd()), ioctlGetPIT2, uintptr(unsafe.Pointer(&p)))
	return p, err
}

func (vm *VM) setPIT2(p pitState2) error {
	_, err := ioctl(int(vm.f.Fd()), ioctlSetPIT2, uintptr(unsafe.Pointer(&p)))
	return err
}

// Close unmaps guest RAM and releases the VM fd.
func (vm *VM) Close() error {
	if vm.Memory != nil {
		syscall.Munmap(vm.Memory)
		vm.Memory = nil
	}
	return vm.f.Close()
}

// regs mirrors struct kvm_regs (18 x u64 = 144 bytes).
type regs struct {
	RAX, RBX, RCX, RDX uint64
	RSI, RDI, RSP, RBP uint64
	R8, R9, R10, R11   uint64
	R12, R13, R14, R15 uint64
	RIP, RFLAGS        uint64
}

// segment mirrors struct kvm_segment (24 bytes).
type segment struct {
	Base     uint64
	Limit    uint32
	Selector uint16
	Type     uint8
	Present  uint8
	DPL      uint8
	DB       uint8
	S        uint8
	L        uint8
	G        uint8
	AVL      uint8
	Unusable uint8
	Padding  uint8
}

// dtable mirrors struct kvm_dtable (16 bytes).
type dtable struct {
	Base    uint64
	Limit   uint16
	Padding [3]uint16
}

// sregs mirrors struct kvm_sregs (312 bytes).
type sregs struct {
	CS, DS, ES, FS, GS, SS  segment
	TR, LDT                 segment
	GDT, IDT                dtable
	CR0, CR2, CR3, CR4, CR8 uint64
	EFER                    uint64
	APICBase                uint64
	InterruptBitmap         [4]uint64 // KVM_NR_INTERRUPTS = 256
}

// VCPU is one virtual CPU plus its mmap'd kvm_run page.
type VCPU struct {
	f   *os.File
	run []byte // struct kvm_run, shared with the kernel
}

// CreateVCPU creates vCPU id and maps its kvm_run page.
func (vm *VM) CreateVCPU(id int) (*VCPU, error) {
	fd, err := ioctl(int(vm.f.Fd()), ioctlCreateVCPU, uintptr(id))
	if err != nil {
		return nil, fmt.Errorf("KVM_CREATE_VCPU: %w", err)
	}
	run, err := syscall.Mmap(int(fd), 0, vm.kvm.vcpuMapSize,
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		syscall.Close(int(fd))
		return nil, fmt.Errorf("mmap kvm_run: %w", err)
	}
	return &VCPU{f: os.NewFile(fd, "kvm-vcpu"), run: run}, nil
}

// filterCPUID prepares host-supported CPUID entries for a guest vCPU:
// sets the hypervisor-present bit on leaf 1 and assigns the initial
// APIC ID in EBX[31:24].
func filterCPUID(entries []cpuidEntry2, vcpuID uint32) {
	for i := range entries {
		if entries[i].Function == 1 {
			// Bit 31 of ECX advertises a hypervisor; EBX[31:24] is initial APIC ID.
			entries[i].ECX |= 1 << 31
			entries[i].EBX = (entries[i].EBX & 0x00FFFFFF) | (vcpuID << 24)
		}
	}
}

// SetupCPUID copies host-supported CPUID leaves from /dev/kvm onto this
// vCPU so Linux sees 64-bit long mode, APIC, TSC, and KVM features.
func (v *VCPU) SetupCPUID(k *KVM, vcpuID uint32) error {
	buf := &cpuid2{cpuidHeader: cpuidHeader{Nent: maxCPUIDEntries}}
	if _, err := ioctl(int(k.f.Fd()), ioctlGetSupportedCPUID, uintptr(unsafe.Pointer(buf))); err != nil {
		return fmt.Errorf("KVM_GET_SUPPORTED_CPUID: %w", err)
	}
	n := int(buf.Nent)
	if n > len(buf.Entries) {
		n = len(buf.Entries)
	}
	filterCPUID(buf.Entries[:n], vcpuID)
	if _, err := ioctl(int(v.f.Fd()), ioctlSetCPUID2, uintptr(unsafe.Pointer(buf))); err != nil {
		return fmt.Errorf("KVM_SET_CPUID2: %w", err)
	}
	return nil
}

// Close unmaps the kvm_run page and releases the vCPU fd.
func (v *VCPU) Close() error {
	if v.run != nil {
		syscall.Munmap(v.run)
		v.run = nil
	}
	return v.f.Close()
}

func (v *VCPU) getLAPIC() (lapicState, error) {
	var l lapicState
	_, err := ioctl(int(v.f.Fd()), ioctlGetLAPIC, uintptr(unsafe.Pointer(&l)))
	return l, err
}

func (v *VCPU) setLAPIC(l lapicState) error {
	_, err := ioctl(int(v.f.Fd()), ioctlSetLAPIC, uintptr(unsafe.Pointer(&l)))
	return err
}

func (v *VCPU) getMPState() (mpState, error) {
	var m mpState
	_, err := ioctl(int(v.f.Fd()), ioctlGetMPState, uintptr(unsafe.Pointer(&m)))
	return m, err
}

func (v *VCPU) setMPState(m mpState) error {
	_, err := ioctl(int(v.f.Fd()), ioctlSetMPState, uintptr(unsafe.Pointer(&m)))
	return err
}

func (v *VCPU) getMSRs(indices []uint32) ([]msrEntry, error) {
	if len(indices) > maxSavedMSRs {
		return nil, fmt.Errorf("too many MSRs: %d > %d", len(indices), maxSavedMSRs)
	}
	var list msrList
	list.NMSRs = uint32(len(indices))
	for i, idx := range indices {
		list.Entries[i].Index = idx
	}
	if _, err := ioctl(int(v.f.Fd()), ioctlGetMSRs, uintptr(unsafe.Pointer(&list))); err != nil {
		return nil, err
	}
	out := make([]msrEntry, len(indices))
	copy(out, list.Entries[:len(indices)])
	return out, nil
}

func (v *VCPU) setMSRs(entries []msrEntry) error {
	if len(entries) > maxSavedMSRs {
		return fmt.Errorf("too many MSRs: %d > %d", len(entries), maxSavedMSRs)
	}
	var list msrList
	list.NMSRs = uint32(len(entries))
	copy(list.Entries[:], entries)
	_, err := ioctl(int(v.f.Fd()), ioctlSetMSRs, uintptr(unsafe.Pointer(&list)))
	return err
}

// setImmediateExit sets kvm_run.immediate_exit (byte offset 1) so an
// in-flight KVM_RUN exits promptly when pausing or shutting down.
func (v *VCPU) setImmediateExit(on bool) {
	if len(v.run) < 2 {
		return
	}
	if on {
		v.run[1] = 1
	} else {
		v.run[1] = 0
	}
}

func (v *VCPU) getRegs() (regs, error) {
	var r regs
	_, err := ioctl(int(v.f.Fd()), ioctlGetRegs, uintptr(unsafe.Pointer(&r)))
	return r, err
}

func (v *VCPU) setRegs(r regs) error {
	_, err := ioctl(int(v.f.Fd()), ioctlSetRegs, uintptr(unsafe.Pointer(&r)))
	return err
}

func (v *VCPU) getSRegs() (sregs, error) {
	var s sregs
	_, err := ioctl(int(v.f.Fd()), ioctlGetSRegs, uintptr(unsafe.Pointer(&s)))
	return s, err
}

func (v *VCPU) setSRegs(s sregs) error {
	_, err := ioctl(int(v.f.Fd()), ioctlSetSRegs, uintptr(unsafe.Pointer(&s)))
	return err
}

// applyRealMode configures sregs and regs for 16-bit real mode at
// entryPhys: CS base = entryPhys, RIP = 0, data segments flat over the
// first 64 KiB, interrupts off, and stack at the top of the code
// segment (as a writable data segment, which x86/VMX requires for SS).
func applyRealMode(entryPhys uint64, s sregs, r regs) (sregs, regs, error) {
	if entryPhys%16 != 0 {
		return s, r, fmt.Errorf("entry address %#x is not paragraph aligned", entryPhys)
	}
	if entryPhys > 0xFFFF0 {
		return s, r, fmt.Errorf("entry address %#x exceeds 16-bit real-mode segment range", entryPhys)
	}
	// Segment types: 0xB = code, execute/read, accessed;
	// 0x3 = data, read/write, accessed. S=1 (code/data), present.
	code := segment{Base: entryPhys, Limit: 0xFFFF,
		Selector: uint16(entryPhys >> 4), Type: 0xB, Present: 1, S: 1}
	stack := segment{Base: entryPhys, Limit: 0xFFFF,
		Selector: uint16(entryPhys >> 4), Type: 0x3, Present: 1, S: 1}
	data := segment{Base: 0, Limit: 0xFFFF, Selector: 0,
		Type: 0x3, Present: 1, S: 1}
	s.CS = code
	s.DS, s.ES, s.FS, s.GS = data, data, data, data
	s.SS = stack // shares base with CS; must be a writable data segment for VMX
	s.CR0 &^= 1  // PE off: real mode
	r.RIP = 0
	r.RSP = 0xFFFE
	r.RFLAGS = 0x2 // reserved bit set, IF clear
	return s, r, nil
}

// SetupRealMode points the vCPU at entryPhys in 16-bit real mode:
// CS base = entryPhys, RIP = 0, data/stack segments flat over the
// first 64 KiB, interrupts off, stack at the top of the code segment.
// entryPhys must be paragraph aligned (a multiple of 16) so it can be
// a segment base; LoadAddr is.
func (v *VCPU) SetupRealMode(entryPhys uint64) error {
	s, err := v.getSRegs()
	if err != nil {
		return fmt.Errorf("KVM_GET_SREGS: %w", err)
	}
	r, err := v.getRegs()
	if err != nil {
		return fmt.Errorf("KVM_GET_REGS: %w", err)
	}
	s, r, err = applyRealMode(entryPhys, s, r)
	if err != nil {
		return err
	}
	if err := v.setSRegs(s); err != nil {
		return fmt.Errorf("KVM_SET_SREGS: %w", err)
	}
	if err := v.setRegs(r); err != nil {
		return fmt.Errorf("KVM_SET_REGS: %w", err)
	}
	return nil
}

// ExitReason is a KVM_EXIT_* value from struct kvm_run.
type ExitReason uint32

const (
	ExitUnknown       ExitReason = 0
	ExitException     ExitReason = 1
	ExitIO            ExitReason = 2
	ExitHypercall     ExitReason = 3
	ExitDebug         ExitReason = 4
	ExitHLT           ExitReason = 5
	ExitMMIO          ExitReason = 6
	ExitIRQWindowOpen ExitReason = 7
	ExitShutdown      ExitReason = 8
	ExitFailEntry     ExitReason = 9
	ExitIntr          ExitReason = 10
	ExitInternalError ExitReason = 17
)

func (r ExitReason) String() string {
	switch r {
	case ExitUnknown:
		return "KVM_EXIT_UNKNOWN"
	case ExitException:
		return "KVM_EXIT_EXCEPTION"
	case ExitIO:
		return "KVM_EXIT_IO"
	case ExitHypercall:
		return "KVM_EXIT_HYPERCALL"
	case ExitDebug:
		return "KVM_EXIT_DEBUG"
	case ExitHLT:
		return "KVM_EXIT_HLT"
	case ExitMMIO:
		return "KVM_EXIT_MMIO"
	case ExitIRQWindowOpen:
		return "KVM_EXIT_IRQ_WINDOW_OPEN"
	case ExitShutdown:
		return "KVM_EXIT_SHUTDOWN"
	case ExitFailEntry:
		return "KVM_EXIT_FAIL_ENTRY"
	case ExitIntr:
		return "KVM_EXIT_INTR"
	case ExitInternalError:
		return "KVM_EXIT_INTERNAL_ERROR"
	default:
		return fmt.Sprintf("KVM_EXIT_%d", uint32(r))
	}
}

// Exit is one decoded VM exit. Only the fields for Reason are set.
type Exit struct {
	Reason ExitReason

	// ExitIO
	IODirection uint8 // 0 = in (guest reads), 1 = out (guest writes)
	IOSize      uint8 // bytes per access
	IOPort      uint16
	IOCount     uint32
	IOData      []byte // IOCount*IOSize bytes at the run page data offset

	// ExitMMIO
	MMIOAddr  uint64
	MMIOData  [8]byte
	MMIOLen   uint32
	MMIOWrite bool

	// ExitFailEntry / ExitUnknown
	HardwareReason uint64

	// ExitInternalError
	Suberror uint32
}

// Offsets into struct kvm_run (x86_64): exit_reason at 8, the exit
// union at 32. The union layouts are from include/uapi/linux/kvm.h.
const (
	runExitReasonOffset = 8
	runUnionOffset      = 32
)

// parseExit decodes a kvm_run page. It is separate from the ioctl so
// exit decoding is testable on a machine without KVM.
func parseExit(run []byte) (Exit, error) {
	if len(run) < runUnionOffset+32 {
		return Exit{}, fmt.Errorf("kvm_run page too small: %d bytes", len(run))
	}
	e := Exit{Reason: ExitReason(binary.LittleEndian.Uint32(run[runExitReasonOffset:]))}
	u := run[runUnionOffset:]
	switch e.Reason {
	case ExitIO:
		e.IODirection = u[0]
		e.IOSize = u[1]
		e.IOPort = binary.LittleEndian.Uint16(u[2:])
		e.IOCount = binary.LittleEndian.Uint32(u[4:])
		dataOffset := binary.LittleEndian.Uint64(u[8:])
		n := uint64(e.IOSize) * uint64(e.IOCount)
		if dataOffset > uint64(len(run)) || n > uint64(len(run))-dataOffset {
			return Exit{}, fmt.Errorf("KVM_EXIT_IO data [%d, %d) outside kvm_run page of %d bytes",
				dataOffset, dataOffset+n, len(run))
		}
		e.IOData = run[dataOffset : dataOffset+n]
	case ExitMMIO:
		e.MMIOAddr = binary.LittleEndian.Uint64(u[0:])
		copy(e.MMIOData[:], u[8:16])
		e.MMIOLen = binary.LittleEndian.Uint32(u[16:])
		e.MMIOWrite = u[20] != 0
	case ExitFailEntry, ExitUnknown:
		e.HardwareReason = binary.LittleEndian.Uint64(u[0:])
	case ExitInternalError:
		e.Suberror = binary.LittleEndian.Uint32(u[0:])
	}
	return e, nil
}

// Run executes the guest until it halts or shuts down, writing serial
// output to out. Unhandled exits (MMIO, unknown ports, fail-entry,
// internal error) return an error naming the exit; the guest is
// untrusted, so an exit we do not emulate stops the VM rather than
// being silently skipped.
func (v *VCPU) Run(out io.Writer) (Exit, error) {
	serial := &Serial{Out: out}
	for {
		if _, err := ioctl(int(v.f.Fd()), ioctlRun, 0); err != nil {
			if err == syscall.EINTR {
				continue
			}
			return Exit{}, fmt.Errorf("KVM_RUN: %w", err)
		}
		exit, err := parseExit(v.run)
		if err != nil {
			return Exit{}, err
		}
		switch exit.Reason {
		case ExitHLT, ExitShutdown:
			return exit, nil
		case ExitIO:
			if err := serial.Handle(exit); err != nil {
				return exit, err
			}
		case ExitMMIO:
			return exit, fmt.Errorf("%s at guest physical %#x (len %d, write %v): no MMIO devices in Stage 3",
				exit.Reason, exit.MMIOAddr, exit.MMIOLen, exit.MMIOWrite)
		case ExitFailEntry:
			return exit, fmt.Errorf("%s: hardware entry failure reason %#x", exit.Reason, exit.HardwareReason)
		case ExitInternalError:
			return exit, fmt.Errorf("%s: suberror %d", exit.Reason, exit.Suberror)
		default:
			return exit, fmt.Errorf("unhandled VM exit %s", exit.Reason)
		}
	}
}

// RunImage is the whole Stage 3 path: open KVM, create the VM, load
// the flat image at LoadAddr, set up one vCPU in real mode, run until
// HLT. It returns the exit that stopped the guest.
func RunImage(image []byte, out io.Writer) (Exit, error) {
	k, err := Open()
	if err != nil {
		return Exit{}, err
	}
	defer k.Close()
	vm, err := k.CreateVM(DefaultMemorySize)
	if err != nil {
		return Exit{}, err
	}
	defer vm.Close()
	if err := vm.Memory.Load(LoadAddr, image); err != nil {
		return Exit{}, err
	}
	vcpu, err := vm.CreateVCPU(0)
	if err != nil {
		return Exit{}, err
	}
	defer vcpu.Close()
	if err := vcpu.SetupRealMode(LoadAddr); err != nil {
		return Exit{}, err
	}
	return vcpu.Run(out)
}
