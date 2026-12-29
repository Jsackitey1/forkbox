package kvm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"syscall"

	"github.com/Jsackitey1/forkbox/internal/agent"
	"github.com/Jsackitey1/forkbox/internal/proxy"
	"github.com/Jsackitey1/forkbox/internal/virtio"
)

// DefaultLinuxMemorySize is the default guest RAM for `forkbox vm boot` (128 MiB).
const DefaultLinuxMemorySize = 128 << 20

// DefaultLinuxCmdline routes early and regular console output to COM1,
// uses keyboard/triple-fault reboot, and disables PCI probing (no PCI
// bus is emulated in Stage 3).
const DefaultLinuxCmdline = "console=ttyS0 earlyprintk=serial,ttyS0,115200 reboot=k panic=1 pci=off nomodules"

// Linux x86 boot protocol constants (arch/x86/include/uapi/asm/bootparam.h).
const (
	bootParamsSize = 4096

	bpE820EntriesOff  = 0x1E8
	bpSetupHeaderOff  = 0x1F1
	bpBootFlagOff     = 0x1FE
	bpJumpOff         = 0x200
	bpHeaderMagicOff  = 0x202
	bpVersionOff      = 0x206
	bpTypeOfLoaderOff = 0x210
	bpLoadFlagsOff    = 0x211
	bpRamdiskImageOff = 0x218
	bpRamdiskSizeOff  = 0x21C
	bpHeapEndPtrOff   = 0x224
	bpCmdLinePtrOff   = 0x228
	bpInitrdMaxOff    = 0x22C
	bpXLoadFlagsOff   = 0x236
	bpCmdlineSizeOff  = 0x238
	bpInitSizeOff     = 0x260
	bpE820TableOff    = 0x2D0

	bootFlagMagic    = 0xAA55
	hdrSMagic        = 0x53726448 // "HdrS" little-endian
	minBootProto     = 0x0206     // 2.06+ has cmdline_size and modern boot_params
	proto64Bit       = 0x020C     // 2.12+ defines xloadflags
	xlfKernel64      = 1 << 0
	loaderUndefined  = 0xFF
	loadFlagHigh     = 1 << 0 // LOADED_HIGH
	loadFlagHeap     = 1 << 7 // CAN_USE_HEAP
	defaultHeapEnd   = 0xFE00
	defaultInitrdMax = 0x37FF_FFFF

	e820EntrySize = 20
	e820TypeRAM   = 1
	e820TypeResv  = 2

	serialIRQ = 4 // COM1 is ISA IRQ 4
)

// LinuxConfig configures a Stage 3/4/5 Linux microVM boot.
type LinuxConfig struct {
	Kernel       []byte
	Initrd       []byte
	Cmdline      string
	MemorySize   int
	DiskPath     string // optional backing file for virtio-blk
	DiskReadOnly bool
	DisableRNG   bool         // when false (default), attaches virtio-rng
	VsockSocket  string       // optional host Unix socket bridging to guest AF_VSOCK agent
	CtlSocket    string       // optional host Unix socket for live pause/resume/snapshot
	EgressProxy  *proxy.Proxy // optional host egress proxy attached on vsock port 5001
	GuestCID     uint64       // defaults to virtio.DefaultGuestCID (3)
	Out          io.Writer
	In           io.Reader // optional: when non-nil, bytes are fed into COM1 RX
}

// bzImageInfo holds parsed metadata from a Linux x86 bzImage header.
type bzImageInfo struct {
	SetupSects    int
	HeaderEnd     int
	PayloadOffset int
	Version       uint16
	InitrdAddrMax uint32
	CmdlineSize   uint32
	InitSize      uint32
	XLoadFlags    uint16
}

// parseBZImage validates a Linux x86 bzImage and locates its
// protected/64-bit kernel payload.
func parseBZImage(kernel []byte) (bzImageInfo, error) {
	if len(kernel) < 0x264 {
		return bzImageInfo{}, fmt.Errorf("bzImage too small: %d bytes", len(kernel))
	}
	if flag := binary.LittleEndian.Uint16(kernel[bpBootFlagOff:]); flag != bootFlagMagic {
		return bzImageInfo{}, fmt.Errorf("bzImage missing 0xAA55 boot flag (got %#x)", flag)
	}
	if magic := binary.LittleEndian.Uint32(kernel[bpHeaderMagicOff:]); magic != hdrSMagic {
		return bzImageInfo{}, fmt.Errorf("bzImage missing HdrS magic (got %#x)", magic)
	}
	version := binary.LittleEndian.Uint16(kernel[bpVersionOff:])
	if version < minBootProto {
		return bzImageInfo{}, fmt.Errorf("bzImage boot protocol %#04x too old, need >= %#04x", version, minBootProto)
	}

	setupSects := int(kernel[bpSetupHeaderOff])
	if setupSects == 0 {
		setupSects = 4 // per Linux x86 boot protocol
	}
	payloadOff := (setupSects + 1) * 512
	if payloadOff >= len(kernel) {
		return bzImageInfo{}, fmt.Errorf("bzImage setup_sects (%d) exceeds image size (%d)", setupSects, len(kernel))
	}

	// setup_header ends at 0x202 + byte(jump[1]).
	headerEnd := 0x202 + int(kernel[bpJumpOff+1])
	if headerEnd > payloadOff || headerEnd > bootParamsSize {
		return bzImageInfo{}, fmt.Errorf("bzImage invalid setup header end %#x", headerEnd)
	}

	var xload uint16
	if headerEnd >= bpXLoadFlagsOff+2 {
		xload = binary.LittleEndian.Uint16(kernel[bpXLoadFlagsOff:])
	}
	if version >= proto64Bit && xload&xlfKernel64 == 0 {
		return bzImageInfo{}, errors.New("bzImage does not advertise 64-bit entry (XLF_KERNEL_64 unset)")
	}

	initrdMax := uint32(defaultInitrdMax)
	if headerEnd >= bpInitrdMaxOff+4 {
		if v := binary.LittleEndian.Uint32(kernel[bpInitrdMaxOff:]); v != 0 {
			initrdMax = v
		}
	}
	var cmdlineSize, initSize uint32
	if headerEnd >= bpCmdlineSizeOff+4 {
		cmdlineSize = binary.LittleEndian.Uint32(kernel[bpCmdlineSizeOff:])
	}
	if headerEnd >= bpInitSizeOff+4 {
		initSize = binary.LittleEndian.Uint32(kernel[bpInitSizeOff:])
	}

	return bzImageInfo{
		SetupSects:    setupSects,
		HeaderEnd:     headerEnd,
		PayloadOffset: payloadOff,
		Version:       version,
		InitrdAddrMax: initrdMax,
		CmdlineSize:   cmdlineSize,
		InitSize:      initSize,
		XLoadFlags:    xload,
	}, nil
}

// loadLinuxResult reports where each boot artifact landed in guest RAM.
type loadLinuxResult struct {
	EntryAddr      uint64
	BootParamsAddr uint64
	CmdlineAddr    uint64
	InitrdAddr     uint64
	InitrdSize     uint64
	KernelSize     uint64
}

// loadLinux places a Linux bzImage, command line, optional initramfs,
// and populated boot_params (with E820 memory map) into guest RAM.
// Pure memory operation so the entire boot loader is testable without KVM.
func loadLinux(mem GuestMemory, kernel, initrd []byte, cmdline string) (loadLinuxResult, error) {
	info, err := parseBZImage(kernel)
	if err != nil {
		return loadLinuxResult{}, err
	}

	payload := kernel[info.PayloadOffset:]
	if err := mem.Load(KernelLoadAddr, payload); err != nil {
		return loadLinuxResult{}, fmt.Errorf("load kernel payload: %w", err)
	}

	// Command line (NUL-terminated).
	maxCmd := uint64(MaxCmdlineSize)
	if info.CmdlineSize > 0 && uint64(info.CmdlineSize) < maxCmd {
		maxCmd = uint64(info.CmdlineSize)
	}
	if uint64(len(cmdline)+1) > maxCmd {
		return loadLinuxResult{}, fmt.Errorf("cmdline length %d exceeds limit %d", len(cmdline), maxCmd-1)
	}
	cmdBytes := make([]byte, len(cmdline)+1)
	copy(cmdBytes, cmdline)
	if err := mem.Load(CmdlineAddr, cmdBytes); err != nil {
		return loadLinuxResult{}, fmt.Errorf("load cmdline: %w", err)
	}

	// Place initramfs page-aligned near the top of guest RAM (capped by
	// initrd_addr_max) so in-place kernel decompression at KernelLoadAddr
	// cannot overwrite it.
	var initrdAddr, initrdSize uint64
	if len(initrd) > 0 {
		initrdSize = uint64(len(initrd))
		top := uint64(len(mem))
		if limit := uint64(info.InitrdAddrMax) + 1; limit < top {
			top = limit
		}
		if initrdSize > top {
			return loadLinuxResult{}, fmt.Errorf("initrd (%d bytes) does not fit below %#x", initrdSize, top)
		}
		initrdAddr = (top - initrdSize) &^ 0xFFF

		kernelEnd := KernelLoadAddr + uint64(len(payload))
		if decompEnd := KernelLoadAddr + uint64(info.InitSize); decompEnd > kernelEnd {
			kernelEnd = decompEnd
		}
		if initrdAddr < kernelEnd {
			return loadLinuxResult{}, fmt.Errorf("initrd at %#x overlaps kernel region ending at %#x (increase guest memory)", initrdAddr, kernelEnd)
		}
		if err := mem.Load(initrdAddr, initrd); err != nil {
			return loadLinuxResult{}, fmt.Errorf("load initrd: %w", err)
		}
	}

	// Populate struct boot_params (zero page) at BootParamsAddr.
	var bp [bootParamsSize]byte
	copy(bp[bpSetupHeaderOff:info.HeaderEnd], kernel[bpSetupHeaderOff:info.HeaderEnd])
	bp[bpTypeOfLoaderOff] = loaderUndefined
	bp[bpLoadFlagsOff] |= loadFlagHigh | loadFlagHeap
	binary.LittleEndian.PutUint16(bp[bpHeapEndPtrOff:], defaultHeapEnd)
	binary.LittleEndian.PutUint32(bp[bpCmdLinePtrOff:], uint32(CmdlineAddr))
	binary.LittleEndian.PutUint32(bp[bpRamdiskImageOff:], uint32(initrdAddr))
	binary.LittleEndian.PutUint32(bp[bpRamdiskSizeOff:], uint32(initrdSize))

	// E820 memory map: low RAM, EBDA/VGA hole, extended RAM above 1 MiB.
	entries := [][3]uint64{
		{0, EBDAStart, e820TypeRAM},
		{EBDAStart, KernelLoadAddr - EBDAStart, e820TypeResv},
		{KernelLoadAddr, uint64(len(mem)) - KernelLoadAddr, e820TypeRAM},
	}
	bp[bpE820EntriesOff] = uint8(len(entries))
	for i, e := range entries {
		off := bpE820TableOff + i*e820EntrySize
		binary.LittleEndian.PutUint64(bp[off:], e[0])
		binary.LittleEndian.PutUint64(bp[off+8:], e[1])
		binary.LittleEndian.PutUint32(bp[off+16:], uint32(e[2]))
	}

	if err := mem.Load(BootParamsAddr, bp[:]); err != nil {
		return loadLinuxResult{}, fmt.Errorf("load boot_params: %w", err)
	}

	return loadLinuxResult{
		EntryAddr:      KernelEntry64,
		BootParamsAddr: BootParamsAddr,
		CmdlineAddr:    CmdlineAddr,
		InitrdAddr:     initrdAddr,
		InitrdSize:     initrdSize,
		KernelSize:     uint64(len(payload)),
	}, nil
}

// handleLinuxIO routes one KVM_EXIT_IO for a Linux guest. Returns
// shutdown=true when the guest requests a reset through the i8042
// controller (port 0x64 write 0xFE, used by reboot=k). Legacy probe
// ports (COM2-4, PCI config, CMOS, POST, VGA) return 0xFF on reads and
// drop writes so standard Linux startup probing completes cleanly.
func handleLinuxIO(serial *Serial, exit Exit) (shutdown bool, err error) {
	if exit.IOPort >= serialBase && exit.IOPort <= serialEnd {
		return false, serial.Handle(exit)
	}
	// i8042 keyboard controller reset command (Linux reboot=k).
	if exit.IOPort == 0x64 && exit.IODirection == 1 && len(exit.IOData) > 0 && exit.IOData[0] == 0xFE {
		return true, nil
	}
	// Unattached legacy x86 ports: reads return floating bus (0xFF), writes ignored.
	if exit.IODirection == 0 {
		for i := range exit.IOData {
			exit.IOData[i] = 0xFF
		}
	}
	return false, nil
}

// RunLinux executes a Linux guest until it halts, shuts down, or
// triggers a keyboard controller reset (reboot=k). If bus is non-nil,
// MMIO exits are routed to attached virtio-mmio devices. If in is
// non-nil, host input is forwarded to COM1 RX with IRQ 4 notifications.
func (v *VCPU) RunLinux(vm *VM, bus *virtio.Bus, out io.Writer, in io.Reader) (Exit, error) {
	serial := &Serial{
		Out: out,
		OnIRQ: func() {
			_ = vm.PulseIRQ(serialIRQ)
		},
	}
	return v.runLinuxWithState(vm, bus, serial, "", "", in)
}

func (v *VCPU) runLinuxWithState(vm *VM, bus *virtio.Bus, serial *Serial, diskPath, ctlSocket string, in io.Reader) (Exit, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var ctl *vcpuController
	if ctlSocket != "" {
		ctl = newVCPUController(vm, v, serial, bus, diskPath)
		ctl.setTID(syscall.Gettid())
		defer ctl.markExited()
		cleanup, err := ServeVMCtl(ctlSocket, ctl)
		if err != nil {
			return Exit{}, err
		}
		defer cleanup()
	}

	if in != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			var buf [64]byte
			for {
				n, err := in.Read(buf[:])
				if n > 0 {
					select {
					case <-done:
						return
					default:
						serial.EnqueueInput(buf[:n])
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}

	for {
		if ctl != nil {
			ctl.waitIfPaused()
		}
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
		case ExitIntr:
			continue
		case ExitIO:
			shutdown, err := handleLinuxIO(serial, exit)
			if err != nil {
				return exit, err
			}
			if shutdown {
				return Exit{Reason: ExitShutdown}, nil
			}
		case ExitMMIO:
			off := uint64(runUnionOffset + 8)
			n := uint64(exit.MMIOLen)
			if n > 8 {
				n = 8
			}
			if off+n <= uint64(len(v.run)) {
				data := v.run[off : off+n]
				handled := bus != nil && bus.HandleMMIO(exit.MMIOAddr, data, exit.MMIOWrite)
				if !handled && !exit.MMIOWrite {
					// Unmapped MMIO probes during early boot return all-ones on reads.
					for i := range data {
						data[i] = 0xFF
					}
				}
			}
		case ExitFailEntry:
			return exit, fmt.Errorf("%s: hardware entry failure reason %#x", exit.Reason, exit.HardwareReason)
		case ExitInternalError:
			return exit, fmt.Errorf("%s: suberror %d", exit.Reason, exit.Suberror)
		default:
			return exit, fmt.Errorf("unhandled VM exit %s", exit.Reason)
		}
	}
}

// BootLinux opens /dev/kvm, creates a VM with in-kernel IRQCHIP and PIT,
// loads a Linux bzImage (and optional initramfs), puts vCPU 0 into
// 64-bit long mode with host CPUID, and runs until shutdown or halt.
func BootLinux(cfg LinuxConfig) (Exit, error) {
	memSize := cfg.MemorySize
	if memSize == 0 {
		memSize = DefaultLinuxMemorySize
	}
	cmdline := cfg.Cmdline
	if cmdline == "" {
		cmdline = DefaultLinuxCmdline
	}

	// Validate the bzImage header up front so malformed kernels fail
	// fast even on hosts without /dev/kvm.
	if _, err := parseBZImage(cfg.Kernel); err != nil {
		return Exit{}, err
	}

	k, err := Open()
	if err != nil {
		return Exit{}, err
	}
	defer k.Close()

	vm, err := k.CreateVM(memSize)
	if err != nil {
		return Exit{}, err
	}
	defer vm.Close()

	if err := vm.SetupIRQChipAndPIT(); err != nil {
		return Exit{}, err
	}

	// Stage 4: attach virtio-mmio devices and advertise them on the
	// Linux kernel command line (virtio_mmio.device=4K@0x...:irq).
	bus := virtio.NewBus(vm.Memory, func(irq uint32) {
		_ = vm.PulseIRQ(irq)
	})
	if !cfg.DisableRNG {
		bus.Add(virtio.NewRNG())
	}
	if cfg.DiskPath != "" {
		blk, f, err := virtio.OpenBlkFile(cfg.DiskPath, cfg.DiskReadOnly)
		if err != nil {
			return Exit{}, fmt.Errorf("virtio-blk %s: %w", cfg.DiskPath, err)
		}
		defer f.Close()
		bus.Add(blk)
	}
	if cfg.VsockSocket != "" || cfg.GuestCID != 0 || cfg.EgressProxy != nil {
		vs := virtio.NewVsock(cfg.GuestCID)
		vs.Transport = bus.Add(vs)
		if cfg.EgressProxy != nil {
			ep := cfg.EgressProxy
			vs.ListenHost(proxy.DefaultVsockPort, func(c *virtio.VsockConn) {
				ep.ServeRawStream(c)
			})
		}
		if cfg.VsockSocket != "" {
			cleanup, err := vs.ServeUnixBridge(cfg.VsockSocket, agent.DefaultPort)
			if err != nil {
				return Exit{}, err
			}
			defer cleanup()
		}
	}
	if extra := bus.KernelCmdlineArgs(); extra != "" {
		cmdline = strings.TrimSpace(cmdline + " " + extra)
	}

	loaded, err := loadLinux(vm.Memory, cfg.Kernel, cfg.Initrd, cmdline)
	if err != nil {
		return Exit{}, err
	}

	vcpu, err := vm.CreateVCPU(0)
	if err != nil {
		return Exit{}, err
	}
	defer vcpu.Close()

	if err := vcpu.SetupCPUID(k, 0); err != nil {
		return Exit{}, err
	}
	if err := vcpu.SetupLongMode(vm.Memory, loaded.EntryAddr, loaded.BootParamsAddr); err != nil {
		return Exit{}, err
	}

	serial := &Serial{
		Out: cfg.Out,
		OnIRQ: func() {
			_ = vm.PulseIRQ(serialIRQ)
		},
	}
	return vcpu.runLinuxWithState(vm, bus, serial, cfg.DiskPath, cfg.CtlSocket, cfg.In)
}
