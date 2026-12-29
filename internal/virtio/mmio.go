package virtio

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
)

// Virtio-MMIO v2 constants (Virtio 1.2 §4.2.2).
const (
	MMIOMagic    uint32 = 0x74726976 // "virt"
	MMIOVersion  uint32 = 2
	MMIOVendorID uint32 = 0x464F524B // "FORK"
	MMIOSlotSize uint64 = 0x1000     // 4 KiB per device

	// Default MMIO base and first ISA IRQ for Forkbox virtio devices.
	// Sits below the 3.5 GiB low-memory ceiling (0xE0000000) and above
	// typical guest RAM sizes, clear of COM1 (IRQ 4).
	DefaultMMIOBase uint64 = 0xD000_0000
	DefaultFirstIRQ uint32 = 5

	// Standard device IDs (Virtio 1.2 §5).
	DeviceIDBlk   uint32 = 2
	DeviceIDRng   uint32 = 4
	DeviceIDVsock uint32 = 19

	// Common feature bits.
	FeatureVersion1 uint64 = 1 << 32 // VIRTIO_F_VERSION_1 (mandatory for MMIO v2)

	// InterruptStatus bits.
	IntUsedBuffer uint32 = 1 << 0
	IntConfig     uint32 = 1 << 1
)

// Virtio-MMIO register offsets.
const (
	regMagicValue        = 0x000
	regVersion           = 0x004
	regDeviceID          = 0x008
	regVendorID          = 0x00C
	regDeviceFeatures    = 0x010
	regDeviceFeaturesSel = 0x014
	regDriverFeatures    = 0x020
	regDriverFeaturesSel = 0x024
	regQueueSel          = 0x030
	regQueueNumMax       = 0x034
	regQueueNum          = 0x038
	regQueueReady        = 0x044
	regQueueNotify       = 0x050
	regInterruptStatus   = 0x060
	regInterruptACK      = 0x064
	regStatus            = 0x070
	regQueueDescLow      = 0x080
	regQueueDescHigh     = 0x084
	regQueueDriverLow    = 0x090
	regQueueDriverHigh   = 0x094
	regQueueDeviceLow    = 0x0A0
	regQueueDeviceHigh   = 0x0A4
	regConfigGeneration  = 0x0FC
	regConfigSpace       = 0x100
)

// Device is the device-specific backend plugged into an MMIOTransport.
type Device interface {
	DeviceID() uint32
	Features() uint64
	NumQueues() int
	QueueMaxSize(queueIdx int) uint16
	Config() []byte
	OnQueueNotify(queueIdx int, q *Queue, mem []byte) (raiseIRQ bool)
	OnReset()
}

// MMIOTransport implements the Virtio-MMIO v2 register interface around
// a concrete Device.
type MMIOTransport struct {
	BaseAddr uint64
	IRQ      uint32
	Dev      Device
	Mem      []byte
	RaiseIRQ func(irq uint32)

	mu                sync.Mutex
	queues            []*Queue
	deviceFeaturesSel uint32
	driverFeaturesSel uint32
	driverFeatures    uint64
	queueSel          uint32
	status            uint32
	interruptStatus   uint32
	configGen         uint32
}

// NewMMIOTransport wraps dev at guest physical address baseAddr with
// interrupt line irq.
func NewMMIOTransport(baseAddr uint64, irq uint32, dev Device, mem []byte, raiseIRQ func(uint32)) *MMIOTransport {
	queues := make([]*Queue, dev.NumQueues())
	for i := range queues {
		queues[i] = NewQueue(dev.QueueMaxSize(i))
	}
	return &MMIOTransport{
		BaseAddr: baseAddr,
		IRQ:      irq,
		Dev:      dev,
		Mem:      mem,
		RaiseIRQ: raiseIRQ,
		queues:   queues,
	}
}

// Queue returns the virtqueue at index idx (or nil if out of bounds).
func (t *MMIOTransport) Queue(idx int) *Queue {
	t.mu.Lock()
	defer t.mu.Unlock()
	if idx < 0 || idx >= len(t.queues) {
		return nil
	}
	return t.queues[idx]
}

// NotifyUsed marks a used-buffer interrupt pending and pulses the
// transport's IRQ line. Safe for background device goroutines (e.g. vsock RX).
func (t *MMIOTransport) NotifyUsed() {
	t.mu.Lock()
	t.interruptStatus |= IntUsedBuffer
	cb := t.RaiseIRQ
	irq := t.IRQ
	t.mu.Unlock()
	if cb != nil {
		cb(irq)
	}
}

func (t *MMIOTransport) selectedQueueLocked() *Queue {
	if int(t.queueSel) >= len(t.queues) {
		return nil
	}
	return t.queues[t.queueSel]
}

// Read handles a guest MMIO read at byte offset off within the 4 KiB slot.
func (t *MMIOTransport) Read(off uint64, data []byte) {
	for i := range data {
		data[i] = 0
	}
	if off >= regConfigSpace {
		cfg := t.Dev.Config()
		cfgOff := off - regConfigSpace
		if cfgOff < uint64(len(cfg)) {
			copy(data, cfg[cfgOff:])
		}
		return
	}

	t.mu.Lock()
	var v uint32
	switch off {
	case regMagicValue:
		v = MMIOMagic
	case regVersion:
		v = MMIOVersion
	case regDeviceID:
		v = t.Dev.DeviceID()
	case regVendorID:
		v = MMIOVendorID
	case regDeviceFeatures:
		feats := t.Dev.Features() | FeatureVersion1
		if t.deviceFeaturesSel == 0 {
			v = uint32(feats)
		} else if t.deviceFeaturesSel == 1 {
			v = uint32(feats >> 32)
		}
	case regQueueNumMax:
		if q := t.selectedQueueLocked(); q != nil {
			v = uint32(q.MaxSize)
		}
	case regQueueReady:
		if q := t.selectedQueueLocked(); q != nil && q.Ready {
			v = 1
		}
	case regInterruptStatus:
		v = t.interruptStatus
	case regStatus:
		v = t.status
	case regConfigGeneration:
		v = t.configGen
	}
	t.mu.Unlock()

	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], v)
	copy(data, buf[:])
}

// Write handles a guest MMIO write at byte offset off within the 4 KiB slot.
func (t *MMIOTransport) Write(off uint64, data []byte) {
	if off >= regConfigSpace {
		return
	}
	var buf [4]byte
	copy(buf[:], data)
	v := binary.LittleEndian.Uint32(buf[:])

	var notifyQueue *Queue
	var notifyIdx int

	t.mu.Lock()
	switch off {
	case regDeviceFeaturesSel:
		t.deviceFeaturesSel = v
	case regDriverFeaturesSel:
		t.driverFeaturesSel = v
	case regDriverFeatures:
		if t.driverFeaturesSel == 0 {
			t.driverFeatures = (t.driverFeatures & 0xFFFF_FFFF_0000_0000) | uint64(v)
		} else if t.driverFeaturesSel == 1 {
			t.driverFeatures = (t.driverFeatures & 0x0000_0000_FFFF_FFFF) | (uint64(v) << 32)
		}
	case regQueueSel:
		t.queueSel = v
	case regQueueNum:
		if q := t.selectedQueueLocked(); q != nil && v > 0 && v <= uint32(q.MaxSize) {
			q.Size = uint16(v)
		}
	case regQueueReady:
		if q := t.selectedQueueLocked(); q != nil {
			q.Ready = v != 0
		}
	case regQueueNotify:
		if int(v) < len(t.queues) {
			notifyIdx = int(v)
			notifyQueue = t.queues[v]
		}
	case regInterruptACK:
		t.interruptStatus &^= v
	case regStatus:
		if v == 0 {
			t.status = 0
			t.interruptStatus = 0
			t.driverFeatures = 0
			for _, q := range t.queues {
				q.Reset()
			}
			t.Dev.OnReset()
		} else {
			t.status = v
		}
	case regQueueDescLow:
		if q := t.selectedQueueLocked(); q != nil {
			q.DescAddr = (q.DescAddr & 0xFFFF_FFFF_0000_0000) | uint64(v)
		}
	case regQueueDescHigh:
		if q := t.selectedQueueLocked(); q != nil {
			q.DescAddr = (q.DescAddr & 0x0000_0000_FFFF_FFFF) | (uint64(v) << 32)
		}
	case regQueueDriverLow:
		if q := t.selectedQueueLocked(); q != nil {
			q.AvailAddr = (q.AvailAddr & 0xFFFF_FFFF_0000_0000) | uint64(v)
		}
	case regQueueDriverHigh:
		if q := t.selectedQueueLocked(); q != nil {
			q.AvailAddr = (q.AvailAddr & 0x0000_0000_FFFF_FFFF) | (uint64(v) << 32)
		}
	case regQueueDeviceLow:
		if q := t.selectedQueueLocked(); q != nil {
			q.UsedAddr = (q.UsedAddr & 0xFFFF_FFFF_0000_0000) | uint64(v)
		}
	case regQueueDeviceHigh:
		if q := t.selectedQueueLocked(); q != nil {
			q.UsedAddr = (q.UsedAddr & 0x0000_0000_FFFF_FFFF) | (uint64(v) << 32)
		}
	}
	t.mu.Unlock()

	if notifyQueue != nil {
		if t.Dev.OnQueueNotify(notifyIdx, notifyQueue, t.Mem) {
			t.NotifyUsed()
		}
	}
}

// Bus manages a contiguous list of virtio-mmio transports and routes
// KVM_EXIT_MMIO accesses to them.
type Bus struct {
	BaseAddr   uint64
	FirstIRQ   uint32
	Mem        []byte
	RaiseIRQ   func(irq uint32)
	Transports []*MMIOTransport
}

// NewBus creates a virtio-mmio bus rooted at DefaultMMIOBase / DefaultFirstIRQ.
func NewBus(mem []byte, raiseIRQ func(uint32)) *Bus {
	return &Bus{
		BaseAddr: DefaultMMIOBase,
		FirstIRQ: DefaultFirstIRQ,
		Mem:      mem,
		RaiseIRQ: raiseIRQ,
	}
}

// Add registers dev in the next 4 KiB MMIO slot and assigns the next IRQ.
func (b *Bus) Add(dev Device) *MMIOTransport {
	idx := uint64(len(b.Transports))
	addr := b.BaseAddr + idx*MMIOSlotSize
	irq := b.FirstIRQ + uint32(idx)
	t := NewMMIOTransport(addr, irq, dev, b.Mem, b.RaiseIRQ)
	b.Transports = append(b.Transports, t)
	return t
}

// HandleMMIO dispatches a guest MMIO exit. Returns true if the address
// matched a registered virtio-mmio device.
func (b *Bus) HandleMMIO(addr uint64, data []byte, isWrite bool) bool {
	for _, t := range b.Transports {
		if addr >= t.BaseAddr && addr < t.BaseAddr+MMIOSlotSize {
			off := addr - t.BaseAddr
			if isWrite {
				t.Write(off, data)
			} else {
				t.Read(off, data)
			}
			return true
		}
	}
	return false
}

// KernelCmdlineArgs returns the Linux virtio_mmio.device=... arguments
// needed to discover every attached device without ACPI or DeviceTree.
func (b *Bus) KernelCmdlineArgs() string {
	if len(b.Transports) == 0 {
		return ""
	}
	parts := make([]string, len(b.Transports))
	for i, t := range b.Transports {
		parts[i] = fmt.Sprintf("virtio_mmio.device=4K@0x%x:%d", t.BaseAddr, t.IRQ)
	}
	return strings.Join(parts, " ")
}
