package virtio

import "fmt"

// QueueState is the JSON-serializable snapshot of one split virtqueue.
type QueueState struct {
	MaxSize   uint16 `json:"max_size"`
	Size      uint16 `json:"size"`
	Ready     bool   `json:"ready"`
	DescAddr  uint64 `json:"desc_addr"`
	AvailAddr uint64 `json:"avail_addr"`
	UsedAddr  uint64 `json:"used_addr"`
	NextAvail uint16 `json:"next_avail"`
}

// TransportState is the JSON-serializable snapshot of one virtio-mmio
// device slot. Restored into a fresh transport with identical BaseAddr
// and IRQ so the guest driver resumes without reprobing.
type TransportState struct {
	BaseAddr          uint64       `json:"base_addr"`
	IRQ               uint32       `json:"irq"`
	DeviceID          uint32       `json:"device_id"`
	DeviceFeaturesSel uint32       `json:"device_features_sel"`
	DriverFeaturesSel uint32       `json:"driver_features_sel"`
	DriverFeatures    uint64       `json:"driver_features"`
	QueueSel          uint32       `json:"queue_sel"`
	Status            uint32       `json:"status"`
	InterruptStatus   uint32       `json:"interrupt_status"`
	ConfigGen         uint32       `json:"config_gen"`
	Queues            []QueueState `json:"queues"`
}

// Snapshot captures the transport's MMIO register and virtqueue state.
func (t *MMIOTransport) Snapshot() TransportState {
	t.mu.Lock()
	defer t.mu.Unlock()

	qs := make([]QueueState, len(t.queues))
	for i, q := range t.queues {
		qs[i] = QueueState{
			MaxSize:   q.MaxSize,
			Size:      q.Size,
			Ready:     q.Ready,
			DescAddr:  q.DescAddr,
			AvailAddr: q.AvailAddr,
			UsedAddr:  q.UsedAddr,
			NextAvail: q.NextAvail,
		}
	}
	return TransportState{
		BaseAddr:          t.BaseAddr,
		IRQ:               t.IRQ,
		DeviceID:          t.Dev.DeviceID(),
		DeviceFeaturesSel: t.deviceFeaturesSel,
		DriverFeaturesSel: t.driverFeaturesSel,
		DriverFeatures:    t.driverFeatures,
		QueueSel:          t.queueSel,
		Status:            t.status,
		InterruptStatus:   t.interruptStatus,
		ConfigGen:         t.configGen,
		Queues:            qs,
	}
}

// Restore loads a saved TransportState into t.
func (t *MMIOTransport) Restore(st TransportState) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if st.DeviceID != t.Dev.DeviceID() {
		return fmt.Errorf("virtio restore: device ID mismatch (snapshot %d, transport %d)", st.DeviceID, t.Dev.DeviceID())
	}
	if len(st.Queues) != len(t.queues) {
		return fmt.Errorf("virtio restore: queue count mismatch (snapshot %d, transport %d)", len(st.Queues), len(t.queues))
	}
	t.deviceFeaturesSel = st.DeviceFeaturesSel
	t.driverFeaturesSel = st.DriverFeaturesSel
	t.driverFeatures = st.DriverFeatures
	t.queueSel = st.QueueSel
	t.status = st.Status
	t.interruptStatus = st.InterruptStatus
	t.configGen = st.ConfigGen
	for i, qs := range st.Queues {
		q := t.queues[i]
		q.MaxSize = qs.MaxSize
		q.Size = qs.Size
		q.Ready = qs.Ready
		q.DescAddr = qs.DescAddr
		q.AvailAddr = qs.AvailAddr
		q.UsedAddr = qs.UsedAddr
		q.NextAvail = qs.NextAvail
	}
	return nil
}

// Snapshot returns the serialized state of every transport on the bus.
func (b *Bus) Snapshot() []TransportState {
	out := make([]TransportState, len(b.Transports))
	for i, t := range b.Transports {
		out[i] = t.Snapshot()
	}
	return out
}

// AddAt registers dev at an explicit BaseAddr and IRQ (used when
// restoring a snapshot so guest addresses and IRQs match identically).
func (b *Bus) AddAt(baseAddr uint64, irq uint32, dev Device) *MMIOTransport {
	t := NewMMIOTransport(baseAddr, irq, dev, b.Mem, b.RaiseIRQ)
	b.Transports = append(b.Transports, t)
	return t
}
