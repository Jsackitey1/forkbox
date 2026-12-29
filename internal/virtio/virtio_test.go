package virtio

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"time"
)

// Helper that lays out a split virtqueue inside guest memory and wires
// it up through MMIO register writes just as Linux's virtio_mmio driver does.
type testRing struct {
	mem       []byte
	transport *MMIOTransport
	queueIdx  uint32
	size      uint16
	descAddr  uint64
	availAddr uint64
	usedAddr  uint64
	availIdx  uint16
	lastUsed  uint16
}

func setupTestRing(mem []byte, t *MMIOTransport, queueIdx uint32, size uint16, base uint64) *testRing {
	r := &testRing{
		mem:       mem,
		transport: t,
		queueIdx:  queueIdx,
		size:      size,
		descAddr:  base,
		availAddr: base + 0x1000,
		usedAddr:  base + 0x2000,
	}
	writeReg(t, regQueueSel, queueIdx)
	writeReg(t, regQueueNum, uint32(size))
	writeReg(t, regQueueDescLow, uint32(r.descAddr))
	writeReg(t, regQueueDescHigh, uint32(r.descAddr>>32))
	writeReg(t, regQueueDriverLow, uint32(r.availAddr))
	writeReg(t, regQueueDriverHigh, uint32(r.availAddr>>32))
	writeReg(t, regQueueDeviceLow, uint32(r.usedAddr))
	writeReg(t, regQueueDeviceHigh, uint32(r.usedAddr>>32))
	writeReg(t, regQueueReady, 1)
	return r
}

func writeReg(t *MMIOTransport, off uint64, val uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], val)
	t.Write(off, b[:])
}

func readReg(t *MMIOTransport, off uint64) uint32 {
	var b [4]byte
	t.Read(off, b[:])
	return binary.LittleEndian.Uint32(b[:])
}

func (r *testRing) putDesc(idx uint16, addr uint64, length uint32, flags, next uint16) {
	off := r.descAddr + uint64(idx)*descEntrySize
	binary.LittleEndian.PutUint64(r.mem[off:], addr)
	binary.LittleEndian.PutUint32(r.mem[off+8:], length)
	binary.LittleEndian.PutUint16(r.mem[off+12:], flags)
	binary.LittleEndian.PutUint16(r.mem[off+14:], next)
}

func (r *testRing) pushAvail(head uint16) {
	slot := r.availIdx % r.size
	binary.LittleEndian.PutUint16(r.mem[r.availAddr+4+uint64(slot)*2:], head)
	r.availIdx++
	binary.LittleEndian.PutUint16(r.mem[r.availAddr+2:], r.availIdx)
	writeReg(r.transport, regQueueNotify, r.queueIdx)
}

func (r *testRing) popUsed() (head uint32, written uint32, ok bool) {
	usedIdx := binary.LittleEndian.Uint16(r.mem[r.usedAddr+2:])
	if usedIdx == r.lastUsed {
		return 0, 0, false
	}
	slot := r.lastUsed % r.size
	off := r.usedAddr + 4 + uint64(slot)*usedElemSize
	head = binary.LittleEndian.Uint32(r.mem[off:])
	written = binary.LittleEndian.Uint32(r.mem[off+4:])
	r.lastUsed++
	return head, written, true
}

func TestMMIOBusRegistersAndCmdline(t *testing.T) {
	mem := make([]byte, 64<<10)
	var irqs []uint32
	bus := NewBus(mem, func(irq uint32) { irqs = append(irqs, irq) })
	rngT := bus.Add(NewRNG())
	vs := NewVsock(5)
	vsT := bus.Add(vs)

	if got := readReg(rngT, regMagicValue); got != MMIOMagic {
		t.Fatalf("magic = %#x, want %#x", got, MMIOMagic)
	}
	if got := readReg(rngT, regVersion); got != MMIOVersion {
		t.Fatalf("version = %d, want %d", got, MMIOVersion)
	}
	if got := readReg(rngT, regDeviceID); got != DeviceIDRng {
		t.Fatalf("rng DeviceID = %d, want %d", got, DeviceIDRng)
	}
	if got := readReg(vsT, regDeviceID); got != DeviceIDVsock {
		t.Fatalf("vsock DeviceID = %d, want %d", got, DeviceIDVsock)
	}
	// Feature bit 32 (VIRTIO_F_VERSION_1) must be set in high features word.
	writeReg(rngT, regDeviceFeaturesSel, 1)
	if hi := readReg(rngT, regDeviceFeatures); hi&1 == 0 {
		t.Fatalf("VIRTIO_F_VERSION_1 not advertised: hi=%#x", hi)
	}

	// Config space read via Bus.HandleMMIO (vsock guest_cid = 5).
	var cidBuf [8]byte
	if !bus.HandleMMIO(vsT.BaseAddr+regConfigSpace, cidBuf[:], false) {
		t.Fatal("Bus.HandleMMIO did not match vsock config space")
	}
	if cid := binary.LittleEndian.Uint64(cidBuf[:]); cid != 5 {
		t.Errorf("guest_cid = %d, want 5", cid)
	}

	// Cmdline args match Linux virtio_mmio.device format.
	wantCmd := "virtio_mmio.device=4K@0xd0000000:5 virtio_mmio.device=4K@0xd0001000:6"
	if got := bus.KernelCmdlineArgs(); got != wantCmd {
		t.Errorf("cmdline = %q, want %q", got, wantCmd)
	}
	_ = irqs
}

func TestVirtioRNG(t *testing.T) {
	mem := make([]byte, 64<<10)
	irqCount := 0
	rng := &RNG{Source: bytes.NewReader([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})}
	tr := NewMMIOTransport(DefaultMMIOBase, 5, rng, mem, func(uint32) { irqCount++ })
	ring := setupTestRing(mem, tr, 0, 16, 0x1000)

	bufAddr := uint64(0x5000)
	ring.putDesc(0, bufAddr, 8, DescFWrite, 0)
	ring.pushAvail(0)

	head, written, ok := ring.popUsed()
	if !ok || head != 0 || written != 8 {
		t.Fatalf("popUsed = (%d, %d, %v), want (0, 8, true)", head, written, ok)
	}
	want := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	if !bytes.Equal(mem[bufAddr:bufAddr+8], want) {
		t.Errorf("rng bytes = %x, want %x", mem[bufAddr:bufAddr+8], want)
	}
	if irqCount != 1 || readReg(tr, regInterruptStatus) != IntUsedBuffer {
		t.Errorf("irqCount=%d intStatus=%#x", irqCount, readReg(tr, regInterruptStatus))
	}
	writeReg(tr, regInterruptACK, IntUsedBuffer)
	if got := readReg(tr, regInterruptStatus); got != 0 {
		t.Errorf("intStatus after ACK = %#x, want 0", got)
	}
}

type memDisk struct {
	data    []byte
	flushed bool
}

func (d *memDisk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(d.data)) {
		return 0, io.EOF
	}
	return copy(p, d.data[off:]), nil
}

func (d *memDisk) WriteAt(p []byte, off int64) (int, error) {
	copy(d.data[off:], p)
	return len(p), nil
}

func (d *memDisk) Sync() error {
	d.flushed = true
	return nil
}

func TestVirtioBlkReadWriteFlushAndRO(t *testing.T) {
	mem := make([]byte, 128<<10)
	disk := &memDisk{data: make([]byte, 4096)} // 8 sectors
	blk := &Blk{Storage: disk, Size: uint64(len(disk.data)), ID: "forkbox-test-disk"}
	tr := NewMMIOTransport(DefaultMMIOBase, 5, blk, mem, nil)
	ring := setupTestRing(mem, tr, 0, 16, 0x1000)

	// Capacity in config space = 8 sectors.
	var capBuf [8]byte
	tr.Read(regConfigSpace, capBuf[:])
	if sectors := binary.LittleEndian.Uint64(capBuf[:]); sectors != 8 {
		t.Fatalf("blk capacity = %d sectors, want 8", sectors)
	}

	hdrAddr := uint64(0x6000)
	dataAddr := uint64(0x7000)
	statusAddr := uint64(0x8000)

	// Write sector 2.
	binary.LittleEndian.PutUint32(mem[hdrAddr:], blkTypeOut)
	binary.LittleEndian.PutUint64(mem[hdrAddr+8:], 2)
	payload := bytes.Repeat([]byte("AB"), 256) // 512 bytes
	copy(mem[dataAddr:], payload)
	mem[statusAddr] = 0xFF
	ring.putDesc(0, hdrAddr, blkHeaderSize, DescFNext, 1)
	ring.putDesc(1, dataAddr, 512, DescFNext, 2)
	ring.putDesc(2, statusAddr, 1, DescFWrite, 0)
	ring.pushAvail(0)

	if _, written, ok := ring.popUsed(); !ok || written != 1 || mem[statusAddr] != blkStatusOK {
		t.Fatalf("write failed: ok=%v written=%d status=%d", ok, written, mem[statusAddr])
	}
	if !bytes.Equal(disk.data[1024:1536], payload) {
		t.Fatal("disk sector 2 contents mismatch after write")
	}

	// Read sector 2 back into a clean buffer.
	clear(mem[dataAddr : dataAddr+512])
	binary.LittleEndian.PutUint32(mem[hdrAddr:], blkTypeIn)
	binary.LittleEndian.PutUint64(mem[hdrAddr+8:], 2)
	mem[statusAddr] = 0xFF
	ring.putDesc(0, hdrAddr, blkHeaderSize, DescFNext, 1)
	ring.putDesc(1, dataAddr, 512, DescFWrite|DescFNext, 2)
	ring.putDesc(2, statusAddr, 1, DescFWrite, 0)
	ring.pushAvail(0)

	if _, written, ok := ring.popUsed(); !ok || written != 513 || mem[statusAddr] != blkStatusOK {
		t.Fatalf("read failed: ok=%v written=%d status=%d", ok, written, mem[statusAddr])
	}
	if !bytes.Equal(mem[dataAddr:dataAddr+512], payload) {
		t.Fatal("guest buffer mismatch after read")
	}

	// Flush request calls Sync().
	binary.LittleEndian.PutUint32(mem[hdrAddr:], blkTypeFlush)
	ring.putDesc(0, hdrAddr, blkHeaderSize, DescFNext, 1)
	ring.putDesc(1, statusAddr, 1, DescFWrite, 0)
	ring.pushAvail(0)
	if _, _, ok := ring.popUsed(); !ok || !disk.flushed || mem[statusAddr] != blkStatusOK {
		t.Fatalf("flush failed: ok=%v flushed=%v status=%d", ok, disk.flushed, mem[statusAddr])
	}

	// Read-only mode rejects OUT writes with IOERR.
	blk.ReadOnly = true
	binary.LittleEndian.PutUint32(mem[hdrAddr:], blkTypeOut)
	binary.LittleEndian.PutUint64(mem[hdrAddr+8:], 0)
	ring.putDesc(0, hdrAddr, blkHeaderSize, DescFNext, 1)
	ring.putDesc(1, dataAddr, 512, DescFNext, 2)
	ring.putDesc(2, statusAddr, 1, DescFWrite, 0)
	ring.pushAvail(0)
	if _, _, ok := ring.popUsed(); !ok || mem[statusAddr] != blkStatusIOErr {
		t.Fatalf("expected IOERR on read-only write, got ok=%v status=%d", ok, mem[statusAddr])
	}
}

func TestVirtioVsockStreamRoundTrip(t *testing.T) {
	mem := make([]byte, 256<<10)
	irqCh := make(chan uint32, 16)
	vs := NewVsock(3)
	tr := NewMMIOTransport(DefaultMMIOBase, 5, vs, mem, func(irq uint32) {
		select {
		case irqCh <- irq:
		default:
		}
	})
	vs.Transport = tr

	rxRing := setupTestRing(mem, tr, vsockQueueRX, 16, 0x1000)
	txRing := setupTestRing(mem, tr, vsockQueueTX, 16, 0x5000)

	// Guest pre-posts 4 writable RX buffers (each 4096 bytes).
	for i := uint16(0); i < 4; i++ {
		rxRing.putDesc(i, 0x10000+uint64(i)*4096, 4096, DescFWrite, 0)
		rxRing.pushAvail(i)
	}

	// Helper: guest sends a packet on TX queue.
	guestSend := func(hdr VsockHeader, payload []byte) {
		t.Helper()
		hdr.Len = uint32(len(payload))
		hb := hdr.Marshal()
		txBuf := uint64(0x20000)
		copy(mem[txBuf:], hb[:])
		copy(mem[txBuf+VsockHdrSize:], payload)
		txRing.putDesc(0, txBuf, uint32(VsockHdrSize+len(payload)), 0, 0)
		txRing.pushAvail(0)
		if _, _, ok := txRing.popUsed(); !ok {
			t.Fatal("TX packet not consumed")
		}
	}

	// Host dials guest port 5000 asynchronously while we act as the guest.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	type dialRes struct {
		conn *VsockConn
		err  error
	}
	dialCh := make(chan dialRes, 1)
	go func() {
		c, err := vs.Dial(ctx, 5000)
		dialCh <- dialRes{c, err}
	}()

	// Wait for the transport IRQ signaling host's REQUEST packet in guest RX ring.
	select {
	case <-irqCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for vsock REQUEST IRQ")
	}
	head, written, ok := rxRing.popUsed()
	if !ok {
		t.Fatal("expected vsock REQUEST in guest RX ring after IRQ")
	}
	reqBuf := mem[0x10000+uint64(head)*4096 : 0x10000+uint64(head)*4096+uint64(written)]
	reqHdr, err := UnmarshalVsockHeader(reqBuf)
	if err != nil {
		t.Fatal(err)
	}
	if reqHdr.Op != VsockOpRequest || reqHdr.DstPort != 5000 || reqHdr.DstCID != 3 {
		t.Fatalf("unexpected REQUEST header: %+v", reqHdr)
	}

	// Guest replies with RESPONSE.
	guestSend(VsockHeader{
		SrcCID:   3,
		DstCID:   VsockHostCID,
		SrcPort:  5000,
		DstPort:  reqHdr.SrcPort,
		Type:     VsockTypeStream,
		Op:       VsockOpResponse,
		BufAlloc: 65536,
	}, nil)

	res := <-dialCh
	if res.err != nil {
		t.Fatalf("Dial failed: %v", res.err)
	}
	conn := res.conn
	defer conn.Close()

	// Host writes "ping", guest receives RW packet on RX ring.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	head, written, ok = rxRing.popUsed()
	if !ok {
		t.Fatal("expected RW packet in RX ring")
	}
	frame := mem[0x10000+uint64(head)*4096 : 0x10000+uint64(head)*4096+uint64(written)]
	rwHdr, err := UnmarshalVsockHeader(frame)
	if err != nil || rwHdr.Op != VsockOpRW || string(frame[VsockHdrSize:]) != "ping" {
		t.Fatalf("unexpected host->guest frame: hdr=%+v payload=%q err=%v", rwHdr, frame[VsockHdrSize:], err)
	}

	// Guest sends "pong" on TX ring, host reads it from VsockConn.
	guestSend(VsockHeader{
		SrcCID:   3,
		DstCID:   VsockHostCID,
		SrcPort:  5000,
		DstPort:  reqHdr.SrcPort,
		Type:     VsockTypeStream,
		Op:       VsockOpRW,
		BufAlloc: 65536,
	}, []byte("pong"))

	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("conn.Read = (%q, %v), want (%q, nil)", buf[:n], err, "pong")
	}
}

func TestQueueCycleProtection(t *testing.T) {
	mem := make([]byte, 32<<10)
	tr := NewMMIOTransport(DefaultMMIOBase, 5, NewRNG(), mem, nil)
	ring := setupTestRing(mem, tr, 0, 4, 0x1000)

	// Self-looping descriptor chain must return an error instead of hanging.
	ring.putDesc(0, 0x5000, 16, DescFNext|DescFWrite, 1)
	ring.putDesc(1, 0x5010, 16, DescFNext|DescFWrite, 0)
	binary.LittleEndian.PutUint16(mem[ring.availAddr+4:], 0)
	binary.LittleEndian.PutUint16(mem[ring.availAddr+2:], 1)

	q := tr.Queue(0)
	if _, _, err := q.Pop(mem); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("expected cycle error, got %v", err)
	}
}

func TestVirtioVsockGuestInitiatedListen(t *testing.T) {
	mem := make([]byte, 256<<10)
	irqCh := make(chan uint32, 16)
	vs := NewVsock(3)
	tr := NewMMIOTransport(DefaultMMIOBase, 5, vs, mem, func(irq uint32) {
		select {
		case irqCh <- irq:
		default:
		}
	})
	vs.Transport = tr

	rxRing := setupTestRing(mem, tr, vsockQueueRX, 16, 0x1000)
	txRing := setupTestRing(mem, tr, vsockQueueTX, 16, 0x5000)

	// Guest pre-posts RX buffers.
	for i := uint16(0); i < 4; i++ {
		rxRing.putDesc(i, 0x10000+uint64(i)*4096, 4096, DescFWrite, 0)
		rxRing.pushAvail(i)
	}

	// Host listens on port 5001 (egress proxy port) and echoes back uppercased bytes.
	handlerDone := make(chan struct{})
	vs.ListenHost(5001, func(c *VsockConn) {
		defer close(handlerDone)
		defer c.Close()
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		_, _ = c.Write([]byte(strings.ToUpper(string(buf[:n]))))
	})

	guestSend := func(hdr VsockHeader, payload []byte) {
		t.Helper()
		hdr.Len = uint32(len(payload))
		hb := hdr.Marshal()
		txBuf := uint64(0x20000)
		copy(mem[txBuf:], hb[:])
		copy(mem[txBuf+VsockHdrSize:], payload)
		txRing.putDesc(0, txBuf, uint32(VsockHdrSize+len(payload)), 0, 0)
		txRing.pushAvail(0)
		if _, _, ok := txRing.popUsed(); !ok {
			t.Fatal("TX packet not consumed")
		}
	}

	// Guest initiates connection to (CID=2, Port=5001).
	guestSend(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 40000, DstPort: 5001,
		Type: VsockTypeStream, Op: VsockOpRequest, BufAlloc: 65536,
	}, nil)

	head, written, ok := rxRing.popUsed()
	if !ok {
		t.Fatal("expected RESPONSE on guest RX ring")
	}
	respHdr, err := UnmarshalVsockHeader(mem[0x10000+uint64(head)*4096 : 0x10000+uint64(head)*4096+uint64(written)])
	if err != nil || respHdr.Op != VsockOpResponse || respHdr.SrcPort != 5001 || respHdr.DstPort != 40000 {
		t.Fatalf("unexpected RESPONSE: %+v err=%v", respHdr, err)
	}

	// Guest sends "hello" and waits for host handler to finish writing "HELLO" + closing.
	guestSend(VsockHeader{
		SrcCID: 3, DstCID: VsockHostCID, SrcPort: 40000, DstPort: 5001,
		Type: VsockTypeStream, Op: VsockOpRW, BufAlloc: 65536,
	}, []byte("hello"))

	select {
	case <-handlerDone:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for host vsock handler")
	}
	_ = irqCh

	foundEcho := false
	for {
		h, w, ok := rxRing.popUsed()
		if !ok {
			break
		}
		frame := mem[0x10000+uint64(h)*4096 : 0x10000+uint64(h)*4096+uint64(w)]
		hdr, err := UnmarshalVsockHeader(frame)
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Op == VsockOpRW {
			if got := string(frame[VsockHdrSize:]); got != "HELLO" {
				t.Fatalf("echo payload = %q, want HELLO", got)
			}
			foundEcho = true
		}
	}
	if !foundEcho {
		t.Fatal("did not find host echo RW packet in guest RX ring")
	}
}
