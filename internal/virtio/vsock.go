package virtio

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Virtio-vsock constants (Virtio 1.2 §5.10).
const (
	VsockHostCID         uint64 = 2
	DefaultGuestCID      uint64 = 3
	VsockHdrSize                = 44
	vsockQueueSize       uint16 = 128
	vsockBufAlloc        uint32 = 64 * 1024
	vsockMaxPayloadChunk        = 4096 - VsockHdrSize

	vsockQueueRX    = 0
	vsockQueueTX    = 1
	vsockQueueEvent = 2

	VsockTypeStream uint16 = 1

	VsockOpRequest       uint16 = 1
	VsockOpResponse      uint16 = 2
	VsockOpRST           uint16 = 3
	VsockOpShutdown      uint16 = 4
	VsockOpRW            uint16 = 5
	VsockOpCreditUpdate  uint16 = 6
	VsockOpCreditRequest uint16 = 7

	VsockShutdownRecv uint32 = 1 << 0
	VsockShutdownSend uint32 = 1 << 1

	// VIRTIO_VSOCK_EVENT_TRANSPORT_RESET tells the guest driver to drop
	// pre-snapshot sockets after a VM restore/fork (Virtio 1.2 §5.10.6.7).
	VsockEventTransportReset uint32 = 0
)

// VsockHeader mirrors struct virtio_vsock_hdr (44 bytes, little-endian).
type VsockHeader struct {
	SrcCID   uint64
	DstCID   uint64
	SrcPort  uint32
	DstPort  uint32
	Len      uint32
	Type     uint16
	Op       uint16
	Flags    uint32
	BufAlloc uint32
	FwdCnt   uint32
}

// Marshal encodes h into a 44-byte little-endian slice.
func (h VsockHeader) Marshal() [VsockHdrSize]byte {
	var b [VsockHdrSize]byte
	binary.LittleEndian.PutUint64(b[0:], h.SrcCID)
	binary.LittleEndian.PutUint64(b[8:], h.DstCID)
	binary.LittleEndian.PutUint32(b[16:], h.SrcPort)
	binary.LittleEndian.PutUint32(b[20:], h.DstPort)
	binary.LittleEndian.PutUint32(b[24:], h.Len)
	binary.LittleEndian.PutUint16(b[28:], h.Type)
	binary.LittleEndian.PutUint16(b[30:], h.Op)
	binary.LittleEndian.PutUint32(b[32:], h.Flags)
	binary.LittleEndian.PutUint32(b[36:], h.BufAlloc)
	binary.LittleEndian.PutUint32(b[40:], h.FwdCnt)
	return b
}

// UnmarshalVsockHeader decodes a 44-byte little-endian virtio_vsock_hdr.
func UnmarshalVsockHeader(b []byte) (VsockHeader, error) {
	if len(b) < VsockHdrSize {
		return VsockHeader{}, fmt.Errorf("vsock header too short: %d bytes", len(b))
	}
	return VsockHeader{
		SrcCID:   binary.LittleEndian.Uint64(b[0:]),
		DstCID:   binary.LittleEndian.Uint64(b[8:]),
		SrcPort:  binary.LittleEndian.Uint32(b[16:]),
		DstPort:  binary.LittleEndian.Uint32(b[20:]),
		Len:      binary.LittleEndian.Uint32(b[24:]),
		Type:     binary.LittleEndian.Uint16(b[28:]),
		Op:       binary.LittleEndian.Uint16(b[30:]),
		Flags:    binary.LittleEndian.Uint32(b[32:]),
		BufAlloc: binary.LittleEndian.Uint32(b[36:]),
		FwdCnt:   binary.LittleEndian.Uint32(b[40:]),
	}, nil
}

type vsockPacket struct {
	hdr     VsockHeader
	payload []byte
}

type connKey struct {
	hostPort  uint32
	guestPort uint32
}

// Vsock implements virtio-vsock (Device ID 19) with stream multiplexing
// between the host VMM and a Linux guest (AF_VSOCK).
type Vsock struct {
	GuestCID  uint64
	Transport *MMIOTransport // set after registering on Bus so Dial/Write can flush RX

	mu           sync.Mutex
	nextHostPort uint32
	pendingRX    []vsockPacket
	conns        map[connKey]*VsockConn
	listeners    map[uint32]func(*VsockConn) // hostPort -> handler for guest-initiated streams
}

// NewVsock creates a virtio-vsock device for guestCID (defaults to DefaultGuestCID).
func NewVsock(guestCID uint64) *Vsock {
	if guestCID < 3 {
		guestCID = DefaultGuestCID
	}
	return &Vsock{
		GuestCID:     guestCID,
		nextHostPort: 10000,
		conns:        make(map[connKey]*VsockConn),
		listeners:    make(map[uint32]func(*VsockConn)),
	}
}

// ListenHost registers a host-side handler for guest-initiated AF_VSOCK
// connections targeting (VsockHostCID, hostPort) — e.g. the Stage 6
// host egress proxy on port 5001.
func (v *Vsock) ListenHost(hostPort uint32, handler func(*VsockConn)) {
	v.mu.Lock()
	if handler == nil {
		delete(v.listeners, hostPort)
	} else {
		v.listeners[hostPort] = handler
	}
	v.mu.Unlock()
}

func (v *Vsock) DeviceID() uint32          { return DeviceIDVsock }
func (v *Vsock) Features() uint64          { return 0 }
func (v *Vsock) NumQueues() int            { return 3 }
func (v *Vsock) QueueMaxSize(_ int) uint16 { return vsockQueueSize }

// Config returns the 8-byte virtio_vsock_config (guest_cid).
func (v *Vsock) Config() []byte {
	var cfg [8]byte
	binary.LittleEndian.PutUint64(cfg[:], v.GuestCID)
	return cfg[:]
}

func (v *Vsock) OnReset() {
	v.mu.Lock()
	v.pendingRX = nil
	for k, c := range v.conns {
		c.failLocked(errors.New("virtio-vsock reset"))
		delete(v.conns, k)
	}
	v.mu.Unlock()
}

func (v *Vsock) OnQueueNotify(queueIdx int, q *Queue, mem []byte) bool {
	switch queueIdx {
	case vsockQueueRX:
		v.mu.Lock()
		raised := v.flushRXLocked(q, mem)
		v.mu.Unlock()
		return raised
	case vsockQueueTX:
		return v.handleTX(q, mem)
	default:
		return false
	}
}

func (v *Vsock) handleTX(q *Queue, mem []byte) bool {
	raised := false
	for {
		chain, ok, err := q.Pop(mem)
		if err != nil || !ok {
			break
		}
		raw, err := chain.ReadBytes(mem)
		if err == nil && len(raw) >= VsockHdrSize {
			hdr, err := UnmarshalVsockHeader(raw)
			if err == nil {
				payloadLen := int(hdr.Len)
				if payloadLen > len(raw)-VsockHdrSize {
					payloadLen = len(raw) - VsockHdrSize
				}
				payload := raw[VsockHdrSize : VsockHdrSize+payloadLen]
				v.processGuestPacket(hdr, payload)
			}
		}
		if err := q.PushUsed(mem, chain.Head, 0); err == nil {
			raised = true
		}
	}
	return raised
}

func (v *Vsock) processGuestPacket(hdr VsockHeader, payload []byte) {
	if hdr.Type != VsockTypeStream {
		return
	}
	key := connKey{hostPort: hdr.DstPort, guestPort: hdr.SrcPort}

	v.mu.Lock()
	conn := v.conns[key]
	if conn == nil {
		if hdr.Op == VsockOpRequest {
			if handler := v.listeners[hdr.DstPort]; handler != nil {
				ch := make(chan struct{})
				close(ch)
				conn = &VsockConn{
					vsock:        v,
					key:          key,
					connectCh:    ch,
					connected:    true,
					peerBufAlloc: hdr.BufAlloc,
					peerFwdCnt:   hdr.FwdCnt,
				}
				conn.readCond = sync.NewCond(&v.mu)
				v.conns[key] = conn
				v.enqueueRXLocked(vsockPacket{
					hdr: VsockHeader{
						SrcCID:   VsockHostCID,
						DstCID:   v.GuestCID,
						SrcPort:  hdr.DstPort,
						DstPort:  hdr.SrcPort,
						Type:     VsockTypeStream,
						Op:       VsockOpResponse,
						BufAlloc: vsockBufAlloc,
						FwdCnt:   0,
					},
				})
				v.mu.Unlock()
				v.flushRXIfAttached()
				go handler(conn)
				return
			}
			v.enqueueRXLocked(vsockPacket{
				hdr: VsockHeader{
					SrcCID:  VsockHostCID,
					DstCID:  v.GuestCID,
					SrcPort: hdr.DstPort,
					DstPort: hdr.SrcPort,
					Type:    VsockTypeStream,
					Op:      VsockOpRST,
				},
			})
		}
		v.mu.Unlock()
		v.flushRXIfAttached()
		return
	}

	conn.peerBufAlloc = hdr.BufAlloc
	conn.peerFwdCnt = hdr.FwdCnt

	switch hdr.Op {
	case VsockOpResponse:
		if !conn.connected {
			conn.connected = true
			close(conn.connectCh)
		}
	case VsockOpRST:
		conn.failLocked(errors.New("vsock connection reset by guest"))
		delete(v.conns, key)
	case VsockOpShutdown:
		if hdr.Flags&VsockShutdownSend != 0 {
			conn.peerEOF = true
			conn.readCond.Broadcast()
		}
		if hdr.Flags&VsockShutdownRecv != 0 {
			conn.sendClosed = true
		}
	case VsockOpRW:
		if len(payload) > 0 {
			conn.readBuf.Write(payload)
			conn.fwdCnt += uint32(len(payload))
			conn.readCond.Broadcast()
			// Send a credit update so the guest keeps transmitting smoothly.
			v.enqueueRXLocked(conn.creditPacketLocked(VsockOpCreditUpdate))
		}
	case VsockOpCreditRequest:
		v.enqueueRXLocked(conn.creditPacketLocked(VsockOpCreditUpdate))
	case VsockOpCreditUpdate:
		// Updated peerBufAlloc/peerFwdCnt above.
	}
	v.mu.Unlock()
	v.flushRXIfAttached()
}

func (v *Vsock) enqueueRXLocked(pkt vsockPacket) {
	v.pendingRX = append(v.pendingRX, pkt)
}

func (v *Vsock) flushRXLocked(rxQ *Queue, mem []byte) bool {
	if rxQ == nil || len(v.pendingRX) == 0 {
		return false
	}
	raised := false
	for len(v.pendingRX) > 0 {
		chain, ok, err := rxQ.Pop(mem)
		if err != nil || !ok {
			break
		}
		pkt := v.pendingRX[0]
		avail := chain.WritableLen()
		if avail < VsockHdrSize {
			_ = rxQ.PushUsed(mem, chain.Head, 0)
			raised = true
			continue
		}
		maxPayload := int(avail) - VsockHdrSize
		sendPayload := pkt.payload
		if len(sendPayload) > maxPayload {
			sendPayload = pkt.payload[:maxPayload]
			v.pendingRX[0].payload = pkt.payload[maxPayload:]
		} else {
			v.pendingRX = v.pendingRX[1:]
		}
		pkt.hdr.Len = uint32(len(sendPayload))
		hdrBytes := pkt.hdr.Marshal()
		frame := make([]byte, VsockHdrSize+len(sendPayload))
		copy(frame, hdrBytes[:])
		copy(frame[VsockHdrSize:], sendPayload)
		written, err := chain.WriteBytes(mem, frame)
		if err == nil {
			if err := rxQ.PushUsed(mem, chain.Head, written); err == nil {
				raised = true
			}
		}
	}
	return raised
}

func (v *Vsock) flushRXIfAttached() {
	t := v.Transport
	if t == nil {
		return
	}
	rxQ := t.Queue(vsockQueueRX)
	if rxQ == nil {
		return
	}
	v.mu.Lock()
	raised := v.flushRXLocked(rxQ, t.Mem)
	v.mu.Unlock()
	if raised {
		t.NotifyUsed()
	}
}

// Dial opens a host-initiated stream connection to guestPort on the guest.
func (v *Vsock) Dial(ctx context.Context, guestPort uint32) (*VsockConn, error) {
	v.mu.Lock()
	hostPort := v.nextHostPort
	v.nextHostPort++
	key := connKey{hostPort: hostPort, guestPort: guestPort}
	conn := &VsockConn{
		vsock:     v,
		key:       key,
		connectCh: make(chan struct{}),
	}
	conn.readCond = sync.NewCond(&v.mu)
	v.conns[key] = conn
	v.enqueueRXLocked(vsockPacket{
		hdr: VsockHeader{
			SrcCID:   VsockHostCID,
			DstCID:   v.GuestCID,
			SrcPort:  hostPort,
			DstPort:  guestPort,
			Type:     VsockTypeStream,
			Op:       VsockOpRequest,
			BufAlloc: vsockBufAlloc,
			FwdCnt:   0,
		},
	})
	v.mu.Unlock()
	v.flushRXIfAttached()

	select {
	case <-conn.connectCh:
		v.mu.Lock()
		err := conn.err
		v.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return conn, nil
	case <-ctx.Done():
		_ = conn.Close()
		return nil, ctx.Err()
	}
}

// VsockConn is a bidirectional host-side stream over virtio-vsock.
type VsockConn struct {
	vsock        *Vsock
	key          connKey
	connectCh    chan struct{}
	connected    bool
	readCond     *sync.Cond
	readBuf      bytes.Buffer
	fwdCnt       uint32
	txCnt        uint32
	peerBufAlloc uint32
	peerFwdCnt   uint32
	peerEOF      bool
	sendClosed   bool
	closed       bool
	err          error
}

func (c *VsockConn) creditPacketLocked(op uint16) vsockPacket {
	return vsockPacket{
		hdr: VsockHeader{
			SrcCID:   VsockHostCID,
			DstCID:   c.vsock.GuestCID,
			SrcPort:  c.key.hostPort,
			DstPort:  c.key.guestPort,
			Type:     VsockTypeStream,
			Op:       op,
			BufAlloc: vsockBufAlloc,
			FwdCnt:   c.fwdCnt,
		},
	}
}

func (c *VsockConn) failLocked(err error) {
	if c.err == nil {
		c.err = err
	}
	c.closed = true
	c.peerEOF = true
	c.sendClosed = true
	if !c.connected {
		c.connected = true
		close(c.connectCh)
	}
	c.readCond.Broadcast()
}

// Read blocks until bytes arrive from the guest or the stream closes.
func (c *VsockConn) Read(p []byte) (int, error) {
	c.vsock.mu.Lock()
	defer c.vsock.mu.Unlock()

	for c.readBuf.Len() == 0 {
		if c.err != nil {
			return 0, c.err
		}
		if c.peerEOF || c.closed {
			return 0, io.EOF
		}
		c.readCond.Wait()
	}
	return c.readBuf.Read(p)
}

// Write queues p as RW packets to the guest and flushes the RX virtqueue.
func (c *VsockConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.vsock.mu.Lock()
	if c.closed || c.sendClosed {
		err := c.err
		if err == nil {
			err = io.ErrClosedPipe
		}
		c.vsock.mu.Unlock()
		return 0, err
	}
	total := len(p)
	for len(p) > 0 {
		chunk := p
		if len(chunk) > vsockMaxPayloadChunk {
			chunk = p[:vsockMaxPayloadChunk]
		}
		data := append([]byte(nil), chunk...)
		c.txCnt += uint32(len(data))
		c.vsock.enqueueRXLocked(vsockPacket{
			hdr: VsockHeader{
				SrcCID:   VsockHostCID,
				DstCID:   c.vsock.GuestCID,
				SrcPort:  c.key.hostPort,
				DstPort:  c.key.guestPort,
				Len:      uint32(len(data)),
				Type:     VsockTypeStream,
				Op:       VsockOpRW,
				BufAlloc: vsockBufAlloc,
				FwdCnt:   c.fwdCnt,
			},
			payload: data,
		})
		p = p[len(chunk):]
	}
	c.vsock.mu.Unlock()
	c.vsock.flushRXIfAttached()
	return total, nil
}

// Close terminates the stream and notifies the guest with SHUTDOWN + RST.
func (c *VsockConn) Close() error {
	c.vsock.mu.Lock()
	if c.closed {
		c.vsock.mu.Unlock()
		return nil
	}
	c.closed = true
	c.sendClosed = true
	delete(c.vsock.conns, c.key)
	c.vsock.enqueueRXLocked(vsockPacket{
		hdr: VsockHeader{
			SrcCID:   VsockHostCID,
			DstCID:   c.vsock.GuestCID,
			SrcPort:  c.key.hostPort,
			DstPort:  c.key.guestPort,
			Type:     VsockTypeStream,
			Op:       VsockOpShutdown,
			Flags:    VsockShutdownRecv | VsockShutdownSend,
			BufAlloc: vsockBufAlloc,
			FwdCnt:   c.fwdCnt,
		},
	})
	c.readCond.Broadcast()
	c.vsock.mu.Unlock()
	c.vsock.flushRXIfAttached()
	return nil
}

// EmitTransportReset delivers a VIRTIO_VSOCK_EVENT_TRANSPORT_RESET event
// on queue 2 (eventq) so a restored/forked Linux guest drops stale
// pre-snapshot connections and re-reads config (new guest CID).
func (v *Vsock) EmitTransportReset() bool {
	t := v.Transport
	if t == nil {
		return false
	}
	evQ := t.Queue(vsockQueueEvent)
	if evQ == nil {
		return false
	}
	v.mu.Lock()
	chain, ok, err := evQ.Pop(t.Mem)
	if err != nil || !ok {
		v.mu.Unlock()
		return false
	}
	var ev [4]byte
	binary.LittleEndian.PutUint32(ev[:], VsockEventTransportReset)
	written, err := chain.WriteBytes(t.Mem, ev[:])
	if err == nil {
		err = evQ.PushUsed(t.Mem, chain.Head, written)
	}
	v.mu.Unlock()
	if err != nil {
		return false
	}
	t.NotifyUsed()
	return true
}

// ServeUnixBridge listens on a host Unix domain socket at socketPath and
// forwards each accepted client connection to guestPort over virtio-vsock.
// Returns a cleanup function that closes the listener and removes the socket.
func (v *Vsock) ServeUnixBridge(socketPath string, guestPort uint32) (func() error, error) {
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("vsock bridge listen %s: %w", socketPath, err)
	}

	go func() {
		for {
			uc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(hostConn net.Conn) {
				defer hostConn.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				vc, err := v.Dial(ctx, guestPort)
				cancel()
				if err != nil {
					return
				}
				defer vc.Close()

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(vc, hostConn)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(hostConn, vc)
					done <- struct{}{}
				}()
				<-done
			}(uc)
		}
	}()

	return func() error {
		err := ln.Close()
		_ = os.Remove(socketPath)
		return err
	}, nil
}
