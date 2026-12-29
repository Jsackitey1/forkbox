// Package virtio implements Forkbox Stage 4: a virtio-mmio v2 transport,
// split virtqueues, and minimal devices (virtio-rng, virtio-blk, and
// virtio-vsock) using only the Go standard library.
package virtio

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Split virtqueue descriptor flags (Virtio 1.2 §2.7.5).
const (
	DescFNext     uint16 = 1 << 0 // buffer continues via Next field
	DescFWrite    uint16 = 1 << 1 // device writes (guest reads); clear means device reads
	DescFIndirect uint16 = 1 << 2 // descriptor contains a table of indirect descriptors
)

const (
	descEntrySize = 16 // sizeof(struct virtq_desc)
	usedElemSize  = 8  // sizeof(struct virtq_used_elem)
)

// Descriptor is one entry from a guest split virtqueue descriptor table.
type Descriptor struct {
	Addr  uint64
	Len   uint32
	Flags uint16
	Next  uint16
}

// Chain is one popped descriptor chain from the available ring.
type Chain struct {
	Head  uint16
	Descs []Descriptor
}

// ReadBytes copies all readable (non-DescFWrite) descriptors in the chain
// into a single byte slice, checking bounds against mem.
func (c *Chain) ReadBytes(mem []byte) ([]byte, error) {
	var total uint64
	for _, d := range c.Descs {
		if d.Flags&DescFWrite != 0 {
			continue
		}
		if err := checkMemRange(mem, d.Addr, uint64(d.Len)); err != nil {
			return nil, err
		}
		total += uint64(d.Len)
	}
	out := make([]byte, 0, total)
	for _, d := range c.Descs {
		if d.Flags&DescFWrite != 0 {
			continue
		}
		out = append(out, mem[d.Addr:d.Addr+uint64(d.Len)]...)
	}
	return out, nil
}

// WritableLen returns the total byte capacity across all device-writable
// descriptors in the chain.
func (c *Chain) WritableLen() uint64 {
	var total uint64
	for _, d := range c.Descs {
		if d.Flags&DescFWrite != 0 {
			total += uint64(d.Len)
		}
	}
	return total
}

// WriteBytes copies src across the device-writable (DescFWrite) descriptors
// in order and returns the number of bytes written.
func (c *Chain) WriteBytes(mem []byte, src []byte) (uint32, error) {
	var written uint32
	rem := src
	for _, d := range c.Descs {
		if d.Flags&DescFWrite == 0 || len(rem) == 0 {
			continue
		}
		if err := checkMemRange(mem, d.Addr, uint64(d.Len)); err != nil {
			return written, err
		}
		n := copy(mem[d.Addr:d.Addr+uint64(d.Len)], rem)
		rem = rem[n:]
		written += uint32(n)
	}
	return written, nil
}

func checkMemRange(mem []byte, addr, length uint64) error {
	if addr > uint64(len(mem)) || length > uint64(len(mem))-addr {
		return fmt.Errorf("virtqueue range [%#x, %#x) outside guest RAM (%d bytes)",
			addr, addr+length, len(mem))
	}
	return nil
}

// Queue holds the host-side state of one split virtqueue.
type Queue struct {
	MaxSize   uint16
	Size      uint16
	Ready     bool
	DescAddr  uint64
	AvailAddr uint64
	UsedAddr  uint64
	NextAvail uint16
}

// NewQueue returns a queue with the given maximum ring size (must be a
// power of two).
func NewQueue(maxSize uint16) *Queue {
	return &Queue{MaxSize: maxSize, Size: maxSize}
}

// Reset clears driver-configured addresses and ring indices.
func (q *Queue) Reset() {
	q.Size = q.MaxSize
	q.Ready = false
	q.DescAddr = 0
	q.AvailAddr = 0
	q.UsedAddr = 0
	q.NextAvail = 0
}

// Pop consumes the next available descriptor chain from guest memory.
// Returns (nil, false, nil) when the available ring has no new entries.
func (q *Queue) Pop(mem []byte) (*Chain, bool, error) {
	if !q.Ready || q.Size == 0 {
		return nil, false, nil
	}
	availHeaderLen := uint64(4) + uint64(q.Size)*2
	if err := checkMemRange(mem, q.AvailAddr, availHeaderLen); err != nil {
		return nil, false, fmt.Errorf("avail ring: %w", err)
	}
	availIdx := binary.LittleEndian.Uint16(mem[q.AvailAddr+2:])
	if availIdx == q.NextAvail {
		return nil, false, nil
	}

	ringSlot := q.NextAvail % q.Size
	head := binary.LittleEndian.Uint16(mem[q.AvailAddr+4+uint64(ringSlot)*2:])
	if head >= q.Size {
		return nil, false, fmt.Errorf("avail ring head %d out of range [0, %d)", head, q.Size)
	}

	descTableLen := uint64(q.Size) * descEntrySize
	if err := checkMemRange(mem, q.DescAddr, descTableLen); err != nil {
		return nil, false, fmt.Errorf("desc table: %w", err)
	}

	var descs []Descriptor
	idx := head
	for steps := uint16(0); ; steps++ {
		if steps >= q.Size {
			return nil, false, errors.New("virtqueue descriptor chain contains a cycle")
		}
		if idx >= q.Size {
			return nil, false, fmt.Errorf("descriptor next index %d out of range [0, %d)", idx, q.Size)
		}
		off := q.DescAddr + uint64(idx)*descEntrySize
		d := Descriptor{
			Addr:  binary.LittleEndian.Uint64(mem[off:]),
			Len:   binary.LittleEndian.Uint32(mem[off+8:]),
			Flags: binary.LittleEndian.Uint16(mem[off+12:]),
			Next:  binary.LittleEndian.Uint16(mem[off+14:]),
		}
		if d.Flags&DescFIndirect != 0 {
			indirect, err := readIndirectDescs(mem, d)
			if err != nil {
				return nil, false, err
			}
			descs = append(descs, indirect...)
		} else {
			if err := checkMemRange(mem, d.Addr, uint64(d.Len)); err != nil {
				return nil, false, err
			}
			descs = append(descs, d)
		}
		if d.Flags&DescFNext == 0 {
			break
		}
		idx = d.Next
	}

	q.NextAvail++
	return &Chain{Head: head, Descs: descs}, true, nil
}

func readIndirectDescs(mem []byte, table Descriptor) ([]Descriptor, error) {
	if table.Len == 0 || table.Len%descEntrySize != 0 {
		return nil, fmt.Errorf("invalid indirect descriptor table length %d", table.Len)
	}
	if err := checkMemRange(mem, table.Addr, uint64(table.Len)); err != nil {
		return nil, fmt.Errorf("indirect desc table: %w", err)
	}
	count := uint16(table.Len / descEntrySize)
	var out []Descriptor
	idx := uint16(0)
	for steps := uint16(0); ; steps++ {
		if steps >= count {
			return nil, errors.New("indirect descriptor table contains a cycle")
		}
		if idx >= count {
			return nil, fmt.Errorf("indirect descriptor index %d out of range [0, %d)", idx, count)
		}
		off := table.Addr + uint64(idx)*descEntrySize
		d := Descriptor{
			Addr:  binary.LittleEndian.Uint64(mem[off:]),
			Len:   binary.LittleEndian.Uint32(mem[off+8:]),
			Flags: binary.LittleEndian.Uint16(mem[off+12:]),
			Next:  binary.LittleEndian.Uint16(mem[off+14:]),
		}
		if err := checkMemRange(mem, d.Addr, uint64(d.Len)); err != nil {
			return nil, err
		}
		out = append(out, d)
		if d.Flags&DescFNext == 0 {
			break
		}
		idx = d.Next
	}
	return out, nil
}

// PushUsed appends a completed descriptor chain to the used ring and
// advances used.idx.
func (q *Queue) PushUsed(mem []byte, head uint16, written uint32) error {
	if !q.Ready || q.Size == 0 {
		return errors.New("virtqueue is not ready")
	}
	usedLen := uint64(4) + uint64(q.Size)*usedElemSize
	if err := checkMemRange(mem, q.UsedAddr, usedLen); err != nil {
		return fmt.Errorf("used ring: %w", err)
	}
	usedIdx := binary.LittleEndian.Uint16(mem[q.UsedAddr+2:])
	slot := usedIdx % q.Size
	elemOff := q.UsedAddr + 4 + uint64(slot)*usedElemSize
	binary.LittleEndian.PutUint32(mem[elemOff:], uint32(head))
	binary.LittleEndian.PutUint32(mem[elemOff+4:], written)
	binary.LittleEndian.PutUint16(mem[q.UsedAddr+2:], usedIdx+1)
	return nil
}
