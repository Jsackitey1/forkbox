package virtio

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
)

// Virtio-blk constants (Virtio 1.2 §5.2).
const (
	blkSectorSize = 512
	blkQueueSize  = 128

	// Feature bits.
	blkFeatureRO    uint64 = 1 << 5 // VIRTIO_BLK_F_RO
	blkFeatureFlush uint64 = 1 << 9 // VIRTIO_BLK_F_FLUSH

	// Request types.
	blkTypeIn    uint32 = 0
	blkTypeOut   uint32 = 1
	blkTypeFlush uint32 = 4
	blkTypeGetID uint32 = 8

	// Status bytes.
	blkStatusOK     byte = 0
	blkStatusIOErr  byte = 1
	blkStatusUnsupp byte = 2

	blkHeaderSize = 16
	blkMaxIDLen   = 20
)

// BlockStorage is the backing store for virtio-blk (*os.File satisfies it).
type BlockStorage interface {
	io.ReaderAt
	io.WriterAt
}

// BlockSyncer is an optional interface implemented by *os.File for FLUSH requests.
type BlockSyncer interface {
	Sync() error
}

// Blk implements virtio-blk (Device ID 2) backed by a file or in-memory store.
type Blk struct {
	Storage  BlockStorage
	Size     uint64 // total capacity in bytes (truncated to 512-byte sectors)
	ReadOnly bool
	ID       string
}

// OpenBlkFile opens path as a file-backed virtio-blk device.
func OpenBlkFile(path string, readOnly bool) (*Blk, *os.File, error) {
	flag := os.O_RDWR
	if readOnly {
		flag = os.O_RDONLY
	}
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if st.Size() < blkSectorSize {
		f.Close()
		return nil, nil, errors.New("virtio-blk backing file must be at least 512 bytes")
	}
	return &Blk{
		Storage:  f,
		Size:     uint64(st.Size()),
		ReadOnly: readOnly,
		ID:       "forkbox-blk",
	}, f, nil
}

func (b *Blk) DeviceID() uint32 { return DeviceIDBlk }

func (b *Blk) Features() uint64 {
	var f uint64
	if b.ReadOnly {
		f |= blkFeatureRO
	}
	if _, ok := b.Storage.(BlockSyncer); ok {
		f |= blkFeatureFlush
	}
	return f
}

func (b *Blk) NumQueues() int            { return 1 }
func (b *Blk) QueueMaxSize(_ int) uint16 { return blkQueueSize }
func (b *Blk) OnReset()                  {}

// Config returns the virtio_blk_config space: 64-bit sector capacity.
func (b *Blk) Config() []byte {
	var cfg [8]byte
	binary.LittleEndian.PutUint64(cfg[:], b.Size/blkSectorSize)
	return cfg[:]
}

func (b *Blk) OnQueueNotify(queueIdx int, q *Queue, mem []byte) bool {
	if queueIdx != 0 {
		return false
	}
	raised := false
	for {
		chain, ok, err := q.Pop(mem)
		if err != nil || !ok {
			break
		}
		written := b.handleRequest(chain, mem)
		if err := q.PushUsed(mem, chain.Head, written); err == nil {
			raised = true
		}
	}
	return raised
}

func (b *Blk) handleRequest(chain *Chain, mem []byte) uint32 {
	if chain.WritableLen() < 1 {
		return 0
	}
	readable, err := chain.ReadBytes(mem)
	if err != nil || len(readable) < blkHeaderSize {
		return writeBlkStatus(chain, mem, nil, blkStatusIOErr)
	}

	reqType := binary.LittleEndian.Uint32(readable[0:])
	sector := binary.LittleEndian.Uint64(readable[8:])
	capacity := (b.Size / blkSectorSize) * blkSectorSize

	switch reqType {
	case blkTypeIn:
		dataLen := chain.WritableLen() - 1
		off := sector * blkSectorSize
		if off > capacity || dataLen > capacity-off {
			return writeBlkStatus(chain, mem, nil, blkStatusIOErr)
		}
		buf := make([]byte, dataLen)
		if _, err := b.Storage.ReadAt(buf, int64(off)); err != nil && !errors.Is(err, io.EOF) {
			return writeBlkStatus(chain, mem, nil, blkStatusIOErr)
		}
		return writeBlkStatus(chain, mem, buf, blkStatusOK)

	case blkTypeOut:
		if b.ReadOnly {
			return writeBlkStatus(chain, mem, nil, blkStatusIOErr)
		}
		payload := readable[blkHeaderSize:]
		off := sector * blkSectorSize
		if off > capacity || uint64(len(payload)) > capacity-off {
			return writeBlkStatus(chain, mem, nil, blkStatusIOErr)
		}
		if _, err := b.Storage.WriteAt(payload, int64(off)); err != nil {
			return writeBlkStatus(chain, mem, nil, blkStatusIOErr)
		}
		return writeBlkStatus(chain, mem, nil, blkStatusOK)

	case blkTypeFlush:
		if syncer, ok := b.Storage.(BlockSyncer); ok {
			if err := syncer.Sync(); err != nil {
				return writeBlkStatus(chain, mem, nil, blkStatusIOErr)
			}
		}
		return writeBlkStatus(chain, mem, nil, blkStatusOK)

	case blkTypeGetID:
		id := b.ID
		if len(id) > blkMaxIDLen {
			id = id[:blkMaxIDLen]
		}
		dataLen := chain.WritableLen() - 1
		if uint64(len(id)) > dataLen {
			id = id[:dataLen]
		}
		return writeBlkStatus(chain, mem, []byte(id), blkStatusOK)

	default:
		return writeBlkStatus(chain, mem, nil, blkStatusUnsupp)
	}
}

// writeBlkStatus writes optional response payload followed by the 1-byte
// trailing status descriptor at the very end of the writable region.
func writeBlkStatus(chain *Chain, mem []byte, payload []byte, status byte) uint32 {
	var written uint32
	if len(payload) > 0 {
		n, err := chain.WriteBytes(mem, payload)
		if err != nil {
			return 0
		}
		written = n
	}
	// Write status into the last writable byte of the chain.
	for i := len(chain.Descs) - 1; i >= 0; i-- {
		d := chain.Descs[i]
		if d.Flags&DescFWrite == 0 || d.Len == 0 {
			continue
		}
		pos := d.Addr + uint64(d.Len) - 1
		if checkMemRange(mem, pos, 1) == nil {
			mem[pos] = status
			return written + 1
		}
		break
	}
	return written
}
