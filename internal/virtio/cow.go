package virtio

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// COWDisk layers a per-fork writable overlay on top of a shared,
// read-only base disk image at 512-byte sector granularity. Unmodified
// sectors are read directly from Base; writes copy-up any partial
// sectors and write only to Overlay so many forks share one rootfs.
type COWDisk struct {
	Base    io.ReaderAt
	Overlay BlockStorage
	Size    uint64

	mu    sync.RWMutex
	dirty map[uint64]struct{} // set of dirty 512-byte sector indices
}

// NewCOWDisk wraps a read-only base image with a writable overlay.
func NewCOWDisk(base io.ReaderAt, overlay BlockStorage, size uint64) (*COWDisk, error) {
	if base == nil || overlay == nil {
		return nil, errors.New("cow disk requires both base and overlay storage")
	}
	if size < blkSectorSize {
		return nil, errors.New("cow disk size must be at least 512 bytes")
	}
	return &COWDisk{
		Base:    base,
		Overlay: overlay,
		Size:    size,
		dirty:   make(map[uint64]struct{}),
	}, nil
}

// OpenCOWFiles opens basePath read-only and creates (or truncates) a
// sparse overlay file at overlayPath. Caller closes both returned files.
func OpenCOWFiles(basePath, overlayPath string) (*COWDisk, *os.File, *os.File, error) {
	baseFile, err := os.Open(basePath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open base disk %s: %w", basePath, err)
	}
	st, err := baseFile.Stat()
	if err != nil {
		baseFile.Close()
		return nil, nil, nil, err
	}
	overlayFile, err := os.OpenFile(overlayPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		baseFile.Close()
		return nil, nil, nil, fmt.Errorf("create overlay disk %s: %w", overlayPath, err)
	}
	disk, err := NewCOWDisk(baseFile, overlayFile, uint64(st.Size()))
	if err != nil {
		overlayFile.Close()
		baseFile.Close()
		return nil, nil, nil, err
	}
	return disk, baseFile, overlayFile, nil
}

// DirtySectors returns the number of 512-byte sectors written to the overlay.
func (c *COWDisk) DirtySectors() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.dirty)
}

// DirtyBytes returns the total byte footprint of sectors dirtied in the overlay.
func (c *COWDisk) DirtyBytes() uint64 {
	return uint64(c.DirtySectors()) * blkSectorSize
}

// ReadAt serves dirty sectors from Overlay and clean sectors from Base.
func (c *COWDisk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || uint64(off) >= c.Size {
		return 0, io.EOF
	}
	if uint64(off)+uint64(len(p)) > c.Size {
		p = p[:c.Size-uint64(off)]
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	total := 0
	for total < len(p) {
		pos := uint64(off) + uint64(total)
		sec := pos / blkSectorSize
		inSec := pos % blkSectorSize
		chunk := int(blkSectorSize - inSec)
		if rem := len(p) - total; chunk > rem {
			chunk = rem
		}

		src := c.Base
		if _, ok := c.dirty[sec]; ok {
			src = c.Overlay
		}
		n, err := src.ReadAt(p[total:total+chunk], int64(pos))
		total += n
		if err != nil && !errors.Is(err, io.EOF) {
			return total, err
		}
		if n < chunk {
			// Zero-fill trailing sparse bytes if underlying file is shorter.
			clear(p[total : total+(chunk-n)])
			total += chunk - n
		}
	}
	return total, nil
}

// WriteAt copies up any partially written clean sectors from Base,
// writes p into Overlay, and marks all touched sectors dirty.
func (c *COWDisk) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || uint64(off)+uint64(len(p)) > c.Size {
		return 0, fmt.Errorf("cow write [%d, %d) out of disk bounds (%d)", off, off+int64(len(p)), c.Size)
	}
	if len(p) == 0 {
		return 0, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	total := 0
	var secBuf [blkSectorSize]byte
	for total < len(p) {
		pos := uint64(off) + uint64(total)
		sec := pos / blkSectorSize
		inSec := pos % blkSectorSize
		chunk := int(blkSectorSize - inSec)
		if rem := len(p) - total; chunk > rem {
			chunk = rem
		}

		// Copy-up from Base on partial writes to an untouched sector.
		if _, ok := c.dirty[sec]; !ok && (inSec != 0 || chunk < blkSectorSize) {
			clear(secBuf[:])
			_, err := c.Base.ReadAt(secBuf[:], int64(sec*blkSectorSize))
			if err != nil && !errors.Is(err, io.EOF) {
				return total, err
			}
			copy(secBuf[inSec:inSec+uint64(chunk)], p[total:total+chunk])
			if _, err := c.Overlay.WriteAt(secBuf[:], int64(sec*blkSectorSize)); err != nil {
				return total, err
			}
		} else {
			if _, err := c.Overlay.WriteAt(p[total:total+chunk], int64(pos)); err != nil {
				return total, err
			}
		}
		c.dirty[sec] = struct{}{}
		total += chunk
	}
	return total, nil
}

// Sync flushes the overlay storage if it supports Sync.
func (c *COWDisk) Sync() error {
	if syncer, ok := c.Overlay.(BlockSyncer); ok {
		return syncer.Sync()
	}
	return nil
}
