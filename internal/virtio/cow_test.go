package virtio

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestCOWDiskIsolationAndCopyUp(t *testing.T) {
	baseData := make([]byte, 4096) // 8 sectors
	for i := range baseData {
		baseData[i] = byte(i / blkSectorSize) // sector s filled with byte s
	}
	baseSnap := append([]byte(nil), baseData...)
	base := &memDisk{data: baseData}

	ovA := &memDisk{data: make([]byte, len(baseData))}
	ovB := &memDisk{data: make([]byte, len(baseData))}
	cowA, err := NewCOWDisk(base, ovA, uint64(len(baseData)))
	if err != nil {
		t.Fatal(err)
	}
	cowB, err := NewCOWDisk(base, ovB, uint64(len(baseData)))
	if err != nil {
		t.Fatal(err)
	}

	// Fork A writes full sector 1 and a partial unaligned slice inside sector 3 (triggers copy-up).
	sec1A := bytes.Repeat([]byte{0xAA}, blkSectorSize)
	if _, err := cowA.WriteAt(sec1A, blkSectorSize); err != nil {
		t.Fatal(err)
	}
	if _, err := cowA.WriteAt([]byte("PARTIAL"), 3*blkSectorSize+10); err != nil {
		t.Fatal(err)
	}

	// Fork B writes different bytes into sector 1.
	sec1B := bytes.Repeat([]byte{0xBB}, blkSectorSize)
	if _, err := cowB.WriteAt(sec1B, blkSectorSize); err != nil {
		t.Fatal(err)
	}

	// Base must remain completely untouched.
	if !bytes.Equal(base.data, baseSnap) {
		t.Fatal("shared read-only base disk was mutated")
	}

	// Verify dirty counts.
	if cowA.DirtySectors() != 2 || cowA.DirtyBytes() != 2*blkSectorSize {
		t.Errorf("cowA dirty = %d sectors (%d bytes), want 2 (%d)", cowA.DirtySectors(), cowA.DirtyBytes(), 2*blkSectorSize)
	}
	if cowB.DirtySectors() != 1 {
		t.Errorf("cowB dirty = %d sectors, want 1", cowB.DirtySectors())
	}

	// Verify Fork A sees its sector 1, its copied-up sector 3, and clean sector 0.
	buf := make([]byte, blkSectorSize)
	if _, err := cowA.ReadAt(buf, 0); err != nil || !bytes.Equal(buf, bytes.Repeat([]byte{0}, blkSectorSize)) {
		t.Fatalf("cowA clean sector 0 mismatch: err=%v", err)
	}
	if _, err := cowA.ReadAt(buf, blkSectorSize); err != nil || !bytes.Equal(buf, sec1A) {
		t.Fatalf("cowA dirty sector 1 mismatch: err=%v", err)
	}
	if _, err := cowA.ReadAt(buf, 3*blkSectorSize); err != nil {
		t.Fatal(err)
	}
	if string(buf[10:17]) != "PARTIAL" || buf[0] != 3 || buf[blkSectorSize-1] != 3 {
		t.Fatalf("cowA partial copy-up sector 3 corrupted: head=%d mid=%q tail=%d", buf[0], buf[10:17], buf[blkSectorSize-1])
	}

	// Fork B sees its own sector 1 and untouched sector 3 from Base.
	if _, err := cowB.ReadAt(buf, blkSectorSize); err != nil || !bytes.Equal(buf, sec1B) {
		t.Fatalf("cowB dirty sector 1 mismatch: err=%v", err)
	}
	if _, err := cowB.ReadAt(buf, 3*blkSectorSize); err != nil || !bytes.Equal(buf, bytes.Repeat([]byte{3}, blkSectorSize)) {
		t.Fatalf("cowB clean sector 3 mismatch: err=%v", err)
	}
}

func TestCOWDiskFileBacked(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.img")
	overlayPath := filepath.Join(dir, "fork0.overlay")
	if err := os.WriteFile(basePath, bytes.Repeat([]byte("Z"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}

	cow, bf, of, err := OpenCOWFiles(basePath, overlayPath)
	if err != nil {
		t.Fatal(err)
	}
	defer bf.Close()
	defer of.Close()

	if _, err := cow.WriteAt([]byte("hello-cow"), 512); err != nil {
		t.Fatal(err)
	}
	if err := cow.Sync(); err != nil {
		t.Fatal(err)
	}

	got := make([]byte, 9)
	if _, err := cow.ReadAt(got, 512); err != nil || string(got) != "hello-cow" {
		t.Fatalf("file-backed COW read = (%q, %v)", got, err)
	}
}

func TestTransportSnapshotRestoreAndVsockReset(t *testing.T) {
	mem := make([]byte, 128<<10)
	bus := NewBus(mem, nil)
	rngT := bus.Add(NewRNG())
	vs := NewVsock(3)
	vsT := bus.Add(vs)
	vs.Transport = vsT

	setupTestRing(mem, rngT, 0, 16, 0x1000)
	setupTestRing(mem, vsT, vsockQueueEvent, 8, 0x5000)
	writeReg(vsT, regStatus, 0x0F)

	snaps := bus.Snapshot()
	if len(snaps) != 2 {
		t.Fatalf("len(snaps) = %d, want 2", len(snaps))
	}

	// Restore into a fresh bus with a new guest CID (11) and verify eventq reset.
	irqFired := false
	bus2 := NewBus(mem, func(uint32) { irqFired = true })
	rngT2 := bus2.AddAt(snaps[0].BaseAddr, snaps[0].IRQ, NewRNG())
	if err := rngT2.Restore(snaps[0]); err != nil {
		t.Fatal(err)
	}
	// Device ID mismatch must be rejected.
	if err := rngT2.Restore(snaps[1]); err == nil {
		t.Error("expected device ID mismatch error on restore")
	}

	vs2 := NewVsock(11)
	vsT2 := bus2.AddAt(snaps[1].BaseAddr, snaps[1].IRQ, vs2)
	vs2.Transport = vsT2
	if err := vsT2.Restore(snaps[1]); err != nil {
		t.Fatal(err)
	}
	if readReg(vsT2, regStatus) != 0x0F {
		t.Errorf("restored status = %#x, want 0x0F", readReg(vsT2, regStatus))
	}

	// Guest posts a 4-byte writable buffer on eventq; EmitTransportReset writes event ID 0.
	evRing := &testRing{
		mem:       mem,
		transport: vsT2,
		queueIdx:  vsockQueueEvent,
		size:      8,
		descAddr:  0x5000,
		availAddr: 0x6000,
		usedAddr:  0x7000,
	}
	evBuf := uint64(0x9000)
	binary.LittleEndian.PutUint32(mem[evBuf:], 0xDEADBEEF)
	evRing.putDesc(0, evBuf, 4, DescFWrite, 0)
	evRing.pushAvail(0)

	if !vs2.EmitTransportReset() {
		t.Fatal("EmitTransportReset returned false")
	}
	if !irqFired {
		t.Error("expected IRQ after EmitTransportReset")
	}
	_, written, ok := evRing.popUsed()
	if !ok || written != 4 {
		t.Fatalf("eventq popUsed = (%d, %v), want (4, true)", written, ok)
	}
	if got := binary.LittleEndian.Uint32(mem[evBuf:]); got != VsockEventTransportReset {
		t.Errorf("vsock event id = %d, want %d", got, VsockEventTransportReset)
	}
}
