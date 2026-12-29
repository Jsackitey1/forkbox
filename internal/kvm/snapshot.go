package kvm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Jsackitey1/forkbox/internal/agent"
	"github.com/Jsackitey1/forkbox/internal/proxy"
	"github.com/Jsackitey1/forkbox/internal/virtio"
)

// SnapshotFormatVersion is bumped whenever the on-disk snapshot
// manifest schema changes incompatibly.
const SnapshotFormatVersion = 1

const (
	snapshotManifestFile = "manifest.json"
	snapshotMemoryFile   = "mem.bin"
)

// SnapshotManifest is the versioned metadata file written alongside
// mem.bin in a Forkbox VM snapshot directory.
type SnapshotManifest struct {
	Version      int                     `json:"version"`
	Arch         string                  `json:"arch"`
	CreatedAt    time.Time               `json:"created_at"`
	MemorySize   int                     `json:"memory_size"`
	MemoryFile   string                  `json:"memory_file"`
	MemorySHA256 string                  `json:"memory_sha256"`
	DiskPath     string                  `json:"disk_path,omitempty"`
	VCPU         VCPUSnapshot            `json:"vcpu"`
	IRQChips     []IRQChipSnapshot       `json:"irqchips"`
	PIT          PITSnapshot             `json:"pit"`
	Clock        ClockSnapshot           `json:"clock"`
	Serial       SerialState             `json:"serial"`
	Virtio       []virtio.TransportState `json:"virtio"`
}

// VCPUSnapshot holds vCPU 0 architectural state.
type VCPUSnapshot struct {
	Regs    regs       `json:"regs"`
	SRegs   sregs      `json:"sregs"`
	MPState uint32     `json:"mp_state"`
	LAPIC   []byte     `json:"lapic"` // 1024 bytes
	MSRs    []msrEntry `json:"msrs"`
}

// IRQChipSnapshot holds one in-kernel IRQ chip (0=PIC1, 1=PIC2, 2=IOAPIC).
type IRQChipSnapshot struct {
	ChipID uint32 `json:"chip_id"`
	State  []byte `json:"state"` // 512 bytes
}

// PITSnapshot holds struct kvm_pit_state2.
type PITSnapshot struct {
	Channels [3]pitChannelState `json:"channels"`
	Flags    uint32             `json:"flags"`
}

// ClockSnapshot holds struct kvm_clock_data.
type ClockSnapshot struct {
	Clock uint64 `json:"clock"`
	Flags uint32 `json:"flags"`
}

// WriteSnapshotDir writes manifest.json and mem.bin atomically into dir.
// Pure filesystem operation so snapshot serialization is testable without KVM.
func WriteSnapshotDir(dir string, manifest SnapshotManifest, mem []byte) error {
	if manifest.Version == 0 {
		manifest.Version = SnapshotFormatVersion
	}
	if manifest.Version != SnapshotFormatVersion {
		return fmt.Errorf("unsupported snapshot version %d (want %d)", manifest.Version, SnapshotFormatVersion)
	}
	if len(mem) == 0 || len(mem)%4096 != 0 {
		return fmt.Errorf("snapshot memory size %d must be a positive multiple of 4096", len(mem))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create snapshot dir %s: %w", dir, err)
	}

	memPath := filepath.Join(dir, snapshotMemoryFile)
	if err := os.WriteFile(memPath, mem, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", memPath, err)
	}
	sum := sha256.Sum256(mem)
	manifest.MemorySize = len(mem)
	manifest.MemoryFile = snapshotMemoryFile
	manifest.MemorySHA256 = hex.EncodeToString(sum[:])
	if manifest.Arch == "" {
		manifest.Arch = "amd64"
	}
	if manifest.CreatedAt.IsZero() {
		manifest.CreatedAt = time.Now().UTC()
	}

	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal snapshot manifest: %w", err)
	}
	manifestPath := filepath.Join(dir, snapshotManifestFile)
	if err := os.WriteFile(manifestPath, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", manifestPath, err)
	}
	return nil
}

// ReadSnapshotDir loads and validates manifest.json from dir and
// returns the manifest along with the path to mem.bin.
func ReadSnapshotDir(dir string) (SnapshotManifest, string, error) {
	manifestPath := filepath.Join(dir, snapshotManifestFile)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return SnapshotManifest{}, "", fmt.Errorf("read %s: %w", manifestPath, err)
	}
	var m SnapshotManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return SnapshotManifest{}, "", fmt.Errorf("parse %s: %w", manifestPath, err)
	}
	if m.Version != SnapshotFormatVersion {
		return SnapshotManifest{}, "", fmt.Errorf("unsupported snapshot format version %d (supported: %d)", m.Version, SnapshotFormatVersion)
	}
	if m.MemorySize <= 0 || m.MemorySize%4096 != 0 {
		return SnapshotManifest{}, "", fmt.Errorf("invalid snapshot memory_size %d", m.MemorySize)
	}
	memFile := m.MemoryFile
	if memFile == "" {
		memFile = snapshotMemoryFile
	}
	memPath := filepath.Join(dir, filepath.Base(memFile))
	st, err := os.Stat(memPath)
	if err != nil {
		return SnapshotManifest{}, "", fmt.Errorf("stat snapshot memory %s: %w", memPath, err)
	}
	if int(st.Size()) != m.MemorySize {
		return SnapshotManifest{}, "", fmt.Errorf("snapshot memory size mismatch: file has %d bytes, manifest expects %d", st.Size(), m.MemorySize)
	}
	return m, memPath, nil
}

// CaptureSnapshot reads complete VM, vCPU, interrupt controller, serial,
// and virtio state from a paused VM and writes it into dir.
func CaptureSnapshot(dir string, vm *VM, vcpu *VCPU, serial *Serial, bus *virtio.Bus, diskPath string) (SnapshotManifest, error) {
	r, err := vcpu.getRegs()
	if err != nil {
		return SnapshotManifest{}, fmt.Errorf("KVM_GET_REGS: %w", err)
	}
	sr, err := vcpu.getSRegs()
	if err != nil {
		return SnapshotManifest{}, fmt.Errorf("KVM_GET_SREGS: %w", err)
	}
	mp, err := vcpu.getMPState()
	if err != nil {
		return SnapshotManifest{}, fmt.Errorf("KVM_GET_MP_STATE: %w", err)
	}
	lapic, err := vcpu.getLAPIC()
	if err != nil {
		return SnapshotManifest{}, fmt.Errorf("KVM_GET_LAPIC: %w", err)
	}
	msrs, err := vcpu.getMSRs(savedMSRIndices)
	if err != nil {
		return SnapshotManifest{}, fmt.Errorf("KVM_GET_MSRS: %w", err)
	}

	chips := make([]IRQChipSnapshot, 3)
	for id := uint32(0); id < 3; id++ {
		c, err := vm.getIRQChip(id)
		if err != nil {
			return SnapshotManifest{}, fmt.Errorf("KVM_GET_IRQCHIP(%d): %w", id, err)
		}
		buf := make([]byte, len(c.Chip))
		copy(buf, c.Chip[:])
		chips[id] = IRQChipSnapshot{ChipID: id, State: buf}
	}

	pit, err := vm.getPIT2()
	if err != nil {
		return SnapshotManifest{}, fmt.Errorf("KVM_GET_PIT2: %w", err)
	}
	clk, err := vm.getClock()
	if err != nil {
		return SnapshotManifest{}, fmt.Errorf("KVM_GET_CLOCK: %w", err)
	}

	lapicBytes := make([]byte, len(lapic.Regs))
	copy(lapicBytes, lapic.Regs[:])

	manifest := SnapshotManifest{
		Version:    SnapshotFormatVersion,
		Arch:       "amd64",
		CreatedAt:  time.Now().UTC(),
		MemorySize: len(vm.Memory),
		DiskPath:   diskPath,
		VCPU: VCPUSnapshot{
			Regs:    r,
			SRegs:   sr,
			MPState: mp.State,
			LAPIC:   lapicBytes,
			MSRs:    msrs,
		},
		IRQChips: chips,
		PIT:      PITSnapshot{Channels: pit.Channels, Flags: pit.Flags},
		Clock:    ClockSnapshot{Clock: clk.Clock, Flags: clk.Flags},
		Serial:   serial.Snapshot(),
	}
	if bus != nil {
		manifest.Virtio = bus.Snapshot()
	}

	if err := WriteSnapshotDir(dir, manifest, vm.Memory); err != nil {
		return SnapshotManifest{}, err
	}
	return manifest, nil
}

// RestoreConfig configures restoring or forking a VM from a snapshot directory.
type RestoreConfig struct {
	SnapshotDir string
	VsockSocket string       // fresh host Unix bridge socket for this clone
	CtlSocket   string       // optional VMM control socket for pause/resume/snapshot
	EgressProxy *proxy.Proxy // optional host egress proxy attached on vsock port 5001
	GuestCID    uint64       // unique guest CID for this clone (defaults to DefaultGuestCID)
	DiskBase    string       // override base disk path (defaults to manifest.DiskPath)
	DiskOverlay string       // per-fork CoW disk overlay file path
	Out         io.Writer
	In          io.Reader
}

// RestoreVM loads a versioned snapshot directory, maps mem.bin with
// MAP_PRIVATE for copy-on-write sharing across forks, restores KVM and
// virtio device state with clone-unique RNG/vsock/CoW-disk resources,
// and runs the VM until shutdown.
func RestoreVM(cfg RestoreConfig) (Exit, error) {
	if cfg.SnapshotDir == "" {
		return Exit{}, errors.New("restore: snapshot directory is required")
	}
	manifest, memPath, err := ReadSnapshotDir(cfg.SnapshotDir)
	if err != nil {
		return Exit{}, err
	}

	memFile, err := os.Open(memPath)
	if err != nil {
		return Exit{}, fmt.Errorf("open snapshot memory %s: %w", memPath, err)
	}
	defer memFile.Close()

	k, err := Open()
	if err != nil {
		return Exit{}, err
	}
	defer k.Close()

	vm, err := k.CreateVMFromMemoryFile(memFile, manifest.MemorySize)
	if err != nil {
		return Exit{}, err
	}
	defer vm.Close()

	if err := vm.SetupIRQChipAndPIT(); err != nil {
		return Exit{}, err
	}

	// Restore in-kernel IRQ chips (PIC1, PIC2, IOAPIC), PIT2, and KVM clock.
	for _, cs := range manifest.IRQChips {
		var c irqChip
		c.ChipID = cs.ChipID
		copy(c.Chip[:], cs.State)
		if err := vm.setIRQChip(c); err != nil {
			return Exit{}, fmt.Errorf("KVM_SET_IRQCHIP(%d): %w", cs.ChipID, err)
		}
	}
	if err := vm.setPIT2(pitState2{Channels: manifest.PIT.Channels, Flags: manifest.PIT.Flags}); err != nil {
		return Exit{}, fmt.Errorf("KVM_SET_PIT2: %w", err)
	}
	if err := vm.setClock(clockData{Clock: manifest.Clock.Clock, Flags: manifest.Clock.Flags}); err != nil {
		return Exit{}, fmt.Errorf("KVM_SET_CLOCK: %w", err)
	}

	// Recreate virtio-mmio transports at their exact saved MMIO addresses
	// and IRQs, wiring clone-unique RNG, CoW disk overlay, and vsock bridge.
	bus := virtio.NewBus(vm.Memory, func(irq uint32) {
		_ = vm.PulseIRQ(irq)
	})
	var restoredVsock *virtio.Vsock
	baseDisk := cfg.DiskBase
	if baseDisk == "" {
		baseDisk = manifest.DiskPath
	}

	for _, ts := range manifest.Virtio {
		switch ts.DeviceID {
		case virtio.DeviceIDRng:
			tr := bus.AddAt(ts.BaseAddr, ts.IRQ, virtio.NewRNG())
			if err := tr.Restore(ts); err != nil {
				return Exit{}, err
			}
		case virtio.DeviceIDBlk:
			if baseDisk == "" {
				return Exit{}, errors.New("restore: snapshot has virtio-blk device but no base disk path")
			}
			overlayPath := cfg.DiskOverlay
			var removeOverlay bool
			if overlayPath == "" {
				tmp, err := os.CreateTemp("", "forkbox-cow-*.overlay")
				if err != nil {
					return Exit{}, fmt.Errorf("create temp cow overlay: %w", err)
				}
				overlayPath = tmp.Name()
				tmp.Close()
				removeOverlay = true
			}
			cow, bf, of, err := virtio.OpenCOWFiles(baseDisk, overlayPath)
			if err != nil {
				return Exit{}, err
			}
			defer bf.Close()
			defer of.Close()
			if removeOverlay {
				defer os.Remove(overlayPath)
			}
			blk := &virtio.Blk{Storage: cow, Size: cow.Size, ID: "forkbox-cow"}
			tr := bus.AddAt(ts.BaseAddr, ts.IRQ, blk)
			if err := tr.Restore(ts); err != nil {
				return Exit{}, err
			}
		case virtio.DeviceIDVsock:
			vs := virtio.NewVsock(cfg.GuestCID)
			tr := bus.AddAt(ts.BaseAddr, ts.IRQ, vs)
			vs.Transport = tr
			if err := tr.Restore(ts); err != nil {
				return Exit{}, err
			}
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
			restoredVsock = vs
		}
	}

	vcpu, err := vm.CreateVCPU(0)
	if err != nil {
		return Exit{}, err
	}
	defer vcpu.Close()

	if err := vcpu.SetupCPUID(k, 0); err != nil {
		return Exit{}, err
	}
	if len(manifest.VCPU.LAPIC) > 0 {
		var l lapicState
		copy(l.Regs[:], manifest.VCPU.LAPIC)
		if err := vcpu.setLAPIC(l); err != nil {
			return Exit{}, fmt.Errorf("KVM_SET_LAPIC: %w", err)
		}
	}
	if len(manifest.VCPU.MSRs) > 0 {
		if err := vcpu.setMSRs(manifest.VCPU.MSRs); err != nil {
			return Exit{}, fmt.Errorf("KVM_SET_MSRS: %w", err)
		}
	}
	if err := vcpu.setSRegs(manifest.VCPU.SRegs); err != nil {
		return Exit{}, fmt.Errorf("KVM_SET_SREGS: %w", err)
	}
	if err := vcpu.setRegs(manifest.VCPU.Regs); err != nil {
		return Exit{}, fmt.Errorf("KVM_SET_REGS: %w", err)
	}
	if err := vcpu.setMPState(mpState{State: manifest.VCPU.MPState}); err != nil {
		return Exit{}, fmt.Errorf("KVM_SET_MP_STATE: %w", err)
	}

	// Tell the guest vsock driver to drop stale pre-snapshot sockets.
	if restoredVsock != nil {
		restoredVsock.EmitTransportReset()
	}

	serial := &Serial{
		Out: cfg.Out,
		OnIRQ: func() {
			_ = vm.PulseIRQ(serialIRQ)
		},
	}
	serial.Restore(manifest.Serial)

	return vcpu.runLinuxWithState(vm, bus, serial, baseDisk, cfg.CtlSocket, cfg.In)
}
