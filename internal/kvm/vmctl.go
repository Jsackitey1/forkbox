package kvm

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/Jsackitey1/forkbox/internal/virtio"
)

// VMCtlRequest is sent over the host VMM control Unix socket (--ctl-sock)
// to pause, resume, inspect, or snapshot a running microVM.
type VMCtlRequest struct {
	Op          string `json:"op"` // "status" | "pause" | "resume" | "snapshot"
	OutDir      string `json:"out_dir,omitempty"`
	LeavePaused bool   `json:"leave_paused,omitempty"`
}

// VMCtlResponse is returned by the VMM control Unix socket.
type VMCtlResponse struct {
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
	PID          int    `json:"pid,omitempty"`
	Paused       bool   `json:"paused"`
	SnapshotDir  string `json:"snapshot_dir,omitempty"`
	MemoryBytes  int    `json:"memory_bytes,omitempty"`
	MemorySHA256 string `json:"memory_sha256,omitempty"`
}

// SendVMCtl sends one control request to a running VMM's --ctl-sock.
func SendVMCtl(socketPath string, req VMCtlRequest) (VMCtlResponse, error) {
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return VMCtlResponse{}, fmt.Errorf("connect vm ctl %s: %w", socketPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return VMCtlResponse{}, err
	}
	var resp VMCtlResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return VMCtlResponse{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// vcpuController coordinates pausing and snapshotting a running vCPU loop.
type vcpuController struct {
	mu       sync.Mutex
	cond     *sync.Cond
	pauseReq bool
	paused   bool
	exited   bool
	vcpuTID  int
	vcpu     *VCPU
	vm       *VM
	serial   *Serial
	bus      *virtio.Bus
	diskPath string
}

func newVCPUController(vm *VM, vcpu *VCPU, serial *Serial, bus *virtio.Bus, diskPath string) *vcpuController {
	c := &vcpuController{
		vcpu:     vcpu,
		vm:       vm,
		serial:   serial,
		bus:      bus,
		diskPath: diskPath,
	}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *vcpuController) setTID(tid int) {
	c.mu.Lock()
	c.vcpuTID = tid
	c.mu.Unlock()
}

func (c *vcpuController) markExited() {
	c.mu.Lock()
	c.exited = true
	c.cond.Broadcast()
	c.mu.Unlock()
}

// kickLocked interrupts an in-flight KVM_RUN ioctl on the vCPU thread.
func (c *vcpuController) kickLocked() {
	if c.vcpu != nil {
		c.vcpu.setImmediateExit(true)
	}
	if c.vcpuTID > 0 {
		// SIGURG is installed by the Go runtime for async preemption and
		// returns EINTR from KVM_RUN without terminating the process.
		_ = syscall.Tgkill(os.Getpid(), c.vcpuTID, syscall.SIGURG)
	}
}

// waitIfPaused is called by the vCPU loop before entering KVM_RUN.
func (c *vcpuController) waitIfPaused() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.pauseReq {
		if c.vcpu != nil {
			c.vcpu.setImmediateExit(false)
		}
		c.paused = true
		c.cond.Broadcast()
		c.cond.Wait()
	}
	c.paused = false
}

// Pause halts the vCPU loop outside KVM_RUN and waits until it is parked.
func (c *vcpuController) Pause() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.exited {
		return errors.New("vm has already exited")
	}
	c.pauseReq = true
	c.kickLocked()
	for !c.paused && !c.exited {
		c.cond.Wait()
	}
	if c.exited {
		return errors.New("vm exited while pausing")
	}
	return nil
}

// Resume releases a paused vCPU loop back into KVM_RUN.
func (c *vcpuController) Resume() {
	c.mu.Lock()
	c.pauseReq = false
	if c.vcpu != nil {
		c.vcpu.setImmediateExit(false)
	}
	c.cond.Broadcast()
	c.mu.Unlock()
}

// HandleRequest processes one VMCtlRequest against this controller.
func (c *vcpuController) HandleRequest(req VMCtlRequest) VMCtlResponse {
	switch req.Op {
	case "status":
		c.mu.Lock()
		p := c.paused
		c.mu.Unlock()
		return VMCtlResponse{OK: true, PID: os.Getpid(), Paused: p}

	case "pause":
		if err := c.Pause(); err != nil {
			return VMCtlResponse{Error: err.Error()}
		}
		return VMCtlResponse{OK: true, PID: os.Getpid(), Paused: true}

	case "resume":
		c.Resume()
		return VMCtlResponse{OK: true, PID: os.Getpid(), Paused: false}

	case "snapshot":
		if req.OutDir == "" {
			return VMCtlResponse{Error: "snapshot: out_dir is required"}
		}
		c.mu.Lock()
		wasPaused := c.paused
		c.mu.Unlock()

		if err := c.Pause(); err != nil {
			return VMCtlResponse{Error: err.Error()}
		}
		manifest, err := CaptureSnapshot(req.OutDir, c.vm, c.vcpu, c.serial, c.bus, c.diskPath)
		if !req.LeavePaused && !wasPaused {
			c.Resume()
		}
		if err != nil {
			return VMCtlResponse{Error: err.Error()}
		}
		return VMCtlResponse{
			OK:           true,
			PID:          os.Getpid(),
			Paused:       req.LeavePaused || wasPaused,
			SnapshotDir:  req.OutDir,
			MemoryBytes:  manifest.MemorySize,
			MemorySHA256: manifest.MemorySHA256,
		}

	default:
		return VMCtlResponse{Error: fmt.Sprintf("unknown vm ctl op %q", req.Op)}
	}
}

// ServeVMCtl opens a Unix domain socket at socketPath to serve pause,
// resume, status, and snapshot requests for ctl.
func ServeVMCtl(socketPath string, ctl *vcpuController) (func() error, error) {
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen vm ctl %s: %w", socketPath, err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req VMCtlRequest
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					_ = json.NewEncoder(c).Encode(VMCtlResponse{Error: err.Error()})
					return
				}
				_ = json.NewEncoder(c).Encode(ctl.HandleRequest(req))
			}(conn)
		}
	}()
	return func() error {
		err := ln.Close()
		_ = os.Remove(socketPath)
		return err
	}, nil
}
