// Package agent defines the Forkbox Stage 4 host-guest control protocol
// spoken over virtio-vsock (length-prefixed JSON, standard library only).
// It supports command execution, file transfer, and health/idle reporting
// without requiring any network interface in the guest.
package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

// DefaultPort is the AF_VSOCK port the guest agent listens on.
const DefaultPort uint32 = 5000

// MaxMessageSize caps single RPC frames (16 MiB) so a misbehaving peer
// cannot force unbounded memory allocation.
const MaxMessageSize = 16 << 20

const (
	OpHealth    = "health"
	OpExec      = "exec"
	OpWriteFile = "write_file"
	OpReadFile  = "read_file"
	OpReseed    = "reseed"
)

// Request is one host -> guest RPC frame.
type Request struct {
	Op       string   `json:"op"`
	Cmd      string   `json:"cmd,omitempty"`
	Args     []string `json:"args,omitempty"`
	Env      []string `json:"env,omitempty"`
	Dir      string   `json:"dir,omitempty"`
	Stdin    []byte   `json:"stdin,omitempty"`
	Path     string   `json:"path,omitempty"`
	Data     []byte   `json:"data,omitempty"`
	Mode     uint32   `json:"mode,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	Entropy  []byte   `json:"entropy,omitempty"`
	UnixNano int64    `json:"unix_nano,omitempty"`
}

// HealthInfo reports guest liveness and whether any execs are in flight.
type HealthInfo struct {
	PID         int     `json:"pid"`
	Hostname    string  `json:"hostname"`
	UptimeSec   float64 `json:"uptime_sec"`
	ActiveExecs int64   `json:"active_execs"`
	Idle        bool    `json:"idle"`
}

// Response is one guest -> host RPC frame.
type Response struct {
	OK       bool        `json:"ok"`
	Error    string      `json:"error,omitempty"`
	ExitCode int         `json:"exit_code,omitempty"`
	Stdout   []byte      `json:"stdout,omitempty"`
	Stderr   []byte      `json:"stderr,omitempty"`
	Data     []byte      `json:"data,omitempty"`
	Health   *HealthInfo `json:"health,omitempty"`
}

// WriteFrame writes one length-prefixed JSON message to w.
func WriteFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(payload) > MaxMessageSize {
		return fmt.Errorf("agent frame size %d exceeds limit %d", len(payload), MaxMessageSize)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// ReadFrame reads one length-prefixed JSON message from r into dst.
func ReadFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 || size > MaxMessageSize {
		return fmt.Errorf("invalid agent frame size %d", size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, dst)
}

// Server handles RPC requests inside the guest microVM.
type Server struct {
	startedAt   time.Time
	activeExecs atomic.Int64
	entropyPath string // defaults to /dev/urandom; overridable in tests
}

// NewServer creates a guest agent server.
func NewServer() *Server {
	return &Server{
		startedAt:   time.Now(),
		entropyPath: "/dev/urandom",
	}
}

// ServeConn serves sequential RPC requests on conn until EOF or error.
func (s *Server) ServeConn(conn io.ReadWriter) error {
	for {
		var req Request
		if err := ReadFrame(conn, &req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		resp := s.Handle(req)
		if err := WriteFrame(conn, resp); err != nil {
			return err
		}
	}
}

// Handle executes one RPC request and returns its response.
func (s *Server) Handle(req Request) Response {
	switch req.Op {
	case OpHealth:
		host, _ := os.Hostname()
		active := s.activeExecs.Load()
		return Response{
			OK: true,
			Health: &HealthInfo{
				PID:         os.Getpid(),
				Hostname:    host,
				UptimeSec:   time.Since(s.startedAt).Seconds(),
				ActiveExecs: active,
				Idle:        active == 0,
			},
		}

	case OpExec:
		if req.Cmd == "" {
			return Response{Error: "exec: cmd is required"}
		}
		s.activeExecs.Add(1)
		defer s.activeExecs.Add(-1)

		cmd := exec.Command(req.Cmd, req.Args...)
		if req.Dir != "" {
			cmd.Dir = req.Dir
		}
		if len(req.Env) > 0 {
			cmd.Env = append(os.Environ(), req.Env...)
		}
		if len(req.Stdin) > 0 {
			cmd.Stdin = bytes.NewReader(req.Stdin)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		err := cmd.Run()
		exitCode := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				return Response{Error: fmt.Sprintf("exec %q: %v", req.Cmd, err)}
			}
		}
		return Response{
			OK:       true,
			ExitCode: exitCode,
			Stdout:   stdout.Bytes(),
			Stderr:   stderr.Bytes(),
		}

	case OpWriteFile:
		if req.Path == "" {
			return Response{Error: "write_file: path is required"}
		}
		mode := os.FileMode(req.Mode)
		if mode == 0 {
			mode = 0o644
		}
		if dir := filepath.Dir(req.Path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return Response{Error: fmt.Sprintf("write_file mkdir: %v", err)}
			}
		}
		if err := os.WriteFile(req.Path, req.Data, mode); err != nil {
			return Response{Error: fmt.Sprintf("write_file: %v", err)}
		}
		return Response{OK: true}

	case OpReadFile:
		if req.Path == "" {
			return Response{Error: "read_file: path is required"}
		}
		data, err := os.ReadFile(req.Path)
		if err != nil {
			return Response{Error: fmt.Sprintf("read_file: %v", err)}
		}
		return Response{OK: true, Data: data}

	case OpReseed:
		if len(req.Entropy) > 0 {
			ep := s.entropyPath
			if ep == "" {
				ep = "/dev/urandom"
			}
			f, err := os.OpenFile(ep, os.O_WRONLY, 0)
			if err != nil {
				return Response{Error: fmt.Sprintf("reseed entropy open %s: %v", ep, err)}
			}
			_, werr := f.Write(req.Entropy)
			cerr := f.Close()
			if werr != nil {
				return Response{Error: fmt.Sprintf("reseed entropy write: %v", werr)}
			}
			if cerr != nil {
				return Response{Error: fmt.Sprintf("reseed entropy close: %v", cerr)}
			}
		}
		if req.Hostname != "" {
			if err := syscall.Sethostname([]byte(req.Hostname)); err != nil {
				return Response{Error: fmt.Sprintf("reseed hostname: %v", err)}
			}
		}
		if req.UnixNano > 0 {
			tv := syscall.NsecToTimeval(req.UnixNano)
			if err := syscall.Settimeofday(&tv); err != nil {
				return Response{Error: fmt.Sprintf("reseed clock: %v", err)}
			}
		}
		return Response{OK: true}

	default:
		return Response{Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
}

// Client is the host-side RPC client speaking to a guest Server.
type Client struct {
	conn io.ReadWriter
}

// NewClient wraps an open host-guest stream (e.g. Unix bridge or VsockConn).
func NewClient(conn io.ReadWriter) *Client {
	return &Client{conn: conn}
}

// Call sends one request and decodes the response.
func (c *Client) Call(req Request) (Response, error) {
	if err := WriteFrame(c.conn, req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := ReadFrame(c.conn, &resp); err != nil {
		return Response{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func (c *Client) Health() (HealthInfo, error) {
	resp, err := c.Call(Request{Op: OpHealth})
	if err != nil {
		return HealthInfo{}, err
	}
	if resp.Health == nil {
		return HealthInfo{}, errors.New("agent returned empty health payload")
	}
	return *resp.Health, nil
}

func (c *Client) Exec(cmd string, args ...string) (Response, error) {
	return c.Call(Request{Op: OpExec, Cmd: cmd, Args: args})
}

func (c *Client) WriteFile(path string, data []byte, mode os.FileMode) error {
	_, err := c.Call(Request{Op: OpWriteFile, Path: path, Data: data, Mode: uint32(mode)})
	return err
}

func (c *Client) ReadFile(path string) ([]byte, error) {
	resp, err := c.Call(Request{Op: OpReadFile, Path: path})
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// Reseed mixes fresh host entropy into the guest CSPRNG and optionally
// updates the guest hostname and wall clock after a VM fork/restore.
func (c *Client) Reseed(hostname string, entropy []byte, unixNano int64) error {
	_, err := c.Call(Request{
		Op:       OpReseed,
		Hostname: hostname,
		Entropy:  entropy,
		UnixNano: unixNano,
	})
	return err
}
