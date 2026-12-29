package agent

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestAgentClientServerRoundTrip(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	srv := NewServer()
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeConn(sConn)
	}()

	cli := NewClient(cConn)

	// Health check reports idle when no exec is running.
	h, err := cli.Health()
	if err != nil {
		t.Fatal(err)
	}
	if h.PID <= 0 || !h.Idle || h.ActiveExecs != 0 {
		t.Errorf("unexpected health: %+v", h)
	}

	// Exec captures stdout and exit code.
	res, err := cli.Exec("/bin/sh", "-c", "echo hello-vsock; echo err-line >&2; exit 7")
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 7 || string(res.Stdout) != "hello-vsock\n" || string(res.Stderr) != "err-line\n" {
		t.Errorf("unexpected exec result: code=%d out=%q err=%q", res.ExitCode, res.Stdout, res.Stderr)
	}

	// File write & read round-trip.
	target := filepath.Join(t.TempDir(), "nested", "payload.txt")
	payload := []byte("sandbox-file-contents\n")
	if err := cli.WriteFile(target, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := cli.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("ReadFile = %q, want %q", got, payload)
	}

	// Unknown op returns structured error.
	if _, err := cli.Call(Request{Op: "bogus"}); err == nil {
		t.Error("expected error for unknown op")
	}

	cConn.Close()
	if err := <-done; err != nil {
		t.Errorf("ServeConn returned error on clean EOF: %v", err)
	}
}

func TestAgentReseedEntropy(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	entropyFile := filepath.Join(t.TempDir(), "urandom")
	if err := os.WriteFile(entropyFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewServer()
	srv.entropyPath = entropyFile
	done := make(chan error, 1)
	go func() {
		done <- srv.ServeConn(sConn)
	}()

	seed := []byte("fresh-host-entropy-for-fork-0001")
	if err := NewClient(cConn).Reseed("", seed, 0); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(entropyFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, seed) {
		t.Errorf("entropy sink got %q, want %q", got, seed)
	}

	cConn.Close()
	if err := <-done; err != nil {
		t.Errorf("ServeConn returned error: %v", err)
	}
}
