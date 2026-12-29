// Command forkbox-agent runs inside a Forkbox Linux microVM and serves
// host control RPCs (exec, file transfer, health/idle) over AF_VSOCK
// with zero guest networking required.
//
// Usage: forkbox-agent [--port 5000] [--unix /path/to.sock]
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/Jsackitey1/forkbox/internal/agent"
)

// Linux AF_VSOCK constants (include/uapi/linux/vm_sockets.h).
const (
	afVsock      = 40
	vmAddrCIDAny = 0xFFFFFFFF
)

// sockaddrVM mirrors Linux struct sockaddr_vm (16 bytes).
type sockaddrVM struct {
	Family    uint16
	Reserved1 uint16
	Port      uint32
	CID       uint32
	Flags     uint8
	Zero      [3]byte
}

func listenVsock(port uint32) (int, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("socket(AF_VSOCK): %w", err)
	}
	sa := sockaddrVM{
		Family: afVsock,
		Port:   port,
		CID:    vmAddrCIDAny,
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_BIND, uintptr(fd),
		uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); errno != 0 {
		syscall.Close(fd)
		return -1, fmt.Errorf("bind(AF_VSOCK, port %d): %w", port, errno)
	}
	if err := syscall.Listen(fd, 16); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("listen(AF_VSOCK): %w", err)
	}
	return fd, nil
}

func acceptVsock(listenFD int) (*os.File, error) {
	var peer sockaddrVM
	peerLen := uint32(unsafe.Sizeof(peer))
	nfd, _, errno := syscall.Syscall6(syscall.SYS_ACCEPT4, uintptr(listenFD),
		uintptr(unsafe.Pointer(&peer)), uintptr(unsafe.Pointer(&peerLen)),
		syscall.SOCK_CLOEXEC, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(nfd, fmt.Sprintf("vsock-%d:%d", peer.CID, peer.Port)), nil
}

var version = "0.1.0-dev"

func main() {
	port := agent.DefaultPort
	unixPath := ""
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "-h", "--help":
			fmt.Fprintf(os.Stdout, "forkbox-agent %s — guest control agent for Forkbox microVMs\n\nUsage:\n  forkbox-agent [--port %d] [--unix PATH]\n", version, agent.DefaultPort)
			return
		case "-v", "--version":
			fmt.Printf("forkbox-agent %s\n", version)
			return
		case "--port":
			if i+1 >= len(os.Args) {
				fmt.Fprintln(os.Stderr, "forkbox-agent: --port needs a number")
				os.Exit(2)
			}
			v, err := strconv.ParseUint(os.Args[i+1], 10, 32)
			if err != nil || v == 0 {
				fmt.Fprintln(os.Stderr, "forkbox-agent: invalid --port")
				os.Exit(2)
			}
			port, i = uint32(v), i+1
		case "--unix":
			if i+1 >= len(os.Args) {
				fmt.Fprintln(os.Stderr, "forkbox-agent: --unix needs a path")
				os.Exit(2)
			}
			unixPath, i = os.Args[i+1], i+1
		default:
			fmt.Fprintf(os.Stderr, "usage: forkbox-agent [--port %d] [--unix PATH]\n", agent.DefaultPort)
			os.Exit(2)
		}
	}

	srv := agent.NewServer()

	// Optional Unix socket mode for host/container testing without AF_VSOCK.
	if unixPath != "" {
		_ = os.Remove(unixPath)
		ln, err := net.Listen("unix", unixPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "forkbox-agent:", err)
			os.Exit(1)
		}
		defer ln.Close()
		for {
			c, err := ln.Accept()
			if err != nil {
				fmt.Fprintln(os.Stderr, "forkbox-agent:", err)
				os.Exit(1)
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = srv.ServeConn(conn)
			}(c)
		}
	}

	lfd, err := listenVsock(port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "forkbox-agent:", err)
		os.Exit(1)
	}
	defer syscall.Close(lfd)

	for {
		conn, err := acceptVsock(lfd)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			fmt.Fprintln(os.Stderr, "forkbox-agent accept:", err)
			os.Exit(1)
		}
		go func(f *os.File) {
			defer f.Close()
			_ = srv.ServeConn(f)
		}(conn)
	}
}
