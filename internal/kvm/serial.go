package kvm

import "fmt"

// COM1 base port. The guest writes bytes to 0x3F8 (transmit holding
// register); everything else in 0x3F8-0x3FF is configuration a real
// UART would need and this emulation mostly ignores.
const (
	serialBase    = 0x3F8
	serialEnd     = 0x3FF
	serialTHR     = 0x3F8 // write: transmit holding register
	serialLSR     = 0x3FD // read: line status register
	lsrTHREmpty   = 0x20  // transmit holding register empty
	lsrTransEmpty = 0x40  // transmitter empty
)

// Serial emulates just enough of a 16550 UART for a guest to print:
// THR writes go to Out, LSR reads always report "ready to transmit"
// because writes complete instantly. Other COM1 registers read as 0
// and ignore writes. Ports outside COM1 are an error: Stage 3 has no
// other devices, and silently swallowing I/O would hide guest bugs.
type Serial struct {
	Out interface{ Write([]byte) (int, error) }
}

// Handle services one KVM_EXIT_IO. For guest reads it fills
// exit.IOData in place; the data slice aliases the kvm_run page, so
// the guest sees the values when KVM_RUN resumes.
func (s *Serial) Handle(exit Exit) error {
	if exit.Reason != ExitIO {
		return fmt.Errorf("serial: not an IO exit: %s", exit.Reason)
	}
	if exit.IOPort < serialBase || exit.IOPort > serialEnd {
		return fmt.Errorf("unhandled IO exit: port %#x direction %d size %d count %d (only COM1 %#x-%#x is emulated)",
			exit.IOPort, exit.IODirection, exit.IOSize, exit.IOCount, serialBase, serialEnd)
	}
	if exit.IODirection == 1 { // guest writes
		if exit.IOPort == serialTHR {
			if _, err := s.Out.Write(exit.IOData); err != nil {
				return fmt.Errorf("serial write: %w", err)
			}
		}
		return nil
	}
	// Guest reads: LSR reports ready, everything else reads 0.
	for i := range exit.IOData {
		exit.IOData[i] = 0
	}
	if exit.IOPort == serialLSR && len(exit.IOData) > 0 {
		exit.IOData[0] = lsrTHREmpty | lsrTransEmpty
	}
	return nil
}
