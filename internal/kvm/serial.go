package kvm

import (
	"fmt"
	"sync"
)

// COM1 16550A UART port range and register offsets.
const (
	serialBase = 0x3F8
	serialEnd  = 0x3FF

	// Offsets from serialBase.
	regRBRTHR = 0 // R: receive buffer (DLAB=0), W: transmit holding (DLAB=0), R/W: divisor low (DLAB=1)
	regIER    = 1 // R/W: interrupt enable (DLAB=0), divisor high (DLAB=1)
	regIIRFCR = 2 // R: interrupt identification, W: FIFO control
	regLCR    = 3 // R/W: line control (bit 7 = DLAB)
	regMCR    = 4 // R/W: modem control
	regLSR    = 5 // R: line status
	regMSR    = 6 // R: modem status
	regSCR    = 7 // R/W: scratch register

	ierDataAvail = 0x01 // received data available interrupt
	ierTHREmpty  = 0x02 // transmit holding register empty interrupt

	iirNoPending    = 0x01
	iirTHRE         = 0x02
	iirRDA          = 0x04
	iirFIFOEnabled  = 0xC0

	lcrDLAB = 0x80
	mcrLoop = 0x10

	lsrDataReady  = 0x01 // receive buffer has data
	lsrTHREmpty   = 0x20 // transmit holding register empty
	lsrTransEmpty = 0x40 // transmitter empty

	// Modem status: DCD | DSR | CTS active so Linux does not stall on flow control.
	msrReady = 0xB0
)

// Serial emulates a 16550A UART on COM1 (0x3F8-0x3FF):
//   - THR writes go to Out and raise a THRE interrupt when enabled.
//   - Host input queued via EnqueueInput is read through RBR and raises
//     an RX-data-available interrupt (via OnIRQ) when enabled.
//   - DLAB, IER, IIR, LCR, MCR, LSR, MSR, and SCR behave closely enough
//     for Linux's 8250 serial driver to probe and attach ttyS0.
//
// Ports outside COM1 return an error so Stage 3 flat-binary runs still
// reject unexpected I/O rather than silently swallowing it.
type Serial struct {
	Out   interface{ Write([]byte) (int, error) }
	OnIRQ func() // optional: invoked when an enabled UART interrupt becomes pending

	mu          sync.Mutex
	rx          []byte
	ier         uint8
	lcr         uint8
	mcr         uint8
	scr         uint8
	dll         uint8
	dlm         uint8
	fifoEnabled bool
	threInt     bool // pending THRE interrupt cleared on IIR read or THR write
}

// SerialState is the JSON-serializable register state of COM1.
type SerialState struct {
	IER         uint8 `json:"ier"`
	LCR         uint8 `json:"lcr"`
	MCR         uint8 `json:"mcr"`
	SCR         uint8 `json:"scr"`
	DLL         uint8 `json:"dll"`
	DLM         uint8 `json:"dlm"`
	FIFOEnabled bool  `json:"fifo_enabled"`
	THREInt     bool  `json:"thre_int"`
}

// Snapshot captures COM1's register state for VM snapshot serialization.
func (s *Serial) Snapshot() SerialState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SerialState{
		IER:         s.ier,
		LCR:         s.lcr,
		MCR:         s.mcr,
		SCR:         s.scr,
		DLL:         s.dll,
		DLM:         s.dlm,
		FIFOEnabled: s.fifoEnabled,
		THREInt:     s.threInt,
	}
}

// Restore reloads COM1's register state from a VM snapshot.
func (s *Serial) Restore(st SerialState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ier = st.IER
	s.lcr = st.LCR
	s.mcr = st.MCR
	s.scr = st.SCR
	s.dll = st.DLL
	s.dlm = st.DLM
	s.fifoEnabled = st.FIFOEnabled
	s.threInt = st.THREInt
	s.rx = nil
}

// EnqueueInput appends host bytes into the UART receive FIFO and fires
// OnIRQ if RX interrupts are enabled in IER. Safe for concurrent use
// from a stdin reader goroutine.
func (s *Serial) EnqueueInput(p []byte) {
	if len(p) == 0 {
		return
	}
	s.mu.Lock()
	s.rx = append(s.rx, p...)
	notify := s.ier&ierDataAvail != 0 && s.OnIRQ != nil
	onIRQ := s.OnIRQ
	s.mu.Unlock()

	if notify {
		onIRQ()
	}
}

// Handle services one KVM_EXIT_IO for COM1. For guest reads it fills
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

	reg := exit.IOPort - serialBase
	if exit.IODirection == 1 {
		return s.handleWrite(reg, exit.IOData)
	}
	s.handleRead(reg, exit.IOData)
	return nil
}

func (s *Serial) handleWrite(reg uint16, data []byte) error {
	var notify bool
	var onIRQ func()

	s.mu.Lock()
	dlab := s.lcr&lcrDLAB != 0
	switch reg {
	case regRBRTHR:
		if dlab {
			if len(data) > 0 {
				s.dll = data[0]
			}
		} else {
			out := s.Out
			s.threInt = true
			if s.ier&ierTHREmpty != 0 && s.OnIRQ != nil {
				notify = true
				onIRQ = s.OnIRQ
			}
			s.mu.Unlock()
			if out != nil {
				if _, err := out.Write(data); err != nil {
					return fmt.Errorf("serial write: %w", err)
				}
			}
			if notify {
				onIRQ()
			}
			return nil
		}
	case regIER:
		if len(data) > 0 {
			if dlab {
				s.dlm = data[0]
			} else {
				prev := s.ier
				s.ier = data[0] & 0x0F
				// Enabling THRE interrupt when transmitter is already empty triggers immediately,
				// as does enabling RX interrupt when buffered bytes are waiting.
				if s.ier&ierTHREmpty != 0 && prev&ierTHREmpty == 0 {
					s.threInt = true
					if s.OnIRQ != nil {
						notify = true
						onIRQ = s.OnIRQ
					}
				}
				if s.ier&ierDataAvail != 0 && len(s.rx) > 0 && s.OnIRQ != nil {
					notify = true
					onIRQ = s.OnIRQ
				}
			}
		}
	case regIIRFCR:
		if len(data) > 0 {
			s.fifoEnabled = data[0]&0x01 != 0
			if data[0]&0x02 != 0 {
				s.rx = s.rx[:0]
			}
		}
	case regLCR:
		if len(data) > 0 {
			s.lcr = data[0]
		}
	case regMCR:
		if len(data) > 0 {
			s.mcr = data[0]
		}
	case regSCR:
		if len(data) > 0 {
			s.scr = data[0]
		}
	}
	s.mu.Unlock()

	if notify {
		onIRQ()
	}
	return nil
}

func (s *Serial) handleRead(reg uint16, data []byte) {
	for i := range data {
		data[i] = 0
	}
	if len(data) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dlab := s.lcr&lcrDLAB != 0
	switch reg {
	case regRBRTHR:
		if dlab {
			data[0] = s.dll
		} else if len(s.rx) > 0 {
			data[0] = s.rx[0]
			s.rx = s.rx[1:]
		}
	case regIER:
		if dlab {
			data[0] = s.dlm
		} else {
			data[0] = s.ier
		}
	case regIIRFCR:
		var iir uint8
		switch {
		case s.ier&ierDataAvail != 0 && len(s.rx) > 0:
			iir = iirRDA
		case s.ier&ierTHREmpty != 0 && s.threInt:
			iir = iirTHRE
			s.threInt = false
		default:
			iir = iirNoPending
		}
		if s.fifoEnabled {
			iir |= iirFIFOEnabled
		}
		data[0] = iir
	case regLCR:
		data[0] = s.lcr
	case regMCR:
		data[0] = s.mcr
	case regLSR:
		lsr := uint8(lsrTHREmpty | lsrTransEmpty)
		if len(s.rx) > 0 {
			lsr |= lsrDataReady
		}
		data[0] = lsr
	case regMSR:
		if s.mcr&mcrLoop != 0 {
			var msr uint8
			if s.mcr&0x02 != 0 { // RTS -> CTS
				msr |= 0x10
			}
			if s.mcr&0x01 != 0 { // DTR -> DSR
				msr |= 0x20
			}
			if s.mcr&0x04 != 0 { // OUT1 -> RI
				msr |= 0x40
			}
			if s.mcr&0x08 != 0 { // OUT2 -> DCD
				msr |= 0x80
			}
			data[0] = msr
		} else {
			data[0] = msrReady
		}
	case regSCR:
		data[0] = s.scr
	}
}
