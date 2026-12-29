package kvm

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// ProcMemory summarizes shared vs. private host memory from Linux
// /proc/<pid>/smaps_rollup (all values in KiB). Used in Stage 5 to
// verify copy-on-write page sharing across forked microVMs.
type ProcMemory struct {
	PID            int
	RssKB          uint64
	PssKB          uint64
	SharedCleanKB  uint64
	SharedDirtyKB  uint64
	PrivateCleanKB uint64
	PrivateDirtyKB uint64
}

// SharedKB returns total shared resident memory (Shared_Clean + Shared_Dirty).
func (m ProcMemory) SharedKB() uint64 { return m.SharedCleanKB + m.SharedDirtyKB }

// PrivateKB returns total private resident memory (Private_Clean + Private_Dirty).
func (m ProcMemory) PrivateKB() uint64 { return m.PrivateCleanKB + m.PrivateDirtyKB }

// ReadProcMemory parses /proc/<pid>/smaps_rollup on Linux.
func ReadProcMemory(pid int) (ProcMemory, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/smaps_rollup", pid))
	if err != nil {
		return ProcMemory{}, err
	}
	defer f.Close()
	m, err := ParseSmapsRollup(f)
	m.PID = pid
	return m, err
}

// ParseSmapsRollup parses Linux smaps_rollup lines ("Rss:  1234 kB").
func ParseSmapsRollup(r io.Reader) (ProcMemory, error) {
	var m ProcMemory
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "Rss":
			m.RssKB = val
		case "Pss":
			m.PssKB = val
		case "Shared_Clean":
			m.SharedCleanKB = val
		case "Shared_Dirty":
			m.SharedDirtyKB = val
		case "Private_Clean":
			m.PrivateCleanKB = val
		case "Private_Dirty":
			m.PrivateDirtyKB = val
		}
	}
	return m, sc.Err()
}
