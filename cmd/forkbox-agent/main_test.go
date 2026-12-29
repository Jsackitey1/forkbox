package main

import (
	"testing"
	"unsafe"
)

func TestSockaddrVMLayout(t *testing.T) {
	if got := unsafe.Sizeof(sockaddrVM{}); got != 16 {
		t.Errorf("sizeof sockaddrVM = %d, want 16", got)
	}
}
