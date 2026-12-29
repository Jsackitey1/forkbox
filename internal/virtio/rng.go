package virtio

import (
	"crypto/rand"
	"io"
)

const rngQueueSize = 64

// RNG implements virtio-rng (Device ID 4): fills guest-provided writable
// buffers with entropy from Source (defaults to crypto/rand.Reader).
type RNG struct {
	Source io.Reader
}

// NewRNG returns a virtio-rng device backed by crypto/rand.Reader.
func NewRNG() *RNG {
	return &RNG{Source: rand.Reader}
}

func (r *RNG) DeviceID() uint32             { return DeviceIDRng }
func (r *RNG) Features() uint64             { return 0 }
func (r *RNG) NumQueues() int               { return 1 }
func (r *RNG) QueueMaxSize(_ int) uint16    { return rngQueueSize }
func (r *RNG) Config() []byte               { return nil }
func (r *RNG) OnReset()                     {}

func (r *RNG) OnQueueNotify(queueIdx int, q *Queue, mem []byte) bool {
	if queueIdx != 0 {
		return false
	}
	src := r.Source
	if src == nil {
		src = rand.Reader
	}
	raised := false
	for {
		chain, ok, err := q.Pop(mem)
		if err != nil || !ok {
			break
		}
		need := chain.WritableLen()
		var written uint32
		if need > 0 {
			buf := make([]byte, need)
			if n, err := io.ReadFull(src, buf); n > 0 || err == nil {
				written, _ = chain.WriteBytes(mem, buf[:n])
			}
		}
		if err := q.PushUsed(mem, chain.Head, written); err == nil {
			raised = true
		}
	}
	return raised
}
