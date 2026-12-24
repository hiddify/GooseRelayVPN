package session

import (
	"bytes"
	"testing"

	"github.com/kianmhz/GooseRelayVPN/internal/frame"
)

// A batch that could not be sent is put back and sent again: when it held only a part of what was
// queued, the rest came twice.
func TestH_RollbackOfAPartialDrain(t *testing.T) {
	s := New([frame.SessionIDLen]byte{1}, "example.com:443", true)
	defer s.Stop()
	s.EnqueueTx([]byte("abcdefghij"))
	frames, snap := s.DrainTxLimitedTxn(2, 3)
	if len(frames) != 3 {
		t.Fatalf("drained %d frames", len(frames))
	}
	s.EnqueueTx([]byte("kl"))
	s.RollbackDrain(snap)
	var got bytes.Buffer
	for i := 0; s.HasPendingTx(); {
		for _, f := range s.DrainTx(4) {
			if f.Seq != uint64(i) {
				t.Fatalf("frame %d has seq %d", i, f.Seq)
			}
			i++
			got.Write(f.Payload)
		}
	}
	if got.String() != "abcdefghijkl" {
		t.Fatalf("sent %q", got.String())
	}
}

// The server may have got a batch that failed for the client. It then drops the frames that come
// again by their seq, so they have to carry the same bytes: what was written meanwhile was lost.
func TestH_RollbackOfABatchTheServerGot(t *testing.T) {
	s, server := New([frame.SessionIDLen]byte{1}, "example.com:443", true), New([frame.SessionIDLen]byte{1}, "", false)
	defer s.Stop()
	defer server.Stop()
	s.EnqueueTx([]byte("first "))
	frames, snap := s.DrainTxLimitedTxn(100, 8)
	for _, f := range frames {
		server.ProcessRx(f)
	}
	s.EnqueueTx([]byte("second"))
	s.RollbackDrain(snap)
	s.RequestClose()
	for s.HasPendingTx() {
		for _, f := range s.DrainTx(100) {
			server.ProcessRx(f)
		}
	}
	var got bytes.Buffer
	for data := range server.RxChan {
		got.Write(data)
	}
	if got.String() != "first second" {
		t.Fatalf("the server got %q", got.String())
	}
}
