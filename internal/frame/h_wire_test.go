package frame

import (
	"bytes"
	"testing"
)

func hFrames() []*Frame {
	return []*Frame{
		{SessionID: [SessionIDLen]byte{1}, Seq: 0, Flags: FlagSYN, Target: "example.com:443", Payload: []byte("hello")},
		{SessionID: [SessionIDLen]byte{2}, Seq: 7, Payload: bytes.Repeat([]byte{'x'}, 4000)},
	}
}

// Each format is read back as it was written, and a reader of an older one refuses it.
func TestH_WireFormats(t *testing.T) {
	aead, err := NewCryptoFromHexKey("0000000000000000000000000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	clientID := [ClientIDLen]byte{0: 1, 1: 9, 9: 3, ClientIDLen - 1: 1}
	for _, sent := range WireFormats {
		body, err := EncodeBatchAs(sent, aead, clientID, hFrames())
		if err != nil {
			t.Fatal(err)
		}
		for _, read := range WireFormats {
			frames, err := DecodeBatchAs(read, aead, body)
			if read < sent {
				continue // a client tries the newest first
			}
			if read != sent {
				if err == nil {
					t.Errorf("a batch of %v was read as %v: %d frames", sent, read, len(frames))
				}
				continue
			}
			if err != nil {
				t.Fatalf("%v: %v", sent, err)
			}
			if len(frames) != 2 || frames[0].Target != "example.com:443" || string(frames[0].Payload) != "hello" ||
				frames[1].Seq != 7 || len(frames[1].Payload) != 4000 {
				t.Fatalf("%v: got %+v", sent, frames)
			}
		}
	}
}
