package frame

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

// WireFormat is the layout of the encrypted batches a server understands. It
// changed twice without a version number, so a client that only speaks the
// newest one is refused by every older server.
type WireFormat uint32

const (
	// WireFlags is the format of v1.6 and later: a flags byte, the client ID,
	// then the frames.
	WireFlags WireFormat = iota
	// WireClientID is the format of v1.5: the client ID, then the frames.
	WireClientID
	// WireFrames is the format up to v1.4: only the frames.
	WireFrames
)

// WireFormats lists the formats in the order a client tries them.
var WireFormats = []WireFormat{WireFlags, WireClientID, WireFrames}

func (w WireFormat) String() string {
	switch w {
	case WireFlags:
		return "v1.6+"
	case WireClientID:
		return "v1.5"
	case WireFrames:
		return "v1.4 or older"
	}
	return fmt.Sprintf("unknown (%d)", uint32(w))
}

// EncodeBatchAs is EncodeBatch for a server that understands w.
func EncodeBatchAs(w WireFormat, c *Crypto, clientID [ClientIDLen]byte, frames []*Frame) ([]byte, error) {
	if w == WireFlags {
		return EncodeBatch(c, clientID, frames)
	}
	if len(frames) > 0xFFFF {
		return nil, fmt.Errorf("batch: too many frames: %d", len(frames))
	}
	size := ClientIDLen + 2
	for _, f := range frames {
		size += 4 + f.EncodedLen()
	}
	plain := make([]byte, 0, size)
	if w == WireClientID {
		plain = append(plain, clientID[:]...)
	}
	plain = binary.BigEndian.AppendUint16(plain, uint16(len(frames)))
	for _, f := range frames {
		plain = binary.BigEndian.AppendUint32(plain, uint32(f.EncodedLen()))
		var err error
		plain, err = f.AppendMarshal(plain)
		if err != nil {
			return nil, fmt.Errorf("batch: marshal frame: %w", err)
		}
	}
	sealed, err := c.Seal(plain)
	if err != nil {
		return nil, fmt.Errorf("batch: seal: %w", err)
	}
	// these servers want the base64 padding
	out := make([]byte, base64.StdEncoding.EncodedLen(len(sealed)))
	base64.StdEncoding.Encode(out, sealed)
	return out, nil
}

// DecodeBatchAs is DecodeBatch for the answer of a server that understands w.
func DecodeBatchAs(w WireFormat, c *Crypto, body []byte) ([]*Frame, error) {
	if w == WireFlags {
		_, frames, err := DecodeBatch(c, body)
		return frames, err
	}
	if len(body) == 0 {
		return nil, nil
	}
	trimmed := bytes.TrimRight(bytes.TrimSpace(body), "=")
	sealed := make([]byte, base64.RawStdEncoding.DecodedLen(len(trimmed)))
	n, err := base64.RawStdEncoding.Decode(sealed, trimmed)
	if err != nil {
		return nil, fmt.Errorf("batch: base64 decode: %w", err)
	}
	plain, err := c.Open(sealed[:n])
	if err != nil {
		return nil, fmt.Errorf("batch: open: %w", err)
	}
	if w == WireClientID {
		if len(plain) < ClientIDLen {
			return nil, errors.New("batch: short header")
		}
		plain = plain[ClientIDLen:]
	}
	if len(plain) < 2 {
		return nil, errors.New("batch: short header")
	}
	count := int(binary.BigEndian.Uint16(plain))
	plain = plain[2:]
	frames := make([]*Frame, 0, count)
	for i := range count {
		if len(plain) < 4 {
			return nil, errors.New("batch: short frame length")
		}
		size := binary.BigEndian.Uint32(plain)
		plain = plain[4:]
		if uint64(len(plain)) < uint64(size) {
			return nil, errors.New("batch: short frame body")
		}
		f, _, err := Unmarshal(plain[:size])
		if err != nil {
			return nil, fmt.Errorf("batch: unmarshal frame %d: %w", i, err)
		}
		frames = append(frames, f)
		plain = plain[size:]
	}
	return frames, nil
}
