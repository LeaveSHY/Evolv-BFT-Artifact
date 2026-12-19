package types

import (
	"bytes"
	"crypto/ed25519"
	"encoding/gob"
	"encoding/json"
	"fmt"

	"evolvbft/evolvbft/compress"
)

// The prefix cannot start a legacy gob message: ff00 encodes a zero-length
// initial frame. The following bytes identify this lossless wire envelope.
var compressedMessagePrefix = []byte{0xff, 0x00, 'E', 'V', 'B', 1}

const maxEncodedMessageBytes = 64 << 20
const messageCompressionThreshold = 4096

// EncodeMessage serializes a Message using gob and compresses large messages
// only when the complete wire envelope is smaller. Signing and block hashing
// continue to use their original canonical inputs.
func EncodeMessage(msg *Message) ([]byte, error) {
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(msg); err != nil {
		return nil, err
	}
	raw := buf.Bytes()
	if len(raw) > maxEncodedMessageBytes {
		return nil, fmt.Errorf("message: encoded size %d exceeds limit", len(raw))
	}
	if len(raw) >= messageCompressionThreshold {
		compressed := compress.Compress(raw, compress.CodecGzip, messageCompressionThreshold)
		if len(compressedMessagePrefix)+len(compressed) < len(raw) {
			return append(append([]byte(nil), compressedMessagePrefix...), compressed...), nil
		}
	}
	return raw, nil
}

// DecodeMessage accepts the current compressed envelope and legacy gob.
func DecodeMessage(data []byte) (*Message, error) {
	if len(data) > maxEncodedMessageBytes {
		return nil, fmt.Errorf("message: wire size %d exceeds limit", len(data))
	}
	if bytes.HasPrefix(data, compressedMessagePrefix) {
		var err error
		data, err = compress.Decompress(data[len(compressedMessagePrefix):])
		if err != nil {
			return nil, fmt.Errorf("message: compressed envelope: %w", err)
		}
	}
	var msg Message
	dec := gob.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// SigningBytes returns deterministic bytes for signing using JSON.
// We keep JSON here for signing because:
// 1. Signing bytes must be deterministic across implementations
// 2. gob encoding order is not guaranteed to be deterministic across versions
// 3. The signing path is called once per message, not the hot path
func (m *Message) SigningBytes() ([]byte, error) {
	if m == nil {
		return nil, nil
	}
	copyMsg := *m
	copyMsg.Signature = nil
	return json.Marshal(&copyMsg)
}

func (m *Message) Sign(privateKey PrivateKey) error {
	payload, err := m.SigningBytes()
	if err != nil {
		return err
	}
	m.Signature = ed25519.Sign(privateKey, payload)
	return nil
}

func (m *Message) VerifySignature(publicKey PublicKey) bool {
	if m == nil || len(m.Signature) == 0 {
		return false
	}
	payload, err := m.SigningBytes()
	if err != nil {
		return false
	}
	return ed25519.Verify(publicKey, payload, m.Signature)
}
