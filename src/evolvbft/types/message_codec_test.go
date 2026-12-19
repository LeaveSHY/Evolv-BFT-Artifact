package types

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/gob"
	"testing"
)

func TestMessageCodecRoundTrip(t *testing.T) {
	parent := make([]byte, 32)
	justify := NewQuorumCertificateWithIdentity(parent, 3, 1, 7, 2, PhasePrepare)
	block := NewBlock(4, parent, []byte("payload"), 4, 1, 0, 0, justify, []byte("seed"))
	block.ConfigID = 7
	block.LaneID = 2
	block.Hash = block.ComputeHash()

	var blockID Hash
	copy(blockID[:], block.Hash)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key failed: %v", err)
	}
	vote, err := NewVoteWithIdentity(blockID, block.View, block.Epoch, block.ConfigID, block.LaneID, pub, priv, nil)
	if err != nil {
		t.Fatalf("create vote failed: %v", err)
	}

	msg := &Message{
		Type:          MsgProposal,
		SenderID:      1,
		View:          block.View,
		Epoch:         block.Epoch,
		Height:        block.Height,
		Block:         block,
		Vote:          vote,
		QC:            justify,
		ConfigID:      block.ConfigID,
		Lane:          block.LaneID,
		LeaderSetHash: []byte("leaders"),
		BarrierView:   block.View,
	}

	data, err := EncodeMessage(msg)
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	decoded, err := DecodeMessage(data)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	if decoded.Type != MsgProposal {
		t.Fatalf("unexpected message type: %v", decoded.Type)
	}
	if decoded.Block == nil || decoded.Block.View != block.View {
		t.Fatalf("decoded block mismatch")
	}
	if decoded.QC == nil || decoded.QC.View != justify.View {
		t.Fatalf("decoded QC mismatch")
	}
	if decoded.ConfigID != block.ConfigID || decoded.Lane != block.LaneID {
		t.Fatalf("decoded identity mismatch")
	}
}

func TestMessageCompressionPreservesSignedProposalAndLegacyDecode(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block := NewBlock(1, make([]byte, 32), bytes.Repeat([]byte("ordered payload"), 4096), 1, 1, 0, 0, nil, nil)
	msg := &Message{Type: MsgProposal, SenderID: 1, View: 1, Epoch: 1, Block: block}
	if err := msg.Sign(priv); err != nil {
		t.Fatal(err)
	}
	var legacy bytes.Buffer
	if err := gob.NewEncoder(&legacy).Encode(msg); err != nil {
		t.Fatal(err)
	}
	wire, err := EncodeMessage(msg)
	if err != nil || !bytes.HasPrefix(wire, compressedMessagePrefix) || len(wire) >= legacy.Len() {
		t.Fatalf("large proposal did not use a smaller wire envelope: wire=%d legacy=%d err=%v", len(wire), legacy.Len(), err)
	}
	originalSigning, _ := msg.SigningBytes()
	for name, encoded := range map[string][]byte{"compressed": wire, "legacy": legacy.Bytes()} {
		t.Run(name, func(t *testing.T) {
			decoded, err := DecodeMessage(encoded)
			if err != nil {
				t.Fatal(err)
			}
			decodedSigning, _ := decoded.SigningBytes()
			if !bytes.Equal(originalSigning, decodedSigning) || !decoded.VerifySignature(pub) ||
				!bytes.Equal(block.Hash, decoded.Block.ComputeHash()) || !bytes.Equal(block.Data, decoded.Block.Data) {
				t.Fatal("transport encoding changed signed inputs or block identity")
			}
		})
	}
	for name, encoded := range map[string][]byte{
		"truncated": wire[:len(wire)-1],
		"trailing":  append(append([]byte(nil), wire...), 0),
		"empty":     compressedMessagePrefix,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeMessage(encoded); err == nil {
				t.Fatal("malformed compressed envelope accepted")
			}
		})
	}
}
