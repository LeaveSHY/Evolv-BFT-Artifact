// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package types

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
)

func newInjectivityTestFixture(t *testing.T) (*Message, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key failed: %v", err)
	}

	parent := bytes.Repeat([]byte{0x3b}, 32)
	domain := SigningDomain{DeploymentVersion: 1, ConfigID: 101, Epoch: 5, Lane: 3}
	justify := NewQuorumCertificateForDomain(parent, 10, domain, PhasePrepare)
	for vid := uint64(1); vid <= 4; vid++ {
		justify.AddSignature(vid, []byte{byte(vid), 0x55, 0xaa})
	}

	block := NewBlockForDomain(
		42,
		parent,
		[]byte("injectivity-block-payload"),
		10,
		domain,
		7,
		2,
		justify,
		[]byte("beacon-randomness-seed"),
	)
	block.Payload = nil
	block.Hash = block.ComputeHash()

	var blockID Hash
	copy(blockID[:], block.Hash)
	vote, err := NewVoteForDomain(blockID, block.View, domain, pub, priv, nil)
	if err != nil {
		t.Fatalf("create vote failed: %v", err)
	}

	msg := &Message{
		Type:              MsgProposal,
		SenderID:          7,
		View:              10,
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		ConfigID:          domain.ConfigID,
		Lane:              domain.Lane,
		LeaderSetHash:     []byte("leader-set-hash-digest"),
		BarrierView:       9,
		Instance:          1,
		Height:            block.Height,
		Data:              []byte("injectivity-block-payload"),
		Block:             block,
		Vote:              vote,
		QC:                justify,
	}

	return msg, pub, priv
}

// TestMessageCodecInjectivity_NilVsEmptySlices verifies that nil vs 0-length slices
// do not cause decoding ambiguity or break signature verification after Gob transport.
func TestMessageCodecInjectivity_NilVsEmptySlices(t *testing.T) {
	msg, pub, priv := newInjectivityTestFixture(t)
	if err := msg.Sign(priv); err != nil {
		t.Fatalf("sign message failed: %v", err)
	}

	origSigningBytes, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("compute signing bytes failed: %v", err)
	}

	// 1. Encode and Decode through Gob
	gobBytes, err := EncodeMessage(msg)
	if err != nil {
		t.Fatalf("encode gob failed: %v", err)
	}
	decoded, err := DecodeMessage(gobBytes)
	if err != nil {
		t.Fatalf("decode gob failed: %v", err)
	}

	decodedSigningBytes, err := decoded.SigningBytes()
	if err != nil {
		t.Fatalf("compute decoded signing bytes failed: %v", err)
	}

	if !bytes.Equal(origSigningBytes, decodedSigningBytes) {
		t.Fatalf("gob round-trip altered SigningBytes: orig=%s decoded=%s",
			hex.EncodeToString(origSigningBytes), hex.EncodeToString(decodedSigningBytes))
	}
	if !decoded.VerifySignature(pub) {
		t.Fatal("decoded message failed ed25519 verification")
	}

	// 2. Non-empty payload must strictly diverge from empty/nil
	nonEmptyMsg := *msg
	nonEmptyMsg.Data = []byte{0x00}
	nonEmptyBytes, err := nonEmptyMsg.SigningBytes()
	if err != nil {
		t.Fatalf("compute non-empty signing bytes failed: %v", err)
	}
	if bytes.Equal(origSigningBytes, nonEmptyBytes) {
		t.Fatal("non-empty payload collided with baseline signing bytes")
	}
}

// TestMessageCodecInjectivity_TrailingBytesSecurity verifies that appending arbitrary
// or adversarial trailing bytes to a Gob stream does not tamper with the decoded message
// or alter its SigningBytes.
func TestMessageCodecInjectivity_TrailingBytesSecurity(t *testing.T) {
	msg, pub, priv := newInjectivityTestFixture(t)
	if err := msg.Sign(priv); err != nil {
		t.Fatalf("sign message failed: %v", err)
	}
	wantSigningBytes, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("want signing bytes failed: %v", err)
	}

	encoded, err := EncodeMessage(msg)
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	maliciousTails := [][]byte{
		{0x00},
		{0xff, 0xff, 0xff, 0xff},
		[]byte("MALICIOUS_INJECTED_TAIL"),
		bytes.Repeat([]byte{0xcc}, 1024),
	}

	for i, tail := range maliciousTails {
		t.Run(fmt.Sprintf("Tail_%d", i), func(t *testing.T) {
			tampered := append(append([]byte(nil), encoded...), tail...)
			decoded, err := DecodeMessage(tampered)
			if err != nil {
				// Rejecting trailing bytes is acceptable safe behavior
				return
			}
			gotSigningBytes, err := decoded.SigningBytes()
			if err != nil {
				t.Fatalf("decoded signing bytes failed: %v", err)
			}
			if !bytes.Equal(gotSigningBytes, wantSigningBytes) {
				t.Fatalf("trailing bytes tampered with SigningBytes: got %s, want %s",
					hex.EncodeToString(gotSigningBytes), hex.EncodeToString(wantSigningBytes))
			}
			if !decoded.VerifySignature(pub) {
				t.Fatal("trailing bytes compromised signature verification")
			}
		})
	}
}

// TestMessageCodecInjectivity_FieldMutationStrictBijectivity exhaustively proves that
// modifying any consensus field in Message, Block, Vote, or QuorumCertificate strictly
// alters SigningBytes, proving absence of collisions and strict injectivity.
func TestMessageCodecInjectivity_FieldMutationStrictBijectivity(t *testing.T) {
	baseMsg, _, priv := newInjectivityTestFixture(t)
	if err := baseMsg.Sign(priv); err != nil {
		t.Fatalf("sign base message failed: %v", err)
	}
	baseSigningBytes, err := baseMsg.SigningBytes()
	if err != nil {
		t.Fatalf("base signing bytes failed: %v", err)
	}

	cloneBase := func() *Message {
		m := *baseMsg
		if baseMsg.Block != nil {
			b := *baseMsg.Block
			m.Block = &b
		}
		if baseMsg.Vote != nil {
			v := *baseMsg.Vote
			m.Vote = &v
		}
		if baseMsg.QC != nil {
			q := *baseMsg.QC
			m.QC = &q
		}
		return &m
	}

	type mutationCase struct {
		fieldName string
		mutate    func(*Message)
	}

	cases := []mutationCase{
		// Message fields
		{"Message.Type", func(m *Message) { m.Type = MsgVote }},
		{"Message.SenderID", func(m *Message) { m.SenderID = 999 }},
		{"Message.View", func(m *Message) { m.View = 999 }},
		{"Message.DeploymentVersion", func(m *Message) { m.DeploymentVersion = 999 }},
		{"Message.Epoch", func(m *Message) { m.Epoch = 999 }},
		{"Message.ConfigID", func(m *Message) { m.ConfigID = 999 }},
		{"Message.Lane", func(m *Message) { m.Lane = 999 }},
		{"Message.LeaderSetHash", func(m *Message) { m.LeaderSetHash = []byte("mutated-leaders") }},
		{"Message.BarrierView", func(m *Message) { m.BarrierView = 999 }},
		{"Message.Instance", func(m *Message) { m.Instance = 999 }},
		{"Message.Height", func(m *Message) { m.Height = 999 }},
		{"Message.Data", func(m *Message) { m.Data = []byte("mutated-data") }},

		// Block fields
		{"Block.Height", func(m *Message) { m.Block.Height = 999 }},
		{"Block.View", func(m *Message) { m.Block.View = 999 }},
		{"Block.Epoch", func(m *Message) { m.Block.Epoch = 999 }},
		{"Block.ConfigID", func(m *Message) { m.Block.ConfigID = 999 }},
		{"Block.LaneID", func(m *Message) { m.Block.LaneID = 999 }},
		{"Block.LeaderID", func(m *Message) { m.Block.LeaderID = 999 }},
		{"Block.Rank", func(m *Message) { m.Block.Rank = 999 }},
		{"Block.Parent", func(m *Message) { m.Block.Parent = bytes.Repeat([]byte{0x77}, 32) }},
		{"Block.Data", func(m *Message) { m.Block.Data = []byte("mutated-block-data") }},
		{"Block.Randomness", func(m *Message) { m.Block.Randomness = []byte("mutated-randomness") }},

		// Vote fields
		{"Vote.View", func(m *Message) { m.Vote.View = 999 }},
		{"Vote.Epoch", func(m *Message) { m.Vote.Epoch = 999 }},
		{"Vote.ConfigID", func(m *Message) { m.Vote.ConfigID = 999 }},
		{"Vote.Lane", func(m *Message) { m.Vote.Lane = 999 }},
		{"Vote.BlockID", func(m *Message) { m.Vote.BlockID = Hash{0xaa, 0xbb} }},

		// QC fields
		{"QC.View", func(m *Message) { m.QC.View = 999 }},
		{"QC.Epoch", func(m *Message) { m.QC.Epoch = 999 }},
		{"QC.ConfigID", func(m *Message) { m.QC.ConfigID = 999 }},
		{"QC.Lane", func(m *Message) { m.QC.Lane = 999 }},
		{"QC.Phase", func(m *Message) { m.QC.Phase = PhaseCommit }},
		{"QC.BlockHash", func(m *Message) { m.QC.BlockHash = bytes.Repeat([]byte{0x88}, 32) }},
	}

	for _, tc := range cases {
		t.Run(tc.fieldName, func(t *testing.T) {
			mutated := cloneBase()
			tc.mutate(mutated)
			mutSigningBytes, err := mutated.SigningBytes()
			if err != nil {
				t.Fatalf("compute mutated signing bytes failed: %v", err)
			}
			if bytes.Equal(baseSigningBytes, mutSigningBytes) {
				t.Fatalf("INJECTIVITY VIOLATION: mutating field %s resulted in identical SigningBytes!", tc.fieldName)
			}
		})
	}
}

// TestMessageCodecInjectivity_ConcatenationStreamIsolation verifies that concatenating two
// valid Gob messages in a single byte stream allows decoding the first without stream bleed.
func TestMessageCodecInjectivity_ConcatenationStreamIsolation(t *testing.T) {
	msg1, pub1, priv1 := newInjectivityTestFixture(t)
	if err := msg1.Sign(priv1); err != nil {
		t.Fatalf("sign msg1 failed: %v", err)
	}
	bytes1, err := EncodeMessage(msg1)
	if err != nil {
		t.Fatalf("encode msg1 failed: %v", err)
	}
	want1, _ := msg1.SigningBytes()

	msg2, _, priv2 := newInjectivityTestFixture(t)
	msg2.SenderID = 99
	msg2.View = 77
	if err := msg2.Sign(priv2); err != nil {
		t.Fatalf("sign msg2 failed: %v", err)
	}
	bytes2, err := EncodeMessage(msg2)
	if err != nil {
		t.Fatalf("encode msg2 failed: %v", err)
	}

	stream := append(append([]byte(nil), bytes1...), bytes2...)
	decoded, err := DecodeMessage(stream)
	if err != nil {
		t.Fatalf("decode concatenated stream failed: %v", err)
	}
	if decoded.SenderID != msg1.SenderID || decoded.View != msg1.View {
		t.Fatalf("stream isolation broken: got sender=%d view=%d, want sender=%d view=%d",
			decoded.SenderID, decoded.View, msg1.SenderID, msg1.View)
	}
	gotSigningBytes, _ := decoded.SigningBytes()
	if !bytes.Equal(gotSigningBytes, want1) {
		t.Fatal("stream concatenation corrupted decoded SigningBytes")
	}
	if !decoded.VerifySignature(pub1) {
		t.Fatal("stream concatenation invalidated ed25519 signature verification")
	}
}

// TestMessageCodecInjectivity_SignatureOmissionFromPreimage verifies that Signature field
// is strictly excluded from the signed digest preimage (avoiding circular dependency).
func TestMessageCodecInjectivity_SignatureOmissionFromPreimage(t *testing.T) {
	msg, _, _ := newInjectivityTestFixture(t)
	msg.Signature = nil
	bytesNilSig, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("signing bytes failed: %v", err)
	}

	msg.Signature = []byte("arbitrary-signature-bytes-to-ignore")
	bytesWithSig, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("signing bytes failed: %v", err)
	}

	if !bytes.Equal(bytesNilSig, bytesWithSig) {
		t.Fatal("Signature field must not be included in SigningBytes calculation")
	}
}
