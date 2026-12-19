package types

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func newMessageCodecBoundaryFixture(t *testing.T) (*Message, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key failed: %v", err)
	}

	parent := bytes.Repeat([]byte{0x2a}, 32)
	domain := SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 2, Lane: 4}
	justify := NewQuorumCertificateForDomain(parent, 5, domain, PhasePrepare)
	for validatorID := uint64(1); validatorID <= 8; validatorID++ {
		justify.AddSignature(validatorID, []byte{byte(validatorID), 0xa5})
	}

	block := NewBlockForDomain(
		23,
		parent,
		[]byte("same-payload"),
		5,
		domain,
		42,
		1,
		justify,
		[]byte("randomness"),
	)
	// Keep the optional field nil for this fixture. A separate test below uses
	// NewBlockForDomain's legal default empty (non-nil) slice.
	block.Payload = nil
	block.Hash = block.ComputeHash()

	var blockID Hash
	copy(blockID[:], block.Hash)
	vote, err := NewVoteForDomain(blockID, block.View, domain, pub, priv, nil)
	if err != nil {
		t.Fatalf("create vote failed: %v", err)
	}

	return &Message{
		Type:              MsgProposal,
		SenderID:          42,
		View:              5,
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		ConfigID:          domain.ConfigID,
		Lane:              domain.Lane,
		LeaderSetHash:     []byte("leader-set-hash"),
		BarrierView:       4,
		Instance:          9,
		Height:            block.Height,
		Data:              []byte("same-payload"),
		Block:             block,
		Vote:              vote,
		QC:                justify,
	}, pub, priv
}

func cloneMessageCodecBoundaryMessage(msg *Message) *Message {
	clone := *msg
	clone.LeaderSetHash = append([]byte(nil), msg.LeaderSetHash...)
	clone.Data = append([]byte(nil), msg.Data...)
	clone.Signature = append([]byte(nil), msg.Signature...)
	return &clone
}

func TestMessageCodecBoundaryRoundTripPreservesSigningAndShowsGobReencodingDifference(t *testing.T) {
	msg, pub, priv := newMessageCodecBoundaryFixture(t)
	if err := msg.Sign(priv); err != nil {
		t.Fatalf("sign message failed: %v", err)
	}

	encoded, err := EncodeMessage(msg)
	if err != nil {
		t.Fatalf("encode message failed: %v", err)
	}
	if len(encoded) == 0 {
		t.Fatal("EncodeMessage returned an empty gob stream")
	}

	// DecodeMessage performs one gob Decode and accepts trailing bytes. The
	// fixed tail makes the stream-level distinction deterministic; it does not
	// rely on map iteration order or a particular gob implementation.
	withFixedTail := append(append([]byte(nil), encoded...), 0xde, 0xad, 0xbe, 0xef)
	decoded, err := DecodeMessage(withFixedTail)
	if err != nil {
		t.Fatalf("decode message with fixed trailing bytes failed: %v", err)
	}
	wantSigningBytes, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("compute original signing bytes failed: %v", err)
	}
	gotSigningBytes, err := decoded.SigningBytes()
	if err != nil {
		t.Fatalf("compute decoded signing bytes failed: %v", err)
	}
	if !bytes.Equal(gotSigningBytes, wantSigningBytes) {
		t.Fatal("decoded SigningBytes differ from the original message")
	}
	if !decoded.VerifySignature(pub) {
		t.Fatal("decoded message failed signature verification with the signing key")
	}

	reencoded, err := EncodeMessage(decoded)
	if err != nil {
		t.Fatalf("re-encode decoded message failed: %v", err)
	}
	if bytes.Equal(withFixedTail, reencoded) {
		t.Fatal("re-encoded message unexpectedly retained the fixed trailing bytes")
	}
}

func TestMessageCodecBoundaryDefaultNewBlockPayloadRoundTripPreservesSigning(t *testing.T) {
	msg, pub, priv := newMessageCodecBoundaryFixture(t)
	domain := SigningDomain{
		DeploymentVersion: msg.Block.DeploymentVersion,
		ConfigID:          msg.Block.ConfigID,
		Epoch:             msg.Block.Epoch,
		Lane:              msg.Block.LaneID,
	}
	block := NewBlockForDomain(
		msg.Block.Height,
		append([]byte(nil), msg.Block.Parent...),
		append([]byte(nil), msg.Block.Data...),
		msg.Block.View,
		domain,
		msg.Block.LeaderID,
		msg.Block.Rank,
		msg.Block.Justify.Clone(),
		append([]byte(nil), msg.Block.Randomness...),
	)
	if block.Payload != nil {
		t.Fatal("NewBlockForDomain must retain a nil empty payload across Gob transport")
	}
	block.Hash = block.ComputeHash()
	msg.Block = block

	var blockID Hash
	copy(blockID[:], block.Hash)
	vote, err := NewVoteForDomain(blockID, block.View, domain, pub, priv, nil)
	if err != nil {
		t.Fatalf("create vote for default-payload block failed: %v", err)
	}
	msg.Vote = vote
	if err := msg.Sign(priv); err != nil {
		t.Fatalf("sign default-payload message failed: %v", err)
	}
	wantSigningBytes, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("compute default-payload signing bytes failed: %v", err)
	}

	encoded, err := EncodeMessage(msg)
	if err != nil {
		t.Fatalf("encode default-payload message failed: %v", err)
	}
	decoded, err := DecodeMessage(encoded)
	if err != nil {
		t.Fatalf("decode default-payload message failed: %v", err)
	}
	gotSigningBytes, err := decoded.SigningBytes()
	if err != nil {
		t.Fatalf("compute decoded default-payload signing bytes failed: %v", err)
	}
	signingBytesEqual := bytes.Equal(gotSigningBytes, wantSigningBytes)
	verified := decoded.VerifySignature(pub)
	if !signingBytesEqual || !verified {
		t.Fatalf("default empty payload round-trip lost signed identity (SigningBytes equal=%t, VerifySignature=%t; original Block.Payload nil=%t len=%d; decoded nil=%t len=%d)", signingBytesEqual, verified, msg.Block.Payload == nil, len(msg.Block.Payload), decoded.Block.Payload == nil, len(decoded.Block.Payload))
	}
}

func TestDecodeMessageConsumesOneGobMessageAndAcceptsTrailingBytes(t *testing.T) {
	first, pub, priv := newMessageCodecBoundaryFixture(t)
	if err := first.Sign(priv); err != nil {
		t.Fatalf("sign first message failed: %v", err)
	}
	wantSigningBytes, err := first.SigningBytes()
	if err != nil {
		t.Fatalf("compute first signing bytes failed: %v", err)
	}
	firstBytes, err := EncodeMessage(first)
	if err != nil {
		t.Fatalf("encode first message failed: %v", err)
	}

	second := cloneMessageCodecBoundaryMessage(first)
	second.SenderID++
	if err := second.Sign(priv); err != nil {
		t.Fatalf("sign second message failed: %v", err)
	}
	secondBytes, err := EncodeMessage(second)
	if err != nil {
		t.Fatalf("encode second message failed: %v", err)
	}
	if _, err := DecodeMessage(secondBytes); err != nil {
		t.Fatalf("independently encoded second gob message is not decodable: %v", err)
	}

	withArbitraryTail := append(append([]byte(nil), firstBytes...), 0xde, 0xad, 0xbe, 0xef)
	decoded, err := DecodeMessage(withArbitraryTail)
	if err != nil {
		t.Fatalf("DecodeMessage rejected arbitrary trailing bytes: %v", err)
	}
	if decoded.SenderID != first.SenderID {
		t.Fatalf("trailing-byte decode returned the wrong message: got sender %d, want %d", decoded.SenderID, first.SenderID)
	}
	gotSigningBytes, err := decoded.SigningBytes()
	if err != nil {
		t.Fatalf("compute trailing-byte decoded signing bytes failed: %v", err)
	}
	if !bytes.Equal(gotSigningBytes, wantSigningBytes) {
		t.Fatal("trailing-byte decode changed SigningBytes")
	}
	if !decoded.VerifySignature(pub) {
		t.Fatal("trailing-byte decode failed signature verification")
	}

	concatenated := append(append([]byte(nil), firstBytes...), secondBytes...)
	decoded, err = DecodeMessage(concatenated)
	if err != nil {
		t.Fatalf("DecodeMessage rejected a second valid gob message after the first: %v", err)
	}
	if decoded.SenderID != first.SenderID {
		t.Fatalf("concatenated decode returned sender %d, want first sender %d", decoded.SenderID, first.SenderID)
	}
	if decoded.SenderID == second.SenderID {
		t.Fatal("single DecodeMessage unexpectedly consumed the concatenated second message")
	}
	gotSigningBytes, err = decoded.SigningBytes()
	if err != nil {
		t.Fatalf("compute concatenated decoded signing bytes failed: %v", err)
	}
	if !bytes.Equal(gotSigningBytes, wantSigningBytes) {
		t.Fatal("concatenated decode changed SigningBytes")
	}
	if !decoded.VerifySignature(pub) {
		t.Fatal("concatenated decode failed signature verification")
	}
}

func TestMessageSigningRejectsBadSignatureKeyAndDomainTampering(t *testing.T) {
	msg, pub, priv := newMessageCodecBoundaryFixture(t)
	if err := msg.Sign(priv); err != nil {
		t.Fatalf("sign message failed: %v", err)
	}
	if !msg.VerifySignature(pub) {
		t.Fatal("freshly signed message failed verification")
	}

	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate wrong verification key failed: %v", err)
	}
	if msg.VerifySignature(wrongPub) {
		t.Fatal("message verified with a different public key")
	}

	tests := []struct {
		name   string
		mutate func(*Message)
	}{
		{
			name: "signature",
			mutate: func(candidate *Message) {
				candidate.Signature[0] ^= 0x01
			},
		},
		{
			name: "message type",
			mutate: func(candidate *Message) {
				candidate.Type = MsgVote
			},
		},
		{
			name: "deployment version",
			mutate: func(candidate *Message) {
				candidate.DeploymentVersion++
			},
		},
		{
			name: "epoch",
			mutate: func(candidate *Message) {
				candidate.Epoch++
			},
		},
		{
			name: "configuration id",
			mutate: func(candidate *Message) {
				candidate.ConfigID++
			},
		},
		{
			name: "lane",
			mutate: func(candidate *Message) {
				candidate.Lane++
			},
		},
		{
			name: "sender",
			mutate: func(candidate *Message) {
				candidate.SenderID++
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate := cloneMessageCodecBoundaryMessage(msg)
			tt.mutate(candidate)
			if candidate.VerifySignature(pub) {
				t.Fatalf("signature remained valid after %s tampering", tt.name)
			}
		})
	}
}

func TestMessageSigningBytesExcludeSignature(t *testing.T) {
	msg, _, priv := newMessageCodecBoundaryFixture(t)
	unsigned, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("compute unsigned signing bytes failed: %v", err)
	}

	if err := msg.Sign(priv); err != nil {
		t.Fatalf("sign message failed: %v", err)
	}
	signed, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("compute signed signing bytes failed: %v", err)
	}
	if !bytes.Equal(unsigned, signed) {
		t.Fatal("adding a signature changed SigningBytes")
	}

	withDifferentSignature := cloneMessageCodecBoundaryMessage(msg)
	withDifferentSignature.Signature[0] ^= 0xff
	differentSignatureBytes, err := withDifferentSignature.SigningBytes()
	if err != nil {
		t.Fatalf("compute alternate-signature bytes failed: %v", err)
	}
	if !bytes.Equal(signed, differentSignatureBytes) {
		t.Fatal("changing only Signature changed SigningBytes")
	}
}

func TestMessageSigningBytesBindEveryMessageHeaderField(t *testing.T) {
	msg, _, _ := newMessageCodecBoundaryFixture(t)
	base, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("compute base signing bytes failed: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Message)
	}{
		{name: "type", mutate: func(candidate *Message) { candidate.Type = MsgVote }},
		{name: "sender", mutate: func(candidate *Message) { candidate.SenderID++ }},
		{name: "view", mutate: func(candidate *Message) { candidate.View++ }},
		{name: "deployment version", mutate: func(candidate *Message) { candidate.DeploymentVersion++ }},
		{name: "epoch", mutate: func(candidate *Message) { candidate.Epoch++ }},
		{name: "configuration id", mutate: func(candidate *Message) { candidate.ConfigID++ }},
		{name: "lane", mutate: func(candidate *Message) { candidate.Lane++ }},
		{
			name: "leader set hash",
			mutate: func(candidate *Message) {
				candidate.LeaderSetHash[0] ^= 0xff
			},
		},
		{name: "barrier view", mutate: func(candidate *Message) { candidate.BarrierView++ }},
		{name: "instance", mutate: func(candidate *Message) { candidate.Instance++ }},
		{name: "height", mutate: func(candidate *Message) { candidate.Height++ }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			candidate := cloneMessageCodecBoundaryMessage(msg)
			tt.mutate(candidate)
			got, err := candidate.SigningBytes()
			if err != nil {
				t.Fatalf("compute %s signing bytes failed: %v", tt.name, err)
			}
			if bytes.Equal(base, got) {
				t.Fatalf("changing %s did not change SigningBytes", tt.name)
			}
		})
	}
}

func TestMessageSigningBytesBindBlockHeightParentAndJustify(t *testing.T) {
	msg, _, _ := newMessageCodecBoundaryFixture(t)
	base, err := msg.SigningBytes()
	if err != nil {
		t.Fatalf("compute base signing bytes failed: %v", err)
	}

	variants := []struct {
		name   string
		mutate func(*Block)
	}{
		{
			name: "block height",
			mutate: func(block *Block) {
				block.Height++
			},
		},
		{
			name: "block parent",
			mutate: func(block *Block) {
				block.Parent = append([]byte(nil), block.Parent...)
				block.Parent[0] ^= 0xff
			},
		},
		{
			name: "block justify",
			mutate: func(block *Block) {
				block.Justify = block.Justify.Clone()
				block.Justify.View++
			},
		},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			candidate := cloneMessageCodecBoundaryMessage(msg)
			block := *msg.Block
			variant.mutate(&block)
			candidate.Block = &block
			if !bytes.Equal(candidate.Data, msg.Data) || !bytes.Equal(candidate.Block.Data, msg.Block.Data) {
				t.Fatal("block identity variant changed the payload")
			}
			got, err := candidate.SigningBytes()
			if err != nil {
				t.Fatalf("compute %s signing bytes failed: %v", variant.name, err)
			}
			if bytes.Equal(base, got) {
				t.Fatalf("changing %s did not change SigningBytes", variant.name)
			}
		})
	}
}
