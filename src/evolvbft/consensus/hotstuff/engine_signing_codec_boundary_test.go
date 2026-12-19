package hotstuff

import (
	"bytes"
	"testing"

	"evolvbft/evolvbft/types"
)

func codecBoundaryProductionMessage(t *testing.T, messageType types.MessageType, data []byte, payload bool) (*Engine, *types.Message) {
	t.Helper()
	engine, signer := startupSigningEngine(t)
	close(signer.continueSign)
	domain := signer.Domain()
	engine.consensusSafetyStore = NewMemoryConsensusSafetyStore()
	if _, err := engine.consensusSafetyStore.InitializeGenesis(engine.nodeID, domain); err != nil {
		t.Fatal(err)
	}
	_, permit := applicationBoundStartupReady(t)
	plan, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitCertifiedStartupRelease(plan); err != nil {
		t.Fatal(err)
	}
	justify := types.NewQuorumCertificateForDomain([]byte("parent"), 1, domain, types.PhasePrepare)
	block := types.NewBlockForDomain(2, []byte("parent"), data, 2, domain, 0, 0, justify, nil)
	if payload {
		block.Payload = []*types.VertexCertificate{{}}
		block.Hash = block.ComputeHash()
	}
	message := &types.Message{
		Type: messageType, SenderID: engine.nodeID, View: 2, DeploymentVersion: domain.DeploymentVersion,
		Epoch: domain.Epoch, ConfigID: domain.ConfigID, Lane: domain.Lane, Height: 2,
		Block: block, QC: justify,
	}
	if err := engine.signConsensusMessage(message); err != nil {
		t.Fatalf("production signing failed: %v", err)
	}
	if !engine.verifyConsensusMessage(message) {
		t.Fatal("production verifier rejected the original signed message")
	}
	return engine, message
}

func TestProductionMessageSignatureSurvivesGobRoundTrip(t *testing.T) {
	for _, messageType := range []types.MessageType{types.MsgProposal, types.MsgVote, types.MsgTimeout, types.MsgNewView} {
		for _, payload := range []bool{false, true} {
			t.Run(messageType.String()+map[bool]string{false: "/empty-payload", true: "/nonempty-payload"}[payload], func(t *testing.T) {
				engine, message := codecBoundaryProductionMessage(t, messageType, []byte("business"), payload)
				encoded, err := types.EncodeMessage(message)
				if err != nil {
					t.Fatal(err)
				}
				decoded, err := types.DecodeMessage(encoded)
				if err != nil {
					t.Fatal(err)
				}
				originalBytes, err := message.SigningBytes()
				if err != nil {
					t.Fatal(err)
				}
				decodedBytes, err := decoded.SigningBytes()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(originalBytes, decodedBytes) || !engine.verifyConsensusMessage(decoded) {
					t.Fatalf("production signature changed after Gob: payload=%v, qc-signatures=%v", decoded.Block.Payload, decoded.QC.Signatures)
				}
			})
		}
	}
}

func TestProductionMessageRejectsSignedFieldTampering(t *testing.T) {
	engine, message := codecBoundaryProductionMessage(t, types.MsgProposal, []byte("business"), false)
	variants := []struct {
		name   string
		mutate func(*types.Message)
	}{
		{"type", func(m *types.Message) { m.Type = types.MsgVote }},
		{"deployment", func(m *types.Message) { m.DeploymentVersion++ }},
		{"configuration", func(m *types.Message) { m.ConfigID++ }},
		{"lane", func(m *types.Message) { m.Lane++ }},
		{"view", func(m *types.Message) { m.View++ }},
		{"height", func(m *types.Message) { m.Height++ }},
		{"parent", func(m *types.Message) { m.Block.Parent = []byte("different-parent") }},
		{"justify", func(m *types.Message) { m.Block.Justify.View++ }},
	}
	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			encoded, err := types.EncodeMessage(message)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := types.DecodeMessage(encoded)
			if err != nil {
				t.Fatal(err)
			}
			variant.mutate(candidate)
			if engine.verifyConsensusMessage(candidate) {
				t.Fatal("production verifier accepted changed signed fields")
			}
		})
	}
}

func TestProductionMessageNonNilEmptyDataRoundTripPreservesSigning(t *testing.T) {
	engine, message := codecBoundaryProductionMessage(t, types.MsgProposal, make([]byte, 0), false)
	encoded, err := types.EncodeMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := types.DecodeMessage(encoded)
	if err != nil {
		t.Fatal(err)
	}
	before, err := message.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	after, err := decoded.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || !engine.verifyConsensusMessage(decoded) {
		t.Fatalf("empty Data changes the signed input: source-nil=%v, decoded-nil=%v", message.Block.Data == nil, decoded.Block.Data == nil)
	}
}
