package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"evolvbft/evolvbft/types"
)

type proposalPayloadVertices map[types.Hash]*types.Vertex

func (vertices proposalPayloadVertices) GetVertex(hash types.Hash) *types.Vertex {
	return vertices[hash]
}

func fullProposalFixture(t *testing.T) (*types.Block, *types.ValidatorSet) {
	t.Helper()
	validators := make(map[uint64]*types.Validator)
	resolver := make(proposalPayloadVertices)
	var certs []*types.VertexCertificate
	for id := uint64(1); id <= 4; id++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		validators[id] = &types.Validator{ID: id, PublicKey: pub, Power: 1, IsActive: true}
		if id > 2 {
			continue
		}
		vertex := types.NewVertex(1, id, id, []*types.Transaction{
			{Type: types.TxTypeNormal, Payload: []byte{byte(id), 1}},
			{Type: types.TxTypeNormal, Payload: []byte{byte(id), 2}},
			{Type: types.TxTypeNormal, Payload: []byte{byte(id), 3}},
		}, nil)
		vertex.Hash, err = vertex.MempoolSigningHash()
		if err != nil {
			t.Fatal(err)
		}
		vertex.Signature = ed25519.Sign(priv, vertex.Hash[:])
		cert := types.NewVertexCertificate(vertex.Hash, vertex.Epoch, vertex.Round)
		cert.AddSignature(id, vertex.Signature)
		resolver[vertex.Hash] = vertex
		certs = append(certs, cert)
	}
	data, err := encodeFullProposalPayload(certs, resolver)
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(1, make([]byte, 32), data, 1, 1, 1, 1, nil, nil)
	block.Payload = certs
	block.Hash = block.ComputeHash()
	return block, types.NewValidatorSet(1, validators)
}

func TestFullProposalCarriesEveryTransactionWithoutRemoteCache(t *testing.T) {
	block, validators := fullProposalFixture(t)
	remote := NewExecutor(validators)
	if remote.vertexResolver != nil {
		t.Fatal("test must have no producer vertex cache")
	}
	vertices, err := remote.resolvePayloadVertices(block)
	if err != nil || len(vertices) != 2 {
		t.Fatalf("independent receiver could not obtain both original vertices: %v", err)
	}
	for i, vertex := range vertices {
		if len(vertex.Txs) != 3 {
			t.Fatal("proposal lost transactions after the first")
		}
		for j, tx := range vertex.Txs {
			if !bytes.Equal(tx.Payload, []byte{byte(i + 1), byte(j + 1)}) {
				t.Fatal("proposal changed transaction order or bytes")
			}
		}
	}
	material, err := remote.captureExecutorRecoveryMaterial(block)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := json.Marshal(vertices)
	if !bytes.Equal(stored, material.VerticesJSON) {
		t.Fatal("recovery did not preserve all original vertices")
	}
	if err := remote.ExecuteBlock(block); err != nil || remote.totalTxsExecuted.Load() != 6 {
		t.Fatalf("receiver did not execute every carried transaction: count=%d err=%v", remote.totalTxsExecuted.Load(), err)
	}
	// Existing control-intent readers still see the first transaction. The
	// full execution path above consumes every vertex, rather than this view.
	var first types.Transaction
	if json.Unmarshal(block.Data, &first) != nil || !bytes.Equal(first.Payload, []byte{1, 1}) {
		t.Fatal("legacy control-intent view changed")
	}
}

func TestFullProposalRejectsSubstitutionOmissionAndForgedAuthor(t *testing.T) {
	for _, attack := range []string{"later-transaction", "transaction-type", "omission", "reordering", "control-view", "author"} {
		t.Run(attack, func(t *testing.T) {
			block, validators := fullProposalFixture(t)
			var payload fullProposalPayload
			if err := json.Unmarshal(block.Data, &payload); err != nil {
				t.Fatal(err)
			}
			switch attack {
			case "later-transaction":
				payload.Vertices[1].Txs[2].Payload = []byte("replacement")
			case "transaction-type":
				payload.Vertices[1].Txs[2].Type = types.TxTypeReconfig
			case "omission":
				payload.Vertices = payload.Vertices[:1]
			case "reordering":
				payload.Vertices[0], payload.Vertices[1] = payload.Vertices[1], payload.Vertices[0]
			case "control-view":
				payload.Type = types.TxTypeReconfig
			case "author":
				payload.Vertices[1].Signature[0] ^= 1
			}
			block.Data, _ = json.Marshal(payload)
			block.Hash = block.ComputeHash() // An attacker may sign its new proposal.
			if verifyFullProposalAuthors(block, validators) == nil {
				t.Fatal("changed full payload accepted")
			}
			if _, err := NewExecutor(validators).resolvePayloadVertices(block); err == nil {
				t.Fatal("receiver executed a changed full payload")
			}
		})
	}
}

func TestFullProposalRequiresAvailableBodiesForLiveVotes(t *testing.T) {
	block, validators := fullProposalFixture(t)
	if err := verifyLiveProposalPayload(block, validators); err != nil {
		t.Fatal(err)
	}
	block.Data, _ = json.Marshal(&types.Transaction{Payload: []byte{1, 1}})
	block.Hash = block.ComputeHash()
	if err := verifyLiveProposalPayload(block, validators); err == nil {
		t.Fatal("a first-transaction-only carrier authorized voting for unavailable vertices")
	}
}
