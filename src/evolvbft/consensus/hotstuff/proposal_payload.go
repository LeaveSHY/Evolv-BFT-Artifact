package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"

	"evolvbft/evolvbft/types"
)

const fullProposalPayloadFormat = "evolvbft.full-vertices/v1"

// The first transaction fields retain the legacy control-intent view. The
// full ordered vertices are the execution input, bound by the block hash.
type fullProposalPayload struct {
	Type          types.TxType
	Payload       []byte
	PayloadFormat string
	Vertices      []*types.Vertex
}

func encodeFullProposalPayload(certs []*types.VertexCertificate, resolver VertexResolver) ([]byte, error) {
	if len(certs) == 0 {
		return nil, nil
	}
	if resolver == nil {
		return nil, fmt.Errorf("full proposal requires original vertices")
	}
	payload := fullProposalPayload{PayloadFormat: fullProposalPayloadFormat, Vertices: make([]*types.Vertex, len(certs))}
	for i, cert := range certs {
		if cert == nil {
			return nil, fmt.Errorf("full proposal has a nil certificate")
		}
		vertex := resolver.GetVertex(cert.VertexHash)
		if vertex == nil || len(vertex.Txs) == 0 || vertex.Hash != cert.VertexHash || vertex.Epoch != cert.Epoch || vertex.Round != cert.Round {
			return nil, fmt.Errorf("full proposal lacks original vertex %x", cert.VertexHash[:4])
		}
		expected, err := vertex.MempoolSigningHash()
		if err != nil || expected != vertex.Hash {
			return nil, fmt.Errorf("full proposal vertex hash does not bind its transactions")
		}
		payload.Vertices[i] = vertex
	}
	payload.Type = payload.Vertices[0].Txs[0].Type
	payload.Payload = payload.Vertices[0].Txs[0].Payload
	return json.Marshal(payload)
}

// fullProposalVertices recognizes only the versioned carrier. Legacy stored
// blocks keep their original decoding path; no historical bytes are rewritten.
func fullProposalVertices(block *types.Block) ([]*types.Vertex, bool, error) {
	if block == nil {
		return nil, false, nil
	}
	var marker struct{ PayloadFormat string }
	if json.Unmarshal(block.Data, &marker) != nil || marker.PayloadFormat == "" {
		return nil, false, nil
	}
	var payload fullProposalPayload
	if json.Unmarshal(block.Data, &payload) != nil || payload.PayloadFormat != fullProposalPayloadFormat ||
		len(payload.Vertices) == 0 || len(payload.Vertices) != len(block.Payload) {
		return nil, true, fmt.Errorf("invalid full proposal payload")
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, block.Data) {
		return nil, true, fmt.Errorf("noncanonical full proposal payload")
	}
	for i, vertex := range payload.Vertices {
		cert := block.Payload[i]
		if cert == nil || vertex == nil || len(vertex.Txs) == 0 || vertex.Hash != cert.VertexHash ||
			vertex.Epoch != block.Epoch || vertex.Epoch != cert.Epoch || vertex.Round != cert.Round {
			return nil, true, fmt.Errorf("full proposal vertex/certificate mismatch")
		}
		expected, err := vertex.MempoolSigningHash()
		if err != nil || expected != vertex.Hash {
			return nil, true, fmt.Errorf("full proposal transaction/hash mismatch")
		}
	}
	first := payload.Vertices[0].Txs[0]
	if payload.Type != first.Type || !bytes.Equal(payload.Payload, first.Payload) {
		return nil, true, fmt.Errorf("full proposal control view differs from its first transaction")
	}
	return payload.Vertices, true, nil
}

// Vertex certificates retain their authorship role. The consensus quorum is
// unchanged and is checked independently by the existing voting/QC path.
func verifyFullProposalAuthors(block *types.Block, validators *types.ValidatorSet) error {
	vertices, present, err := fullProposalVertices(block)
	if err != nil || !present {
		return err
	}
	if validators == nil || validators.Epoch != block.Epoch {
		return fmt.Errorf("full proposal has no original validator roster")
	}
	for i, vertex := range vertices {
		author := validators.Validators[vertex.Author]
		if author == nil || !author.IsActive || len(author.PublicKey) != ed25519.PublicKeySize ||
			!ed25519.Verify(author.PublicKey, vertex.Hash[:], vertex.Signature) ||
			!bytes.Equal(block.Payload[i].Signatures[vertex.Author], vertex.Signature) {
			return fmt.Errorf("full proposal vertex lacks its original author signature")
		}
		for id, signature := range block.Payload[i].Signatures {
			member := validators.Validators[id]
			if member == nil || !member.IsActive || len(member.PublicKey) != ed25519.PublicKeySize ||
				!ed25519.Verify(member.PublicKey, vertex.Hash[:], signature) {
				return fmt.Errorf("full proposal has an invalid vertex signature")
			}
		}
	}
	return nil
}

func verifyLiveProposalPayload(block *types.Block, validators *types.ValidatorSet) error {
	if block == nil {
		return fmt.Errorf("missing live proposal")
	}
	_, present, err := fullProposalVertices(block)
	if err != nil || (len(block.Payload) != 0 && !present) {
		return fmt.Errorf("live proposal must carry every referenced vertex")
	}
	return verifyFullProposalAuthors(block, validators)
}
