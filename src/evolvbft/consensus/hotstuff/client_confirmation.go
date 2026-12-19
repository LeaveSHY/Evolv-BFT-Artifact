package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
)

// ClientBatchTrust is installed by the client before submitting a request.
// A response cannot select its own contract, membership or fault bound.
type ClientBatchTrust struct {
	Contract   BatchExecutionContract       `json:"contract"`
	Roster     map[uint64]ed25519.PublicKey `json:"roster"`
	FaultBound uint64                       `json:"fault_bound"`
}

// OriginalBatchConfirmation contains original execution evidence. It does not
// authorize voting or claim that an arbitrary external handler has completed.
type OriginalBatchConfirmation struct {
	Descriptor BatchDescriptor     `json:"descriptor"`
	Proof      BatchInclusionProof `json:"proof"`
	Shares     []OriginalBatchDone `json:"shares"`
}

type ClientBatchVerifier struct {
	trust ClientBatchTrust
}

func NewClientBatchVerifier(trust ClientBatchTrust) (*ClientBatchVerifier, error) {
	if trust.Contract.Validate() != nil || trust.FaultBound > (math.MaxUint64-1)/3 ||
		uint64(len(trust.Roster)) < 3*trust.FaultBound+1 {
		return nil, ErrBatchContract
	}
	keys := make(map[string]bool, len(trust.Roster))
	for _, key := range trust.Roster {
		if len(key) != ed25519.PublicKeySize || keys[string(key)] {
			return nil, ErrBatchContract
		}
		keys[string(key)] = true
	}
	// Copy the trusted contract and keys, including their backing arrays.
	raw, err := json.Marshal(trust)
	if err != nil {
		return nil, err
	}
	var fixed ClientBatchTrust
	if err := json.Unmarshal(raw, &fixed); err != nil {
		return nil, err
	}
	return &ClientBatchVerifier{trust: fixed}, nil
}

func (v *ClientBatchVerifier) verifyContext(d BatchDescriptor) error {
	if v == nil || d.Validate() != nil {
		return ErrBatchMaterial
	}
	c := v.trust.Contract
	lanes := uint64(len(c.Domains))
	if d.Domain.Lane >= lanes || d.Domain != c.Domains[d.Domain.Lane] ||
		d.Generation != c.Generation || d.Handler != c.Handler || d.Cap != c.Cap ||
		!bytes.Equal(d.ContractDigest, c.Digest()) || d.Begin.Rank < c.FirstRank ||
		d.Begin.Rank%lanes != d.Domain.Lane || d.Begin.Rank/lanes != d.BlockHeight {
		return ErrBatchMaterial
	}
	return nil
}

// Verify requires f+1 independent original execution witnesses for the same
// descriptor and exact original input, after checking the client trust root.
func (v *ClientBatchVerifier) Verify(input []byte, confirmation OriginalBatchConfirmation) (OriginalBatchResult, error) {
	if v.verifyContext(confirmation.Descriptor) != nil ||
		VerifyBatchConfirmation(confirmation.Descriptor, input, confirmation.Proof, confirmation.Shares, v.trust.Roster, v.trust.FaultBound) != nil {
		return OriginalBatchResult{}, ErrBatchMaterial
	}
	return referenceClone(confirmation.Proof.Result), nil
}

// VerifyShare checks a single share for accumulation, without treating it as
// a quorum. The final Verify call always uses the configured fault bound.
func (v *ClientBatchVerifier) VerifyShare(input []byte, confirmation OriginalBatchConfirmation, share OriginalBatchDone) error {
	if v.verifyContext(confirmation.Descriptor) != nil {
		return ErrBatchMaterial
	}
	return VerifyBatchConfirmation(confirmation.Descriptor, input, confirmation.Proof, []OriginalBatchDone{share}, v.trust.Roster, 0)
}

// SuccessfulPayloadResult distinguishes an executed reference record from a
// completed business payload. Opening, queuing, malformed input and duplicate
// records cannot become successful payload completions.
func SuccessfulPayloadResult(result OriginalBatchResult) bool {
	var output ReferenceResult
	if json.Unmarshal(result.Output, &output) != nil || output.Kind != result.Outcome ||
		output.Kind != "value-resolved" || output.Effect == nil {
		return false
	}
	return output.Effect.Open.Purpose == "payload"
}
