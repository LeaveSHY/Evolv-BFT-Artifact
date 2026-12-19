package hotstuff

import (
	"errors"
	"fmt"

	"evolvbft/evolvbft/types"
)

// UnlockEvidenceV1 is the production-owned projection of the authorization
// result used by a proposal path. Certified is set only after the proposal's
// justify QC has crossed Engine.verifyProposalJustify and the sealed proof has
// crossed BlockTree.safeNode. It is a value record for refinement consumers,
// not an alternate authorization capability.
type UnlockEvidenceV1 struct {
	Certified bool `json:"certified"`
}

// NewUnlockEvidenceV1 evaluates the same verifier/capability path used by
// production proposal handling and returns its explicit result. A failed
// verifier is reported as an error instead of being projected as a false
// stutter.
func (e *Engine) NewUnlockEvidenceV1(block *types.Block) (UnlockEvidenceV1, error) {
	if e == nil || e.blockTree == nil {
		return UnlockEvidenceV1{}, errors.New("hotstuff unlock evidence: engine or block tree is unavailable")
	}
	proof, err := e.verifyProposalJustify(block)
	if err != nil {
		return UnlockEvidenceV1{}, fmt.Errorf("hotstuff unlock evidence: %w", err)
	}
	return UnlockEvidenceV1{Certified: e.blockTree.safeNode(block, &proof)}, nil
}

// StartupRecoveryEvidenceV1 is the production-owned projection of the
// fail-closed recovery decision. A non-ready decision is a recovery fence;
// the source function and its durable decision store remain the authority.
type StartupRecoveryEvidenceV1 struct {
	Ready         bool   `json:"ready"`
	RecoveryFence bool   `json:"recovery_fence"`
	FenceCode     string `json:"fence_code,omitempty"`
}

// NewStartupRecoveryEvidenceV1 evaluates the production startup reconciliation
// function and exposes its fence result as a typed source record.
func NewStartupRecoveryEvidenceV1(vector StartupRecoveryVector) StartupRecoveryEvidenceV1 {
	decision := ReconcileCertifiedStartup(vector)
	return StartupRecoveryEvidenceV1{
		Ready:         decision.Ready,
		RecoveryFence: !decision.Ready,
		FenceCode:     decision.FenceCode,
	}
}
