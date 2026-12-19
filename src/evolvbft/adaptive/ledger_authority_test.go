package adaptive

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func uniformDeploymentLedger(t *testing.T) DeploymentFaultLedger {
	t.Helper()
	authority, _ := testDeploymentFaultAuthority(1)
	ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
		{InstanceID: 0, Members: []uint64{7, 6, 5, 4, 3, 2, 1}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
		{InstanceID: 1, Members: []uint64{1, 2, 3, 4, 5, 6, 7}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
	}, 1, []uint64{104, 103, 102, 101}, 1, 0, authority)
	if err != nil {
		t.Fatalf("construct uniform deployment ledger: %v", err)
	}
	return ledger
}

func ledgerActivationRequest(t *testing.T) reconfig.ActivationRequest {
	t.Helper()
	validators := make(map[uint64]*types.Validator)
	for _, identityID := range []uint64{2, 3, 4, 5, 6, 7, 8} {
		validators[identityID] = &types.Validator{ID: identityID, Power: 1, IsActive: true}
	}
	validatorSet := types.NewValidatorSet(2, validators)
	blockHash := sha256.Sum256([]byte("ledger-authority-activation"))
	transition := &types.EpochTransition{
		OldEpoch:         1,
		NewEpoch:         2,
		ActivationHeight: 20,
		ActivationRank:   40,
		Added:            []uint64{8},
		Removed:          []uint64{1},
		ConfigHash:       validatorSet.Hash(),
	}
	return reconfig.ActivationRequest{
		CommittedBlockHash: blockHash[:],
		ActivationRank:     40,
		ActivationHeight:   20,
		TransitionVersion:  2,
		OldConfigID:        1,
		NewConfigID:        2,
		Lanes:              []uint64{1, 0},
		OldMembers:         []uint64{7, 6, 5, 4, 3, 2, 1},
		NewMembers:         []uint64{8, 7, 6, 5, 4, 3, 2},
		TargetValidatorSet: validatorSet,
		EpochTransitions:   []*types.EpochTransition{transition},
	}
}

func TestDeploymentFaultLedgerCanonicalCodecRoundTrip(t *testing.T) {
	ledger := uniformDeploymentLedger(t)
	encoded, err := ledger.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeDeploymentFaultLedger(encoded)
	if err != nil {
		t.Fatal(err)
	}
	reencoded, err := decoded.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, reencoded) {
		t.Fatal("deployment ledger encoding is not deterministic")
	}
	if !bytes.Equal(decoded.Authority.CanonicalDigest, ledger.Authority.CanonicalDigest) || decoded.Authority.ConfigVersion != 1 {
		t.Fatal("deployment authority provenance did not survive the codec")
	}
}

func TestDecodeDeploymentFaultLedgerRejectsNonCanonicalAndTrailingPayload(t *testing.T) {
	encoded, err := uniformDeploymentLedger(t).MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeDeploymentFaultLedger(append([]byte(" "), encoded...)); err == nil {
		t.Fatal("leading whitespace must not create a second authority encoding")
	}
	if _, err := DecodeDeploymentFaultLedger(append(encoded, []byte("{}")...)); err == nil {
		t.Fatal("trailing JSON must be rejected")
	}
}

func TestDeploymentFaultLedgerAuthorityRecomputesSuccessorAndRejectsSubstitution(t *testing.T) {
	authority, err := NewDeploymentFaultLedgerAuthority(uniformDeploymentLedger(t))
	if err != nil {
		t.Fatal(err)
	}
	request := ledgerActivationRequest(t)
	budget := CertifiedFaultBudget{Value: 2, Version: 2}
	state, err := authority.BuildSuccessorState(request, budget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.ValidateAuthorityState(request, budget, nil, state); err != nil {
		t.Fatalf("valid successor authority state rejected: %v", err)
	}

	substituted, err := DecodeDeploymentFaultLedger(state)
	if err != nil {
		t.Fatal(err)
	}
	substituted.GlobalReplicaBudget++
	substitutedState, err := substituted.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.ValidateAuthorityState(request, budget, nil, substitutedState); err == nil {
		t.Fatal("canonical but non-derived authority state must be rejected")
	}
}

func TestDeploymentFaultLedgerAuthorityCommitIsMonotoneAndReplayIdempotent(t *testing.T) {
	authority, err := NewDeploymentFaultLedgerAuthority(uniformDeploymentLedger(t))
	if err != nil {
		t.Fatal(err)
	}
	request := ledgerActivationRequest(t)
	budget := CertifiedFaultBudget{Value: 2, Version: 2}
	state, err := authority.BuildSuccessorState(request, budget, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.CommitAuthorityState(request, budget, nil, state); err != nil {
		t.Fatal(err)
	}
	if err := authority.CommitAuthorityState(request, budget, nil, state); err != nil {
		t.Fatalf("exact durable replay should be idempotent: %v", err)
	}
	snapshot, err := authority.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Authority.ConfigVersion != 2 {
		t.Fatalf("authority did not publish successor version: %d", snapshot.Authority.ConfigVersion)
	}
	oldState, err := uniformDeploymentLedger(t).MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.CommitAuthorityState(request, budget, nil, oldState); err == nil {
		t.Fatal("installed authority must not roll back to the predecessor")
	}
}
