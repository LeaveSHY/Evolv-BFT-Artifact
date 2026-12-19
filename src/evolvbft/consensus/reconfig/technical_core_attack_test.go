package reconfig

import (
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func technicalCoreValidActivationRequest(t *testing.T) ActivationRequest {
	t.Helper()
	validators := make(map[uint64]*types.Validator, 4)
	for identityID := uint64(1); identityID <= 4; identityID++ {
		keypair, err := ebcrypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("generate validator %d: %v", identityID, err)
		}
		validators[identityID] = &types.Validator{
			ID:        identityID,
			PublicKey: keypair.PublicKey,
			Power:     1,
			IsActive:  true,
		}
	}
	target := types.NewValidatorSet(2, validators)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}
	block := types.NewBlockForDomain(1, []byte("parent"), []byte("activation"), 1, domain, 0, 3, nil, nil)
	return ActivationRequest{
		CommittedBlockHash: append([]byte(nil), block.Hash...),
		ActivationRank:     3,
		ActivationHeight:   1,
		TransitionVersion:  2,
		OldConfigID:        1,
		NewConfigID:        2,
		Lanes:              []uint64{0, 1},
		OldMembers:         []uint64{1, 2, 3, 4},
		NewMembers:         []uint64{1, 2, 3, 4},
		TargetValidatorSet: target,
		EpochTransitions: []*types.EpochTransition{{
			OldEpoch:         1,
			NewEpoch:         2,
			ActivationHeight: 1,
			ActivationRank:   3,
			ConfigHash:       target.Hash(),
		}},
	}
}

func TestTechnicalCoreActivationRequestRejectsDuplicateAndRankAttacks(t *testing.T) {
	attacks := map[string]func(*ActivationRequest){
		"duplicate-lane": func(request *ActivationRequest) {
			request.Lanes = []uint64{0, 0}
		},
		"duplicate-old-identity": func(request *ActivationRequest) {
			request.OldMembers = append(request.OldMembers, request.OldMembers[0])
		},
		"duplicate-new-identity": func(request *ActivationRequest) {
			request.NewMembers = append(request.NewMembers, request.NewMembers[0])
		},
		"non-contiguous-lane": func(request *ActivationRequest) {
			request.Lanes = []uint64{0, 2}
		},
		"rank-lane-height-substitution": func(request *ActivationRequest) {
			request.ActivationRank = 1
			request.EpochTransitions[0].ActivationRank = 1
		},
	}
	for name, mutate := range attacks {
		t.Run(name, func(t *testing.T) {
			request := technicalCoreValidActivationRequest(t)
			mutate(&request)
			if err := request.Validate(); err == nil {
				t.Fatalf("malformed activation request was accepted: %+v", request)
			}
		})
	}
}

func TestTechnicalCoreActivationRejectsNoQuorumOverlap(t *testing.T) {
	attacks := []struct {
		name    string
		old     []uint64
		success []uint64
		budget  int
		want    bool
	}{
		{name: "no-overlap", old: []uint64{1, 2, 3, 4}, success: []uint64{5, 6, 7, 8}, budget: 1, want: false},
		{name: "below-old-quorum", old: []uint64{1, 2, 3, 4}, success: []uint64{1, 2, 5, 6}, budget: 1, want: false},
		{name: "old-quorum-boundary", old: []uint64{1, 2, 3, 4}, success: []uint64{1, 2, 3, 8}, budget: 1, want: true},
		{name: "negative-budget", old: []uint64{1, 2, 3, 4}, success: []uint64{1, 2, 3, 4}, budget: -1, want: false},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			if got := hasQuorumOverlap(attack.old, attack.success, attack.budget); got != attack.want {
				t.Fatalf("quorum-overlap decision=%v want %v for old=%v successor=%v budget=%d", got, attack.want, attack.old, attack.success, attack.budget)
			}
		})
	}
}
