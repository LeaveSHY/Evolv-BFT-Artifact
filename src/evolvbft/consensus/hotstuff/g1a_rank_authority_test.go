package hotstuff

import (
	"errors"
	"testing"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestG1AOrdererValidRankMappingRejectsZeroGeometry(t *testing.T) {
	orderer := &GlobalOrderer{numInstances: 0}
	if orderer.validRankMapping(InstanceOutput{InstanceID: 0, LocalHeight: 0, Rank: 0}) {
		t.Fatal("rank mapping accepted zero-instance geometry")
	}
}

func TestG1ABlockTreeRejectsRankMultiplicationOverflow(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	store := storage.NewStorageManagerWithDomain(0, domain)
	bt := NewBlockTreeWithDomain(store, NewExecutor(types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, Power: 1, IsActive: true},
	})), domain)
	if err := bt.SetRankLayout(0, 2); err != nil {
		t.Fatal(err)
	}
	nearMaxHeight := ^uint64(0)/2 + 1
	block := types.NewBlockForDomain(
		nearMaxHeight,
		make([]byte, 32),
		[]byte("rank-overflow"),
		1,
		domain,
		0,
		0,
		types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide),
		nil,
	)
	if err := bt.ValidateProposalStructure(block); !errors.Is(err, types.ErrRankOverflow) {
		t.Fatalf("rank multiplication overflow err=%v, want %v", err, types.ErrRankOverflow)
	}
}
