package membership

import (
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func TestInstallValidatorSetFromCertifiedPermitRequiresPermit(t *testing.T) {
	validators := map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
	}
	manager := NewMembershipManager(validators)
	target := types.NewValidatorSet(2, validators)
	transitions := []*types.EpochTransition{{
		OldEpoch: 1, NewEpoch: 2, QuorumSize: target.QuorumSize, ConfigHash: target.Hash(),
	}}

	_, _, changed, err := manager.InstallValidatorSetFromCertifiedPermit(
		target, transitions, reconfig.ClusterActivationRecord{}, nil, false,
	)
	if err == nil {
		t.Fatal("certified membership installation accepted a missing permit")
	}
	if changed {
		t.Fatal("missing permit changed membership state")
	}
	if got := manager.GetCurrentConfig(); got == nil || got.ID != 1 {
		t.Fatalf("missing permit changed current membership config: %+v", got)
	}
}
