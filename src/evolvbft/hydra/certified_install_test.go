package hydra

import (
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func TestInstallCommittedConfigurationWithPermitRequiresPermit(t *testing.T) {
	validators := map[uint64]*Validator{
		1: {ID: 1, Power: 1, IsActive: true},
	}
	manager, err := NewHydraManager(1, validators, nil)
	if err != nil {
		t.Fatalf("new Hydra manager: %v", err)
	}
	config := &types.Configuration{
		ID: 2, Validators: map[uint64]*types.Validator{
			1: {ID: 1, Power: 1, IsActive: true},
		}, QuorumSize: 1,
	}

	err = manager.InstallCommittedConfigurationWithPermit(config, reconfig.ClusterActivationRecord{}, nil, false)
	if err == nil {
		t.Fatal("certified Hydra installation accepted a missing permit")
	}
	if got := manager.TempConfigManager.GetMvalid(); got == nil || got.ID != 0 {
		t.Fatalf("missing permit changed Hydra committed config: %+v", got)
	}
}
