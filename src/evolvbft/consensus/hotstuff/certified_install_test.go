package hotstuff

import (
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func TestCertifiedBarrierRequiresPermitBeforeMutation(t *testing.T) {
	barrier, err := BeginValidatorSetInstallation([]*Engine{nil})
	if err == nil || barrier != nil {
		t.Fatal("expected nil-only installation barrier construction to fail")
	}

	// A nil permit must be rejected before the wrapper delegates to the
	// underlying barrier; this is the consumer-side legacy-bypass gate.
	var nilBarrier *ValidatorSetInstallationBarrier
	valSet := types.NewValidatorSet(2, map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
	})
	if err := nilBarrier.ApplyCertifiedWithVRFKeysWithPermit(
		valSet, nil, nil, reconfig.ClusterActivationRecord{}, nil,
	); err == nil {
		t.Fatal("certified barrier accepted a missing permit")
	}
}

func TestCertifiedExecutorRequiresPermitBeforeMutation(t *testing.T) {
	executor := NewExecutor(types.NewValidatorSet(1, map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
	}))
	domains := map[uint64]types.SigningDomain{
		0: {DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0},
	}
	before := executor.installedDomains[0]
	if err := executor.SetInstalledDomainsFromCertifiedAuthorityWithPermit(
		domains, reconfig.ClusterActivationRecord{}, nil, false,
	); err == nil {
		t.Fatal("certified executor accepted a missing permit")
	}
	if after := executor.installedDomains[0]; after != before {
		t.Fatalf("missing permit changed executor installed domain: before=%+v after=%+v", before, after)
	}
}
