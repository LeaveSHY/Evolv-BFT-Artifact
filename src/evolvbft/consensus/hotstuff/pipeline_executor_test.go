package hotstuff

import (
	"testing"

	"evolvbft/evolvbft/types"
)

func TestMultiPipelineExecutorBindsAllGenesisLanes(t *testing.T) {
	initial := g2bInitialValidatorSet()
	domains := map[uint64]types.SigningDomain{
		0: {DeploymentVersion: 7, ConfigID: 1, Epoch: 1, Lane: 0},
		1: {DeploymentVersion: 7, ConfigID: 1, Epoch: 1, Lane: 1},
	}
	newExecutor := func() (*Executor, error) {
		return NewMultiPipelineExecutor(initial, NewMemoryReceiptStore(2), newG1CNoOpApplication(), domains, g1cInstallAuthority)
	}
	executor, err := newExecutor()
	if err != nil {
		t.Fatal(err)
	}
	for lane, domain := range domains {
		if got, ok := executor.installedDomainSnapshotLocked(lane); !ok || got != domain {
			t.Fatalf("lane %d bound to %v, want %v", lane, got, domain)
		}
	}
	delete(domains, 0)
	if _, err := newExecutor(); err == nil {
		t.Fatal("accepted a non-contiguous genesis lane set")
	}
	if len(executor.installedDomains) != 2 || executor.SetInstalledDomains(domains) == nil {
		t.Fatal("genesis input changed the live executor after construction")
	}
}
