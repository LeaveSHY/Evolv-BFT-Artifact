package hotstuff

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"evolvbft/evolvbft/types"
)

func g1CapabilityInitialValidatorSet() *types.ValidatorSet {
	return types.NewValidatorSet(1, map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
	})
}

func TestG1StrictExecutorRejectsRawInstalledStateMutation(t *testing.T) {
	initial := g1CapabilityInitialValidatorSet()
	executor := NewExecutor(initial)
	executor.RequireDurableApplication()

	beforeSet := executor.GetCurrentValidatorSet()
	beforeDomain := executor.installedDomains[0]
	forwardDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	forwardSet := types.NewValidatorSet(2, initial.Validators)

	if err := executor.SetInstalledDomain(forwardDomain); err == nil {
		t.Fatal("strict executor accepted raw SetInstalledDomain")
	}
	if err := executor.SetInstalledDomains(map[uint64]types.SigningDomain{0: forwardDomain}); err == nil {
		t.Fatal("strict executor accepted raw SetInstalledDomains")
	}
	if err := executor.SetInstalledDomainsFromCertifiedAuthority(map[uint64]types.SigningDomain{0: forwardDomain}); err == nil {
		t.Fatal("strict executor accepted raw certified-authority domain setter")
	}
	if err := executor.RestoreInstalledValidatorSet(forwardSet); err == nil {
		t.Fatal("strict executor accepted raw RestoreInstalledValidatorSet")
	}

	if got := executor.GetCurrentValidatorSet(); got == nil || !bytes.Equal(got.Hash(), beforeSet.Hash()) || got.Epoch != beforeSet.Epoch {
		t.Fatalf("rejected raw restore changed validator state: before=%+v after=%+v", beforeSet, got)
	}
	if got := executor.installedDomains[0]; got != beforeDomain {
		t.Fatalf("rejected raw domain mutation changed installed state: before=%+v after=%+v", beforeDomain, got)
	}
}

func TestG1StrictExecutorSealRequiresFreshDurableStartupPermit(t *testing.T) {
	executor := NewExecutor(g1CapabilityInitialValidatorSet())
	executor.RequireDurableApplication()

	if err := executor.SealStartupConfiguration(nil); !errors.Is(err, ErrStartupReleasePermitRequired) {
		t.Fatalf("nil startup permit error=%v, want %v", err, ErrStartupReleasePermitRequired)
	}
	if executor.StartupConfigurationSealed() {
		t.Fatal("nil startup permit changed the seal state")
	}

	vector, _, store := durableStartupReady(t)
	stale := &startupReleasePermit{
		store:        store,
		vector:       vector,
		recordDigest: []byte("stale-record-digest"),
	}
	if err := executor.SealStartupConfiguration(stale); !errors.Is(err, ErrStartupReleasePermitInvalid) {
		t.Fatalf("stale startup permit error=%v, want %v", err, ErrStartupReleasePermitInvalid)
	}
	if executor.StartupConfigurationSealed() {
		t.Fatal("stale startup permit changed the seal state")
	}

	permit, err := NewStartupReleasePermit(store, vector)
	if err != nil {
		t.Fatalf("construct durable startup permit: %v", err)
	}
	if err := executor.SealStartupConfiguration(permit); err != nil {
		t.Fatalf("valid durable startup permit did not seal executor: %v", err)
	}
	if !executor.StartupConfigurationSealed() {
		t.Fatal("valid durable startup permit did not change the seal state")
	}
}

type g1CapabilityResolver struct{}

func (*g1CapabilityResolver) GetVertex(types.Hash) *types.Vertex { return nil }

func TestG1SealedExecutorRejectsEveryStartupDependencyReplacement(t *testing.T) {
	executor := NewExecutor(g1CapabilityInitialValidatorSet())
	executor.RequireDurableApplication()

	resolverA := &g1CapabilityResolver{}
	resolverB := &g1CapabilityResolver{}
	epochA := func(*types.ValidatorSet, []*types.EpochTransition) error { return nil }
	epochB := func(*types.ValidatorSet, []*types.EpochTransition) error { return errors.New("replacement") }
	authorityA := CertifiedInstallationAuthority(func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error { return nil })
	authorityB := CertifiedInstallationAuthority(func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
		return errors.New("replacement")
	})
	barrierA := CertifiedActivationBarrier(func(*types.Block, uint64) error { return nil })
	barrierB := CertifiedActivationBarrier(func(*types.Block, uint64) error { return errors.New("replacement") })
	authorizerA := func(*types.ReconfigData) bool { return true }
	authorizerB := func(*types.ReconfigData) bool { return false }
	gateA := func(*types.Block) error { return nil }
	gateB := func(*types.Block) error { return errors.New("replacement") }
	appA := newRecordingDurableApplication()
	appB := newRecordingDurableApplication()
	storeA := NewMemoryReceiptStore()
	storeB := NewMemoryReceiptStore()

	setters := []struct {
		name string
		set  func() error
	}{
		{"vertex resolver", func() error { return executor.SetVertexResolver(resolverA) }},
		{"epoch callback", func() error { return executor.SetEpochChangeCallback(epochA) }},
		{"certified installation authority", func() error { return executor.SetCertifiedInstallationAuthority(authorityA) }},
		{"certified activation barrier", func() error { return executor.SetCertifiedActivationBarrier(barrierA) }},
		{"reconfiguration authorizer", func() error { return executor.SetReconfigAuthorizer(authorizerA) }},
		{"legacy activation gate", func() error { return executor.SetActivationGate(gateA) }},
		{"durable application", func() error { return executor.SetDurableApplication(appA) }},
		{"receipt store", func() error { return executor.SetReceiptStore(storeA) }},
	}
	for _, setter := range setters {
		if err := setter.set(); err != nil {
			t.Fatalf("pre-seal %s setup failed: %v", setter.name, err)
		}
	}

	vector, _, store := durableStartupReady(t)
	permit, err := NewStartupReleasePermit(store, vector)
	if err != nil {
		t.Fatalf("construct durable startup permit: %v", err)
	}
	if err := executor.SealStartupConfiguration(permit); err != nil {
		t.Fatalf("seal executor: %v", err)
	}

	if err := executor.SetVertexResolver(resolverB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed resolver replacement error=%v", err)
	}
	if executor.vertexResolver != resolverA {
		t.Fatal("sealed resolver replacement changed the installed resolver")
	}
	if err := executor.SetEpochChangeCallback(epochB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed epoch callback replacement error=%v", err)
	}
	if reflect.ValueOf(executor.onEpochChange).Pointer() != reflect.ValueOf(epochA).Pointer() {
		t.Fatal("sealed epoch callback replacement changed the installed callback")
	}
	if err := executor.SetCertifiedInstallationAuthority(authorityB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed authority replacement error=%v", err)
	}
	if reflect.ValueOf(executor.installationAuthority).Pointer() != reflect.ValueOf(authorityA).Pointer() {
		t.Fatal("sealed authority replacement changed the installed callback")
	}
	if err := executor.SetCertifiedActivationBarrier(barrierB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed barrier replacement error=%v", err)
	}
	if reflect.ValueOf(executor.certifiedBarrier).Pointer() != reflect.ValueOf(barrierA).Pointer() {
		t.Fatal("sealed barrier replacement changed the installed callback")
	}
	if err := executor.SetReconfigAuthorizer(authorizerB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed authorizer replacement error=%v", err)
	}
	if reflect.ValueOf(executor.reconfigAuthorizer).Pointer() != reflect.ValueOf(authorizerA).Pointer() {
		t.Fatal("sealed authorizer replacement changed the installed callback")
	}
	if err := executor.SetActivationGate(gateB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed activation gate replacement error=%v", err)
	}
	if reflect.ValueOf(executor.activationGate).Pointer() != reflect.ValueOf(gateA).Pointer() {
		t.Fatal("sealed activation gate replacement changed the installed callback")
	}
	if err := executor.SetDurableApplication(appB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed application replacement error=%v", err)
	}
	if executor.durableApplication != appA {
		t.Fatal("sealed application replacement changed the installed application")
	}
	if err := executor.SetReceiptStore(storeB); !errors.Is(err, ErrExecutorStartupConfigurationSealed) {
		t.Fatalf("sealed receipt store replacement error=%v", err)
	}
	if executor.receiptStore != storeA {
		t.Fatal("sealed receipt store replacement changed the installed store")
	}
}

func TestG1StrictExecutorRawRecoveryUnfenceCannotClearFence(t *testing.T) {
	executor := NewExecutor(g1CapabilityInitialValidatorSet())
	executor.RequireDurableApplication()
	executor.fenceExecutorRecovery(errors.New("recovery probe"))
	if !executor.RecoveryFenced() {
		t.Fatal("test setup did not establish a recovery fence")
	}

	clearer, ok := any(executor).(interface{ ClearRecoveryFence() error })
	if !ok {
		t.Fatal("executor lacks error-returning ClearRecoveryFence capability")
	}
	if err := clearer.ClearRecoveryFence(); !errors.Is(err, ErrExecutorRawMutationForbidden) {
		t.Fatalf("raw ClearRecoveryFence error=%v, want %v", err, ErrExecutorRawMutationForbidden)
	}
	if !executor.RecoveryFenced() {
		t.Fatal("raw ClearRecoveryFence cleared the strict recovery fence")
	}
	unfencer, ok := any(executor).(interface{ UnfenceRecovery() error })
	if !ok {
		t.Fatal("executor lacks error-returning UnfenceRecovery capability")
	}
	if err := unfencer.UnfenceRecovery(); !errors.Is(err, ErrExecutorRawMutationForbidden) {
		t.Fatalf("raw UnfenceRecovery error=%v, want %v", err, ErrExecutorRawMutationForbidden)
	}
	if !executor.RecoveryFenced() {
		t.Fatal("raw UnfenceRecovery cleared the strict recovery fence")
	}
}
