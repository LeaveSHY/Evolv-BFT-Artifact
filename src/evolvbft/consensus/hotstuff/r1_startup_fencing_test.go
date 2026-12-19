package hotstuff

import (
	"bytes"
	"errors"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestR1StrictEngineConstructsStrictExecutor(t *testing.T) {
	kp, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate engine keypair: %v", err)
	}
	options := DefaultEngineOptions()
	options.AllowLegacyExperimentKeys = false
	engine := NewEngineWithInstanceAndOptions(
		1,
		&types.Keypair{PublicKey: kp.PublicKey, PrivateKey: kp.PrivateKey},
		g1CapabilityInitialValidatorSet(),
		nil,
		storage.NewStorageManager(0),
		0,
		1,
		"r1-strict-executor",
		nil,
		options,
	)
	if engine == nil || engine.executor == nil {
		t.Fatal("strict engine did not construct an executor")
	}
	if !engine.executor.strictProduction || engine.executor.allowUnsafeLegacyApplication {
		t.Fatalf("strict engine exposed a legacy executor path: strict=%v legacy=%v", engine.executor.strictProduction, engine.executor.allowUnsafeLegacyApplication)
	}

	beforeSet := engine.executor.GetCurrentValidatorSet()
	beforeDomain := engine.executor.installedDomains[0]
	forwardSet := types.NewValidatorSet(beforeSet.Epoch+1, beforeSet.Validators)
	forwardDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	for name, mutate := range map[string]func() error{
		"installed domain": func() error { return engine.executor.SetInstalledDomain(forwardDomain) },
		"installed domains": func() error {
			return engine.executor.SetInstalledDomains(map[uint64]types.SigningDomain{0: forwardDomain})
		},
		"restored validator set": func() error {
			return engine.executor.RestoreInstalledValidatorSet(forwardSet)
		},
	} {
		if err := mutate(); !errors.Is(err, ErrExecutorRawMutationForbidden) {
			t.Fatalf("strict engine accepted raw %s mutation: %v", name, err)
		}
	}
	if got := engine.executor.GetCurrentValidatorSet(); got == nil || got.Epoch != beforeSet.Epoch || !bytes.Equal(got.Hash(), beforeSet.Hash()) {
		t.Fatalf("rejected strict raw restore changed validator state: before=%+v after=%+v", beforeSet, got)
	}
	if got := engine.executor.installedDomains[0]; got != beforeDomain {
		t.Fatalf("rejected strict raw domain mutation changed installed state: before=%+v after=%+v", beforeDomain, got)
	}
}
