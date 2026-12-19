package hotstuff

import (
	"errors"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestExecutorRestoreInstalledValidatorSetRejectsRollbackAndConflict(t *testing.T) {
	initial := types.NewValidatorSet(10, map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
		2: {ID: 2, Power: 1, IsActive: true},
		3: {ID: 3, Power: 1, IsActive: true},
		4: {ID: 4, Power: 1, IsActive: true},
	})
	executor := NewExecutor(initial)
	if err := executor.RestoreInstalledValidatorSet(types.NewValidatorSet(9, initial.Validators)); err == nil {
		t.Fatal("restart recovery must reject a durable validator set that rolls back the epoch")
	}
	conflicting := initial.Copy()
	conflicting.Validators[4].IsActive = false
	if err := executor.RestoreInstalledValidatorSet(conflicting); err == nil {
		t.Fatal("restart recovery must reject an equal-epoch conflicting validator set")
	}
	next := types.NewValidatorSet(11, initial.Validators)
	if err := executor.RestoreInstalledValidatorSet(next); err != nil {
		t.Fatalf("forward durable recovery failed: %v", err)
	}
	if got := executor.GetCurrentValidatorSet(); got == nil || got.Epoch != 11 {
		t.Fatalf("executor did not adopt the durable successor: %+v", got)
	}
}

func TestExecutorRejectsPredecessorTailAfterCertifiedActivationCut(t *testing.T) {
	validators := map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
		2: {ID: 2, Power: 1, IsActive: true},
		3: {ID: 3, Power: 1, IsActive: true},
		4: {ID: 4, Power: 1, IsActive: true},
	}
	executor := NewExecutor(types.NewValidatorSet(1, validators))
	if err := executor.RestoreInstalledValidatorSet(types.NewValidatorSet(2, validators)); err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	oldTail := types.NewBlockForDomain(8, nil, []byte("predecessor-tail"), 8, oldDomain, 1, 8, nil, nil)
	if _, err := executor.ApplyOrderedBlock(oldTail, 17); !errors.Is(err, ErrOrderedBlockOutsideInstalledDomain) {
		t.Fatalf("predecessor tail crossed activation cut: %v", err)
	}

	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	successor := types.NewBlockForDomain(9, nil, nil, 1, newDomain, 1, 18, nil, nil)
	if _, err := executor.ApplyOrderedBlock(successor, 18); err != nil {
		t.Fatalf("installed successor block was rejected: %v", err)
	}
}

func TestExecutorRejectsActivationLeadingSuccessorBeforeDurableInstall(t *testing.T) {
	validators := map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
		2: {ID: 2, Power: 1, IsActive: true},
		3: {ID: 3, Power: 1, IsActive: true},
		4: {ID: 4, Power: 1, IsActive: true},
	}
	executor := NewExecutor(types.NewValidatorSet(1, validators))
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	// The successor block is presented before the certified activation has
	// installed its domain.  A forward-leading consumer must not execute it
	// merely because its rank is newer than the predecessor tail.
	successor := types.NewBlockForDomain(9, nil, []byte("successor-before-install"), 1, newDomain, 1, 18, nil, nil)
	if _, err := executor.ApplyOrderedBlock(successor, 18); !errors.Is(err, ErrOrderedBlockOutsideInstalledDomain) {
		t.Fatalf("activation-leading successor crossed the install fence: %v", err)
	}
	if blocks, txs := executor.Stats(); blocks != 0 || txs != 0 {
		t.Fatalf("activation-leading successor caused application execution: blocks=%d txs=%d", blocks, txs)
	}
	if got := executor.GetCurrentValidatorSet(); got == nil || got.Epoch != oldDomain.Epoch || got.Hash() == nil {
		t.Fatalf("activation-leading successor changed the installed predecessor view: %+v", got)
	}
}

func TestEngineFenceBlocksConsensusSigningUntilUnfenced(t *testing.T) {
	valSet := types.NewValidatorSet(1, map[uint64]*types.Validator{
		1: {ID: 1, Power: 1, IsActive: true},
		2: {ID: 2, Power: 1, IsActive: true},
		3: {ID: 3, Power: 1, IsActive: true},
		4: {ID: 4, Power: 1, IsActive: true},
	})
	kp, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	// NewEngine snapshots the latest persisted height during construction, so
	// the fence test must provide the same concrete storage boundary used by
	// production engines instead of passing a nil manager.
	// This test exercises the explicitly isolated compatibility path.  The
	// ordinary NewEngine constructor is strict and remains fenced until a
	// durable startup permit is committed through a shared voting group.
	engine := NewLegacyExperimentEngine(1, (*types.Keypair)(kp), valSet, nil, storage.NewStorageManager(1))
	engine.FenceVoting()
	if _, err := engine.signConsensusPayload(types.SigningPurposeVote, types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}, []byte("probe")); err == nil {
		t.Fatal("fenced engine signed a consensus payload")
	}
	engine.UnfenceVoting()
	if _, err := engine.signConsensusPayload(types.SigningPurposeVote, types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}, []byte("probe")); err != nil {
		t.Fatalf("unfenced compatibility engine could not sign: %v", err)
	}
}

func TestStrictEngineUnfenceVotingCannotBypassStartupPermit(t *testing.T) {
	// A certified engine must not expose a no-argument release capability.  The
	// complete cross-journal startup decision is the only authority allowed to
	// clear the activation fence; this test deliberately has no such permit.
	engine := &Engine{allowLegacyExperimentKeys: false}
	engine.FenceVoting()
	if err := engine.UnfenceVoting(); err == nil {
		t.Fatal("strict engine accepted an unauthorised no-argument unfence")
	}
	if !engine.activationFenced.Load() {
		t.Fatal("strict engine cleared activation fence without a startup permit")
	}
}

func TestStrictEngineAcceptsOnlyReloadedDurableStartupPermitThroughGroup(t *testing.T) {
	vector, permit := applicationBoundStartupReady(t)
	engine := &Engine{
		allowLegacyExperimentKeys: false,
		instanceID:                0,
		numInstances:              1,
		deploymentVersion:         vector.LanePrefixes[0].Domain.DeploymentVersion,
	}
	engine.votingGroup.Store(NewCertifiedVotingGroup())
	engine.FenceVoting()
	plan, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit)
	if err != nil {
		t.Fatalf("durable startup permit did not preflight strict engine: %v", err)
	}
	if err := CommitCertifiedStartupRelease(plan); err != nil {
		t.Fatalf("durable startup permit did not release strict engine through group: %v", err)
	}
	if engine.VotingFenced() {
		t.Fatal("strict engine remained fenced after the reloaded durable startup permit")
	}
	engine.FenceVoting()
	if err := engine.ReleaseVoting(nil); !errors.Is(err, ErrCertifiedVotingGroupRequired) {
		t.Fatalf("missing durable startup permit returned %v", err)
	}
	if !engine.VotingFenced() {
		t.Fatal("strict engine cleared activation fence after a missing startup permit")
	}
}
