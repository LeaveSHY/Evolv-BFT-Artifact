package hotstuff

import (
	"errors"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func startupReleasePermitForLanes(t *testing.T, lanes uint64) (StartupRecoveryVector, StartupReleasePermit) {
	t.Helper()
	vector := applicationBoundStartupVector(t)
	vector.Orderer.NumInstances = lanes
	vector.Orderer.InitialRank = lanes
	vector.Orderer.NextRank = lanes
	for lane := uint64(1); lane < lanes; lane++ {
		domain := vector.LanePrefixes[0].Domain
		domain.Lane = lane
		store := NewMemoryConsensusSafetyStore()
		state, err := store.InitializeGenesis(7, domain)
		if err != nil {
			t.Fatal(err)
		}
		vector.LanePrefixes = append(vector.LanePrefixes, storage.CommittedPrefix{Domain: domain})
		vector.SafetyStates = append(vector.SafetyStates, *state)
	}
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready {
		t.Fatalf("multi-lane startup vector did not reconcile: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV2(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(t.TempDir() + "/startup-release.wal")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AppendV2(record); err != nil {
		t.Fatal(err)
	}
	permit, err := NewStartupReleasePermit(store, vector)
	if err != nil {
		t.Fatal(err)
	}
	return vector, permit
}

func applicationBoundStartupVector(t *testing.T) StartupRecoveryVector {
	t.Helper()
	vector := strictStartupVector(t)
	applicationSnapshot := ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
		PrefixDigest:  emptyApplicationPrefixDigest(),
	}
	application, err := ApplicationRecoverySnapshotV1FromSnapshot(applicationSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	vector.Application = application
	vector.RequireApplication = true
	return vector
}

func applicationBoundStartupReady(t *testing.T) (StartupRecoveryVector, StartupReleasePermit) {
	t.Helper()
	vector := applicationBoundStartupVector(t)
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready || decision.RecoveredAck != nil {
		t.Fatalf("valid application-bound vector did not produce a plain ready decision: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV2(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(t.TempDir() + "/startup-release-v2.wal")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AppendV2(record); err != nil {
		t.Fatal(err)
	}
	permit, err := NewStartupReleasePermit(store, vector)
	if err != nil {
		t.Fatal(err)
	}
	return vector, permit
}

func strictStartupSigningEngine(t *testing.T, signer crypto.ConsensusSigner) *Engine {
	t.Helper()
	return &Engine{
		nodeID:                    7,
		instanceID:                0,
		numInstances:              1,
		deploymentVersion:         1,
		consensusSigner:           signer,
		allowLegacyExperimentKeys: false,
	}
}

func TestDefaultEngineOptionsAreStrictAndLegacyRequiresExplicitOptions(t *testing.T) {
	if opts := DefaultEngineOptions(); opts.AllowLegacyExperimentKeys {
		t.Fatal("default engine options enable legacy experiment keys")
	}
	legacy := LegacyExperimentEngineOptions()
	if !legacy.AllowLegacyExperimentKeys {
		t.Fatal("explicit legacy experiment options did not enable legacy keys")
	}
}

func startupSigningEngine(t *testing.T) (*Engine, *blockingConsensusSigner) {
	return startupSigningEngineWithGroup(t, NewCertifiedVotingGroup())
}

func startupSigningEngineWithGroup(t *testing.T, group *CertifiedVotingGroup) (*Engine, *blockingConsensusSigner) {
	t.Helper()
	key, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	registry := crypto.NewKeyRegistry(nil)
	if err := registry.InstallGenesis(7, domain, key.PublicKey); err != nil {
		t.Fatal(err)
	}
	base, err := crypto.NewEd25519ConsensusSigner(7, domain, key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	blocking := &blockingConsensusSigner{
		ConsensusSigner: base,
		started:         make(chan struct{}),
		continueSign:    make(chan struct{}),
	}
	engine := strictStartupSigningEngine(t, blocking)
	engine.keyRegistry = registry
	engine.activationFenced.Store(true)
	if group != nil {
		engine.votingGroup.Store(group)
	}
	return engine, blocking
}

type blockingConsensusSigner struct {
	crypto.ConsensusSigner
	started      chan struct{}
	continueSign chan struct{}
	once         sync.Once
}

func (s *blockingConsensusSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	s.once.Do(func() { close(s.started) })
	<-s.continueSign
	return s.ConsensusSigner.Sign(purpose, payload)
}

func TestStrictEngineUsesConstructionTimeCertifiedGroup(t *testing.T) {
	key, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	signer, err := crypto.NewEd25519ConsensusSigner(7, domain, key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	registry := crypto.NewKeyRegistry(nil)
	if err := registry.InstallGenesis(7, domain, key.PublicKey); err != nil {
		t.Fatal(err)
	}
	valSet := types.NewValidatorSet(1, map[uint64]*types.Validator{
		7: {ID: 7, PublicKey: key.PublicKey, Power: 1, IsActive: true},
	})
	store := storage.NewStorageManager(700)
	t.Cleanup(func() { _ = store.Close() })
	group := NewCertifiedVotingGroup()
	options := DefaultEngineOptions()
	options.DeploymentVersion = domain.DeploymentVersion
	options.ConsensusSigner = signer
	options.KeyRegistry = registry
	options.ConsensusSafetyStore = NewMemoryConsensusSafetyStore()
	options.AllowLegacyExperimentKeys = false
	options.VotingGroup = group
	engine := NewEngineWithInstanceAndOptions(
		7,
		&types.Keypair{PublicKey: key.PublicKey, PrivateKey: key.PrivateKey},
		valSet,
		nil,
		store,
		0,
		1,
		"startup-group-construction-test",
		nil,
		options,
	)
	if engine.votingGroup.Load() != group {
		t.Fatal("strict engine did not retain its construction-time certified group")
	}
	if !engine.VotingFenced() {
		t.Fatal("construction-time group binding unexpectedly released the strict engine")
	}
	if len(group.engines) != 0 {
		t.Fatal("construction-time group binding populated the release engine set before commit")
	}

	_, permit := applicationBoundStartupReady(t)
	if err := engine.SealStartupConfiguration(permit); err != nil {
		t.Fatalf("seal strict engine startup configuration: %v", err)
	}
	if _, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit); err != nil {
		t.Fatalf("construction-bound strict engine failed read-only preflight: %v", err)
	}
	if engine.votingGroup.Load() != group || len(group.engines) != 0 {
		t.Fatal("read-only preflight changed construction-time group state")
	}
}

func strictConstructorEngineWithoutVotingGroup(t *testing.T, lane, instances uint64) *Engine {
	t.Helper()
	key, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: lane}
	registry := crypto.NewKeyRegistry(nil)
	if err := registry.InstallGenesis(7, domain, key.PublicKey); err != nil {
		t.Fatal(err)
	}
	signer, err := crypto.NewEd25519ConsensusSigner(7, domain, key.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	valSet := types.NewValidatorSet(1, map[uint64]*types.Validator{
		7: {ID: 7, PublicKey: key.PublicKey, Power: 1, IsActive: true},
	})
	store := storage.NewStorageManager(0)
	t.Cleanup(func() { _ = store.Close() })
	options := DefaultEngineOptions()
	options.DeploymentVersion = domain.DeploymentVersion
	options.ConsensusSigner = signer
	options.KeyRegistry = registry
	options.ConsensusSafetyStore = NewMemoryConsensusSafetyStore()
	options.AllowLegacyExperimentKeys = false
	// Deliberately omit options.VotingGroup. The constructor must install a
	// private barrier so a multi-lane caller cannot be retroactively bound by
	// the same-package/manual fallback in CommitCertifiedStartupRelease.
	return NewEngineWithInstanceAndOptions(
		7,
		&types.Keypair{PublicKey: key.PublicKey, PrivateKey: key.PrivateKey},
		valSet,
		nil,
		store,
		lane,
		instances,
		"strict-constructor-missing-group",
		nil,
		options,
	)
}

func TestStrictConstructorsWithoutSharedVotingGroupCannotPreflightCertifiedRelease(t *testing.T) {
	_, permit := startupReleasePermitForLanes(t, 2)
	first := strictConstructorEngineWithoutVotingGroup(t, 0, 2)
	second := strictConstructorEngineWithoutVotingGroup(t, 1, 2)
	if first == nil || second == nil {
		t.Fatal("strict constructor returned a nil engine")
	}
	if first.votingGroup.Load() != nil || second.votingGroup.Load() != nil {
		t.Fatal("strict constructor without an injected group installed a private voting group")
	}
	for _, engine := range []*Engine{first, second} {
		if err := engine.SealStartupConfiguration(permit); err != nil {
			t.Fatalf("seal strict engine startup configuration: %v", err)
		}
	}
	if _, err := PreflightCertifiedStartupRelease([]*Engine{first, second}, permit); !errors.Is(err, ErrCertifiedVotingGroupRequired) {
		t.Fatalf("strict constructors without a shared VotingGroup produced a releasable certified plan: %v", err)
	}
	if !first.VotingFenced() || !second.VotingFenced() {
		t.Fatalf("strict constructors without a shared VotingGroup lost a startup fence after rejected preflight: first=%v second=%v", first.VotingFenced(), second.VotingFenced())
	}
}

func TestCertifiedStartupPreflightRejectsUnboundStrictEngine(t *testing.T) {
	_, permit := applicationBoundStartupReady(t)
	engine := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 1, deploymentVersion: 1}
	engine.FenceVoting()
	if _, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit); !errors.Is(err, ErrCertifiedVotingGroupRequired) {
		t.Fatalf("unbound strict engine passed startup preflight: %v", err)
	}
	if engine.votingGroup.Load() != nil || !engine.VotingFenced() {
		t.Fatal("unbound strict preflight changed group binding or fence")
	}
}

func TestStrictEngineReleaseVotingCannotPublishIndependently(t *testing.T) {
	_, permit := applicationBoundStartupReady(t)
	engine := &Engine{allowLegacyExperimentKeys: false}
	engine.FenceVoting()
	if err := engine.ReleaseVoting(permit); !errors.Is(err, ErrCertifiedVotingGroupRequired) {
		t.Fatalf("strict engine independently released with error=%v, want %v", err, ErrCertifiedVotingGroupRequired)
	}
	if !engine.VotingFenced() {
		t.Fatal("strict engine cleared its fence through the raw ReleaseVoting entrypoint")
	}
}

func TestCertifiedStartupReleaseRejectsLateLaneMismatchWithoutPartialRelease(t *testing.T) {
	vector, permit := startupReleasePermitForLanes(t, 2)
	group := NewCertifiedVotingGroup()
	first := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 2, deploymentVersion: vector.LanePrefixes[0].Domain.DeploymentVersion}
	second := &Engine{allowLegacyExperimentKeys: false, instanceID: 1, numInstances: 2, deploymentVersion: vector.LanePrefixes[1].Domain.DeploymentVersion}
	first.votingGroup.Store(group)
	second.votingGroup.Store(group)
	first.FenceVoting()
	second.FenceVoting()
	plan, err := PreflightCertifiedStartupRelease([]*Engine{first, second}, permit)
	if err != nil {
		t.Fatalf("preflight valid all-lane startup release: %v", err)
	}
	// A later-lane mutation after the read-only preflight is the smallest
	// partial-release counterexample. Commit must revalidate the plan while
	// holding the group write guard, before publishing any lane release.
	second.deploymentVersion++
	if err := CommitCertifiedStartupRelease(plan); err == nil {
		t.Fatal("commit accepted a later-lane deployment-domain substitution")
	}
	if !first.VotingFenced() || !second.VotingFenced() {
		t.Fatalf("late lane mismatch produced a partial release: first=%v second=%v", first.VotingFenced(), second.VotingFenced())
	}
}

func TestCertifiedStartupReleaseBindsAllStrictEnginesToOneGroup(t *testing.T) {
	vector, permit := startupReleasePermitForLanes(t, 2)
	group := NewCertifiedVotingGroup()
	first := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 2, deploymentVersion: vector.LanePrefixes[0].Domain.DeploymentVersion}
	second := &Engine{allowLegacyExperimentKeys: false, instanceID: 1, numInstances: 2, deploymentVersion: vector.LanePrefixes[1].Domain.DeploymentVersion}
	first.votingGroup.Store(group)
	second.votingGroup.Store(group)
	first.FenceVoting()
	second.FenceVoting()
	plan, err := PreflightCertifiedStartupRelease([]*Engine{first, second}, permit)
	if err != nil {
		t.Fatal(err)
	}
	if first.votingGroup.Load() != group || second.votingGroup.Load() != group {
		t.Fatal("construction-bound startup preflight changed the shared voting group")
	}
	if err := CommitCertifiedStartupRelease(plan); err != nil {
		t.Fatal(err)
	}
	if first.votingGroup.Load() == nil || first.votingGroup.Load() != second.votingGroup.Load() {
		t.Fatal("commit did not bind strict engines to one shared certified voting group")
	}
	if first.VotingFenced() || second.VotingFenced() {
		t.Fatalf("valid all-lane release left a lane fenced: first=%v second=%v", first.VotingFenced(), second.VotingFenced())
	}
}

func TestCertifiedStartupCommitIsOneShot(t *testing.T) {
	vector, permit := applicationBoundStartupReady(t)
	group := NewCertifiedVotingGroup()
	engine := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 1, deploymentVersion: vector.LanePrefixes[0].Domain.DeploymentVersion}
	engine.votingGroup.Store(group)
	engine.FenceVoting()
	plan, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitCertifiedStartupRelease(plan); err != nil {
		t.Fatal(err)
	}
	if err := CommitCertifiedStartupRelease(plan); !errors.Is(err, ErrCertifiedVotingPlanInvalid) {
		t.Fatalf("reused startup release plan returned %v, want %v", err, ErrCertifiedVotingPlanInvalid)
	}
}

func TestCertifiedStartupReleaseRejectsPartiallyConstructionBoundEngines(t *testing.T) {
	vector, permit := startupReleasePermitForLanes(t, 2)
	group := NewCertifiedVotingGroup()
	first := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 2, deploymentVersion: vector.LanePrefixes[0].Domain.DeploymentVersion}
	second := &Engine{allowLegacyExperimentKeys: false, instanceID: 1, numInstances: 2, deploymentVersion: vector.LanePrefixes[1].Domain.DeploymentVersion}
	first.votingGroup.Store(group)
	first.FenceVoting()
	second.FenceVoting()

	if _, err := PreflightCertifiedStartupRelease([]*Engine{first, second}, permit); !errors.Is(err, ErrCertifiedVotingGroupRequired) {
		t.Fatalf("partially construction-bound engine set passed startup preflight: %v", err)
	}
	if first.votingGroup.Load() != group || second.votingGroup.Load() != nil {
		t.Fatal("partial group rejection changed construction-time engine bindings")
	}
	group.mu.RLock()
	groupEngines := len(group.engines)
	groupPermit := len(group.permitDigest)
	released := group.released
	group.mu.RUnlock()
	if groupEngines != 0 || groupPermit != 0 || released {
		t.Fatalf("partial group rejection changed group state: engines=%d permit=%d released=%v", groupEngines, groupPermit, released)
	}
	if !first.VotingFenced() || !second.VotingFenced() {
		t.Fatalf("partial group rejection changed a startup fence: first=%v second=%v", first.VotingFenced(), second.VotingFenced())
	}
}

func TestCertifiedStartupReleaseRejectsLegacyEngineWithoutChangingFence(t *testing.T) {
	_, permit := applicationBoundStartupReady(t)
	engine := &Engine{allowLegacyExperimentKeys: true, instanceID: 0, numInstances: 1, deploymentVersion: 1}
	engine.FenceVoting()
	if _, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit); !errors.Is(err, ErrCertifiedVotingLegacyEngine) {
		t.Fatalf("legacy engine was accepted by certified startup preflight: %v", err)
	}
	if !engine.VotingFenced() {
		t.Fatal("legacy-engine rejection cleared its voting fence")
	}
}

func TestStrictEngineCannotSignBeforeCertifiedGroupPreflight(t *testing.T) {
	engine, _ := startupSigningEngine(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	if _, err := engine.signConsensusPayload(types.SigningPurposeVote, domain, []byte("before-preflight")); err == nil {
		t.Fatal("strict engine signed before a certified voting group was installed")
	}
	if !engine.VotingFenced() {
		t.Fatal("strict engine did not expose the preflight fence")
	}
}

func TestCertifiedStartupSigningHoldsReadGuardAcrossSigner(t *testing.T) {
	_, permit := applicationBoundStartupReady(t)
	engine, signer := startupSigningEngine(t)
	engine.FenceVoting()
	plan, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit)
	if err != nil {
		t.Fatal(err)
	}
	if err := CommitCertifiedStartupRelease(plan); err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	signatureDone := make(chan error, 1)
	go func() {
		_, signErr := engine.signConsensusPayload(types.SigningPurposeVote, domain, []byte("startup-read-guard"))
		signatureDone <- signErr
	}()
	select {
	case <-signer.started:
	case <-time.After(time.Second):
		t.Fatal("signer did not enter the guarded signing section")
	}
	fenceDone := make(chan struct{})
	go func() {
		engine.FenceVoting()
		close(fenceDone)
	}()
	select {
	case <-fenceDone:
		t.Fatal("fence raced through an in-flight certified signature")
	case <-time.After(25 * time.Millisecond):
	}
	close(signer.continueSign)
	if err := <-signatureDone; err != nil {
		t.Fatalf("guarded certified signature failed: %v", err)
	}
	select {
	case <-fenceDone:
	case <-time.After(time.Second):
		t.Fatal("fence did not linearize after the in-flight signature")
	}
	if !engine.VotingFenced() {
		t.Fatal("engine was not fenced after the guarded signature completed")
	}
}

func TestCertifiedStartupReleaseDoesNotDeadlockWithProposalLockOrder(t *testing.T) {
	_, permit := applicationBoundStartupReady(t)
	engine, signer := startupSigningEngineWithGroup(t, NewCertifiedVotingGroup())
	close(signer.continueSign)
	engine.FenceVoting()
	plan, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit)
	if err != nil {
		t.Fatal(err)
	}

	// Model proposeBlock's critical section: it owns engine.mu while entering
	// the group read guard in signConsensusPayload. Commit must acquire the
	// engine read guard before group.mu, otherwise the two goroutines form the
	// historical engine->group / group->engine ABBA cycle.
	engineLocked := make(chan struct{})
	allowSign := make(chan struct{})
	proposalDone := make(chan error, 1)
	go func() {
		engine.mu.Lock()
		close(engineLocked)
		<-allowSign
		_, signErr := engine.signConsensusPayload(types.SigningPurposeVote, types.SigningDomain{
			DeploymentVersion: 1,
			ConfigID:          1,
			Epoch:             1,
			Lane:              0,
		}, []byte("proposal-lock-order"))
		engine.mu.Unlock()
		proposalDone <- signErr
	}()
	<-engineLocked

	commitDone := make(chan error, 1)
	go func() { commitDone <- CommitCertifiedStartupRelease(plan) }()
	// Let the commit goroutine reach its first lock before allowing the
	// proposal-side group read. This is deliberately bounded; a correct lock
	// order completes even when the scheduler starts either goroutine first.
	time.Sleep(25 * time.Millisecond)
	close(allowSign)
	select {
	case <-proposalDone:
	case <-time.After(time.Second):
		t.Fatal("proposal-side signing deadlocked with certified startup commit")
	}
	select {
	case commitErr := <-commitDone:
		if commitErr != nil {
			t.Fatalf("certified startup commit failed after lock-order handoff: %v", commitErr)
		}
	case <-time.After(time.Second):
		t.Fatal("certified startup commit deadlocked with proposal-side signing")
	}
}

func TestCertifiedStartupReleaseRejectsWrongPermitDomainBeforeCommit(t *testing.T) {
	_, permit := applicationBoundStartupReady(t)
	engine := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 1, deploymentVersion: 2}
	engine.FenceVoting()
	if _, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit); !errors.Is(err, ErrCertifiedVotingDomainMismatch) {
		t.Fatalf("wrong deployment domain was accepted by startup preflight: %v", err)
	}
	if !engine.VotingFenced() {
		t.Fatal("wrong-domain rejection cleared the engine fence")
	}
}

func TestCertifiedStartupReleaseRejectsV1Permit(t *testing.T) {
	vector, _, store := durableStartupReady(t)
	permit, err := NewStartupReleasePermit(store, vector)
	if err != nil {
		t.Fatal(err)
	}
	engine := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 1, deploymentVersion: 1}
	engine.FenceVoting()
	if _, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit); !errors.Is(err, ErrStartupDecisionV2Required) {
		t.Fatalf("strict startup group accepted a legacy V1 permit: %v", err)
	}
	if engine.votingGroup.Load() != nil || !engine.VotingFenced() {
		t.Fatal("V1 permit rejection changed the strict engine startup fence")
	}
}

func TestCertifiedStartupReleaseRejectsDuplicateInstanceID(t *testing.T) {
	vector, permit := startupReleasePermitForLanes(t, 2)
	first := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 2, deploymentVersion: vector.LanePrefixes[0].Domain.DeploymentVersion}
	second := &Engine{allowLegacyExperimentKeys: false, instanceID: 0, numInstances: 2, deploymentVersion: vector.LanePrefixes[0].Domain.DeploymentVersion}
	first.FenceVoting()
	second.FenceVoting()
	if _, err := PreflightCertifiedStartupRelease([]*Engine{first, second}, permit); !errors.Is(err, ErrCertifiedVotingLaneMismatch) {
		t.Fatalf("duplicate instanceID passed startup preflight: %v", err)
	}
	if first.votingGroup.Load() != nil || second.votingGroup.Load() != nil || !first.VotingFenced() || !second.VotingFenced() {
		t.Fatal("duplicate instanceID rejection changed group binding or a startup fence")
	}
}
