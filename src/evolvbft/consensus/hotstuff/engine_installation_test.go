package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"go.dedis.ch/kyber/v3"

	octcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// failOnAnchorInstallStore injects a durable failure at the point where a
// lane would publish its certified successor domain.  The production barrier
// must treat this as an all-lane transaction: a later-lane failure cannot
// leave an earlier lane on the successor view.
type failOnAnchorInstallStore struct {
	*MemoryConsensusSafetyStore
	fail bool
}

func (s *failOnAnchorInstallStore) InstallCertifiedDomain(nodeID uint64, domain types.SigningDomain, anchorDigest []byte, anchorHeight uint64) (*ConsensusSafetyState, error) {
	if s.fail {
		return nil, errors.New("injected certified-anchor journal failure")
	}
	return s.MemoryConsensusSafetyStore.InstallCertifiedDomain(nodeID, domain, anchorDigest, anchorHeight)
}

func TestValidatorSetInstallationBarrierPublishesOneCrossLaneView(t *testing.T) {
	// This test exercises the compatibility barrier API itself.  Opt both
	// fixtures into the explicit legacy constructor so the test does not
	// bypass the certified permit required by strict engines.
	left := buildLegacyFullEngine(t, 0, 2)
	right := buildLegacyFullEngine(t, 1, 2)
	barrier, err := BeginValidatorSetInstallation([]*Engine{left, right})
	if err != nil {
		t.Fatalf("begin installation barrier: %v", err)
	}
	defer barrier.Abort()

	observed := make(chan uint64, 2)
	for _, engine := range []*Engine{left, right} {
		go func(e *Engine) {
			observed <- e.GetCurrentValidatorSet().Epoch
		}(engine)
	}
	select {
	case epoch := <-observed:
		t.Fatalf("engine exposed a voting view while cross-lane barrier was held: epoch=%d", epoch)
	case <-time.After(20 * time.Millisecond):
	}

	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	next := types.NewValidatorSet(2, validators)
	if err := barrier.ApplyWithVRFKeys(next, nil); err != nil {
		t.Fatalf("apply successor under barrier: %v", err)
	}
	// Both private fields have changed while all public readers remain blocked.
	if left.valSet.Epoch != 2 || right.valSet.Epoch != 2 {
		t.Fatalf("barrier did not prepare every lane before release: left=%d right=%d", left.valSet.Epoch, right.valSet.Epoch)
	}
	if err := barrier.Commit(); err != nil {
		t.Fatalf("commit installation barrier: %v", err)
	}
	for i := 0; i < 2; i++ {
		select {
		case epoch := <-observed:
			if epoch != 2 {
				t.Fatalf("reader observed a non-successor view after release: %d", epoch)
			}
		case <-time.After(time.Second):
			t.Fatal("reader did not resume after atomic installation")
		}
	}
}

func certifiedLaneContextForTest(t *testing.T, engine *Engine, next *types.ValidatorSet, authorityPublic ed25519.PublicKey, authorityPrivate ed25519.PrivateKey) SuccessorSecurityContext {
	t.Helper()
	oldSet := engine.GetCurrentValidatorSet()
	oldDomain := types.SigningDomain{DeploymentVersion: engine.deploymentVersion, ConfigID: oldSet.Epoch, Epoch: oldSet.Epoch, Lane: engine.instanceID}
	newDomain := types.SigningDomain{DeploymentVersion: engine.deploymentVersion, ConfigID: next.Epoch, Epoch: next.Epoch, Lane: engine.instanceID}
	registry := octcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	for identityID, validator := range oldSet.Validators {
		if validator == nil {
			continue
		}
		if err := registry.InstallGenesis(identityID, oldDomain, validator.PublicKey); err != nil {
			t.Fatal(err)
		}
	}
	epochKeys := make([]types.EpochKeyCertificate, 0, len(next.Validators))
	lanePrivateKeys := make(map[uint64]ed25519.PrivateKey, len(next.Validators))
	for identityID, validator := range next.Validators {
		if validator == nil || !validator.IsActive {
			continue
		}
		lanePublicKey, lanePrivateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		lanePrivateKeys[identityID] = lanePrivateKey
		stateSync := sha256.Sum256([]byte(fmt.Sprintf("lane-%d-state-sync-%d", engine.instanceID, identityID)))
		qc := sha256.Sum256([]byte("authorization-qc"))
		gbc := sha256.Sum256([]byte("gbc-anchor"))
		nonce := sha256.Sum256([]byte(fmt.Sprintf("lane-%d-key-%d", engine.instanceID, identityID)))
		certificate := types.EpochKeyCertificate{
			IdentityID:            identityID,
			PublicKey:             lanePublicKey,
			OldDomain:             oldDomain,
			NewDomain:             newDomain,
			RecoveryNonce:         nonce[:],
			StateSyncDigest:       stateSync[:],
			AuthorizationQCDigest: qc[:],
			GBCDigest:             gbc[:],
			IssuerKeyID:           "deployment-ca",
		}
		if err := types.SignEpochKeyCertificate(&certificate, authorityPrivate); err != nil {
			t.Fatal(err)
		}
		epochKeys = append(epochKeys, certificate)
	}
	if err := registry.InstallSuccessorKeys(epochKeys); err != nil {
		t.Fatal(err)
	}
	var signer octcrypto.ConsensusSigner
	if validator, member := next.Validators[engine.nodeID]; member && validator != nil && validator.IsActive {
		localSigner, err := octcrypto.NewEd25519ConsensusSigner(engine.nodeID, newDomain, lanePrivateKeys[engine.nodeID])
		if err != nil {
			t.Fatal(err)
		}
		signer = localSigner
	}
	anchor := sha256.Sum256([]byte(fmt.Sprintf("lane-%d-certified-activation", engine.instanceID)))
	return SuccessorSecurityContext{Domain: newDomain, Signer: signer, KeyRegistry: registry, AnchorDigest: anchor[:], AnchorHeight: 41}
}

func TestCertifiedInstallationRequiresAndAtomicallyActivatesSuccessorKeys(t *testing.T) {
	left := buildFullEngine(t, 0, 2)
	right := buildFullEngine(t, 1, 2)
	left.deploymentVersion = 23
	right.deploymentVersion = 23
	left.allowLegacyExperimentKeys = false
	right.allowLegacyExperimentKeys = false
	// This test isolates domain/key lifecycle.  VRF committee refresh is
	// exercised separately; disabling the optional committee here keeps the
	// successor fixture intentionally free of VRF material.
	left.committeeSize = 0
	right.committeeSize = 0

	nextValidators := make(map[uint64]*types.Validator, len(left.valSet.Validators))
	for identityID := range left.valSet.Validators {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		nextValidators[identityID] = &types.Validator{ID: identityID, PublicKey: publicKey, Power: 1, IsActive: true}
	}
	next := types.NewValidatorSet(left.valSet.Epoch+1, nextValidators)
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contexts := map[uint64]SuccessorSecurityContext{
		left.instanceID:  certifiedLaneContextForTest(t, left, next, authorityPublic, authorityPrivate),
		right.instanceID: certifiedLaneContextForTest(t, right, next, authorityPublic, authorityPrivate),
	}
	barrier, err := BeginValidatorSetInstallation([]*Engine{left, right})
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Abort()
	if err := barrier.ApplyWithVRFKeys(next, nil); err == nil {
		t.Fatal("certified epoch change bypassed successor key provisioning")
	}
	if err := applyCertifiedWithVRFKeysForTest(barrier, next, nil, contexts); err != nil {
		t.Fatalf("apply certified successor: %v", err)
	}
	if err := barrier.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, engine := range []*Engine{left, right} {
		context := contexts[engine.instanceID]
		if engine.currentEpoch != next.Epoch || engine.consensusSigner == nil || engine.consensusSigner.Domain() != context.Domain {
			t.Fatalf("lane %d did not publish its successor signer/view", engine.instanceID)
		}
		oldDomain := types.SigningDomain{DeploymentVersion: engine.deploymentVersion, ConfigID: next.Epoch - 1, Epoch: next.Epoch - 1, Lane: engine.instanceID}
		if context.KeyRegistry.CanVote(engine.nodeID, oldDomain) || !context.KeyRegistry.CanVote(engine.nodeID, context.Domain) {
			t.Fatalf("lane %d did not fence old key and activate new key", engine.instanceID)
		}
		for name, certificate := range map[string]*types.QuorumCertificate{
			"high": engine.blockTree.GetHighQC(), "locked": engine.blockTree.GetLockedQC(), "commit": engine.blockTree.GetCommitQC(),
		} {
			if certificate == nil || certificate.View != 0 || certificate.Epoch != context.Domain.Epoch || certificate.ConfigID != context.Domain.ConfigID || certificate.Lane != context.Domain.Lane || !bytes.Equal(certificate.BlockHash, context.AnchorDigest) {
				t.Fatalf("lane %d retained an old-domain %s QC after activation: %+v", engine.instanceID, name, certificate)
			}
		}
		forgedAnchor := types.NewQuorumCertificateForDomain(bytes.Repeat([]byte{0x7f}, sha256.Size), 0, context.Domain, types.PhaseDecide)
		if engine.blockTree.IsTrustedGenesisOrAnchorQC(forgedAnchor, context.Domain) {
			t.Fatalf("lane %d accepted a substituted unsigned successor anchor", engine.instanceID)
		}
		if !engine.blockTree.IsTrustedGenesisOrAnchorQC(engine.blockTree.GetHighQC(), context.Domain) {
			t.Fatalf("lane %d rejected its installed activation anchor", engine.instanceID)
		}
	}

	// A successor can build a fresh 3-chain from the installed logical anchor;
	// no predecessor-domain highQC is needed for the first post-activation QC.
	context := contexts[left.instanceID]
	committed := uint64(0)
	left.blockTree.SetCommitCallback(func(block *types.Block) { committed = block.Height })
	anchorQC := left.blockTree.GetHighQC()
	expectedRank := func(height uint64) int64 {
		return int64(left.rankState.ExpectedRank(height))
	}
	b1 := types.NewBlockForDomain(context.AnchorHeight+1, context.AnchorDigest, []byte("successor-b1"), 1, context.Domain, 0, expectedRank(context.AnchorHeight+1), anchorQC, nil)
	qc1 := types.NewQuorumCertificateForDomain(b1.Hash, 1, context.Domain, types.PhasePrepare)
	b2 := types.NewBlockForDomain(context.AnchorHeight+2, b1.Hash, []byte("successor-b2"), 2, context.Domain, 0, expectedRank(context.AnchorHeight+2), qc1, nil)
	qc2 := types.NewQuorumCertificateForDomain(b2.Hash, 2, context.Domain, types.PhasePrepare)
	b3 := types.NewBlockForDomain(context.AnchorHeight+3, b2.Hash, []byte("successor-b3"), 3, context.Domain, 0, expectedRank(context.AnchorHeight+3), qc2, nil)
	qc3 := types.NewQuorumCertificateForDomain(b3.Hash, 3, context.Domain, types.PhasePrepare)
	b4 := types.NewBlockForDomain(context.AnchorHeight+4, b3.Hash, []byte("successor-b4"), 4, context.Domain, 0, expectedRank(context.AnchorHeight+4), qc3, nil)
	// This chain is a historical in-process fixture with unsigned synthetic
	// QCs; keep the production engine verifier strict and opt into the
	// test-only compatibility boundary explicitly for this fixture.
	installSyntheticQCVerifierForTests(left.blockTree)
	for _, block := range []*types.Block{b1, b2, b3} {
		if err := processBlockForTest(left.blockTree, block); err != nil {
			t.Fatal(err)
		}
	}
	if committed != 0 {
		t.Fatalf("successor committed before a full 3-chain: height=%d", committed)
	}
	if err := processBlockForTest(left.blockTree, b4); err != nil {
		t.Fatal(err)
	}
	if committed != b1.Height {
		t.Fatalf("successor 3-chain did not commit its first block: got %d want %d", committed, b1.Height)
	}
	// Repeating this exact certified installation must preserve the newer
	// successor chain and local proposal history. Reinstalling its initial
	// anchor would discard the high certificate, lock and completed prefix.
	left.FenceVoting()
	right.FenceVoting()
	left.mu.Lock()
	left.lastProposedView = 7
	left.seenProposals[7] = map[uint64][]byte{left.nodeID: append([]byte(nil), b4.Hash...)}
	left.mu.Unlock()
	before := left.blockTree.snapshotCertifiedAnchorInstallation()
	registry, signer := left.keyRegistry, left.consensusSigner
	repeated, err := BeginValidatorSetInstallation([]*Engine{left, right})
	if err != nil {
		t.Fatal(err)
	}
	defer repeated.Abort()
	changedContexts := make(map[uint64]SuccessorSecurityContext, len(contexts))
	for lane, ctx := range contexts {
		changedContexts[lane] = ctx
	}
	changed := changedContexts[left.instanceID]
	changed.AnchorDigest = bytes.Repeat([]byte{0x6a}, sha256.Size)
	changedContexts[left.instanceID] = changed
	if err := repeated.ValidateRecoveredWithVRFKeys(next, nil, changedContexts); err == nil {
		t.Fatal("same-domain recovery accepted a substituted anchor")
	}
	changedSet := next.Copy()
	changedSet.Validators[left.nodeID].Power++
	if err := repeated.ValidateRecoveredWithVRFKeys(changedSet, nil, contexts); err == nil {
		t.Fatal("same-domain recovery accepted a substituted validator set")
	}
	if err := applyRecoveredWithVRFKeysForTest(repeated, next, nil, contexts); err != nil {
		t.Fatal(err)
	}
	if err := repeated.Commit(); err != nil {
		t.Fatal(err)
	}
	after := left.blockTree.snapshotCertifiedAnchorInstallation()
	if !reflect.DeepEqual(before, after) || left.keyRegistry != registry || left.consensusSigner != signer || left.lastProposedView != 7 || !bytes.Equal(left.seenProposals[7][left.nodeID], b4.Hash) || !left.VotingFenced() {
		t.Fatal("repeated recovery reset current certificates, proposal history, key authority or voting fence")
	}
}

func TestCertifiedInstallationDoesNotPublishEarlierLaneOnLateJournalFailure(t *testing.T) {
	left := buildFullEngine(t, 0, 2)
	right := buildFullEngine(t, 1, 2)
	left.deploymentVersion = 41
	right.deploymentVersion = 41
	left.allowLegacyExperimentKeys = false
	right.allowLegacyExperimentKeys = false
	left.committeeSize = 0
	right.committeeSize = 0

	leftStore := &failOnAnchorInstallStore{MemoryConsensusSafetyStore: NewMemoryConsensusSafetyStore()}
	rightStore := &failOnAnchorInstallStore{MemoryConsensusSafetyStore: NewMemoryConsensusSafetyStore(), fail: true}
	for _, setup := range []struct {
		engine *Engine
		store  ConsensusSafetyStore
	}{
		{left, leftStore},
		{right, rightStore},
	} {
		domain := setup.engine.signingDomain(setup.engine.currentEpoch, setup.engine.valSet.Epoch, setup.engine.instanceID)
		state, err := setup.store.InitializeGenesis(setup.engine.nodeID, domain)
		if err != nil {
			t.Fatal(err)
		}
		if err := setup.engine.blockTree.AttachConsensusSafetyStore(setup.store, setup.engine.nodeID, *state); err != nil {
			t.Fatal(err)
		}
	}

	nextValidators := make(map[uint64]*types.Validator, len(left.valSet.Validators))
	for identityID, validator := range left.valSet.Validators {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		nextValidators[identityID] = &types.Validator{ID: identityID, PublicKey: publicKey, Power: validator.Power, IsActive: true}
	}
	next := types.NewValidatorSet(left.valSet.Epoch+1, nextValidators)
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contexts := map[uint64]SuccessorSecurityContext{
		left.instanceID:  certifiedLaneContextForTest(t, left, next, authorityPublic, authorityPrivate),
		right.instanceID: certifiedLaneContextForTest(t, right, next, authorityPublic, authorityPrivate),
	}
	barrier, err := BeginValidatorSetInstallation([]*Engine{left, right})
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Abort()
	if err := applyCertifiedWithVRFKeysForTest(barrier, next, nil, contexts); err == nil {
		t.Fatal("late safety-journal failure must reject the all-lane installation")
	}
	if left.currentEpoch != 1 || right.currentEpoch != 1 {
		t.Fatalf("late lane failure published a mixed local view: left=%d right=%d", left.currentEpoch, right.currentEpoch)
	}
	if left.blockTree.GetHighQC().Epoch != 1 || right.blockTree.GetHighQC().Epoch != 1 {
		t.Fatalf("late lane failure changed a QC domain: left=%+v right=%+v", left.blockTree.GetHighQC(), right.blockTree.GetHighQC())
	}
}

func TestValidatorSetInstallationBarrierRejectsDuplicateEngineBeforeLocking(t *testing.T) {
	engine := buildFullEngine(t, 0, 1)
	if _, err := BeginValidatorSetInstallation([]*Engine{engine, engine}); err == nil {
		t.Fatal("duplicate engine must be rejected before acquiring an installation barrier")
	}
	// A rejected barrier must not leave the engine locked.
	done := make(chan struct{})
	go func() {
		_ = engine.GetCurrentValidatorSet()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("duplicate-engine rejection leaked an engine lock")
	}
}

func TestValidatorSetInstallationBarrierSortsByStableInstanceID(t *testing.T) {
	left := buildFullEngine(t, 0, 2)
	right := buildFullEngine(t, 1, 2)

	barrier, err := BeginValidatorSetInstallation([]*Engine{right, left})
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Abort()
	if len(barrier.engines) != 2 || barrier.engines[0].instanceID != 0 || barrier.engines[1].instanceID != 1 {
		t.Fatalf("installation locks are not ordered by stable instance ID: %+v", []uint64{barrier.engines[0].instanceID, barrier.engines[1].instanceID})
	}
}

func TestValidatorSetInstallationBarrierRejectsDuplicateInstanceIDBeforeLocking(t *testing.T) {
	first := buildFullEngine(t, 0, 1)
	second := buildFullEngine(t, 0, 1)
	if _, err := BeginValidatorSetInstallation([]*Engine{first, second}); err == nil {
		t.Fatal("distinct engines for one instance must be rejected before locking")
	}
	for index, engine := range []*Engine{first, second} {
		done := make(chan struct{})
		go func(e *Engine) {
			_ = e.GetCurrentValidatorSet()
			close(done)
		}(engine)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("duplicate-instance rejection leaked engine lock %d", index)
		}
	}
}

func TestValidatorSetInstallationBarrierReversedConcurrentCallersDoNotDeadlock(t *testing.T) {
	left := buildFullEngine(t, 0, 2)
	right := buildFullEngine(t, 1, 2)
	orders := [][]*Engine{{left, right}, {right, left}}
	start := make(chan struct{})
	done := make(chan error, len(orders))
	for _, order := range orders {
		order := append([]*Engine(nil), order...)
		go func() {
			<-start
			for iteration := 0; iteration < 32; iteration++ {
				barrier, err := BeginValidatorSetInstallation(order)
				if err != nil {
					done <- err
					return
				}
				barrier.Abort()
			}
			done <- nil
		}()
	}
	close(start)
	for range orders {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("reversed installation callers deadlocked")
		}
	}
}

func TestCertifiedInstallationRequiresCommittedVRFKeysWhenCommitteeEnabled(t *testing.T) {
	engine := buildFullEngine(t, 0, 1)
	engine.deploymentVersion = 31
	engine.allowLegacyExperimentKeys = false
	engine.committeeSize = 1

	nextValidators := make(map[uint64]*types.Validator, len(engine.valSet.Validators))
	vrfKeys := make(map[uint64]kyber.Point)
	for identityID, validator := range engine.valSet.Validators {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		vrfPrivate := vrfSuite.Scalar().Pick(vrfSuite.RandomStream())
		vrfPublic := vrfSuite.Point().Mul(vrfPrivate, nil)
		raw, err := vrfPublic.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		nextValidators[identityID] = &types.Validator{ID: identityID, PublicKey: publicKey, VRFPublicKey: raw, Power: validator.Power, IsActive: true}
		vrfKeys[identityID] = vrfPublic
	}
	next := types.NewValidatorSet(engine.valSet.Epoch+1, nextValidators)
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	context := certifiedLaneContextForTest(t, engine, next, authorityPublic, authorityPrivate)
	barrier, err := BeginValidatorSetInstallation([]*Engine{engine})
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Abort()
	if err := applyCertifiedWithVRFKeysForTest(barrier, next, nil, map[uint64]SuccessorSecurityContext{0: context}); err == nil {
		t.Fatal("certified committee activation accepted a missing VRF key map")
	}
	if err := applyCertifiedWithVRFKeysForTest(barrier, next, vrfKeys, map[uint64]SuccessorSecurityContext{0: context}); err != nil {
		t.Fatalf("certified committee activation rejected committed VRF keys: %v", err)
	}
	if err := barrier.Commit(); err != nil {
		t.Fatal(err)
	}
}
