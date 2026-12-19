package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"testing"

	"evolvbft/evolvbft/types"
)

func lifecycleDomain(deployment, config, epoch, lane uint64) types.SigningDomain {
	return types.SigningDomain{
		DeploymentVersion: deployment,
		ConfigID:          config,
		Epoch:             epoch,
		Lane:              lane,
	}
}

// TestRetainedStaticKeysBreakTheLegacyPerInstantModel is an executable
// counterexample to the old threat model.  The attacker never controls more
// than one replica at a time, but retains each released Ed25519 key and later
// constructs a legacy quorum.  The second half checks that exact-domain
// verification refuses to reinterpret those signatures in a successor domain.
func TestRetainedStaticKeysBreakTheLegacyPerInstantModel(t *testing.T) {
	const quorum = 3
	legacyPublicKeys := make(map[uint64]types.PublicKey, 4)
	legacyPrivateKeys := make(map[uint64]types.PrivateKey, 4)
	for id := uint64(1); id <= 4; id++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		legacyPublicKeys[id] = pub
		legacyPrivateKeys[id] = priv
	}

	blockHash := sha256.Sum256([]byte("conflicting-old-domain-decision"))
	legacyQC := &types.QuorumCertificate{
		BlockHash:         blockHash[:],
		View:              7,
		DeploymentVersion: 1,
		Epoch:             9,
		ConfigID:          9,
		Lane:              2,
		Signatures:        make(map[uint64][]byte),
		NumSignatures:     quorum,
	}
	legacyBytes := types.QCSigningBytes(legacyQC.BlockHash, legacyQC.View, legacyQC.Epoch, legacyQC.ConfigID, legacyQC.Lane)
	for id := uint64(1); id <= quorum; id++ {
		// These compromises occur sequentially; retained keys make the released
		// identities usable together after the third compromise.
		legacyQC.Signatures[id] = ed25519.Sign(legacyPrivateKeys[id], legacyBytes)
	}
	if !VerifyQuorum(legacyQC, legacyPublicKeys, quorum) {
		t.Fatal("legacy verifier should expose the retained-key accumulation counterexample")
	}

	oldDomain := lifecycleDomain(1, 9, 9, 2)
	newDomain := lifecycleDomain(1, 10, 10, 2)
	registry := NewKeyRegistry(nil)
	payload := []byte("conflicting-old-domain-decision")
	for id := uint64(1); id <= 4; id++ {
		if err := registry.InstallGenesis(id, oldDomain, legacyPublicKeys[id]); err != nil {
			t.Fatalf("install old-domain key %d: %v", id, err)
		}
		newPub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.InstallGenesis(id, newDomain, newPub); err != nil {
			t.Fatalf("install successor-domain key %d: %v", id, err)
		}
	}

	oldSigner, err := NewEd25519ConsensusSigner(1, oldDomain, legacyPrivateKeys[1])
	if err != nil {
		t.Fatal(err)
	}
	oldSignature, err := oldSigner.Sign(types.SigningPurposeVote, payload)
	if err != nil {
		t.Fatal(err)
	}
	if registry.VerifyVoting(newDomain, types.SigningPurposeVote, payload, oldSignature) {
		t.Fatal("a retained old-domain key authorized a successor-domain vote")
	}
	oldSignature.Domain = newDomain
	if registry.VerifyVoting(newDomain, types.SigningPurposeVote, payload, oldSignature) {
		t.Fatal("relabeling an old signature as a successor-domain signature was accepted")
	}
}

func TestCumulativeExposureSurvivesReleaseAndRestart(t *testing.T) {
	domain := lifecycleDomain(9, 90, 90, 3)
	registry := NewKeyRegistry(nil)
	for identityID := uint64(1); identityID <= 4; identityID++ {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.InstallGenesis(identityID, domain, publicKey); err != nil {
			t.Fatal(err)
		}
	}
	// The adversary compromises identities one at a time and releases control;
	// the registry must retain all three exposures rather than reusing the
	// instantaneous-control budget after each release.
	for identityID := uint64(1); identityID <= 3; identityID++ {
		if err := registry.MarkCompromised(identityID, domain); err != nil {
			t.Fatalf("mark identity %d compromised: %v", identityID, err)
		}
		if err := registry.ReleaseToCured(identityID, domain); err != nil {
			t.Fatalf("release identity %d: %v", identityID, err)
		}
	}
	exposed := registry.ExposedIdentities(domain)
	if fmt.Sprint(exposed) != "[1 2 3]" {
		t.Fatalf("cumulative exposure=%v want [1 2 3]", exposed)
	}
	if registry.CanVote(1, domain) || registry.CanVote(2, domain) || registry.CanVote(3, domain) {
		t.Fatal("a released/exposed identity regained voting authority")
	}
	snapshot, err := registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := RestoreKeyRegistry(snapshot, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := restored.ExposedIdentities(domain); fmt.Sprint(got) != "[1 2 3]" {
		t.Fatalf("restored exposure=%v want [1 2 3]", got)
	}
}

func TestConsensusSignerAndRegistryRejectCrossDomainAggregation(t *testing.T) {
	domainA := lifecycleDomain(2, 11, 5, 1)
	domainB := lifecycleDomain(2, 11, 6, 1)
	registry := NewKeyRegistry(nil)
	payload := []byte("qc-payload")

	signatures := make([]types.DomainSignature, 0, 4)
	for id := uint64(1); id <= 4; id++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		domain := domainA
		if id > 2 {
			domain = domainB
		}
		if err := registry.InstallGenesis(id, domain, pub); err != nil {
			t.Fatal(err)
		}
		signer, err := NewEd25519ConsensusSigner(id, domain, priv)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(types.SigningPurposeVote, payload)
		if err != nil {
			t.Fatal(err)
		}
		signatures = append(signatures, sig)
	}

	if registry.VerifyQuorum(domainA, types.SigningPurposeVote, payload, signatures, 3) {
		t.Fatal("signatures from different epochs were combined into one quorum")
	}
	wrongLane := domainA
	wrongLane.Lane++
	if registry.VerifyVoting(wrongLane, types.SigningPurposeVote, payload, signatures[0]) {
		t.Fatal("wrong-lane signature was accepted")
	}
}

func TestCuredReplicaCannotVoteUntilStateSyncRekeyAndActivation(t *testing.T) {
	authorityPub, authorityPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(map[string]ed25519.PublicKey{"recovery-ca": authorityPub})
	oldDomain := lifecycleDomain(3, 20, 20, 4)
	newDomain := lifecycleDomain(3, 21, 21, 4)
	oldPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(7, oldDomain, oldPub); err != nil {
		t.Fatal(err)
	}
	if err := registry.MarkCompromised(7, oldDomain); err != nil {
		t.Fatal(err)
	}
	if err := registry.ReleaseToCured(7, oldDomain); err != nil {
		t.Fatal(err)
	}
	if registry.CanVote(7, oldDomain) {
		t.Fatal("release automatically restored voting power")
	}

	stateSyncDigest := sha256.Sum256([]byte("state-root-height-config-snapshot-and-signers"))
	oldKeyDigest := sha256.Sum256(oldPub)
	newKeyDigest := sha256.Sum256(newPub)
	qcDigest := sha256.Sum256([]byte("old-configuration-qc"))
	gbcDigest := sha256.Sum256([]byte("gbc-recovery-anchor"))
	nonce := sha256.Sum256([]byte("unique-recovery-nonce"))

	recovery := types.RecoveryCertificate{
		IdentityID:            7,
		OldDomain:             oldDomain,
		NewDomain:             newDomain,
		StateSyncDigest:       stateSyncDigest[:],
		OldKeyDigest:          oldKeyDigest[:],
		NewKeyDigest:          newKeyDigest[:],
		AuthorizationQCDigest: qcDigest[:],
		GBCDigest:             gbcDigest[:],
		RecoveryNonce:         nonce[:],
		IssuerKeyID:           "recovery-ca",
	}
	if err := types.SignRecoveryCertificate(&recovery, authorityPriv); err != nil {
		t.Fatal(err)
	}
	recoveryDigest := types.RecoveryCertificateDigest(recovery)
	epochKey := types.EpochKeyCertificate{
		IdentityID:            7,
		PublicKey:             newPub,
		OldDomain:             oldDomain,
		NewDomain:             newDomain,
		RecoveryNonce:         nonce[:],
		StateSyncDigest:       stateSyncDigest[:],
		RecoveryDigest:        recoveryDigest[:],
		AuthorizationQCDigest: qcDigest[:],
		GBCDigest:             gbcDigest[:],
		IssuerKeyID:           "recovery-ca",
	}
	if err := types.SignEpochKeyCertificate(&epochKey, authorityPriv); err != nil {
		t.Fatal(err)
	}

	if err := registry.InstallRecoveredKey(recovery, epochKey); err == nil {
		t.Fatal("recovery succeeded before a state-sync certificate was recorded")
	}
	if err := registry.RecordStateSync(7, oldDomain, stateSyncDigest[:]); err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallRecoveredKey(recovery, epochKey); err != nil {
		t.Fatalf("install recovered key: %v", err)
	}
	if registry.CanVote(7, newDomain) {
		t.Fatal("rekey certification alone restored voting before installation")
	}
	if got := registry.State(7, newDomain); got != types.KeyStateRekeyCertified {
		t.Fatalf("state after recovery = %v, want RekeyCertified", got)
	}
	if err := registry.ActivateRecoveredKey(7, newDomain); err != nil {
		t.Fatal(err)
	}
	if !registry.CanVote(7, newDomain) {
		t.Fatal("installed recovered key did not restore voting")
	}
	if err := registry.InstallRecoveredKey(recovery, epochKey); err == nil {
		t.Fatal("replayed recovery certificate was accepted")
	}
}

func TestRecoveryRejectsKeySubstitution(t *testing.T) {
	authorityPub, authorityPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(map[string]ed25519.PublicKey{"recovery-ca": authorityPub})
	oldDomain := lifecycleDomain(4, 30, 30, 1)
	newDomain := lifecycleDomain(4, 31, 31, 1)
	oldPub, _, _ := ed25519.GenerateKey(rand.Reader)
	newPub, _, _ := ed25519.GenerateKey(rand.Reader)
	substitutedPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := registry.InstallGenesis(9, oldDomain, oldPub); err != nil {
		t.Fatal(err)
	}
	if err := registry.MarkCompromised(9, oldDomain); err != nil {
		t.Fatal(err)
	}
	if err := registry.ReleaseToCured(9, oldDomain); err != nil {
		t.Fatal(err)
	}
	stateSync := sha256.Sum256([]byte("state-sync"))
	if err := registry.RecordStateSync(9, oldDomain, stateSync[:]); err != nil {
		t.Fatal(err)
	}
	oldKeyDigest := sha256.Sum256(oldPub)
	newKeyDigest := sha256.Sum256(newPub)
	qcDigest := sha256.Sum256([]byte("qc"))
	gbcDigest := sha256.Sum256([]byte("gbc"))
	nonce := sha256.Sum256([]byte("nonce"))
	recovery := types.RecoveryCertificate{
		IdentityID: 9, OldDomain: oldDomain, NewDomain: newDomain,
		StateSyncDigest: stateSync[:], OldKeyDigest: oldKeyDigest[:], NewKeyDigest: newKeyDigest[:],
		AuthorizationQCDigest: qcDigest[:], GBCDigest: gbcDigest[:], RecoveryNonce: nonce[:], IssuerKeyID: "recovery-ca",
	}
	if err := types.SignRecoveryCertificate(&recovery, authorityPriv); err != nil {
		t.Fatal(err)
	}
	recoveryDigest := types.RecoveryCertificateDigest(recovery)
	epochKey := types.EpochKeyCertificate{
		IdentityID: 9, PublicKey: substitutedPub, OldDomain: oldDomain, NewDomain: newDomain,
		RecoveryNonce: nonce[:], StateSyncDigest: stateSync[:], RecoveryDigest: recoveryDigest[:], AuthorizationQCDigest: qcDigest[:],
		GBCDigest: gbcDigest[:], IssuerKeyID: "recovery-ca",
	}
	if err := types.SignEpochKeyCertificate(&epochKey, authorityPriv); err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallRecoveredKey(recovery, epochKey); err == nil {
		t.Fatal("key substitution was accepted")
	}
}

func makeSuccessorKeyCertificate(t *testing.T, authorityPrivate ed25519.PrivateKey, issuer string, identityID uint64, oldDomain, newDomain types.SigningDomain, publicKey ed25519.PublicKey, nonceLabel string) types.EpochKeyCertificate {
	t.Helper()
	stateSync := sha256.Sum256([]byte("state-sync:" + nonceLabel))
	qc := sha256.Sum256([]byte("authorization-qc:" + nonceLabel))
	gbc := sha256.Sum256([]byte("gbc-anchor:" + nonceLabel))
	nonce := sha256.Sum256([]byte("provisioning-nonce:" + nonceLabel))
	certificate := types.EpochKeyCertificate{
		IdentityID:            identityID,
		PublicKey:             publicKey,
		OldDomain:             oldDomain,
		NewDomain:             newDomain,
		RecoveryNonce:         nonce[:],
		StateSyncDigest:       stateSync[:],
		AuthorizationQCDigest: qc[:],
		GBCDigest:             gbc[:],
		IssuerKeyID:           issuer,
	}
	if err := types.SignEpochKeyCertificate(&certificate, authorityPrivate); err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestSuccessorKeyBatchIsNonVotingUntilAtomicDomainActivation(t *testing.T) {
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	oldDomain := lifecycleDomain(7, 40, 40, 2)
	newDomain := lifecycleDomain(7, 41, 41, 2)
	certificates := make([]types.EpochKeyCertificate, 0, 4)
	newPrivateKeys := make(map[uint64]ed25519.PrivateKey, 4)
	for identityID := uint64(0); identityID < 4; identityID++ {
		oldPublic, _, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if err := registry.InstallGenesis(identityID, oldDomain, oldPublic); err != nil {
			t.Fatal(err)
		}
		newPublic, newPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		newPrivateKeys[identityID] = newPrivate
		certificates = append(certificates, makeSuccessorKeyCertificate(t, authorityPrivate, "deployment-ca", identityID, oldDomain, newDomain, newPublic, fmt.Sprintf("member-%d", identityID)))
	}
	if err := registry.InstallSuccessorKeys(certificates); err != nil {
		t.Fatalf("stage successor key batch: %v", err)
	}
	for identityID := uint64(0); identityID < 4; identityID++ {
		if registry.CanVote(identityID, newDomain) {
			t.Fatalf("identity %d voted before successor-domain activation", identityID)
		}
	}
	if err := registry.ActivateSuccessorDomain(oldDomain, newDomain, []uint64{0, 1, 2, 3}); err != nil {
		t.Fatalf("activate successor domain: %v", err)
	}
	for identityID := uint64(0); identityID < 4; identityID++ {
		if !registry.CanVote(identityID, newDomain) {
			t.Fatalf("identity %d did not receive successor voting authority", identityID)
		}
		if registry.CanVote(identityID, oldDomain) || registry.State(identityID, oldDomain) != types.KeyStateHistoricalOnly {
			t.Fatalf("identity %d predecessor key was not fenced", identityID)
		}
		_ = newPrivateKeys[identityID]
	}
}

func TestSuccessorKeyBatchFailureDoesNotPartiallyStage(t *testing.T) {
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	oldDomain := lifecycleDomain(8, 50, 50, 1)
	newDomain := lifecycleDomain(8, 51, 51, 1)
	firstPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	secondPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	first := makeSuccessorKeyCertificate(t, authorityPrivate, "deployment-ca", 1, oldDomain, newDomain, firstPublic, "atomic-first")
	second := makeSuccessorKeyCertificate(t, authorityPrivate, "deployment-ca", 2, oldDomain, newDomain, secondPublic, "atomic-second")
	second.Signature[0] ^= 0xff
	if err := registry.InstallSuccessorKeys([]types.EpochKeyCertificate{first, second}); err == nil {
		t.Fatal("batch with one forged authority signature was accepted")
	}
	if _, _, exists := registry.ResolvePublicKey(1, newDomain); exists {
		t.Fatal("failed successor batch partially installed its first key")
	}
}

func TestExposedIdentityCannotBypassRecoveredKeyPath(t *testing.T) {
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	oldDomain := lifecycleDomain(8, 60, 60, 1)
	newDomain := lifecycleDomain(8, 61, 61, 1)
	healthyOldPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(6, oldDomain, healthyOldPublic); err != nil {
		t.Fatal(err)
	}
	oldPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(7, oldDomain, oldPublic); err != nil {
		t.Fatal(err)
	}
	// RecordExposure deliberately leaves the lifecycle state unchanged.  This
	// models an authority learning that a still-running replica's predecessor
	// key was copied: retained-key accounting alone must force the recovered-key
	// path even before an operator completes the Compromised -> Cured transition.
	if err := registry.RecordExposure(7, oldDomain); err != nil {
		t.Fatal(err)
	}
	if got := registry.State(7, oldDomain); got != types.KeyStateInstalledVoting {
		t.Fatalf("exposure bookkeeping unexpectedly changed lifecycle state to %v", got)
	}

	newPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	healthyNewPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	healthy := makeSuccessorKeyCertificate(t, authorityPrivate, "deployment-ca", 6, oldDomain, newDomain, healthyNewPublic, "healthy-before-exposed")
	ordinary := makeSuccessorKeyCertificate(t, authorityPrivate, "deployment-ca", 7, oldDomain, newDomain, newPublic, "exposed-ordinary")
	if err := registry.InstallSuccessorKeys([]types.EpochKeyCertificate{healthy, ordinary}); err == nil {
		t.Fatal("an exposed predecessor identity bypassed state-sync recovery with an ordinary successor-key certificate")
	}
	if _, _, exists := registry.ResolvePublicKey(6, newDomain); exists {
		t.Fatal("rejected mixed successor batch partially installed its healthy key")
	}
	if _, _, exists := registry.ResolvePublicKey(7, newDomain); exists {
		t.Fatal("rejected exposed-identity rotation partially installed a successor key")
	}
	snapshot, err := registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.UsedNonces) != 0 {
		t.Fatal("rejected exposed-identity rotation consumed its provisioning nonce")
	}
	if err := registry.InstallSuccessorKey(healthy); err != nil {
		t.Fatalf("failed batch consumed or blocked the legitimate non-exposed certificate: %v", err)
	}
	if got := registry.State(6, newDomain); got != types.KeyStateRekeyCertified {
		t.Fatalf("legitimate non-exposed successor state = %v, want RekeyCertified", got)
	}
}

func TestKeyRegistryRejectsPublicKeyReuseAcrossIdentityAndDomain(t *testing.T) {
	domain := lifecycleDomain(1, 20, 20, 0)
	nextDomain := lifecycleDomain(1, 21, 21, 0)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(nil)
	if err := registry.InstallGenesis(1, domain, publicKey); err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(2, domain, publicKey); err == nil {
		t.Fatal("one domain key must not identify two replicas")
	}
	if err := registry.InstallGenesis(1, nextDomain, publicKey); err == nil {
		t.Fatal("one consensus key must not be reused across signing domains")
	}
}

func TestRestoreKeyRegistryRejectsDuplicatePublicKeyOwnership(t *testing.T) {
	domain := lifecycleDomain(1, 30, 30, 0)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := KeyRegistrySnapshot{
		Version: keyRegistrySnapshotVersion,
		Entries: []KeyRegistrySnapshotEntry{
			{IdentityID: 1, Domain: domain, PublicKey: publicKey, State: types.KeyStateInstalledVoting},
			{IdentityID: 2, Domain: domain, PublicKey: publicKey, State: types.KeyStateInstalledVoting},
		},
	}
	if _, err := RestoreKeyRegistry(snapshot, nil); err == nil {
		t.Fatal("restart must reject a snapshot that aliases one key to two identities")
	}
}

func TestKeyRegistryCompareAndReplacePreservesConcurrentExposure(t *testing.T) {
	domain := lifecycleDomain(1, 40, 40, 0)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(nil)
	if err := registry.InstallGenesis(1, domain, publicKey); err != nil {
		t.Fatal(err)
	}
	staged, base, err := registry.CloneWithSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.MarkCompromised(1, domain); err != nil {
		t.Fatal(err)
	}
	if err := registry.CompareAndReplace(base, staged); err == nil {
		t.Fatal("stale staging registry overwrote a concurrent retained-key exposure")
	}
	if !registry.IsExposed(1, domain) || registry.State(1, domain) != types.KeyStateCompromised {
		t.Fatal("failed compare-and-replace lost the live exposure fence")
	}
}

func TestKeyRegistryFaultBoundStrictEnforcement(t *testing.T) {
	domain := lifecycleDomain(1, 50, 50, 0)
	registry := NewKeyRegistry(nil)
	var pubKeys [4]ed25519.PublicKey
	for i := 0; i < 4; i++ {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubKeys[i] = pub
		if err := registry.InstallGenesis(uint64(i+1), domain, pub); err != nil {
			t.Fatal(err)
		}
	}

	// Set fault bound to f = 1
	if err := registry.SetFaultBound(domain, 1); err != nil {
		t.Fatalf("failed to set fault bound: %v", err)
	}
	if bound, ok := registry.FaultBound(domain); !ok || bound != 1 {
		t.Fatalf("expected fault bound 1, got %d (ok=%v)", bound, ok)
	}

	// First exposure should succeed (count = 1 <= f = 1)
	if err := registry.RecordExposure(1, domain); err != nil {
		t.Fatalf("expected first exposure to succeed: %v", err)
	}
	if count := registry.ExposedCount(domain); count != 1 {
		t.Fatalf("expected count 1, got %d", count)
	}

	// Idempotent re-exposure should succeed without incrementing
	if err := registry.RecordExposure(1, domain); err != nil {
		t.Fatalf("idempotent exposure should succeed: %v", err)
	}

	// Node 1 is exposed, cannot vote
	if registry.CanVote(1, domain) {
		t.Fatal("exposed node 1 should not be able to vote")
	}
	// Node 2 is not exposed, can vote
	if !registry.CanVote(2, domain) {
		t.Fatal("unexposed node 2 should be able to vote")
	}

	// Second exposure exceeds f=1 (count would be 2 > 1) -> must be rejected
	if err := registry.RecordExposure(2, domain); err == nil {
		t.Fatal("expected second exposure to exceed fault bound f=1 and fail closed")
	}

	// Snapshot and restore test: snapshot with exposures exceeding fault bound must fail restore
	snap, err := registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	// Maliciously tamper with snapshot so exposures exceed bound
	snap.Exposures[0].IdentityIDs = append(snap.Exposures[0].IdentityIDs, 2)
	snap.Entries[1].State = types.KeyStateCompromised
	if _, err := RestoreKeyRegistry(snap, nil); err == nil {
		t.Fatal("RestoreKeyRegistry must fail closed when restored exposures exceed certified fault bound")
	}
}

