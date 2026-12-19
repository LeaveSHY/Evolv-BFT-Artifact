package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"math/bits"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

const testKeyAuthorityID = "reconfig-test-authority"

func baseInstalledConfiguration() InstalledConfiguration {
	return InstalledConfiguration{
		Version: 1,
		ID:      10,
		Domain:  testDomain(10),
		Members: []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		Budget:  CertifiedFaultBudget{Value: 1},
	}
}

func testDomain(configID uint64) types.SigningDomain {
	return types.SigningDomain{DeploymentVersion: 1, ConfigID: configID, Epoch: configID, Lane: 0}
}

func deterministicPrivateKey(label string, identityID uint64, domain types.SigningDomain) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(fmt.Sprintf("evolvbft/%s/%d/%d/%d/%d/%d", label, identityID, domain.DeploymentVersion, domain.ConfigID, domain.Epoch, domain.Lane)))
	return ed25519.NewKeyFromSeed(seed[:])
}

func mustConsensusSigner(identityID uint64, domain types.SigningDomain) ebcrypto.ConsensusSigner {
	signer, err := ebcrypto.NewEd25519ConsensusSigner(identityID, domain, deterministicPrivateKey("consensus", identityID, domain))
	if err != nil {
		panic(err)
	}
	return signer
}

func signedDecisionCertificate(configID, height uint64, digest []byte, signers []uint64, quorum int, domain types.SigningDomain, purpose types.SigningPurpose) DecisionCertificate {
	certificate := DecisionCertificate{
		ConfigID: configID,
		Height:   height,
		Digest:   append([]byte(nil), digest...),
		Signers:  append([]uint64(nil), signers...),
		Quorum:   quorum,
		Domain:   domain,
		Purpose:  purpose,
	}
	for _, identityID := range signers {
		signature, err := mustConsensusSigner(identityID, domain).Sign(purpose, digest)
		if err != nil {
			panic(err)
		}
		certificate.Signatures = append(certificate.Signatures, signature)
	}
	return certificate
}

func signedTransition(tx Transition) Transition {
	digest := CanonicalTransitionDigest(tx)
	oldQuorum := len(tx.OldMembers) - baseInstalledConfiguration().Budget.Value
	tx.OldDecisionQC = signedDecisionCertificate(
		tx.OldConfigID,
		3,
		digest[:],
		tx.OldMembers[:oldQuorum],
		oldQuorum,
		testDomain(tx.OldConfigID),
		types.SigningPurposeQC,
	)
	return tx
}

func testKeyRegistry(tx Transition) *ebcrypto.KeyRegistry {
	authorityDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	authorityPrivateKey := deterministicPrivateKey("authority", 0, authorityDomain)
	authorityPublicKey := authorityPrivateKey.Public().(ed25519.PublicKey)
	registry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{testKeyAuthorityID: authorityPublicKey})
	oldDomain := testDomain(tx.OldConfigID)
	newDomain := testDomain(tx.NewConfigID)
	for _, identityID := range tx.OldMembers {
		if err := registry.InstallGenesis(identityID, oldDomain, mustConsensusSigner(identityID, oldDomain).PublicKey()); err != nil {
			panic(err)
		}
	}

	stateSyncByTarget := make(map[uint64][32]byte, len(tx.NewMembers))
	for _, certificate := range validStateSyncCertificates(tx) {
		stateSyncByTarget[certificate.TargetIdentity] = types.StateSyncCertificateDigest(certificate)
	}
	transitionDigest := CanonicalTransitionDigest(tx)
	gbcDigest := sha256.Sum256([]byte(fmt.Sprintf("gbc/%d", tx.Version)))
	certificates := make([]types.EpochKeyCertificate, 0, len(tx.NewMembers))
	for _, identityID := range tx.NewMembers {
		nonce := sha256.Sum256([]byte(fmt.Sprintf("successor-key/%d/%d", tx.Version, identityID)))
		stateSyncDigest := stateSyncByTarget[identityID]
		certificate := types.EpochKeyCertificate{
			IdentityID:            identityID,
			PublicKey:             mustConsensusSigner(identityID, newDomain).PublicKey(),
			OldDomain:             oldDomain,
			NewDomain:             newDomain,
			RecoveryNonce:         nonce[:],
			StateSyncDigest:       stateSyncDigest[:],
			AuthorizationQCDigest: transitionDigest[:],
			GBCDigest:             gbcDigest[:],
			IssuerKeyID:           testKeyAuthorityID,
		}
		if err := types.SignEpochKeyCertificate(&certificate, authorityPrivateKey); err != nil {
			panic(err)
		}
		certificates = append(certificates, certificate)
	}
	if err := registry.InstallSuccessorKeys(certificates); err != nil {
		panic(err)
	}
	return registry
}

func newConfiguredActivationManager(installed InstalledConfiguration) *ActivationManager {
	mgr := NewActivationManager(installed)
	tx := validTransition()
	registry := testKeyRegistry(tx)
	mgr.SetStateSyncCertificateValidator(func(certificate types.StateSyncCertificate, tx Transition, budget CertifiedFaultBudget) bool {
		expectedQuorum := len(tx.OldMembers) - budget.Value
		return certificate.TransitionVersion == tx.Version && certificate.OldConfigID == tx.OldConfigID && certificate.NewConfigID == tx.NewConfigID &&
			registry.VerifyStateSyncCertificate(certificate, tx.OldMembers, expectedQuorum)
	})
	mgr.SetDecisionCertificateValidator(func(certificate DecisionCertificate, _ []uint64, quorum int, readiness bool) bool {
		if readiness {
			return registry.VerifyCertifiedQuorum(certificate.Domain, certificate.Purpose, certificate.Digest, certificate.Signatures, quorum)
		}
		return registry.VerifyQuorum(certificate.Domain, certificate.Purpose, certificate.Digest, certificate.Signatures, quorum)
	})
	mgr.SetHandoffFenceValidator(func(certificate HandoffFenceCertificate, tx Transition, budget CertifiedFaultBudget) bool {
		return VerifyHandoffFenceCertificate(registry, certificate, tx.OldMembers, len(tx.OldMembers)-budget.Value)
	})
	mgr.SetGBCCertificateValidator(func(cert GBCCommitCertificate) bool {
		if cert.CommitteeVersion != 1 || cert.Quorum != 3 || cert.Lane != GBCLane || cert.MetadataHeight == 0 || len(cert.Digest) == 0 {
			return false
		}
		allowed := map[uint64]struct{}{101: {}, 102: {}, 103: {}, 104: {}}
		seen := make(map[uint64]struct{})
		for _, id := range cert.Signers {
			if _, ok := allowed[id]; !ok {
				return false
			}
			seen[id] = struct{}{}
		}
		return len(seen) == len(cert.Signers) && len(seen) >= cert.Quorum
	})
	return mgr
}

func resignStateSyncCertificate(certificate *types.StateSyncCertificate, oldMembers []uint64) {
	acknowledgementPayload, err := types.StateSyncAcknowledgementSigningBytes(types.StateSyncAcknowledgementForCertificate(*certificate))
	if err != nil {
		panic(err)
	}
	acknowledgement, err := mustConsensusSigner(certificate.TargetIdentity, certificate.NewDomain).Sign(types.SigningPurposeStateSyncAck, acknowledgementPayload)
	if err != nil {
		panic(err)
	}
	certificate.TargetAcknowledgement = acknowledgement
	certificate.Signatures = nil
	payload, err := types.StateSyncCertificateSigningBytes(*certificate)
	if err != nil {
		panic(err)
	}
	for _, signerID := range oldMembers[:certificate.Quorum] {
		signature, err := mustConsensusSigner(signerID, certificate.OldDomain).Sign(types.SigningPurposeStateSync, payload)
		if err != nil {
			panic(err)
		}
		certificate.Signatures = append(certificate.Signatures, signature)
	}
}

func validStateSyncCertificates(tx Transition) []types.StateSyncCertificate {
	stateRoot := sha256.Sum256([]byte("state-root"))
	snapshot := sha256.Sum256([]byte("snapshot"))
	transition := CanonicalTransitionDigest(tx)
	oldDomain := testDomain(tx.OldConfigID)
	newDomain := testDomain(tx.NewConfigID)
	quorum := len(tx.OldMembers) - baseInstalledConfiguration().Budget.Value
	certificates := make([]types.StateSyncCertificate, 0, len(tx.NewMembers))
	for _, identityID := range tx.NewMembers {
		certificate := types.StateSyncCertificate{
			TransitionVersion: tx.Version,
			OldConfigID:       tx.OldConfigID,
			NewConfigID:       tx.NewConfigID,
			CommittedHeight:   3,
			StateRoot:         stateRoot[:],
			SnapshotDigest:    snapshot[:],
			TransitionDigest:  transition[:],
			TargetIdentity:    identityID,
			OldDomain:         oldDomain,
			NewDomain:         newDomain,
			Quorum:            quorum,
		}
		resignStateSyncCertificate(&certificate, tx.OldMembers)
		certificates = append(certificates, certificate)
	}
	return certificates
}

func validTransition() Transition {
	return signedTransition(Transition{
		Version:     2,
		OldConfigID: 10,
		NewConfigID: 11,
		OldMembers:  []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
		NewMembers:  []uint64{1, 2, 3, 5, 6, 7, 8, 9, 10, 11},
	})
}

func validActivationCertificate() ActivationCertificate {
	tx := validTransition()
	transitionDigest := CanonicalTransitionDigest(tx)
	newSigners := []uint64{1, 2, 3, 5, 6, 7, 8, 9}
	newPrepareQC := signedDecisionCertificate(
		tx.NewConfigID,
		4,
		transitionDigest[:],
		newSigners,
		len(newSigners),
		testDomain(tx.NewConfigID),
		types.SigningPurposeBridge,
	)
	certificate := ActivationCertificate{
		TransitionVersion: 2,
		OldConfigID:       10,
		NewConfigID:       11,
		OldDecisionQC:     tx.OldDecisionQC,
		GBC: GBCCommitCertificate{
			CommitteeVersion: 1,
			MetadataHeight:   7,
			ConfigID:         11,
			Lane:             GBCLane,
			Digest:           []byte("membership-v2"),
			PayloadDigest:    transitionDigest[:],
			Signers:          []uint64{101, 102, 103},
			Quorum:           3,
		},
		StateSyncCertificates: validStateSyncCertificates(tx),
		Bridge: BridgeCertificate{
			TransitionVersion: 2,
			OldConfigID:       10,
			NewConfigID:       11,
			TransitionDigest:  transitionDigest[:],
			LockDigest:        tx.OldDecisionQC.Digest,
			OldDecisionQC:     tx.OldDecisionQC,
			NewPrepareQC:      newPrepareQC,
			CarryOverSigners:  append([]uint64(nil), newSigners...),
			OldQuorum:         9,
			NewQuorum:         8,
		},
		Budget: CertifiedFaultBudget{Value: 2, Version: 1},
	}
	certificate.HandoffFence = validHandoffFenceCertificate(tx, certificate)
	return certificate
}

func validHandoffFenceCertificate(tx Transition, activation ActivationCertificate) HandoffFenceCertificate {
	stateSync := activation.StateSyncCertificates
	closingDigest := decisionCertificateDigest(activation.OldDecisionQC)
	gbcDigest := gbcCommitCertificateDigest(activation.GBC)
	snapshotSetDigest := stateSyncCertificateSetDigest(stateSync)
	authorityDigest := sha256.Sum256([]byte("test-authority-state"))
	targetDigest := sha256.Sum256([]byte("test-target-validator-set"))
	transitionDigest := CanonicalTransitionDigest(tx)
	statement := types.HandoffFenceStatement{
		TransitionVersion:        tx.Version,
		ActivationRank:           4,
		ActivationHeight:         4,
		ClosingHeight:            activation.OldDecisionQC.Height,
		OldConfigID:              tx.OldConfigID,
		NewConfigID:              tx.NewConfigID,
		OldDomain:                activation.OldDecisionQC.Domain,
		NewDomain:                activation.Bridge.NewPrepareQC.Domain,
		TransitionDigest:         transitionDigest[:],
		ClosingQCDigest:          closingDigest[:],
		GBCPayloadDigest:         append([]byte(nil), activation.GBC.PayloadDigest...),
		GBCCertificateDigest:     gbcDigest[:],
		StateRoot:                append([]byte(nil), stateSync[0].StateRoot...),
		SnapshotSetDigest:        snapshotSetDigest[:],
		AuthorityStateDigest:     authorityDigest[:],
		TargetValidatorSetDigest: targetDigest[:],
	}
	quorum := len(tx.OldMembers) - baseInstalledConfiguration().Budget.Value
	certificate := HandoffFenceCertificate{Statement: statement, Quorum: quorum}
	payload, err := types.HandoffFenceStatementSigningBytes(statement)
	if err != nil {
		panic(err)
	}
	_ = payload
	for _, identityID := range tx.OldMembers[:quorum] {
		signer := mustConsensusSigner(identityID, statement.OldDomain)
		fenceSigner, ok := signer.(ebcrypto.HandoffFenceSigner)
		if !ok {
			panic("test signer lacks handoff fence support")
		}
		signature, err := fenceSigner.FenceAndSign(statement)
		if err != nil {
			panic(err)
		}
		certificate.Signatures = append(certificate.Signatures, signature)
	}
	return certificate
}

func TestActivationRequiresGBCCommitCertificate(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: BridgeCertificate{}}); err == nil {
		t.Fatal("prepare must not bypass the missing GBC commit certificate")
	}
	if err := mgr.Activate(tx.Version, ActivationCertificate{TransitionVersion: tx.Version}); err == nil {
		t.Fatal("activation without a GBC commit certificate must be rejected")
	}
	if got := mgr.Installed(); got.Version != 1 || !bytes.Equal(got.MembersHash(), baseInstalledConfiguration().MembersHash()) {
		t.Fatalf("installed configuration changed without GBC certificate: %+v", got)
	}
}

func TestActivationRejectsGBCCertificateWithUnknownSigner(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	mgr.SetGBCCertificateValidator(func(cert GBCCommitCertificate) bool {
		if cert.CommitteeVersion != 1 || cert.Quorum != 3 {
			return false
		}
		allowed := map[uint64]struct{}{101: {}, 102: {}, 103: {}, 104: {}}
		seen := make(map[uint64]struct{})
		for _, id := range cert.Signers {
			if _, ok := allowed[id]; !ok {
				return false
			}
			seen[id] = struct{}{}
		}
		return len(seen) >= cert.Quorum
	})
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	cert := validActivationCertificate()
	cert.GBC.Signers = []uint64{101, 102, 999}
	if err := mgr.Anchor(tx.Version, cert.GBC); err == nil {
		t.Fatal("GBC certificate with an unknown signer must not anchor activation")
	}
	if got := mgr.Installed(); got.Version != 1 {
		t.Fatalf("invalid GBC certificate changed installed configuration: %+v", got)
	}
}

func TestJoinerCannotVoteBeforeActivationAndLeaverRemainsLive(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if mgr.IsVoting(11) {
		t.Fatal("joiner acquired voting power while transition was pending")
	}
	if !mgr.IsVoting(4) {
		t.Fatal("leaver must remain in the old voting view before activation")
	}
	if err := mgr.Anchor(tx.Version, validActivationCertificate().GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: validActivationCertificate().Bridge}); err != nil {
		t.Fatalf("prepare transition: %v", err)
	}
	if err := mgr.Activate(tx.Version, validActivationCertificate()); err != nil {
		t.Fatalf("activate transition: %v", err)
	}
	if !mgr.IsVoting(11) || mgr.IsVoting(4) {
		t.Fatalf("activation did not atomically install successor set: voting(11)=%v voting(4)=%v", mgr.IsVoting(11), mgr.IsVoting(4))
	}
}

func TestActivationRejectsSuccessorBelowOldQuorumOverlap(t *testing.T) {
	installed := baseInstalledConfiguration()
	installed.Budget.Value = 1 // old quorum overlap must be at least 9 of 10
	mgr := newConfiguredActivationManager(installed)
	tx := validTransition()
	tx.NewMembers = []uint64{1, 2, 3, 4, 5, 6, 7, 11, 12, 13}
	tx = signedTransition(tx)
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	gbcCertificate := validActivationCertificate().GBC
	transitionDigest := CanonicalTransitionDigest(tx)
	gbcCertificate.PayloadDigest = transitionDigest[:]
	if err := mgr.Anchor(tx.Version, gbcCertificate); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: BridgeCertificate{}}); err == nil {
		t.Fatal("successor below old quorum overlap must be rejected")
	}
	if got := mgr.Installed(); got.Version != installed.Version {
		t.Fatalf("invalid overlap changed installed configuration: %+v", got)
	}
}

func TestGBCAbortLeavesOldConfigurationInstalled(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if err := mgr.AbortPending(tx.Version); err != nil {
		t.Fatalf("abort pending: %v", err)
	}
	if got := mgr.Installed(); got.Version != 1 || mgr.IsVoting(11) == true || !mgr.IsVoting(4) {
		t.Fatalf("timeout/rollback changed the installed voting view: %+v", got)
	}
	if state := mgr.State(tx.Version); state != AbortPending {
		t.Fatalf("expected AbortPending state, got %v", state)
	}
}

func TestAbortPendingCanRetrySameTransitionVersion(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if err := mgr.AbortPending(tx.Version); err != nil {
		t.Fatalf("abort pending: %v", err)
	}
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("view-change retry should permit the same transition version: %v", err)
	}
	if state := mgr.State(tx.Version); state != Pending {
		t.Fatalf("expected retried transition to return to Pending, got %v", state)
	}
	if got := mgr.Installed(); got.Version != 1 || !mgr.IsVoting(4) || mgr.IsVoting(11) {
		t.Fatalf("retry must not change the installed voting view: %+v", got)
	}
}

func TestJoinVoteTimeoutRollbackNeverExposesTwoVotingViews(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if mgr.IsVoting(11) || !mgr.IsVoting(4) {
		t.Fatal("joiner/leaver view changed before GBC confirmation")
	}
	if err := mgr.Anchor(tx.Version, validActivationCertificate().GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	if mgr.IsVoting(11) || !mgr.IsVoting(4) {
		t.Fatal("anchoring metadata must not grant successor voting power")
	}
	if err := mgr.AbortPending(tx.Version); err != nil {
		t.Fatalf("GBC timeout abort: %v", err)
	}
	if mgr.IsVoting(11) || !mgr.IsVoting(4) || mgr.Installed().Version != 1 {
		t.Fatal("timeout rollback exposed a second view or revoked the old view")
	}
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("retry after timeout: %v", err)
	}
	if mgr.IsVoting(11) || !mgr.IsVoting(4) {
		t.Fatal("retry before activation must still use the old voting view")
	}
}

func TestStaleActivationCertificateAfterGBCViewChangeCannotInstall(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	cert := validActivationCertificate()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if err := mgr.Anchor(tx.Version, cert.GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: cert.Bridge}); err != nil {
		t.Fatalf("prepare transition: %v", err)
	}
	if err := mgr.AbortPending(tx.Version); err != nil {
		t.Fatalf("abort pending transition: %v", err)
	}
	if err := mgr.Activate(tx.Version, cert); err == nil {
		t.Fatal("a certificate from an aborted GBC view must not install a successor")
	}
	if got := mgr.Installed(); got.Version != 1 || !mgr.IsVoting(4) || mgr.IsVoting(11) {
		t.Fatalf("stale activation changed the installed voting view: %+v", got)
	}
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("retry transition after view change: %v", err)
	}
	if err := mgr.Activate(tx.Version, cert); err == nil {
		t.Fatal("replayed activation must remain blocked until the retried transition obtains fresh anchor and prepare evidence")
	}
}

func TestReplayedBridgeCertificateCannotCrossTransitionVersion(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	cert := validActivationCertificate()
	if err := mgr.Anchor(tx.Version, cert.GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	replayed := cert.Bridge
	replayed.TransitionVersion++
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: replayed}); err == nil {
		t.Fatal("a bridge certificate replayed at a different transition version must be rejected")
	}
	if got := mgr.Installed(); got.Version != 1 || !mgr.IsVoting(4) || mgr.IsVoting(11) {
		t.Fatalf("replayed bridge changed the installed voting view: %+v", got)
	}
}

func TestConflictingSuccessorCannotReusePendingTransitionVersion(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	conflicting := tx
	conflicting.NewConfigID = 12
	conflicting.NewMembers = []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 12}
	if err := mgr.Begin(conflicting); err == nil {
		t.Fatal("two conflicting successors must not share one pending transition version")
	}
	if got := mgr.Installed(); got.Version != 1 || !mgr.IsVoting(4) || mgr.IsVoting(11) || mgr.IsVoting(12) {
		t.Fatalf("conflicting successor changed the installed voting view: %+v", got)
	}
}

func TestActivationCertificateIsIdempotentButConflictingCertificateIsRejected(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	cert := validActivationCertificate()
	if err := mgr.Anchor(tx.Version, cert.GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: cert.Bridge}); err != nil {
		t.Fatalf("prepare transition: %v", err)
	}
	if err := mgr.Activate(tx.Version, cert); err != nil {
		t.Fatalf("first activation: %v", err)
	}
	if err := mgr.Activate(tx.Version, cert); err != nil {
		t.Fatalf("replaying the same activation certificate should be idempotent: %v", err)
	}
	conflicting := cert
	conflicting.GBC.Digest = []byte("different-membership")
	if err := mgr.Activate(tx.Version, conflicting); err == nil {
		t.Fatal("two different activation certificates must not both take effect at one version")
	}
}

func TestTransitionRequiresIdentityBoundOldDecisionQC(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	tx.OldDecisionQC = DecisionCertificate{}
	if err := mgr.Begin(tx); err == nil {
		t.Fatal("a boolean old-QC flag must not authorize a transition without the identity-bound decision certificate")
	}
}

func TestActivationRequiresStrictJointBridge(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	cert := validActivationCertificate()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if err := mgr.Anchor(tx.Version, cert.GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	// The bridge must carry more than b_old+b_new identities and all of them
	// must be present in both the old decision QC and successor prepare QC.
	cert.Bridge.CarryOverSigners = []uint64{1, 2, 3}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: cert.Bridge}); err != nil {
		t.Fatalf("prepare should retain the pending old view while checking the bridge: %v", err)
	}
	if err := mgr.Activate(tx.Version, cert); err == nil {
		t.Fatal("joint bridge with |H| <= b_old+b_new must not activate")
	}
	if got := mgr.Installed(); got.Version != 1 {
		t.Fatalf("failed joint bridge changed installed configuration: %+v", got)
	}
}

func TestActivationRejectsBudgetNotDerivedFromCertifiedRecurrence(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	cert := validActivationCertificate()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if err := mgr.Anchor(tx.Version, cert.GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: cert.Bridge}); err != nil {
		t.Fatalf("prepare transition: %v", err)
	}
	cert.Budget.Value = 1 // trust-only decrease; recurrence requires 1+|A|=2
	if err := mgr.Activate(tx.Version, cert); err == nil {
		t.Fatal("activation must reject a budget that is not derived from the certified recurrence")
	}
}

func TestDecisionCertificateRejectsFabricatedSignerListWithoutSignatures(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	tx.OldDecisionQC.Signatures = nil
	if err := mgr.Begin(tx); err == nil {
		t.Fatal("a quorum-sized signer list without cryptographic shares authorized a transition")
	}
}

func TestTransitionRejectsHistoricalQCEvenWhenConfigIDMatches(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	staleDomain := tx.OldDecisionQC.Domain
	staleDomain.Epoch--
	digest := CanonicalTransitionDigest(tx)
	tx.OldDecisionQC = signedDecisionCertificate(
		tx.OldConfigID,
		tx.OldDecisionQC.Height,
		digest[:],
		tx.OldDecisionQC.Signers,
		tx.OldDecisionQC.Quorum,
		staleDomain,
		types.SigningPurposeQC,
	)
	if err := mgr.Begin(tx); err == nil {
		t.Fatal("a historical epoch QC with the same ConfigID authorized the installed signing domain")
	}
}

func TestGBCCommitForUnrelatedPayloadCannotAnchorTransition(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatal(err)
	}
	certificate := validActivationCertificate().GBC
	unrelated := sha256.Sum256([]byte("different-gbc-membership-payload"))
	certificate.PayloadDigest = unrelated[:]
	if err := mgr.Anchor(tx.Version, certificate); err == nil {
		t.Fatal("a GBC certificate for unrelated metadata reused the target ConfigID to anchor a transition")
	}
}

func TestOldDomainSignaturesCannotBeRelabeledAsSuccessorReadiness(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	certificate := validActivationCertificate()
	if err := mgr.Begin(tx); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Anchor(tx.Version, certificate.GBC); err != nil {
		t.Fatal(err)
	}
	oldByIdentity := make(map[uint64]types.DomainSignature, len(tx.OldDecisionQC.Signatures))
	for _, signature := range tx.OldDecisionQC.Signatures {
		oldByIdentity[signature.SignerID] = signature
	}
	for index, identityID := range certificate.Bridge.NewPrepareQC.Signers {
		replayed := oldByIdentity[identityID]
		// An attacker may rewrite unauthenticated envelope fields, but cannot
		// transform the old-domain Ed25519 share into a successor-domain share.
		replayed.Domain = certificate.Bridge.NewPrepareQC.Domain
		replayed.Purpose = types.SigningPurposeBridge
		certificate.Bridge.NewPrepareQC.Signatures[index] = replayed
	}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: certificate.StateSyncCertificates, Bridge: certificate.Bridge}); err == nil {
		t.Fatal("old-domain signatures were accepted as successor readiness")
	}
}

func TestReadinessSharesAreCertifiedButNotVotingShares(t *testing.T) {
	tx := validTransition()
	registry := testKeyRegistry(tx)
	readiness := validActivationCertificate().Bridge.NewPrepareQC
	if !registry.VerifyCertifiedQuorum(readiness.Domain, readiness.Purpose, readiness.Digest, readiness.Signatures, readiness.Quorum) {
		t.Fatal("valid successor readiness shares were not accepted in RekeyCertified state")
	}
	if registry.VerifyQuorum(readiness.Domain, readiness.Purpose, readiness.Digest, readiness.Signatures, readiness.Quorum) {
		t.Fatal("successor readiness shares were reinterpreted as InstalledVoting shares")
	}
}

func TestBridgeRejectsDifferentTransitionDigestAndCrossLaneDomain(t *testing.T) {
	for name, mutate := range map[string]func(*BridgeCertificate){
		"different transition digest": func(bridge *BridgeCertificate) {
			different := sha256.Sum256([]byte("different-transition"))
			bridge.TransitionDigest = different[:]
		},
		"cross lane successor": func(bridge *BridgeCertificate) {
			bridge.NewPrepareQC.Domain.Lane++
			for index := range bridge.NewPrepareQC.Signatures {
				bridge.NewPrepareQC.Signatures[index].Domain = bridge.NewPrepareQC.Domain
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			mgr := newConfiguredActivationManager(baseInstalledConfiguration())
			tx := validTransition()
			certificate := validActivationCertificate()
			if err := mgr.Begin(tx); err != nil {
				t.Fatal(err)
			}
			if err := mgr.Anchor(tx.Version, certificate.GBC); err != nil {
				t.Fatal(err)
			}
			mutate(&certificate.Bridge)
			if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: certificate.StateSyncCertificates, Bridge: certificate.Bridge}); err == nil {
				t.Fatal("domain/transition-conflicting bridge was accepted")
			}
		})
	}
}

func TestBridgeCountsDistinctCarryOverIdentities(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	certificate := validActivationCertificate()
	if err := mgr.Begin(tx); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Anchor(tx.Version, certificate.GBC); err != nil {
		t.Fatal(err)
	}
	certificate.Bridge.CarryOverSigners = []uint64{1, 1, 1, 1}
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: certificate.StateSyncCertificates, Bridge: certificate.Bridge}); err == nil {
		t.Fatal("one repeated carry-over identity inflated the joint bridge threshold")
	}
}

func TestStateSyncCertificateRejectsFabricatedSignatureShare(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	certificate := validActivationCertificate()
	if err := mgr.Begin(tx); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Anchor(tx.Version, certificate.GBC); err != nil {
		t.Fatal(err)
	}
	certificate.StateSyncCertificates[0].Signatures[0].Signature[0] ^= 0xff
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: certificate.StateSyncCertificates, Bridge: certificate.Bridge}); err == nil {
		t.Fatal("a fabricated state-sync signature authorized successor preparation")
	}
}

func TestStateSyncCertificateRejectsForgedTargetAcknowledgement(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	tx := validTransition()
	certificate := validActivationCertificate()
	if err := mgr.Begin(tx); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Anchor(tx.Version, certificate.GBC); err != nil {
		t.Fatal(err)
	}
	certificate.StateSyncCertificates[0].TargetAcknowledgement.Signature[0] ^= 0xff
	if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: certificate.StateSyncCertificates, Bridge: certificate.Bridge}); err == nil {
		t.Fatal("a forged successor target acknowledgement authorized preparation")
	}
}

func TestStateSyncCertificateRejectsValidlySignedDifferentLock(t *testing.T) {
	for name, mutate := range map[string]func(*types.StateSyncCertificate){
		"different committed height": func(certificate *types.StateSyncCertificate) {
			certificate.CommittedHeight++
		},
		"different transition digest": func(certificate *types.StateSyncCertificate) {
			different := sha256.Sum256([]byte("different-transition-lock"))
			certificate.TransitionDigest = different[:]
		},
	} {
		t.Run(name, func(t *testing.T) {
			mgr := newConfiguredActivationManager(baseInstalledConfiguration())
			tx := validTransition()
			certificate := validActivationCertificate()
			if err := mgr.Begin(tx); err != nil {
				t.Fatal(err)
			}
			if err := mgr.Anchor(tx.Version, certificate.GBC); err != nil {
				t.Fatal(err)
			}
			for index := range certificate.StateSyncCertificates {
				mutate(&certificate.StateSyncCertificates[index])
				resignStateSyncCertificate(&certificate.StateSyncCertificates[index], tx.OldMembers)
			}
			if err := mgr.Prepare(tx.Version, Preparation{StateSyncCertificates: certificate.StateSyncCertificates, Bridge: certificate.Bridge}); err == nil {
				t.Fatal("a validly signed state snapshot for a different lock authorized preparation")
			}
		})
	}
}

func TestExhaustiveSmallInstanceQuorumAndBridgeHonestWitness(t *testing.T) {
	for _, parameters := range []struct {
		n int
		f int
	}{{n: 4, f: 1}, {n: 7, f: 2}} {
		limit := uint64(1) << parameters.n
		quorum := parameters.n - parameters.f
		for first := uint64(0); first < limit; first++ {
			if bits.OnesCount64(first) < quorum {
				continue
			}
			for second := uint64(0); second < limit; second++ {
				if bits.OnesCount64(second) < quorum {
					continue
				}
				intersection := first & second
				if bits.OnesCount64(intersection) < parameters.f+1 {
					t.Fatalf("n=%d f=%d: quorum intersection below f+1", parameters.n, parameters.f)
				}
				for exposed := uint64(0); exposed < limit; exposed++ {
					if bits.OnesCount64(exposed) <= parameters.f && intersection&^exposed == 0 {
						t.Fatalf("n=%d f=%d: an exposure set of size <=f covered a quorum intersection", parameters.n, parameters.f)
					}
				}
			}
		}
	}

	// Six-member old/new views overlap in identities 1..4. Every bridge with
	// more than f_old+f_new=2 members has one identity unexposed in both domains.
	oldMembers := uint64(0b00111111)
	newMembers := uint64(0b01111110)
	overlap := oldMembers & newMembers
	for bridge := uint64(0); bridge < 1<<7; bridge++ {
		if bridge&^overlap != 0 || bits.OnesCount64(bridge) <= 2 {
			continue
		}
		for exposedOld := uint64(0); exposedOld < 1<<7; exposedOld++ {
			if exposedOld&^oldMembers != 0 || bits.OnesCount64(exposedOld) > 1 {
				continue
			}
			for exposedNew := uint64(0); exposedNew < 1<<7; exposedNew++ {
				if exposedNew&^newMembers != 0 || bits.OnesCount64(exposedNew) > 1 {
					continue
				}
				if bridge&^(exposedOld|exposedNew) == 0 {
					t.Fatal("bridge larger than f_old+f_new lacked an old/new-unexposed witness")
				}
			}
		}
	}
	bridgeAtBoundary := uint64(0b00000110)
	exposedOld := uint64(0b00000010)
	exposedNew := uint64(0b00000100)
	if bridgeAtBoundary&^(exposedOld|exposedNew) != 0 {
		t.Fatal("enumerator failed to exhibit why strict > f_old+f_new is necessary")
	}
}

func TestActivationFailsClosedWithoutGBCValidator(t *testing.T) {
	mgr := newConfiguredActivationManager(baseInstalledConfiguration())
	mgr.SetGBCCertificateValidator(nil)
	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	if err := mgr.Anchor(tx.Version, validActivationCertificate().GBC); err == nil {
		t.Fatal("a local metadata record without an installed GBC validator must not anchor activation")
	}
}
