package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

const coordinatorAuthorityID = "coordinator-test-authority"

type coordinatorFixture struct {
	request          ActivationRequest
	evidence         ActivationEvidenceBundle
	installed        map[uint64]InstalledConfiguration
	registries       map[uint64]*ebcrypto.KeyRegistry
	authorityPrivate ed25519.PrivateKey
	authorityKeys    map[string]ed25519.PublicKey
	gbcCertificate   GBCCommitCertificate
	authorityState   []byte
}

func coordinatorDomain(configID, lane uint64) types.SigningDomain {
	return types.SigningDomain{DeploymentVersion: 1, ConfigID: configID, Epoch: configID, Lane: lane}
}

func coordinatorSigner(identityID uint64, domain types.SigningDomain) ebcrypto.ConsensusSigner {
	signer, err := ebcrypto.NewEd25519ConsensusSigner(identityID, domain, deterministicPrivateKey("coordinator-consensus", identityID, domain))
	if err != nil {
		panic(err)
	}
	return signer
}

func coordinatorDecisionCertificate(configID, height uint64, digest []byte, signers []uint64, quorum int, domain types.SigningDomain, purpose types.SigningPurpose) DecisionCertificate {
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
		signature, err := coordinatorSigner(identityID, domain).Sign(purpose, digest)
		if err != nil {
			panic(err)
		}
		certificate.Signatures = append(certificate.Signatures, signature)
	}
	return certificate
}

func coordinatorStateSyncCertificates(tx Transition, lane uint64, committedHeight uint64, quorum int, committedBlockHash ...[]byte) []types.StateSyncCertificate {
	oldDomain := coordinatorDomain(tx.OldConfigID, lane)
	newDomain := coordinatorDomain(tx.NewConfigID, lane)
	transitionDigest := CanonicalTransitionDigest(tx)
	stateRoot := sha256.Sum256([]byte(fmt.Sprintf("coordinator/state/%d", lane)))
	snapshotDigest := sha256.Sum256([]byte(fmt.Sprintf("coordinator/snapshot/%d", lane)))
	certificates := make([]types.StateSyncCertificate, 0, len(tx.NewMembers))
	for _, identityID := range tx.NewMembers {
		// This helper feeds the strict production coordinator.  Keep the
		// compatibility envelope canonical V2-only: legacy fields/signatures are
		// intentionally empty so downstream consumers cannot observe a
		// contradictory v1 alias.
		certificate := types.StateSyncCertificate{}
		blockHash := sha256Digest(fmt.Sprintf("coordinator/block/%d", lane))
		if len(committedBlockHash) > 0 {
			blockHash = append([]byte(nil), committedBlockHash[0]...)
		}
		statement := types.StateSyncStatementV2{
			Version:                 types.StateSyncStatementV2Version,
			TransitionVersion:       tx.Version,
			OldDomain:               oldDomain,
			NewDomain:               newDomain,
			TransitionDigest:        append([]byte(nil), transitionDigest[:]...),
			CommittedHeight:         committedHeight,
			CommittedBlockHash:      blockHash,
			StateRoot:               append([]byte(nil), stateRoot[:]...),
			SnapshotDigest:          append([]byte(nil), snapshotDigest[:]...),
			SnapshotStart:           0,
			SnapshotEnd:             committedHeight,
			PredecessorPrefixDigest: sha256Digest(fmt.Sprintf("coordinator/prefix/%d", lane)),
			TargetIdentity:          identityID,
			RequestID:               sha256Digest(fmt.Sprintf("coordinator/request/%d", lane)),
		}
		ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
		if err != nil {
			panic(err)
		}
		v2Acknowledgement, err := coordinatorSigner(identityID, newDomain).Sign(types.SigningPurposeStateSyncAck, ackPayload)
		if err != nil {
			panic(err)
		}
		receipt, err := types.NewStateSyncReceiptV2(statement, v2Acknowledgement, stateRoot[:], snapshotDigest[:], true)
		if err != nil {
			panic(err)
		}
		witnessPayload, err := types.StateSyncStatementV2SigningBytes(statement)
		if err != nil {
			panic(err)
		}
		v2Signatures := make([]types.DomainSignature, 0, quorum)
		for _, signerID := range tx.OldMembers[:quorum] {
			signature, signErr := coordinatorSigner(signerID, oldDomain).Sign(types.SigningPurposeStateSync, witnessPayload)
			if signErr != nil {
				panic(signErr)
			}
			v2Signatures = append(v2Signatures, signature)
		}
		certificate.V2 = &types.StateSyncCertificateV2{
			Statement: statement, Quorum: quorum, TargetAcknowledgement: v2Acknowledgement,
			Signatures: v2Signatures, Receipt: receipt,
		}
		certificates = append(certificates, certificate)
	}
	return certificates
}

func coordinatorCertifiedLaneCuts(t testing.TB, request ActivationRequest, evidence []LaneActivationEvidence) []CertifiedLaneCut {
	t.Helper()
	byLane := make(map[uint64]LaneActivationEvidence, len(evidence))
	for _, laneEvidence := range evidence {
		byLane[laneEvidence.Lane] = laneEvidence
	}
	cuts, err := certifiedLaneCutsFromEvidence(request, byLane)
	if err != nil {
		t.Fatalf("derive fixture lane cuts: %v", err)
	}
	return cuts
}

func newCoordinatorFixture(t testing.TB) coordinatorFixture {
	t.Helper()
	oldMembers := []uint64{1, 2, 3, 4, 5}
	newMembers := []uint64{1, 2, 3, 4, 5}
	validators := make(map[uint64]*types.Validator, len(newMembers))
	for _, identityID := range newMembers {
		domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: 99}
		validators[identityID] = &types.Validator{
			ID:        identityID,
			PublicKey: deterministicPrivateKey("coordinator-validator-profile", identityID, domain).Public().(ed25519.PublicKey),
			Power:     1,
			IsActive:  true,
		}
	}
	target := types.NewValidatorSet(11, validators)
	request := ActivationRequest{
		CommittedBlockHash: sha256Digest("coordinator/ordered-block"),
		ActivationRank:     77,
		ActivationHeight:   38,
		TransitionVersion:  2,
		OldConfigID:        10,
		NewConfigID:        11,
		Lanes:              []uint64{0, 1},
		OldMembers:         append([]uint64(nil), oldMembers...),
		NewMembers:         append([]uint64(nil), newMembers...),
		TargetValidatorSet: target,
	}
	request.EpochTransitions = []*types.EpochTransition{{
		OldEpoch:         10,
		NewEpoch:         11,
		ActivationHeight: request.ActivationHeight,
		ActivationRank:   request.ActivationRank,
		QuorumSize:       target.QuorumSize,
		ConfigHash:       target.Hash(),
	}}

	baseTransition := Transition{Version: 2, OldConfigID: 10, NewConfigID: 11, OldMembers: oldMembers, NewMembers: newMembers}
	transitionDigest := CanonicalTransitionDigest(baseTransition)
	gbcDigest := sha256.Sum256([]byte("coordinator/gbc-commit"))
	gbcCertificate := GBCCommitCertificate{
		CommitteeVersion: 1,
		MetadataHeight:   9,
		ConfigID:         11,
		Lane:             GBCLane,
		Digest:           gbcDigest[:],
		PayloadDigest:    transitionDigest[:],
		Signers:          []uint64{101, 102, 103},
		Quorum:           3,
	}
	authorityDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: GBCLane}
	authorityPrivate := deterministicPrivateKey("coordinator-authority", 0, authorityDomain)
	authorityKeys := map[string]ed25519.PublicKey{coordinatorAuthorityID: authorityPrivate.Public().(ed25519.PublicKey)}
	installed := make(map[uint64]InstalledConfiguration, 2)
	registries := make(map[uint64]*ebcrypto.KeyRegistry, 2)
	laneEvidence := make([]LaneActivationEvidence, 0, 2)
	for _, lane := range request.Lanes {
		oldDomain := coordinatorDomain(10, lane)
		newDomain := coordinatorDomain(11, lane)
		registry := ebcrypto.NewKeyRegistry(authorityKeys)
		for _, identityID := range oldMembers {
			if err := registry.InstallGenesis(identityID, oldDomain, coordinatorSigner(identityID, oldDomain).PublicKey()); err != nil {
				t.Fatalf("install lane %d genesis key %d: %v", lane, identityID, err)
			}
		}
		installed[lane] = InstalledConfiguration{Version: 1, ID: 10, Domain: oldDomain, Members: append([]uint64(nil), oldMembers...), Budget: CertifiedFaultBudget{Value: 1}}
		registries[lane] = registry
		cutHeight, cutErr := expectedLaneCutHeight(request.ActivationRank, lane, uint64(len(request.Lanes)))
		if cutErr != nil {
			t.Fatal(cutErr)
		}
		oldQC := coordinatorDecisionCertificate(10, cutHeight, transitionDigest[:], oldMembers[:4], 4, oldDomain, types.SigningPurposeQC)
		newQC := coordinatorDecisionCertificate(11, cutHeight, transitionDigest[:], newMembers[:4], 4, newDomain, types.SigningPurposeBridge)
		stateSync := coordinatorStateSyncCertificates(baseTransition, lane, oldQC.Height, 4, request.CommittedBlockHash)
		stateSyncByTarget := make(map[uint64][32]byte, len(stateSync))
		for _, certificate := range stateSync {
			stateSyncByTarget[stateSyncCertificateTargetIdentity(certificate)] = types.StateSyncCertificateDigest(certificate)
		}
		keyCertificates := make([]types.EpochKeyCertificate, 0, len(newMembers))
		for _, identityID := range newMembers {
			nonce := sha256.Sum256([]byte(fmt.Sprintf("coordinator/key/%d/%d", lane, identityID)))
			stateSyncDigest := stateSyncByTarget[identityID]
			certificate := types.EpochKeyCertificate{
				IdentityID:            identityID,
				PublicKey:             coordinatorSigner(identityID, newDomain).PublicKey(),
				OldDomain:             oldDomain,
				NewDomain:             newDomain,
				RecoveryNonce:         nonce[:],
				StateSyncDigest:       stateSyncDigest[:],
				AuthorizationQCDigest: transitionDigest[:],
				GBCDigest:             gbcDigest[:],
				IssuerKeyID:           coordinatorAuthorityID,
			}
			if err := types.SignEpochKeyCertificate(&certificate, authorityPrivate); err != nil {
				t.Fatal(err)
			}
			keyCertificates = append(keyCertificates, certificate)
		}
		laneEvidence = append(laneEvidence, LaneActivationEvidence{
			Lane:          lane,
			OldDecisionQC: oldQC,
			Preparation: Preparation{
				StateSyncCertificates: stateSync,
				Bridge: BridgeCertificate{
					TransitionVersion: 2,
					OldConfigID:       10,
					NewConfigID:       11,
					TransitionDigest:  transitionDigest[:],
					LockDigest:        oldQC.Digest,
					OldDecisionQC:     oldQC,
					NewPrepareQC:      newQC,
					CarryOverSigners:  []uint64{1, 2, 3, 4},
					OldQuorum:         4,
					NewQuorum:         4,
				},
			},
			EpochKeyCertificates: keyCertificates,
		})
	}
	authorityState := []byte(`{"config_version":11,"validated":true}`)
	membershipPayload, err := CanonicalMembershipTransitionBytes(request, authorityState, coordinatorCertifiedLaneCuts(t, request, laneEvidence))
	if err != nil {
		t.Fatalf("build canonical membership payload digest: %v", err)
	}
	membershipDigest := sha256.Sum256(membershipPayload)
	gbcCertificate.EntryType = GBCEntryTypeMembership
	gbcCertificate.Payload = append([]byte(nil), membershipPayload...)
	gbcCertificate.PayloadDigest = append([]byte(nil), membershipDigest[:]...)
	requestDigest := activationRequestDigest(request)
	return coordinatorFixture{
		request:          request,
		evidence:         ActivationEvidenceBundle{RequestDigest: requestDigest[:], Budget: CertifiedFaultBudget{Value: 1, Version: 1}, AuthorityState: authorityState, Lanes: laneEvidence},
		installed:        installed,
		registries:       registries,
		authorityPrivate: authorityPrivate,
		authorityKeys:    authorityKeys,
		gbcCertificate:   gbcCertificate,
		authorityState:   authorityState,
	}
}

// newSuccessorCoordinatorFixture derives a second fully certified transition
// from the coordinator's installed state.  It deliberately uses the keys and
// registries published by the first transition, so a restart test exercises
// the complete genesis -> v2 -> v3 recurrence rather than two independent
// one-step fixtures.
func newSuccessorCoordinatorFixture(t *testing.T, current *CertifiedActivationCoordinator, previous coordinatorFixture) coordinatorFixture {
	t.Helper()
	if current == nil {
		t.Fatal("nil predecessor coordinator")
	}
	current.mu.Lock()
	installed := make(map[uint64]InstalledConfiguration, len(current.installedByLane))
	registries := make(map[uint64]*ebcrypto.KeyRegistry, len(current.registriesByLane))
	for lane, configuration := range current.installedByLane {
		installed[lane] = cloneConfig(configuration)
		registry, err := current.registriesByLane[lane].Clone()
		if err != nil {
			current.mu.Unlock()
			t.Fatalf("clone predecessor lane %d registry: %v", lane, err)
		}
		registries[lane] = registry
	}
	current.mu.Unlock()

	oldConfigID := previous.request.NewConfigID
	newConfigID := oldConfigID + 1
	version := previous.request.TransitionVersion + 1
	oldMembers := append([]uint64(nil), previous.request.NewMembers...)
	newMembers := append([]uint64(nil), oldMembers...)
	validators := make(map[uint64]*types.Validator, len(newMembers))
	for _, identityID := range newMembers {
		profileDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: newConfigID, Epoch: newConfigID, Lane: 99}
		validators[identityID] = &types.Validator{
			ID: identityID, PublicKey: deterministicPrivateKey("coordinator-validator-profile", identityID, profileDomain).Public().(ed25519.PublicKey),
			Power: 1, IsActive: true,
		}
	}
	target := types.NewValidatorSet(newConfigID, validators)
	request := ActivationRequest{
		CommittedBlockHash: sha256Digest(fmt.Sprintf("coordinator/ordered-block/%d", newConfigID)),
		ActivationRank:     previous.request.ActivationRank + 1, ActivationHeight: previous.request.ActivationHeight + 1,
		TransitionVersion: version, OldConfigID: oldConfigID, NewConfigID: newConfigID,
		Lanes: append([]uint64(nil), previous.request.Lanes...), OldMembers: oldMembers, NewMembers: newMembers,
		TargetValidatorSet: target,
	}
	request.EpochTransitions = []*types.EpochTransition{{
		OldEpoch: oldConfigID, NewEpoch: newConfigID, ActivationHeight: request.ActivationHeight,
		ActivationRank: request.ActivationRank, QuorumSize: target.QuorumSize, ConfigHash: target.Hash(),
	}}

	baseTransition := Transition{Version: version, OldConfigID: oldConfigID, NewConfigID: newConfigID, OldMembers: oldMembers, NewMembers: newMembers}
	transitionDigest := CanonicalTransitionDigest(baseTransition)
	gbcDigest := sha256.Sum256([]byte(fmt.Sprintf("coordinator/gbc-commit/%d", newConfigID)))
	gbcCertificate := GBCCommitCertificate{
		DeploymentVersion: 1, Epoch: 1, CommitteeVersion: 1,
		MetadataHeight: previous.gbcCertificate.MetadataHeight + 1, ConfigID: newConfigID, Lane: GBCLane,
		Digest: gbcDigest[:], PayloadDigest: transitionDigest[:], Signers: []uint64{101, 102, 103}, Quorum: 3,
	}
	laneEvidence := make([]LaneActivationEvidence, 0, len(request.Lanes))
	for _, lane := range request.Lanes {
		oldDomain := coordinatorDomain(oldConfigID, lane)
		newDomain := coordinatorDomain(newConfigID, lane)
		cutHeight, cutErr := expectedLaneCutHeight(request.ActivationRank, lane, uint64(len(request.Lanes)))
		if cutErr != nil {
			t.Fatal(cutErr)
		}
		oldQC := coordinatorDecisionCertificate(oldConfigID, cutHeight, transitionDigest[:], oldMembers[:4], 4, oldDomain, types.SigningPurposeQC)
		newQC := coordinatorDecisionCertificate(newConfigID, cutHeight, transitionDigest[:], newMembers[:4], 4, newDomain, types.SigningPurposeBridge)
		stateSync := coordinatorStateSyncCertificates(baseTransition, lane, oldQC.Height, 4, request.CommittedBlockHash)
		stateSyncByTarget := make(map[uint64][32]byte, len(stateSync))
		for _, certificate := range stateSync {
			stateSyncByTarget[stateSyncCertificateTargetIdentity(certificate)] = types.StateSyncCertificateDigest(certificate)
		}
		keyCertificates := make([]types.EpochKeyCertificate, 0, len(newMembers))
		for _, identityID := range newMembers {
			nonce := sha256.Sum256([]byte(fmt.Sprintf("coordinator/key/%d/%d/%d", lane, newConfigID, identityID)))
			stateSyncDigest := stateSyncByTarget[identityID]
			certificate := types.EpochKeyCertificate{
				IdentityID: identityID, PublicKey: coordinatorSigner(identityID, newDomain).PublicKey(),
				OldDomain: oldDomain, NewDomain: newDomain, RecoveryNonce: nonce[:],
				StateSyncDigest: stateSyncDigest[:], AuthorizationQCDigest: transitionDigest[:], GBCDigest: gbcDigest[:],
				IssuerKeyID: coordinatorAuthorityID,
			}
			if err := types.SignEpochKeyCertificate(&certificate, previous.authorityPrivate); err != nil {
				t.Fatal(err)
			}
			keyCertificates = append(keyCertificates, certificate)
		}
		laneEvidence = append(laneEvidence, LaneActivationEvidence{
			Lane: lane, OldDecisionQC: oldQC,
			Preparation: Preparation{StateSyncCertificates: stateSync, Bridge: BridgeCertificate{
				TransitionVersion: version, OldConfigID: oldConfigID, NewConfigID: newConfigID,
				TransitionDigest: transitionDigest[:], LockDigest: oldQC.Digest, OldDecisionQC: oldQC, NewPrepareQC: newQC,
				CarryOverSigners: append([]uint64(nil), oldMembers[:4]...), OldQuorum: 4, NewQuorum: 4,
			}},
			EpochKeyCertificates: keyCertificates,
		})
	}
	authorityState := []byte(fmt.Sprintf(`{"config_version":%d,"validated":true}`, newConfigID))
	membershipPayload, err := CanonicalMembershipTransitionBytes(request, authorityState, coordinatorCertifiedLaneCuts(t, request, laneEvidence))
	if err != nil {
		t.Fatalf("build successor membership digest: %v", err)
	}
	membershipDigest := sha256.Sum256(membershipPayload)
	gbcCertificate.EntryType = GBCEntryTypeMembership
	gbcCertificate.Payload = append([]byte(nil), membershipPayload...)
	gbcCertificate.PayloadDigest = append([]byte(nil), membershipDigest[:]...)
	requestDigest := activationRequestDigest(request)
	return coordinatorFixture{
		request: request,
		evidence: ActivationEvidenceBundle{
			RequestDigest: requestDigest[:],
			Budget: CertifiedFaultBudget{
				Value:   previous.evidence.Budget.Value,
				Version: previous.evidence.Budget.Version + 1,
			},
			AuthorityState: authorityState,
			Lanes:          laneEvidence,
		},
		installed: installed, registries: registries,
		authorityPrivate: previous.authorityPrivate, authorityKeys: previous.authorityKeys,
		gbcCertificate: gbcCertificate, authorityState: authorityState,
	}
}

func sha256Digest(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return digest[:]
}

func cloneCoordinatorFixtureState(t *testing.T, fixture coordinatorFixture) (map[uint64]InstalledConfiguration, map[uint64]*ebcrypto.KeyRegistry) {
	t.Helper()
	installed := make(map[uint64]InstalledConfiguration, len(fixture.installed))
	registries := make(map[uint64]*ebcrypto.KeyRegistry, len(fixture.registries))
	for lane, configuration := range fixture.installed {
		installed[lane] = cloneConfig(configuration)
		registry, err := fixture.registries[lane].Clone()
		if err != nil {
			t.Fatal(err)
		}
		registries[lane] = registry
	}
	return installed, registries
}

func coordinatorConfig(t *testing.T, fixture coordinatorFixture, store ClusterActivationStore, installer ClusterActivationInstaller) CertifiedActivationCoordinatorConfig {
	t.Helper()
	installed, registries := cloneCoordinatorFixtureState(t, fixture)
	return CertifiedActivationCoordinatorConfig{
		LocalIdentity:     1,
		DeploymentVersion: 1,
		InstalledByLane:   installed,
		RegistriesByLane:  registries,
		AuthorityKeys:     fixture.authorityKeys,
		SignerProvider: ebcrypto.ConsensusSignerProviderFunc(func(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
			signer := coordinatorSigner(identityID, domain)
			if !bytes.Equal(signer.PublicKey(), expectedPublicKey) {
				return nil, errors.New("test signer key mismatch")
			}
			return signer, nil
		}),
		EvidenceProvider: ActivationEvidenceProviderFunc(func(request ActivationRequest) (ActivationEvidenceBundle, error) {
			if activationRequestDigest(request) != activationRequestDigest(fixture.request) {
				return ActivationEvidenceBundle{}, errors.New("unexpected activation request")
			}
			return fixture.evidence, nil
		}),
		AuthorityValidator: ActivationAuthorityStateValidatorFunc(func(request ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
			if request.NewConfigID != fixture.request.NewConfigID || !sameBudget(budget, fixture.evidence.Budget) || !sameRetirementCertificates(retirements, fixture.evidence.IdentityRetirements) || !bytes.Equal(state, fixture.authorityState) {
				return errors.New("test authority state mismatch")
			}
			return nil
		}),
		Anchor: TransitionAnchorFunc(func(payload []byte, targetConfigID uint64) (GBCCommitCertificate, error) {
			if targetConfigID != fixture.request.NewConfigID {
				return GBCCommitCertificate{}, errors.New("wrong target configuration")
			}
			digest := sha256.Sum256(payload)
			if !bytes.Equal(digest[:], fixture.gbcCertificate.PayloadDigest) {
				return GBCCommitCertificate{}, errors.New("wrong transition payload")
			}
			return cloneGBCCert(fixture.gbcCertificate), nil
		}),
		HandoffAuthority: HandoffFenceAuthorityFunc(func(statement types.HandoffFenceStatement, oldMembers []uint64, quorum int, registry *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error) {
			certificate := HandoffFenceCertificate{Statement: cloneHandoffFenceStatement(statement), Quorum: quorum}
			if quorum <= 0 || quorum > len(oldMembers) {
				return HandoffFenceCertificate{}, errors.New("invalid test handoff quorum")
			}
			for _, identityID := range oldMembers[:quorum] {
				signer := coordinatorSigner(identityID, statement.OldDomain)
				fenceSigner, ok := signer.(ebcrypto.HandoffFenceSigner)
				if !ok {
					return HandoffFenceCertificate{}, errors.New("test signer lacks handoff fence support")
				}
				signature, err := fenceSigner.FenceAndSign(statement)
				if err != nil {
					return HandoffFenceCertificate{}, err
				}
				certificate.Signatures = append(certificate.Signatures, signature)
			}
			if !VerifyHandoffFenceCertificate(registry, certificate, oldMembers, quorum) {
				return HandoffFenceCertificate{}, errors.New("test handoff certificate failed verification")
			}
			return certificate, nil
		}),
		StateSnapshots: LocalStateSnapshotManagerFunc(func(certificate types.StateSyncCertificate, registry *ebcrypto.KeyRegistry) error {
			view, viewErr := stateSyncCertificateViewOf(certificate, true)
			v2, v2Err := certificate.V2Certificate()
			if viewErr != nil || v2Err != nil || view.targetIdentity != 1 || registry == nil || !registry.VerifyStateSyncTargetAcknowledgementV2(v2.Statement, v2.TargetAcknowledgement) {
				return errors.New("test local state snapshot acknowledgement is invalid")
			}
			return nil
		}),
		Store: store,
		CertifiedInstaller: CertifiedClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, permit CertifiedInstallPermit, recovering bool) error {
			if err := ValidateCertifiedInstallPermit(permit, record, recovering); err != nil {
				return err
			}
			return installer.InstallCluster(record, contexts, recovering)
		}),
		RequireCertifiedInstaller: true,
		GBCCertificateValid: func(certificate GBCCommitCertificate) bool {
			return certificate.CommitteeVersion == 1 && certificate.Lane == GBCLane && certificate.Quorum == 3 && len(setOf(certificate.Signers)) == 3
		},
		RetirementValid: func(types.IdentityRetirementCertificate) bool { return false },
	}
}

func activateCoordinatorContexts(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
	for _, lane := range record.Lanes {
		context, ok := contexts[lane.Lane]
		if !ok || context.KeyRegistry == nil {
			return errors.New("missing lane context")
		}
		if recovering {
			for _, identityID := range record.Request.NewMembers {
				if !context.KeyRegistry.CanVote(identityID, context.Domain) {
					return errors.New("recovered context is not installed-voting")
				}
			}
			continue
		}
		oldDomain := coordinatorDomain(record.Request.OldConfigID, lane.Lane)
		beforeStates := make(map[uint64]types.ReplicaKeyState, len(record.Request.NewMembers))
		for _, identityID := range record.Request.NewMembers {
			beforeStates[identityID] = context.KeyRegistry.State(identityID, context.Domain)
		}
		if err := context.KeyRegistry.ActivateSuccessorDomain(oldDomain, context.Domain, record.Request.NewMembers); err != nil {
			states := make(map[uint64]types.ReplicaKeyState, len(record.Request.NewMembers))
			for _, identityID := range record.Request.NewMembers {
				states[identityID] = context.KeyRegistry.State(identityID, context.Domain)
			}
			return fmt.Errorf("lane %d domain %+v before=%v after=%v: %w", lane.Lane, context.Domain, beforeStates, states, err)
		}
	}
	return nil
}

func TestCertifiedActivationCoordinatorDurablyInstallsEveryLaneBeforePublish(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	installerCalls := 0
	installer := ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		installerCalls++
		if recovering {
			return errors.New("unexpected recovery path")
		}
		beforeLoad := contexts[0].KeyRegistry.State(1, contexts[0].Domain)
		durable, err := store.Load()
		afterLoad := contexts[0].KeyRegistry.State(1, contexts[0].Domain)
		if err != nil || durable == nil || !bytes.Equal(durable.RecordDigest, record.RecordDigest) {
			return errors.New("installer ran before the all-lane durable record")
		}
		if beforeLoad != types.KeyStateRekeyCertified || afterLoad != types.KeyStateRekeyCertified {
			return fmt.Errorf("prepared context changed across durable load: before=%s after=%s", beforeLoad, afterLoad)
		}
		if len(record.Lanes) != 2 || len(contexts) != 2 {
			return errors.New("installer received an incomplete lane set")
		}
		if contexts[0].KeyRegistry == contexts[1].KeyRegistry {
			return errors.New("two lanes unexpectedly share one key registry")
		}
		return activateCoordinatorContexts(record, contexts, false)
	})
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, installer))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	if installerCalls != 1 {
		t.Fatalf("installer calls=%d want=1", installerCalls)
	}
	for lane, installed := range coordinator.InstalledByLane() {
		if installed.ID != 11 || installed.Version != 2 || installed.Domain != coordinatorDomain(11, lane) {
			t.Fatalf("lane %d installed wrong successor: %+v", lane, installed)
		}
	}
	durable, err := store.Load()
	if err != nil || durable == nil {
		t.Fatalf("load durable record: %v", err)
	}
	for _, lane := range durable.Lanes {
		if len(lane.EpochKeyCertificates) != 5 || len(lane.Recoveries) != 0 {
			t.Fatalf("lane %d key provenance was not persisted", lane.Lane)
		}
	}
}

func TestCertifiedActivationCoordinatorDurableActivationDigestsBindExactRecord(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	installer := ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		return activateCoordinatorContexts(record, contexts, recovering)
	})
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, installer))
	if err != nil {
		t.Fatal(err)
	}
	if digests, err := coordinator.DurableActivationDigestsFor(fixture.request.ActivationRank, fixture.request.CommittedBlockHash); err == nil || !IsRecoveryRequired(err) {
		t.Fatalf("pre-install digests = (%+v), err=%v; want RecoveryRequired", digests, err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	record, err := store.Load()
	if err != nil || record == nil {
		t.Fatalf("load durable record: %v", err)
	}
	digests, err := coordinator.DurableActivationDigestsFor(record.Request.ActivationRank, record.Request.CommittedBlockHash)
	if err != nil {
		t.Fatal(err)
	}
	wantCuts := make([]CertifiedLaneCut, 0, len(record.Lanes))
	for _, lane := range record.Lanes {
		wantCuts = append(wantCuts, lane.Cut)
	}
	wantCutDigest, err := LaneCutsDigest(wantCuts)
	if err != nil {
		t.Fatal(err)
	}
	if digests.Rank != record.Request.ActivationRank || !bytes.Equal(digests.BlockHash, record.Request.CommittedBlockHash) ||
		!bytes.Equal(digests.ActivationRecordDigest, record.RecordDigest) || !bytes.Equal(digests.LaneCutDigest, wantCutDigest[:]) ||
		!bytes.Equal(digests.GBCCommitDigest, record.GBC.Digest) || !bytes.Equal(digests.TransitionDigest, record.GBC.PayloadDigest) {
		t.Fatalf("durable digests = (%+v), want rank=%d hash=%x record=%x lane-cut=%x GBC=%x transition=%x", digests, record.Request.ActivationRank, record.Request.CommittedBlockHash, record.RecordDigest, wantCutDigest, record.GBC.Digest, record.GBC.PayloadDigest)
	}
}

func TestCertifiedActivationCoordinatorRejectsMissingLocalSnapshotBeforeDurableInstall(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts))
	config.StateSnapshots = LocalStateSnapshotManagerFunc(func(types.StateSyncCertificate, *ebcrypto.KeyRegistry) error {
		return errors.New("test snapshot unavailable")
	})
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil {
		t.Fatal("coordinator installed a successor without the local certified snapshot")
	}
	if durable, err := store.Load(); err != nil {
		t.Fatal(err)
	} else if durable != nil {
		t.Fatal("missing local snapshot left a durable activation record")
	}
}

func TestCertifiedActivationCoordinatorRejectsIncompleteOrWrongLaneBeforeDurableWrite(t *testing.T) {
	for name, mutate := range map[string]func(*coordinatorFixture){
		"missing": func(fixture *coordinatorFixture) { fixture.evidence.Lanes = fixture.evidence.Lanes[:1] },
		"wrong": func(fixture *coordinatorFixture) {
			fixture.evidence.Lanes[1].Lane = 9
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newCoordinatorFixture(t)
			mutate(&fixture)
			store := NewMemoryClusterActivationStore()
			coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
			if err != nil {
				t.Fatal(err)
			}
			if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil {
				t.Fatal("incomplete/wrong lane evidence must fail closed")
			}
			if durable, err := store.Load(); err != nil || durable != nil {
				t.Fatalf("invalid bundle reached durable store: record=%v err=%v", durable, err)
			}
		})
	}
}

func TestCertifiedActivationCoordinatorRejectsRelabelledGBCEntryBeforeDurableWrite(t *testing.T) {
	for name, mutate := range map[string]func(*GBCCommitCertificate){
		"entry type": func(certificate *GBCCommitCertificate) {
			certificate.EntryType = "checkpoint"
		},
		"raw payload": func(certificate *GBCCommitCertificate) {
			certificate.Payload = []byte("unrelated-but-validly-certified-payload")
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newCoordinatorFixture(t)
			mutate(&fixture.gbcCertificate)
			store := NewMemoryClusterActivationStore()
			coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
			if err != nil {
				t.Fatal(err)
			}
			if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil {
				t.Fatal("relabelled GBC certificate authorized membership installation")
			}
			if durable, err := store.Load(); err != nil || durable != nil {
				t.Fatalf("relabelled GBC certificate reached durable storage: record=%v err=%v", durable, err)
			}
		})
	}
}

func TestCertifiedActivationCoordinatorRejectsCrossLaneKeyReuse(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	shared := append([]byte(nil), fixture.evidence.Lanes[0].EpochKeyCertificates[0].PublicKey...)
	certificate := &fixture.evidence.Lanes[1].EpochKeyCertificates[0]
	certificate.PublicKey = shared
	if err := types.SignEpochKeyCertificate(certificate, fixture.authorityPrivate); err != nil {
		t.Fatal(err)
	}
	store := NewMemoryClusterActivationStore()
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil {
		t.Fatal("one key reused across lanes must be rejected")
	}
	if durable, _ := store.Load(); durable != nil {
		t.Fatal("cross-lane key reuse reached durable storage")
	}
}

func TestCertifiedActivationCoordinatorRejectsAuthoritySignedWrongStateSyncBinding(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	certificate := &fixture.evidence.Lanes[0].EpochKeyCertificates[0]
	certificate.StateSyncDigest = sha256Digest("wrong/state-sync")
	if err := types.SignEpochKeyCertificate(certificate, fixture.authorityPrivate); err != nil {
		t.Fatal(err)
	}
	store := NewMemoryClusterActivationStore()
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil {
		t.Fatal("authority-signed key with the wrong state-sync digest must be rejected")
	}
	if durable, _ := store.Load(); durable != nil {
		t.Fatal("wrong state-sync binding reached durable storage")
	}
}

func TestCertifiedActivationCoordinatorRecoversAfterInstallerFailure(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	firstConfig := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		return errors.New("injected installer crash")
	}))
	fenceCalls := 0
	firstConfig.Fence = func(error) { fenceCalls++ }
	first, err := NewCertifiedActivationCoordinator(firstConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err == nil {
		t.Fatal("injected installer failure should be reported")
	}
	if durable, _ := store.Load(); durable == nil {
		t.Fatal("activation must already be durable when the installer fails")
	}
	if !first.IsFenced() || fenceCalls != 1 {
		t.Fatalf("durable installer failure must fence the coordinator: fenced=%v callbacks=%d", first.IsFenced(), fenceCalls)
	}
	recoveredCalls := 0
	secondConfig := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		recoveredCalls++
		if !recovering {
			return errors.New("restart used non-recovery installation")
		}
		return activateCoordinatorContexts(record, contexts, true)
	}))
	unfenceCalls := 0
	secondConfig.Unfence = func() { unfenceCalls++ }
	second, err := NewCertifiedActivationCoordinator(secondConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Recover(); err != nil {
		t.Fatal(err)
	}
	if recoveredCalls != 1 {
		t.Fatalf("recovery installer calls=%d want=1", recoveredCalls)
	}
	if second.IsFenced() || unfenceCalls != 1 {
		t.Fatalf("successful reconciliation must clear the fence: fenced=%v unfence callbacks=%d", second.IsFenced(), unfenceCalls)
	}
	for lane, installed := range second.InstalledByLane() {
		if installed.ID != 11 || installed.Domain != coordinatorDomain(11, lane) {
			t.Fatalf("lane %d did not recover the durable successor", lane)
		}
	}
}

func TestCertifiedActivationCoordinatorRecoveryCompletionKeepsReleaseFenced(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	installs, releases := 0, 0
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		installs++
		return activateCoordinatorContexts(record, contexts, recovering)
	}))
	config.UnfenceWithError = func() error { releases++; return nil }
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstallForRecovery(fixture.request); err != nil {
		t.Fatal(err)
	}
	if installs != 1 || releases != 0 || !coordinator.IsFenced() {
		t.Fatalf("recovery installation released startup: installs=%d releases=%d fenced=%v", installs, releases, coordinator.IsFenced())
	}
	if err := coordinator.RecoverConsumers(); err != nil {
		t.Fatal(err)
	}
	if releases != 0 || !coordinator.IsFenced() {
		t.Fatal("consumer recovery invoked voting release")
	}
	if err := coordinator.AuthorizeAndInstallForRecovery(fixture.request); err != nil {
		t.Fatalf("exact recovery installation could not be retried while startup remained fenced: %v", err)
	}
	history, err := store.LoadHistory()
	if err != nil || len(history) != 1 || releases != 0 || !coordinator.IsFenced() {
		t.Fatalf("repeated recovery changed history or released voting: history=%d releases=%d err=%v", len(history), releases, err)
	}
	if err := coordinator.Recover(); err != nil {
		t.Fatal(err)
	}
	if releases != 1 || coordinator.IsFenced() {
		t.Fatal("normal complete reconciliation could not release startup")
	}
}

func TestCertifiedActivationCoordinatorRecoveryContinuesAfterHistoricalConsumers(t *testing.T) {
	firstFixture := newCoordinatorFixture(t)
	store, err := NewFileClusterActivationStore(filepath.Join(t.TempDir(), "cluster.journal"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, firstFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(firstFixture.request); err != nil {
		t.Fatal(err)
	}
	secondFixture := newSuccessorCoordinatorFixture(t, first, firstFixture)
	installs, releases := 0, 0
	config := coordinatorConfig(t, firstFixture, store, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		installs++
		return activateCoordinatorContexts(record, contexts, recovering)
	}))
	secondConfig := coordinatorConfig(t, secondFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts))
	firstAuthority := config.AuthorityValidator
	rejectHistorical := false
	config.EvidenceProvider, config.Anchor = secondConfig.EvidenceProvider, secondConfig.Anchor
	config.AuthorityValidator = ActivationAuthorityStateValidatorFunc(func(request ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
		if request.NewConfigID == firstFixture.request.NewConfigID {
			if rejectHistorical {
				return errors.New("historical authority evidence was rejected")
			}
			return firstAuthority.ValidateAuthorityState(request, budget, retirements, state)
		}
		return secondConfig.AuthorityValidator.ValidateAuthorityState(request, budget, retirements, state)
	})
	config.UnfenceWithError = func() error { releases++; return nil }
	restarted, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.RecoverConsumers(); err != nil {
		t.Fatalf("restore the certified predecessor: %v", err)
	}
	if err := restarted.AuthorizeAndInstall(secondFixture.request); err == nil {
		t.Fatal("ordinary authorization bypassed the startup fence")
	}
	rejectHistorical = true
	beforeInstalls := installs
	if err := restarted.AuthorizeAndInstallForRecovery(secondFixture.request); err == nil {
		t.Fatal("successor recovery skipped historical authority validation")
	}
	rejectedHistory, err := store.LoadHistory()
	if err != nil || len(rejectedHistory) != 1 || installs != beforeInstalls || releases != 0 || !restarted.IsFenced() {
		t.Fatal("rejected historical evidence changed installation or voting")
	}
	rejectHistorical = false
	if err := restarted.AuthorizeAndInstallForRecovery(secondFixture.request); err != nil {
		t.Fatalf("certified successor could not follow historical consumer recovery: %v", err)
	}
	history, err := store.LoadHistory()
	if err != nil || len(history) != 2 || releases != 0 || !restarted.IsFenced() {
		t.Fatalf("successor recovery changed history or released voting: history=%d releases=%d err=%v", len(history), releases, err)
	}
	if installs < 2 {
		t.Fatal("historical and successor consumers were not actually installed")
	}
	for lane, installed := range restarted.InstalledByLane() {
		if installed.ID != secondFixture.request.NewConfigID || installed.Version != secondFixture.request.TransitionVersion {
			t.Fatalf("lane %d did not install the exact successor", lane)
		}
		registry := restarted.registriesByLane[lane]
		for _, identity := range firstFixture.request.OldMembers {
			if registry.State(identity, coordinatorDomain(firstFixture.request.OldConfigID, lane)) != types.KeyStateHistoricalOnly {
				t.Fatal("historical recovery changed a closed-domain key's historical-only state")
			}
		}
	}
}

func TestCertifiedActivationCoordinatorRecoveryFenceWithoutHistoryCannotAuthorize(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	installs, releases := 0, 0
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		installs++
		return activateCoordinatorContexts(record, contexts, recovering)
	}))
	config.UnfenceWithError = func() error { releases++; return nil }
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.RecoverConsumers(); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstallForRecovery(fixture.request); err == nil {
		t.Fatal("a recovery fence without a certified history authorized a new task")
	}
	history, err := store.LoadHistory()
	if err != nil || len(history) != 0 || installs != 0 || releases != 0 || !coordinator.IsFenced() {
		t.Fatal("rejected history-free recovery changed authority or voting")
	}
}

func TestCertifiedActivationCoordinatorRejectsConflictingSameVersionRequest(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	conflict := cloneActivationRequest(fixture.request)
	conflict.CommittedBlockHash = sha256Digest("coordinator/conflicting-block")
	if err := coordinator.AuthorizeAndInstall(conflict); err == nil {
		t.Fatal("conflicting request at an installed transition version must be rejected")
	}
}

func TestActivationRequestRejectsWeightedSuccessorUnderIdentityBudget(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	request := cloneActivationRequest(fixture.request)
	for identityID, validator := range request.TargetValidatorSet.Validators {
		if validator != nil && validator.IsActive {
			validator.Power = 2
			request.TargetValidatorSet = types.NewValidatorSet(request.TargetValidatorSet.Epoch, request.TargetValidatorSet.Validators)
			if err := request.Validate(); err == nil {
				t.Fatalf("weighted successor identity %d passed an identity-count certified budget", identityID)
			}
			return
		}
	}
	t.Fatal("fixture has no active successor identity")
}

func TestCertifiedActivationCoordinatorExactReplayIsIdempotent(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	installerCalls := 0
	installer := ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		installerCalls++
		if recovering {
			return errors.New("exact replay unexpectedly entered the recovery installer")
		}
		return activateCoordinatorContexts(record, contexts, false)
	})
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, installer))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	before, err := store.Load()
	if err != nil || before == nil {
		t.Fatalf("load first durable activation: record=%v err=%v", before, err)
	}
	if err := coordinator.AuthorizeAndInstall(cloneActivationRequest(fixture.request)); err != nil {
		t.Fatalf("exact replay must be an idempotent success: %v", err)
	}
	after, err := store.Load()
	if err != nil || after == nil {
		t.Fatalf("load replayed durable activation: record=%v err=%v", after, err)
	}
	if installerCalls != 1 {
		t.Fatalf("exact replay republished the voting view: installer calls=%d want=1", installerCalls)
	}
	if !bytes.Equal(before.RecordDigest, after.RecordDigest) {
		t.Fatal("exact replay changed the durable activation record")
	}
}

func TestCertifiedActivationCoordinatorRestartRevalidatesPersistedKeyAuthority(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	first, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	record, err := store.Load()
	if err != nil || record == nil {
		t.Fatalf("load durable activation: record=%v err=%v", record, err)
	}
	if len(record.Lanes) == 0 || len(record.Lanes[0].EpochKeyCertificates) == 0 {
		t.Fatal("fixture produced no persisted successor-key certificate")
	}
	record.Lanes[0].EpochKeyCertificates[0].Signature[0] ^= 0xff
	finalizeClusterActivationRecord(record)
	store.mu.Lock()
	copyRecord := cloneClusterActivationRecord(*record)
	store.record = &copyRecord
	store.mu.Unlock()

	installerCalls := 0
	second, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		installerCalls++
		return nil
	})))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Recover(); err == nil {
		t.Fatal("restart accepted a durable successor-key certificate with an invalid authority signature")
	}
	if installerCalls != 0 {
		t.Fatalf("restart invoked installer before revalidating key authority: calls=%d", installerCalls)
	}
}

func TestFileClusterActivationStoreIgnoresTornFinalFrame(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	path := filepath.Join(t.TempDir(), "activation", "cluster.journal")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"sequence":2,"record":`)); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	record, err := reloaded.Load()
	if err != nil || record == nil || record.Request.TransitionVersion != 2 {
		t.Fatalf("recover last complete frame: record=%v err=%v", record, err)
	}
	// A successful Load must have durably removed the partial suffix before a
	// second transition is appended.  Reopen once more to catch the historical
	// failure mode where O_APPEND joined valid JSON to the torn fragment.
	secondFixture := newSuccessorCoordinatorFixture(t, coordinator, fixture)
	second, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, secondFixture, reloaded, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.AuthorizeAndInstall(secondFixture.request); err != nil {
		t.Fatalf("append after torn-tail recovery: %v", err)
	}
	restarted, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	history, err := restarted.LoadHistory()
	if err != nil {
		t.Fatalf("load after recovered append: %v", err)
	}
	if len(history) != 2 || history[0].Request.TransitionVersion != 2 || history[1].Request.TransitionVersion != 3 {
		t.Fatalf("recovered journal history=%v, want transition versions [2 3]", history)
	}
}

func TestFileClusterActivationStoreReplaysEveryCertifiedTransitionFromGenesis(t *testing.T) {
	firstFixture := newCoordinatorFixture(t)
	path := filepath.Join(t.TempDir(), "activation", "cluster.journal")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, firstFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(firstFixture.request); err != nil {
		t.Fatalf("install first transition: %v", err)
	}

	secondFixture := newSuccessorCoordinatorFixture(t, first, firstFixture)
	second, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, secondFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.AuthorizeAndInstall(secondFixture.request); err != nil {
		t.Fatalf("install second transition: %v", err)
	}
	history, err := store.LoadHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 || history[0].Request.TransitionVersion != 2 || history[1].Request.TransitionVersion != 3 {
		t.Fatalf("journal did not retain the complete transition chain: %+v", history)
	}

	// Restart with only the authenticated genesis state and a freshly opened
	// journal.  Both durable transitions must be revalidated and reconciled in
	// order; loading only the latest record would fail the first predecessor
	// check and skip the authority/key recurrence.
	reopened, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	replayed := make([]uint64, 0, 2)
	restartConfig := coordinatorConfig(t, firstFixture, reopened, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		if !recovering {
			return errors.New("restart replay used a non-recovery installation")
		}
		replayed = append(replayed, record.Request.TransitionVersion)
		return activateCoordinatorContexts(record, contexts, true)
	}))
	restartConfig.AuthorityValidator = ActivationAuthorityStateValidatorFunc(func(request ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
		if len(retirements) != 0 {
			return errors.New("unexpected restart authority budget")
		}
		switch request.NewConfigID {
		case firstFixture.request.NewConfigID:
			if sameBudget(budget, firstFixture.evidence.Budget) && bytes.Equal(state, firstFixture.authorityState) {
				return nil
			}
		case secondFixture.request.NewConfigID:
			if sameBudget(budget, secondFixture.evidence.Budget) && bytes.Equal(state, secondFixture.authorityState) {
				return nil
			}
		}
		return errors.New("restart authority state does not match a certified history frame")
	})
	restarted, err := NewCertifiedActivationCoordinator(restartConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Recover(); err != nil {
		t.Fatalf("replay complete journal: %v", err)
	}
	if len(replayed) != 2 || replayed[0] != 2 || replayed[1] != 3 {
		t.Fatalf("restart replay order=%v want=[2 3]", replayed)
	}
	for lane, installed := range restarted.InstalledByLane() {
		if installed.ID != 12 || installed.Version != 3 || installed.Domain != coordinatorDomain(12, lane) {
			t.Fatalf("lane %d did not reach the final durable successor: %+v", lane, installed)
		}
	}
}
