package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// Construct real third-generation authentication material with the existing
// canonical encoders and signature verifiers. The runtime performs installation.
func thirdGenerationRecoveryConfig(t *testing.T, fixture certifiedInstallerFixture, block *types.Block) reconfig.CertifiedActivationCoordinatorConfig {
	t.Helper()
	previous := fixture.record.Lanes[0].Installed
	oldDomain := previous.Domain
	newDomain := oldDomain
	newDomain.ConfigID, newDomain.Epoch = 3, 3
	oldMembers := append([]uint64(nil), previous.Members...)
	newMembers := []uint64{1, 2, 3, 4, 7}
	target := fixture.record.Request.TargetValidatorSet.Copy()
	var transaction types.Transaction
	var intent types.ReconfigData
	if err := json.Unmarshal(block.Data, &transaction); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(transaction.Payload, &intent); err != nil {
		t.Fatal(err)
	}
	if intent.Type != types.ReconfigLeave || intent.NodeID != 5 || !intent.VerifySignature() {
		t.Fatal("third-generation request is not an authenticated departure")
	}
	delete(target.Validators, 5)
	target = types.NewValidatorSet(3, target.Validators)
	transition := &types.EpochTransition{OldEpoch: 2, NewEpoch: 3, ActivationHeight: 2, ActivationRank: 2, QuorumSize: target.QuorumSize, ConfigHash: target.Hash(), Added: []uint64{}, Removed: []uint64{5}}
	request := reconfig.ActivationRequest{CommittedBlockHash: append([]byte(nil), block.Hash...), ActivationRank: 2, ActivationHeight: 2, TransitionVersion: 3, OldConfigID: 2, NewConfigID: 3, Lanes: []uint64{0}, OldMembers: oldMembers, NewMembers: newMembers, TargetValidatorSet: target, EpochTransitions: []*types.EpochTransition{transition}}
	tx := reconfig.Transition{Version: 3, OldConfigID: 2, NewConfigID: 3, OldMembers: oldMembers, NewMembers: newMembers}
	digest := reconfig.CanonicalTransitionDigest(tx)
	newKeys := make(map[uint64]ed25519.PrivateKey)
	for _, identity := range newMembers {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		newKeys[identity] = private
	}
	oldQC := installerDecisionCertificate(t, 2, 2, digest[:], oldDomain, oldMembers[:5], types.SigningPurposeQC, fixture.newPrivateKeys)
	newQC := installerDecisionCertificate(t, 3, 2, digest[:], newDomain, newMembers, types.SigningPurposeBridge, newKeys)
	newQC.Quorum = 4
	stateRoot := installerFixtureDigest("third-generation-state")
	snapshot := installerFixtureDigest("third-generation-snapshot")
	prefix := installerFixtureDigest("third-generation-prefix")
	requestID := installerFixtureDigest("third-generation-request")
	syncCertificates := installerStateSyncCertificates(t, tx, oldQC, newDomain, block.Hash, stateRoot, snapshot, prefix, requestID, fixture.newPrivateKeys, newKeys, oldMembers[:5])
	closing := installerDecisionCertificateDigest(oldQC)
	cut := reconfig.CertifiedLaneCut{Lane: 0, CommittedHeight: 2, CommittedBlockHash: block.Hash, OldDomain: oldDomain, NewDomain: newDomain, ClosingCertificateDigest: closing[:], StateRoot: stateRoot, SnapshotDigest: snapshot, SnapshotStart: 0, SnapshotEnd: 2, PredecessorPrefixDigest: prefix, RequestID: requestID}
	budget := adaptive.CertifiedFaultBudget{Value: 1, Version: 3}
	state, err := fixture.ledgerAuthority.BuildSuccessorState(request, budget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := reconfig.CanonicalMembershipTransitionBytes(request, state, []reconfig.CertifiedLaneCut{cut})
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(payload)
	gbcDigest := installerFixtureDigest("third-generation-coordination-certificate")
	certificate := reconfig.GBCCommitCertificate{DeploymentVersion: oldDomain.DeploymentVersion, Epoch: 1, CommitteeVersion: 1, MetadataHeight: 2, EntryType: reconfig.GBCEntryTypeMembership, Payload: payload, PayloadDigest: payloadDigest[:], ConfigID: 3, Lane: reconfig.GBCLane, Digest: gbcDigest, Signers: []uint64{100, 101, 102}, Quorum: 3}
	evidence := reconfig.ActivationEvidenceBundle{Budget: budget, AuthorityState: state, Lanes: []reconfig.LaneActivationEvidence{{Lane: 0, OldDecisionQC: oldQC, Preparation: reconfig.Preparation{StateSyncCertificates: syncCertificates, Bridge: reconfig.BridgeCertificate{TransitionVersion: 3, OldConfigID: 2, NewConfigID: 3, TransitionDigest: digest[:], LockDigest: oldQC.Digest, OldDecisionQC: oldQC, NewPrepareQC: newQC, CarryOverSigners: oldMembers[:5], OldQuorum: 5, NewQuorum: 4}}, EpochKeyCertificates: installerEpochKeyCertificates(t, oldDomain, newDomain, syncCertificates, digest[:], gbcDigest, installerConsensusKeyProfiles(target.Validators, newKeys), newKeys, fixture.authorityPrivate)}}}
	requestDigest := installerActivationRequestDigest(request)
	evidence.RequestDigest = requestDigest[:]
	config := fixture.coordinatorConfig
	config.EvidenceProvider = reconfig.ActivationEvidenceProviderFunc(func(actual reconfig.ActivationRequest) (reconfig.ActivationEvidenceBundle, error) {
		if installerActivationRequestDigest(actual) != requestDigest {
			return reconfig.ActivationEvidenceBundle{}, errors.New("wrong original third-generation request")
		}
		return evidence, nil
	})
	config.Anchor = reconfig.TransitionAnchorFunc(func(actual []byte, id uint64) (reconfig.GBCCommitCertificate, error) {
		if id != 3 || !bytes.Equal(actual, payload) {
			return reconfig.GBCCommitCertificate{}, errors.New("wrong third-generation anchor")
		}
		return certificate, nil
	})
	config.SignerProvider = ebcrypto.ConsensusSignerProviderFunc(func(identity uint64, domain types.SigningDomain, public ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
		keys := newKeys
		if domain == oldDomain {
			keys = fixture.newPrivateKeys
		}
		key, ok := keys[identity]
		if !ok || !bytes.Equal(key.Public().(ed25519.PublicKey), public) {
			return nil, errors.New("wrong recovered successor key")
		}
		return ebcrypto.NewEd25519ConsensusSigner(identity, domain, key)
	})
	config.HandoffAuthority = reconfig.HandoffFenceAuthorityFunc(func(statement types.HandoffFenceStatement, members []uint64, quorum int, registry *ebcrypto.KeyRegistry) (reconfig.HandoffFenceCertificate, error) {
		result := reconfig.HandoffFenceCertificate{Statement: statement, Quorum: quorum}
		for _, identity := range members[:quorum] {
			signer, err := ebcrypto.NewEd25519ConsensusSigner(identity, statement.OldDomain, fixture.newPrivateKeys[identity])
			if err != nil {
				return result, err
			}
			share, err := signer.FenceAndSign(statement)
			if err != nil {
				return result, err
			}
			result.Signatures = append(result.Signatures, share)
		}
		if !reconfig.VerifyHandoffFenceCertificate(registry, result, members, quorum) {
			return result, errors.New("third-generation handoff verification failed")
		}
		return result, nil
	})
	return config
}

func TestCertifiedStartupApplicationCompletesThirdGeneration(t *testing.T) {
	testCertifiedStartupApplicationAfterPriorGenerationMode(t, true, true)
}
