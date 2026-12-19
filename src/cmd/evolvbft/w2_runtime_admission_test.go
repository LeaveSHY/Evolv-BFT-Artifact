package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// w2RuntimeToggleStore lets the integration test distinguish a valid prefix
// from a prefix that can no longer be reloaded.  The production validator must
// treat the latter as an authority failure, even when its in-memory GBC log is
// unchanged.
type w2RuntimeToggleStore struct {
	base     gbc.NodeStateStore
	failLoad bool
}

func (s *w2RuntimeToggleStore) Load() (*gbc.NodeState, error) {
	if s == nil || s.failLoad {
		return nil, errors.New("W2 runtime injected durable GBC reload failure")
	}
	return s.base.Load()
}

func (s *w2RuntimeToggleStore) Save(state gbc.NodeState) error {
	if s == nil || s.base == nil {
		return errors.New("W2 runtime durable GBC store is unavailable")
	}
	return s.base.Save(state)
}

type w2RuntimeAdmissionFixture struct {
	validator      runtimeActivationAuthorityStateValidator
	request        reconfig.ActivationRequest
	budget         reconfig.CertifiedFaultBudget
	retirements    []types.IdentityRetirementCertificate
	authorityState []byte
	store          *w2RuntimeToggleStore
	gbcNode        *gbc.Node
}

func w2RuntimeAdmissionFixtureForTest(t *testing.T) w2RuntimeAdmissionFixture {
	t.Helper()
	const deploymentVersion uint64 = 1
	const oldConfigID uint64 = 1
	const newConfigID uint64 = 2
	oldMembers := []uint64{1, 2, 3, 4}
	newMembers := []uint64{2, 3, 4}

	committee, err := gbc.NewCommitteeConfig(1, []uint64{100}, 0, nil)
	if err != nil {
		t.Fatalf("construct W2 runtime GBC committee: %v", err)
	}
	baseStore := gbc.NewMemoryNodeStateStore()
	store := &w2RuntimeToggleStore{base: baseStore}
	transports := gbc.NewChannelTransportSet(1, 16)
	node, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{
		NodeID: 100, NumMembers: 1, MemberIDs: committee.MemberIDs,
		DeploymentVersion: deploymentVersion, Epoch: oldConfigID,
		Committee: &committee,
	}, transports[0], store)
	if err != nil {
		t.Fatalf("construct W2 runtime GBC node: %v", err)
	}
	node.Start()
	t.Cleanup(node.Stop)

	transition := reconfig.Transition{
		Version: newConfigID, OldConfigID: oldConfigID, NewConfigID: newConfigID,
		OldMembers: append([]uint64(nil), oldMembers...), NewMembers: append([]uint64(nil), newMembers...),
	}
	transitionDigest := reconfig.CanonicalTransitionDigest(transition)
	payload, err := json.Marshal(reconfig.MembershipTransitionPayload{
		Protocol:                 "evolvbft/gbc-membership-transition/v2",
		CommittedBlockHash:       bytesForW2Runtime(0x11),
		ActivationRank:           1,
		ActivationHeight:         1,
		TransitionVersion:        newConfigID,
		OldConfigID:              oldConfigID,
		NewConfigID:              newConfigID,
		TransitionDigest:         append([]byte(nil), transitionDigest[:]...),
		TargetValidatorSetDigest: bytesForW2Runtime(0x22),
		Lanes:                    []uint64{0},
		AuthorityStateDigest:     bytesForW2Runtime(0x33),
	})
	if err != nil {
		t.Fatalf("marshal W2 runtime membership payload: %v", err)
	}
	commit, err := node.ProposeOrAwaitMembership(payload, newConfigID, time.Second)
	if err != nil {
		t.Fatalf("commit W2 runtime membership entry: %v", err)
	}
	prefixHeight, prefixDigest, err := node.Log().CommittedPrefix()
	if err != nil {
		t.Fatalf("read W2 runtime GBC prefix: %v", err)
	}
	evidence := reconfig.CertifiedGBCPrefixEvidence{
		Version:               1,
		DeploymentVersion:     deploymentVersion,
		OldConfigID:           oldConfigID,
		NewConfigID:           newConfigID,
		TransitionDigest:      append([]byte(nil), transitionDigest[:]...),
		PrefixHeight:          prefixHeight,
		PrefixDigest:          append([]byte(nil), prefixDigest[:]...),
		CommitteeVersion:      committee.Version,
		CommitteeDomain:       types.SigningDomain{DeploymentVersion: deploymentVersion, ConfigID: committee.Version, Epoch: oldConfigID, Lane: gbc.GBCLane},
		RetirementEntryDigest: append([]byte(nil), commit.Digest...),
	}

	authoritySeed := sha256.Sum256([]byte("W2 runtime deployment authority"))
	authorityPrivate := ed25519.NewKeyFromSeed(authoritySeed[:])
	authorityPublic := authorityPrivate.Public().(ed25519.PublicKey)
	rootDigest := sha256.Sum256([]byte("W2 runtime deployment root"))
	ledger, err := adaptive.NewDeploymentFaultLedger([]adaptive.PipelineIdentityRecord{{
		InstanceID: 0,
		Members:    append([]uint64(nil), oldMembers...),
		Budget:     adaptive.CertifiedFaultBudget{Value: 1, Version: oldConfigID, ProvenByzantine: []uint64{1}},
	}}, 1, []uint64{100}, 0, 0, adaptive.DeploymentFaultAuthority{
		DeploymentVersion: deploymentVersion,
		ConfigVersion:     oldConfigID,
		IssuerKeyID:       "w2-runtime-authority",
		CanonicalDigest:   append([]byte(nil), rootDigest[:]...),
		PublicKeys:        map[string]ed25519.PublicKey{"w2-runtime-authority": append(ed25519.PublicKey(nil), authorityPublic...)},
	})
	if err != nil {
		t.Fatalf("construct W2 runtime deployment ledger: %v", err)
	}
	ledgerAuthority, err := adaptive.NewDeploymentFaultLedgerAuthority(ledger)
	if err != nil {
		t.Fatalf("construct W2 runtime ledger authority: %v", err)
	}
	validators := make(map[uint64]*types.Validator, len(newMembers))
	for _, id := range newMembers {
		validators[id] = &types.Validator{ID: id, Power: 1, IsActive: true}
	}
	targetSet := types.NewValidatorSet(newConfigID, validators)
	request := reconfig.ActivationRequest{
		CommittedBlockHash: bytesForW2Runtime(0x44),
		ActivationRank:     1,
		ActivationHeight:   1,
		TransitionVersion:  newConfigID,
		OldConfigID:        oldConfigID,
		NewConfigID:        newConfigID,
		Lanes:              []uint64{0},
		OldMembers:         append([]uint64(nil), oldMembers...),
		NewMembers:         append([]uint64(nil), newMembers...),
		TargetValidatorSet: targetSet,
		EpochTransitions: []*types.EpochTransition{{
			OldEpoch:         oldConfigID,
			NewEpoch:         newConfigID,
			ActivationHeight: 1,
			ActivationRank:   1,
			QuorumSize:       targetSet.QuorumSize,
			ConfigHash:       append([]byte(nil), targetSet.Hash()...),
		}},
	}
	evidenceDigest := evidence.RetirementEvidenceDigest(1)
	retirement := types.IdentityRetirementCertificate{
		DeploymentVersion: deploymentVersion, OldConfigID: oldConfigID, NewConfigID: newConfigID,
		IdentityID: 1, EvidenceDigest: append([]byte(nil), evidenceDigest[:]...), IssuerKeyID: "w2-runtime-authority",
	}
	if err := types.SignIdentityRetirementCertificate(&retirement, authorityPrivate); err != nil {
		t.Fatalf("sign W2 runtime retirement certificate: %v", err)
	}
	retirements := []types.IdentityRetirementCertificate{retirement}
	budget, err := ledger.NextPipelineBudget(0, oldConfigID, newConfigID, newMembers, retirements)
	if err != nil {
		t.Fatalf("derive signed W2 runtime successor budget: %v", err)
	}
	authorityState, err := ledgerAuthority.BuildSuccessorState(request, budget, retirements)
	if err != nil {
		t.Fatalf("build W2 runtime successor authority state: %v", err)
	}
	return w2RuntimeAdmissionFixture{
		validator: runtimeActivationAuthorityStateValidator{ledger: ledgerAuthority, gbc: node},
		request:   request, budget: budget, retirements: retirements, authorityState: authorityState,
		store: store, gbcNode: node,
	}
}

func bytesForW2Runtime(value byte) []byte {
	return bytes.Repeat([]byte{value}, sha256.Size)
}

func TestW2RuntimeAuthorityValidatorAcceptsGlobalRetirementWithFreshGBCPrefix(t *testing.T) {
	fixture := w2RuntimeAdmissionFixtureForTest(t)
	if err := fixture.validator.ValidateAuthorityState(fixture.request, fixture.budget, fixture.retirements, fixture.authorityState); err != nil {
		t.Fatalf("runtime global retirement with a fresh certified GBC prefix was rejected: %v", err)
	}
}

func TestW2RuntimeAuthorityValidatorRejectsGBCReloadFailure(t *testing.T) {
	fixture := w2RuntimeAdmissionFixtureForTest(t)
	fixture.store.failLoad = true
	if err := fixture.validator.ValidateAuthorityState(fixture.request, fixture.budget, fixture.retirements, fixture.authorityState); err == nil {
		t.Fatal("runtime authority validator accepted global retirement after durable GBC reload failed")
	}
}

func TestW2RuntimeAuthorityValidatorRejectsTamperedRetirementEvidence(t *testing.T) {
	fixture := w2RuntimeAdmissionFixtureForTest(t)
	tampered := append([]types.IdentityRetirementCertificate(nil), fixture.retirements...)
	tampered[0].EvidenceDigest = append([]byte(nil), tampered[0].EvidenceDigest...)
	tampered[0].EvidenceDigest[0] ^= 0xff
	if err := fixture.validator.ValidateAuthorityState(fixture.request, fixture.budget, tampered, fixture.authorityState); err == nil {
		t.Fatal("runtime authority validator accepted a tampered retirement certificate")
	}
}
