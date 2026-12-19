package gbc

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

type w2FailingNodeStateStore struct{}

func (w2FailingNodeStateStore) Load() (*NodeState, error) {
	return nil, errors.New("W2 injected durable GBC state load failure")
}

func (w2FailingNodeStateStore) Save(NodeState) error {
	return errors.New("W2 injected durable GBC state save failure")
}

func w2DurablePrefixFixture(t *testing.T) (*Node, *MemoryNodeStateStore, reconfig.CertifiedGBCPrefixEvidence, types.IdentityRetirementCertificate) {
	t.Helper()
	committee, err := NewGenesisCommitteeConfig([]uint64{1, 2, 3, 4}, 1)
	if err != nil {
		t.Fatalf("construct W2 committee: %v", err)
	}
	committee.Version = 1
	store := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID:            1,
		NumMembers:        4,
		MemberIDs:         committee.MemberIDs,
		DeploymentVersion: 1,
		Epoch:             1,
		Committee:         &committee,
		VerifyFunc:        defaultVerifyFunc,
	}, nil, store)
	if err != nil {
		t.Fatalf("construct W2 GBC node: %v", err)
	}
	transitionDigest := reconfig.CanonicalTransitionDigest(reconfig.Transition{
		Version: 2, OldConfigID: 1, NewConfigID: 2,
		OldMembers: []uint64{1, 2, 3, 4}, NewMembers: []uint64{2, 3, 4},
	})
	membershipPayload, err := json.Marshal(reconfig.MembershipTransitionPayload{
		Protocol:                 "evolvbft/gbc-membership-transition/v2",
		CommittedBlockHash:       bytes.Repeat([]byte{0x11}, 32),
		ActivationRank:           1,
		ActivationHeight:         1,
		TransitionVersion:        2,
		OldConfigID:              1,
		NewConfigID:              2,
		TransitionDigest:         append([]byte(nil), transitionDigest[:]...),
		TargetValidatorSetDigest: bytes.Repeat([]byte{0x22}, 32),
		Lanes:                    []uint64{0},
		AuthorityStateDigest:     bytes.Repeat([]byte{0x33}, 32),
	})
	if err != nil {
		t.Fatalf("marshal W2 membership payload: %v", err)
	}
	entry := Entry{
		Height:            1,
		View:              0,
		DeploymentVersion: 1,
		Epoch:             1,
		Type:              EntryMembership,
		Payload:           membershipPayload,
		CommitteeVersion:  committee.Version,
		Lane:              GBCLane,
	}
	prepareDigest := digestForEntry(entry)
	commitDigest := commitDigestForEntry(entry)
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		entry.Attestations = append(entry.Attestations, Attestation{
			SignerID: signerID, Phase: AttestationPrepare,
			Signature: pseudoSignature(signerID, prepareDigest),
		})
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{
			SignerID: signerID, Phase: AttestationCommit,
			Signature: pseudoSignature(signerID, commitDigest),
		})
	}
	node.mu.Lock()
	if err := node.applyCommittedEntryLocked(entry); err != nil {
		node.mu.Unlock()
		t.Fatalf("persist W2 committed entry: %v", err)
	}
	node.mu.Unlock()
	height, prefixDigest, err := node.log.CommittedPrefix()
	if err != nil {
		t.Fatalf("read W2 prefix: %v", err)
	}
	commitCertificate, err := node.log.CommitCertificate(entry.Height, 2)
	if err != nil {
		t.Fatalf("build W2 commit certificate: %v", err)
	}
	evidence := reconfig.CertifiedGBCPrefixEvidence{
		Version:               1,
		DeploymentVersion:     1,
		OldConfigID:           1,
		NewConfigID:           2,
		TransitionDigest:      append([]byte(nil), transitionDigest[:]...),
		PrefixHeight:          height,
		PrefixDigest:          append([]byte(nil), prefixDigest[:]...),
		CommitteeVersion:      entry.CommitteeVersion,
		CommitteeDomain:       types.SigningDomain{DeploymentVersion: 1, ConfigID: entry.CommitteeVersion, Epoch: 1, Lane: GBCLane},
		RetirementEntryDigest: append([]byte(nil), commitCertificate.Digest...),
	}
	retirementDigest := evidence.RetirementEvidenceDigest(1)
	retirement := types.IdentityRetirementCertificate{
		DeploymentVersion: 1,
		OldConfigID:       1,
		NewConfigID:       2,
		IdentityID:        1,
		EvidenceDigest:    append([]byte(nil), retirementDigest[:]...),
		IssuerKeyID:       "w2-test-authority",
	}
	return node, store, evidence, retirement
}

func TestW2DurablePrefixVerifierAcceptsFreshCommittedPrefix(t *testing.T) {
	node, _, evidence, retirement := w2DurablePrefixFixture(t)
	if err := node.VerifyCertifiedGBCPrefixEvidence(evidence, retirement); err != nil {
		t.Fatalf("fresh durable GBC prefix was rejected: %v", err)
	}
}

func TestW2DurablePrefixVerifierDerivesFreshTransitionEvidence(t *testing.T) {
	node, _, _, retirement := w2DurablePrefixFixture(t)
	transition := reconfig.Transition{
		Version:     2,
		OldConfigID: 1,
		NewConfigID: 2,
		OldMembers:  []uint64{1, 2, 3, 4},
		NewMembers:  []uint64{2, 3, 4},
	}
	if err := node.VerifyFreshGBCPrefixForTransition(transition, retirement); err != nil {
		t.Fatalf("fresh transition-bound GBC prefix was rejected: %v", err)
	}
	retirement.EvidenceDigest[0] ^= 0xff
	if err := node.VerifyFreshGBCPrefixForTransition(transition, retirement); err == nil {
		t.Fatal("tampered transition retirement certificate was accepted")
	}
}

func TestW2DurablePrefixVerifierRejectsStaleOrSubstitutedEvidence(t *testing.T) {
	node, _, evidence, retirement := w2DurablePrefixFixture(t)
	cases := []struct {
		name   string
		mutate func(*reconfig.CertifiedGBCPrefixEvidence)
	}{
		{name: "prefix-digest", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.PrefixDigest[0] ^= 0xff }},
		{name: "retirement-entry", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.RetirementEntryDigest[0] ^= 0xff }},
		{name: "committee-domain", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.CommitteeDomain.Epoch++ }},
		{name: "transition", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.TransitionDigest[0] ^= 0xff }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := evidence
			mutated.TransitionDigest = append([]byte(nil), evidence.TransitionDigest...)
			mutated.PrefixDigest = append([]byte(nil), evidence.PrefixDigest...)
			mutated.RetirementEntryDigest = append([]byte(nil), evidence.RetirementEntryDigest...)
			tc.mutate(&mutated)
			if err := node.VerifyCertifiedGBCPrefixEvidence(mutated, retirement); err == nil {
				t.Fatalf("substituted %s evidence was accepted", tc.name)
			}
		})
	}
}

func TestW2DurablePrefixVerifierReloadsStateAndRejectsMismatch(t *testing.T) {
	node, store, evidence, retirement := w2DurablePrefixFixture(t)
	state, err := store.Load()
	if err != nil || state == nil {
		t.Fatalf("load W2 state for mutation: state=%v err=%v", state, err)
	}
	state.CommittedEntries[0].Payload = []byte(`{"transition":"substituted"}`)
	if err := store.Save(*state); err != nil {
		t.Fatalf("persist W2 stale-state mutation: %v", err)
	}
	if err := node.VerifyCertifiedGBCPrefixEvidence(evidence, retirement); err == nil {
		t.Fatal("verifier accepted a durable prefix that disagrees with the live node image")
	}
}

func TestW2DurablePrefixVerifierFencesOnStateLoadError(t *testing.T) {
	node, _, evidence, retirement := w2DurablePrefixFixture(t)
	node.stateStore = w2FailingNodeStateStore{}
	if err := node.VerifyCertifiedGBCPrefixEvidence(evidence, retirement); err == nil {
		t.Fatal("verifier accepted GBC evidence after durable state reload failed")
	}
}

func TestW2DurablePrefixVerifierDoesNotMutateEvidence(t *testing.T) {
	node, _, evidence, retirement := w2DurablePrefixFixture(t)
	before := evidence
	before.TransitionDigest = append([]byte(nil), evidence.TransitionDigest...)
	before.PrefixDigest = append([]byte(nil), evidence.PrefixDigest...)
	before.RetirementEntryDigest = append([]byte(nil), evidence.RetirementEntryDigest...)
	_ = node.VerifyCertifiedGBCPrefixEvidence(evidence, retirement)
	if !bytes.Equal(before.TransitionDigest, evidence.TransitionDigest) || !bytes.Equal(before.PrefixDigest, evidence.PrefixDigest) || !bytes.Equal(before.RetirementEntryDigest, evidence.RetirementEntryDigest) {
		t.Fatal("durable prefix verifier mutated caller-owned evidence")
	}
}
