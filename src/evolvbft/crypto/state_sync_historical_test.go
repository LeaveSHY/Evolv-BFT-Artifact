package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"testing"

	"evolvbft/evolvbft/types"
)

type historicalStateSyncFixture struct {
	registry    *KeyRegistry
	statement   types.StateSyncStatementV2
	certificate types.StateSyncCertificateV2
	oldMembers  []uint64
	oldPrivate  map[uint64]ed25519.PrivateKey
}

func newHistoricalStateSyncFixture(t *testing.T) historicalStateSyncFixture {
	t.Helper()
	const (
		deployment = uint64(91)
		oldConfig  = uint64(10)
		newConfig  = uint64(11)
		epoch      = uint64(7)
		lane       = uint64(2)
		target     = uint64(4)
	)
	oldDomain := lifecycleDomain(deployment, oldConfig, epoch, lane)
	newDomain := lifecycleDomain(deployment, newConfig, epoch+1, lane)
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	oldMembers := []uint64{1, 2, 3, target}
	oldPrivate := make(map[uint64]ed25519.PrivateKey, len(oldMembers))
	newPrivate := make(map[uint64]ed25519.PrivateKey, len(oldMembers))
	certificates := make([]types.EpochKeyCertificate, 0, len(oldMembers))
	for _, identityID := range oldMembers {
		oldPublic, oldKey, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		oldPrivate[identityID] = oldKey
		if err := registry.InstallGenesis(identityID, oldDomain, oldPublic); err != nil {
			t.Fatalf("install old key %d: %v", identityID, err)
		}

		newPublic, newKey, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		newPrivate[identityID] = newKey
		stateSyncDigest := sha256.Sum256([]byte(fmt.Sprintf("state-sync-%d", identityID)))
		qcDigest := sha256.Sum256([]byte(fmt.Sprintf("authorization-qc-%d", identityID)))
		gbcDigest := sha256.Sum256([]byte(fmt.Sprintf("gbc-anchor-%d", identityID)))
		nonce := sha256.Sum256([]byte(fmt.Sprintf("provisioning-nonce-%d", identityID)))
		certificate := types.EpochKeyCertificate{
			IdentityID:            identityID,
			PublicKey:             newPublic,
			OldDomain:             oldDomain,
			NewDomain:             newDomain,
			RecoveryNonce:         nonce[:],
			StateSyncDigest:       stateSyncDigest[:],
			AuthorizationQCDigest: qcDigest[:],
			GBCDigest:             gbcDigest[:],
			IssuerKeyID:           "deployment-ca",
		}
		if err := types.SignEpochKeyCertificate(&certificate, authorityPrivate); err != nil {
			t.Fatalf("sign successor key certificate %d: %v", identityID, err)
		}
		certificates = append(certificates, certificate)
	}
	if err := registry.InstallSuccessorKeys(certificates); err != nil {
		t.Fatalf("stage successor keys: %v", err)
	}
	if err := registry.ActivateSuccessorDomain(oldDomain, newDomain, oldMembers); err != nil {
		t.Fatalf("activate successor domain: %v", err)
	}

	statement := types.StateSyncStatementV2{
		Version:                 types.StateSyncStatementV2Version,
		TransitionVersion:       12,
		OldDomain:               oldDomain,
		NewDomain:               newDomain,
		TransitionDigest:        stateSyncDigestForTest("transition"),
		CommittedHeight:         19,
		CommittedBlockHash:      stateSyncDigestForTest("committed-block"),
		StateRoot:               stateSyncDigestForTest("state-root"),
		SnapshotDigest:          stateSyncDigestForTest("snapshot"),
		SnapshotStart:           12,
		SnapshotEnd:             19,
		PredecessorPrefixDigest: stateSyncDigestForTest("prefix"),
		TargetIdentity:          target,
		RequestID:               stateSyncDigestForTest("request"),
	}
	statementPayload, err := types.StateSyncStatementV2SigningBytes(statement)
	if err != nil {
		t.Fatal(err)
	}
	witnesses := make([]types.DomainSignature, 0, 3)
	for _, identityID := range oldMembers[:3] {
		witnesses = append(witnesses, signStateSyncV2ForTest(t, identityID, oldDomain, types.SigningPurposeStateSync, statementPayload, oldPrivate[identityID]))
	}
	ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
	if err != nil {
		t.Fatal(err)
	}
	acknowledgement := signStateSyncV2ForTest(t, target, newDomain, types.SigningPurposeStateSyncAck, ackPayload, newPrivate[target])
	receipt, err := types.NewStateSyncReceiptV2(statement, acknowledgement, statement.StateRoot, statement.SnapshotDigest, true)
	if err != nil {
		t.Fatalf("construct durable receipt: %v", err)
	}
	return historicalStateSyncFixture{
		registry: registry, statement: statement,
		certificate: types.StateSyncCertificateV2{
			Statement: statement, Quorum: 3, TargetAcknowledgement: acknowledgement,
			Signatures: witnesses, Receipt: receipt,
		},
		oldMembers: oldMembers, oldPrivate: oldPrivate,
	}
}

func stateSyncDigestForTest(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return digest[:]
}

func signStateSyncV2ForTest(t *testing.T, identityID uint64, domain types.SigningDomain, purpose types.SigningPurpose, payload []byte, privateKey ed25519.PrivateKey) types.DomainSignature {
	t.Helper()
	bytesToSign, err := types.DomainSigningBytes(domain, purpose, payload)
	if err != nil {
		t.Fatal(err)
	}
	return types.DomainSignature{
		SignerID: identityID, Domain: domain, Purpose: purpose,
		Signature: ed25519.Sign(privateKey, bytesToSign),
	}
}

func TestHistoricalStateSyncReplayAcceptsClosedOldDomainWithoutRestoringVoting(t *testing.T) {
	fixture := newHistoricalStateSyncFixture(t)
	for _, identityID := range fixture.oldMembers {
		if fixture.registry.State(identityID, fixture.statement.OldDomain) != types.KeyStateHistoricalOnly {
			t.Fatalf("old identity %d was not fenced to historical-only", identityID)
		}
		if fixture.registry.CanVote(identityID, fixture.statement.OldDomain) {
			t.Fatalf("old identity %d retained live voting authority", identityID)
		}
	}
	if !fixture.registry.VerifyHistoricalStateSyncWitnessQuorumV2(fixture.statement, fixture.certificate.Signatures, fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("historical old-domain witness quorum was rejected")
	}
	if !fixture.registry.VerifyHistoricalStateSyncCertificateV2(fixture.certificate, fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("historical V2 certificate replay was rejected")
	}
	statementPayload, err := types.StateSyncStatementV2SigningBytes(fixture.statement)
	if err != nil {
		t.Fatal(err)
	}
	if fixture.registry.VerifyVoting(fixture.statement.OldDomain, types.SigningPurposeStateSync, statementPayload, fixture.certificate.Signatures[0]) {
		t.Fatal("historical old-domain key regained live authorization")
	}
	if fixture.registry.VerifyStateSyncCertificateV2(fixture.certificate, fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("live state-sync verifier accepted historical-only old-domain keys")
	}
	if !fixture.registry.VerifyHistoricalProductionStateSyncCertificate((types.StateSyncCertificate{}).WithV2(fixture.certificate), fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("historical production envelope replay was rejected")
	}
	if fixture.registry.CanVote(fixture.statement.TargetIdentity, fixture.statement.OldDomain) {
		t.Fatal("historical replay restored old-domain voting authority")
	}
}

func TestHistoricalStateSyncWitnessRejectsEveryStatementTupleSubstitution(t *testing.T) {
	fixture := newHistoricalStateSyncFixture(t)
	mutations := map[string]func(*types.StateSyncStatementV2){
		"version":            func(s *types.StateSyncStatementV2) { s.Version = 1 },
		"transition version": func(s *types.StateSyncStatementV2) { s.TransitionVersion++ },
		"old domain":         func(s *types.StateSyncStatementV2) { s.OldDomain.Lane++ },
		"new domain":         func(s *types.StateSyncStatementV2) { s.NewDomain.Lane++ },
		"transition digest":  func(s *types.StateSyncStatementV2) { s.TransitionDigest[0] ^= 1 },
		"height":             func(s *types.StateSyncStatementV2) { s.CommittedHeight++ },
		"block hash":         func(s *types.StateSyncStatementV2) { s.CommittedBlockHash[0] ^= 1 },
		"state root":         func(s *types.StateSyncStatementV2) { s.StateRoot[0] ^= 1 },
		"snapshot":           func(s *types.StateSyncStatementV2) { s.SnapshotDigest[0] ^= 1 },
		"snapshot start":     func(s *types.StateSyncStatementV2) { s.SnapshotStart++ },
		"snapshot end":       func(s *types.StateSyncStatementV2) { s.SnapshotEnd++ },
		"prefix":             func(s *types.StateSyncStatementV2) { s.PredecessorPrefixDigest[0] ^= 1 },
		"target":             func(s *types.StateSyncStatementV2) { s.TargetIdentity++ },
		"request":            func(s *types.StateSyncStatementV2) { s.RequestID[0] ^= 1 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := fixture.statement
			candidate.TransitionDigest = append([]byte(nil), candidate.TransitionDigest...)
			candidate.CommittedBlockHash = append([]byte(nil), candidate.CommittedBlockHash...)
			candidate.StateRoot = append([]byte(nil), candidate.StateRoot...)
			candidate.SnapshotDigest = append([]byte(nil), candidate.SnapshotDigest...)
			candidate.PredecessorPrefixDigest = append([]byte(nil), candidate.PredecessorPrefixDigest...)
			candidate.RequestID = append([]byte(nil), candidate.RequestID...)
			mutate(&candidate)
			if fixture.registry.VerifyHistoricalStateSyncWitnessQuorumV2(candidate, fixture.certificate.Signatures, fixture.oldMembers, fixture.certificate.Quorum) {
				t.Fatalf("tuple substitution %q was accepted", name)
			}
		})
	}
}

func TestHistoricalStateSyncWitnessRejectsDuplicateOutsiderAndShortQuorum(t *testing.T) {
	fixture := newHistoricalStateSyncFixture(t)
	duplicate := append([]types.DomainSignature(nil), fixture.certificate.Signatures...)
	duplicate = append(duplicate, duplicate[0])
	if fixture.registry.VerifyHistoricalStateSyncWitnessQuorumV2(fixture.statement, duplicate, fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("duplicate old-domain signer was accepted")
	}
	outsider := append([]types.DomainSignature(nil), fixture.certificate.Signatures...)
	outsider[0].SignerID = 99
	if fixture.registry.VerifyHistoricalStateSyncWitnessQuorumV2(fixture.statement, outsider, fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("outsider signer was accepted")
	}
	short := fixture.certificate.Signatures[:fixture.certificate.Quorum-1]
	if fixture.registry.VerifyHistoricalStateSyncWitnessQuorumV2(fixture.statement, short, fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("quorum-short historical certificate was accepted")
	}
}

func TestHistoricalStateSyncReplayRejectsNonDurableReceipt(t *testing.T) {
	fixture := newHistoricalStateSyncFixture(t)
	nonDurable, err := types.NewStateSyncReceiptV2(fixture.statement, fixture.certificate.TargetAcknowledgement, fixture.statement.StateRoot, fixture.statement.SnapshotDigest, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(nonDurable.ReceiptDigest, fixture.certificate.Receipt.ReceiptDigest) {
		t.Fatal("test fixture did not change receipt durability")
	}
	candidate := fixture.certificate
	candidate.Receipt = nonDurable
	if fixture.registry.VerifyHistoricalStateSyncCertificateV2(candidate, fixture.oldMembers, fixture.certificate.Quorum) {
		t.Fatal("non-durable historical receipt was accepted")
	}
}

func TestHistoricalStateSyncAuthorityContextBindsCanonicalTuple(t *testing.T) {
	fixture := newHistoricalStateSyncFixture(t)
	statement := fixture.statement
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion:       statement.TransitionVersion,
		OldConfigID:             statement.OldDomain.ConfigID,
		NewConfigID:             statement.NewDomain.ConfigID,
		OldDomain:               statement.OldDomain,
		NewDomain:               statement.NewDomain,
		TransitionDigest:        append([]byte(nil), statement.TransitionDigest...),
		CommittedHeight:         statement.CommittedHeight,
		CommittedBlockHash:      append([]byte(nil), statement.CommittedBlockHash...),
		StateRoot:               append([]byte(nil), statement.StateRoot...),
		SnapshotStart:           statement.SnapshotStart,
		SnapshotEnd:             statement.SnapshotEnd,
		SnapshotDigest:          append([]byte(nil), statement.SnapshotDigest...),
		PredecessorPrefixDigest: append([]byte(nil), statement.PredecessorPrefixDigest...),
		TargetIdentity:          statement.TargetIdentity,
		RequestID:               append([]byte(nil), statement.RequestID...),
		OldMembers:              append([]uint64(nil), fixture.oldMembers...),
		ExpectedQuorum:          fixture.certificate.Quorum,
	}
	if !fixture.registry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(fixture.certificate, context) {
		t.Fatal("historical certificate rejected with its authoritative context")
	}
	context.RequestID[0] ^= 1
	if fixture.registry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(fixture.certificate, context) {
		t.Fatal("historical certificate accepted after authoritative request-id substitution")
	}
}
