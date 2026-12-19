package types

import (
	"bytes"
	"testing"
)

func testStateSyncStatementV2() StateSyncStatementV2 {
	return StateSyncStatementV2{
		Version: StateSyncStatementV2Version, TransitionVersion: 7,
		OldDomain:        SigningDomain{DeploymentVersion: 3, ConfigID: 10, Epoch: 4, Lane: 2},
		NewDomain:        SigningDomain{DeploymentVersion: 3, ConfigID: 11, Epoch: 5, Lane: 2},
		TransitionDigest: bytes.Repeat([]byte{0x10}, 32), CommittedHeight: 42,
		CommittedBlockHash: bytes.Repeat([]byte{0x20}, 32), StateRoot: bytes.Repeat([]byte{0x30}, 32),
		SnapshotDigest: bytes.Repeat([]byte{0x40}, 32), SnapshotStart: 17, SnapshotEnd: 42,
		PredecessorPrefixDigest: bytes.Repeat([]byte{0x50}, 32), TargetIdentity: 9,
		RequestID: bytes.Repeat([]byte{0x60}, 32),
	}
}

func testStateSyncV2Signature(id uint64, domain SigningDomain, purpose SigningPurpose, marker byte) DomainSignature {
	return DomainSignature{SignerID: id, Domain: domain, Purpose: purpose, Signature: bytes.Repeat([]byte{marker}, 64)}
}

func TestStateSyncStatementV2CanonicalTranscriptBindsEveryField(t *testing.T) {
	base := testStateSyncStatementV2()
	original, err := StateSyncStatementV2SigningBytes(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(original) == 0 || StateSyncStatementV2Digest(base) == ([32]byte{}) {
		t.Fatal("valid V2 statement produced no canonical commitment")
	}

	mutations := map[string]func(*StateSyncStatementV2){
		"version":            func(s *StateSyncStatementV2) { s.Version = 1 },
		"transition version": func(s *StateSyncStatementV2) { s.TransitionVersion++ },
		"old configuration":  func(s *StateSyncStatementV2) { s.OldDomain.ConfigID-- },
		"new configuration":  func(s *StateSyncStatementV2) { s.NewDomain.ConfigID++ },
		"old epoch":          func(s *StateSyncStatementV2) { s.OldDomain.Epoch-- },
		"new epoch":          func(s *StateSyncStatementV2) { s.NewDomain.Epoch++ },
		"deployment": func(s *StateSyncStatementV2) {
			s.OldDomain.DeploymentVersion++
			s.NewDomain.DeploymentVersion++
		},
		"lane": func(s *StateSyncStatementV2) {
			s.OldDomain.Lane++
			s.NewDomain.Lane++
		},
		"transition":         func(s *StateSyncStatementV2) { s.TransitionDigest[0] ^= 1 },
		"committed height":   func(s *StateSyncStatementV2) { s.CommittedHeight++ },
		"block hash":         func(s *StateSyncStatementV2) { s.CommittedBlockHash[0] ^= 1 },
		"state root":         func(s *StateSyncStatementV2) { s.StateRoot[0] ^= 1 },
		"snapshot digest":    func(s *StateSyncStatementV2) { s.SnapshotDigest[0] ^= 1 },
		"snapshot start":     func(s *StateSyncStatementV2) { s.SnapshotStart-- },
		"snapshot end":       func(s *StateSyncStatementV2) { s.SnapshotEnd++ },
		"predecessor prefix": func(s *StateSyncStatementV2) { s.PredecessorPrefixDigest[0] ^= 1 },
		"target":             func(s *StateSyncStatementV2) { s.TargetIdentity++ },
		"request":            func(s *StateSyncStatementV2) { s.RequestID[0] ^= 1 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := testStateSyncStatementV2()
			mutate(&candidate)
			if name == "version" {
				if _, err := StateSyncStatementV2SigningBytes(candidate); err == nil {
					t.Fatal("invalid statement version was accepted")
				}
				return
			}
			encoded, err := StateSyncStatementV2SigningBytes(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(original, encoded) || StateSyncStatementV2Digest(candidate) == StateSyncStatementV2Digest(base) {
				t.Fatal("field substitution did not change the canonical commitment")
			}
		})
	}

	alias := base
	alias.Version = 0
	alias.StatementVersion = StateSyncStatementV2Version
	alias.BlockHash = append([]byte(nil), base.CommittedBlockHash...)
	alias.CommittedBlockHash = nil
	alias.SnapshotStartHeight = base.SnapshotStart
	alias.SnapshotEndHeight = base.SnapshotEnd
	alias.SnapshotStart, alias.SnapshotEnd = 0, 0
	if _, err := StateSyncStatementV2SigningBytes(alias); err != nil {
		t.Fatalf("compatible V2 aliases were rejected: %v", err)
	}
	alias.CommittedBlockHash = append([]byte(nil), base.CommittedBlockHash...)
	alias.BlockHash[0] ^= 1
	if _, err := StateSyncStatementV2SigningBytes(alias); err == nil {
		t.Fatal("conflicting block-hash aliases were accepted")
	}
}

func TestStateSyncV2RejectsIncompleteAndMixedStatements(t *testing.T) {
	for name, mutate := range map[string]func(*StateSyncStatementV2){
		"transition version": func(s *StateSyncStatementV2) { s.TransitionVersion = 0 },
		"deployment":         func(s *StateSyncStatementV2) { s.NewDomain.DeploymentVersion++ },
		"lane":               func(s *StateSyncStatementV2) { s.NewDomain.Lane++ },
		"configuration":      func(s *StateSyncStatementV2) { s.NewDomain.ConfigID = s.OldDomain.ConfigID },
		"epoch rollback":     func(s *StateSyncStatementV2) { s.NewDomain.Epoch = s.OldDomain.Epoch - 1 },
		"transition digest":  func(s *StateSyncStatementV2) { s.TransitionDigest = nil },
		"block hash":         func(s *StateSyncStatementV2) { s.CommittedBlockHash = nil },
		"state root":         func(s *StateSyncStatementV2) { s.StateRoot = nil },
		"snapshot digest":    func(s *StateSyncStatementV2) { s.SnapshotDigest = nil },
		"predecessor prefix": func(s *StateSyncStatementV2) { s.PredecessorPrefixDigest = nil },
		"request":            func(s *StateSyncStatementV2) { s.RequestID = nil },
		"reversed interval":  func(s *StateSyncStatementV2) { s.SnapshotStart = s.SnapshotEnd + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := testStateSyncStatementV2()
			mutate(&candidate)
			if _, err := StateSyncStatementV2SigningBytes(candidate); err == nil {
				t.Fatal("incomplete or mixed-context statement produced signing bytes")
			}
			if _, err := StateSyncStatementV2AcknowledgementSigningBytes(candidate); err == nil {
				t.Fatal("incomplete or mixed-context statement produced acknowledgement bytes")
			}
		})
	}
}

func TestStateSyncV2CanonicalTranscriptAllowsZeroBasedTargetIdentity(t *testing.T) {
	statement := testStateSyncStatementV2()
	statement.TargetIdentity = 0
	acknowledgement := testStateSyncV2Signature(0, statement.NewDomain, SigningPurposeStateSyncAck, 0xa0)

	if _, err := StateSyncStatementV2SigningBytes(statement); err != nil {
		t.Fatalf("zero-based target identity was rejected: %v", err)
	}
	if _, err := StateSyncStatementV2AcknowledgementSigningBytes(statement); err != nil {
		t.Fatalf("zero-based target acknowledgement payload was rejected: %v", err)
	}
	receipt, err := NewStateSyncReceiptV2(statement, acknowledgement, statement.StateRoot, statement.SnapshotDigest, true)
	if err != nil {
		t.Fatalf("zero-based target receipt was rejected: %v", err)
	}
	certificate := StateSyncCertificateV2{
		Statement: statement, Quorum: 2, TargetAcknowledgement: acknowledgement, Receipt: receipt,
		Signatures: []DomainSignature{
			testStateSyncV2Signature(1, statement.OldDomain, SigningPurposeStateSync, 1),
			testStateSyncV2Signature(2, statement.OldDomain, SigningPurposeStateSync, 2),
		},
	}
	if err := ValidateStateSyncCertificateV2Shape(certificate); err != nil {
		t.Fatalf("zero-based target certificate was rejected: %v", err)
	}
	if StateSyncCertificateV2Digest(certificate) == ([32]byte{}) {
		t.Fatal("zero-based target certificate produced no canonical digest")
	}
}

func TestStateSyncReceiptV2BindsStatementRootsAndDurableAcknowledgement(t *testing.T) {
	statement := testStateSyncStatementV2()
	ack := testStateSyncV2Signature(statement.TargetIdentity, statement.NewDomain, SigningPurposeStateSyncAck, 0xa1)
	receipt, err := NewStateSyncReceiptV2(statement, ack, statement.StateRoot, statement.SnapshotDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.ValidateFor(statement); err != nil {
		t.Fatal(err)
	}
	if StateSyncReceiptV2Digest(receipt) == ([32]byte{}) {
		t.Fatal("valid receipt produced no digest")
	}

	for name, mutate := range map[string]func(*StateSyncReceiptV2){
		"statement digest":    func(r *StateSyncReceiptV2) { r.StatementDigest[0] ^= 1 },
		"request":             func(r *StateSyncReceiptV2) { r.RequestID[0] ^= 1 },
		"recomputed root":     func(r *StateSyncReceiptV2) { r.RecomputedStateRoot[0] ^= 1 },
		"recomputed snapshot": func(r *StateSyncReceiptV2) { r.RecomputedSnapshotDigest[0] ^= 1 },
		"ack signature":       func(r *StateSyncReceiptV2) { r.TargetAcknowledgement.Signature[0] ^= 1 },
		"receipt digest":      func(r *StateSyncReceiptV2) { r.ReceiptDigest[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := cloneStateSyncReceiptV2(receipt)
			mutate(&candidate)
			if err := candidate.ValidateFor(statement); err == nil {
				t.Fatal("mutated durable receipt was accepted")
			}
		})
	}
	if !bytes.Equal(receipt.TargetAcknowledgement.Signature, ack.Signature) {
		t.Fatal("receipt constructor did not preserve target signature")
	}
}

func TestStateSyncV2ReplayGuardRejectsConflictingRequestReuse(t *testing.T) {
	guard := NewStateSyncReplayGuard()
	statement := testStateSyncStatementV2()
	if err := guard.Register(statement); err != nil {
		t.Fatal(err)
	}
	if err := guard.Register(statement); err != nil {
		t.Fatalf("exact replay should be idempotent: %v", err)
	}
	conflicting := testStateSyncStatementV2()
	conflicting.StateRoot[0] ^= 1
	if err := guard.Register(conflicting); err == nil {
		t.Fatal("same request identity with a different statement was accepted")
	}
	otherTarget := testStateSyncStatementV2()
	otherTarget.TargetIdentity++
	if StateSyncStatementV2ReplayDigest(otherTarget) == StateSyncStatementV2ReplayDigest(statement) {
		t.Fatal("replay identity did not bind target identity")
	}
}

func TestStateSyncCertificateV2ShapeRequiresReceiptAndDistinctWitnesses(t *testing.T) {
	statement := testStateSyncStatementV2()
	ack := testStateSyncV2Signature(statement.TargetIdentity, statement.NewDomain, SigningPurposeStateSyncAck, 0xb1)
	receipt, err := NewStateSyncReceiptV2(statement, ack, statement.StateRoot, statement.SnapshotDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	certificate := StateSyncCertificateV2{
		Statement: statement, Quorum: 2, TargetAcknowledgement: ack, Receipt: receipt,
		Signatures: []DomainSignature{
			testStateSyncV2Signature(1, statement.OldDomain, SigningPurposeStateSync, 1),
			testStateSyncV2Signature(2, statement.OldDomain, SigningPurposeStateSync, 2),
		},
	}
	if err := ValidateStateSyncCertificateV2Shape(certificate); err != nil {
		t.Fatal(err)
	}
	envelope := (StateSyncCertificate{}).WithV2(certificate)
	if !envelope.IsProductionV2() || ValidateStateSyncCertificateV2(envelope) != nil {
		t.Fatal("explicit V2 certificate envelope was not recognized")
	}
	certificate.Signatures[1].SignerID = certificate.Signatures[0].SignerID
	if err := ValidateStateSyncCertificateV2Shape(certificate); err == nil {
		t.Fatal("duplicate old-domain witness was accepted")
	}
}
