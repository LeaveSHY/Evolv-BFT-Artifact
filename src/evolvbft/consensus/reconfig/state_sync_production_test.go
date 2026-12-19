package reconfig

import (
	"fmt"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestVerifyHistoricalStateSyncCertificateRequiresExplicitV2(t *testing.T) {
	legacy := newStateSnapshotFixture(t)
	if verifyHistoricalStateSyncCertificate(legacy.registry, legacy.certificate, []uint64{1, 2, 3, 4}, 3) {
		t.Error("production coordinator accepted a legacy state-sync certificate")
	}

	v2 := newStateSnapshotV2Fixture(t)
	if !verifyHistoricalStateSyncCertificate(v2.registry, v2.certificate, []uint64{1, 2, 3, 4}, 3) {
		t.Fatal("production coordinator rejected a valid V2 state-sync certificate")
	}
}

func TestVerifyHistoricalStateSyncCertificateAcceptsClosedOldDomain(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	if err := fixture.registry.ActivateSuccessorDomain(fixture.snapshot.OldDomain, fixture.snapshot.NewDomain, []uint64{1}); err != nil {
		t.Fatal(err)
	}
	if !verifyHistoricalStateSyncCertificate(fixture.registry, fixture.certificate, []uint64{1, 2, 3, 4}, 3) {
		t.Fatal("historical replay rejected a valid V2 certificate after the old domain closed")
	}
}

func TestLiveStateSyncCertificateRejectsClosedOldDomain(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	if err := fixture.registry.ActivateSuccessorDomain(fixture.snapshot.OldDomain, fixture.snapshot.NewDomain, []uint64{1}); err != nil {
		t.Fatal(err)
	}
	if verifyLiveStateSyncCertificate(fixture.registry, fixture.certificate, []uint64{1, 2, 3, 4}, 3) {
		t.Fatal("live activation accepted a state-sync quorum after the old domain was fenced")
	}
}

func TestProductionV2EnvelopeRejectsContradictoryLegacyAlias(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	candidate := fixture.certificate
	candidate.TargetIdentity = fixture.certificate.V2.Statement.TargetIdentity + 1
	if _, err := candidate.V2Certificate(); err == nil {
		t.Fatal("V2 envelope accepted a contradictory legacy target alias")
	}
}

func TestProductionActivationUsesCanonicalV2BindingsWithoutLegacyEnvelope(t *testing.T) {
	tx := Transition{
		Version: 2, OldConfigID: 10, NewConfigID: 11,
		OldMembers: []uint64{1, 2, 3, 4}, NewMembers: []uint64{1, 2, 3, 4},
		OldDecisionQC: DecisionCertificate{Domain: coordinatorDomain(10, 0), Height: 40},
	}
	certificates := coordinatorStateSyncCertificates(tx, 0, 40, 3)
	for index := range certificates {
		certificates[index].TransitionVersion = 0
		certificates[index].OldConfigID = 0
		certificates[index].NewConfigID = 0
		certificates[index].CommittedHeight = 0
		certificates[index].StateRoot = nil
		certificates[index].SnapshotDigest = nil
		certificates[index].TransitionDigest = nil
		certificates[index].TargetIdentity = 0
		certificates[index].OldDomain = types.SigningDomain{}
		certificates[index].NewDomain = types.SigningDomain{}
		certificates[index].Quorum = 0
		certificates[index].TargetAcknowledgement = types.DomainSignature{}
		certificates[index].Signatures = nil
	}
	if !stateSyncCertificatesValidForMode(certificates, tx, CertifiedFaultBudget{}, func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool {
		return true
	}, true) {
		t.Fatal("production activation rejected canonical V2 bindings without the legacy envelope")
	}
	legacy := newStateSnapshotFixture(t)
	if _, err := stateSyncCertificateViewOf(legacy.certificate, true); err == nil {
		t.Fatal("production activation accepted a legacy-only state-sync envelope")
	}
}

func TestVerifyHistoricalStateSyncCertificateRejectsV2SubstitutionAndReplay(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	base := *fixture.certificate.V2
	cases := map[string]func(*types.StateSyncCertificateV2){
		"statement field substitution": func(certificate *types.StateSyncCertificateV2) {
			certificate.Statement.StateRoot = append([]byte(nil), certificate.Statement.StateRoot...)
			certificate.Statement.StateRoot[0] ^= 1
		},
		"receipt replay": func(certificate *types.StateSyncCertificateV2) {
			certificate.Receipt.RequestID = append([]byte(nil), certificate.Receipt.RequestID...)
			certificate.Receipt.RequestID[0] ^= 1
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			candidate := base
			candidate.Statement = base.Statement
			candidate.Receipt = base.Receipt
			mutate(&candidate)
			if verifyHistoricalStateSyncCertificate(fixture.registry, (types.StateSyncCertificate{}).WithV2(candidate), []uint64{1, 2, 3, 4}, 3) {
				t.Fatal("production coordinator accepted a substituted or replayed V2 tuple")
			}
		})
	}
}

func regeneratedStateSyncRootSubstitution(t *testing.T, base types.StateSyncCertificateV2) types.StateSyncCertificateV2 {
	t.Helper()
	candidate := base
	candidate.Statement.StateRoot = append([]byte(nil), base.Statement.StateRoot...)
	candidate.Statement.StateRoot[0] ^= 1
	witnessPayload, err := types.StateSyncStatementV2SigningBytes(candidate.Statement)
	if err != nil {
		t.Fatal(err)
	}
	candidate.Signatures = make([]types.DomainSignature, 0, len(base.Signatures))
	for _, original := range base.Signatures {
		regenerated, signErr := coordinatorSigner(original.SignerID, candidate.Statement.OldDomain).Sign(types.SigningPurposeStateSync, witnessPayload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		candidate.Signatures = append(candidate.Signatures, regenerated)
	}
	ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(candidate.Statement)
	if err != nil {
		t.Fatal(err)
	}
	acknowledgement, err := coordinatorSigner(candidate.Statement.TargetIdentity, candidate.Statement.NewDomain).Sign(types.SigningPurposeStateSyncAck, ackPayload)
	if err != nil {
		t.Fatal(err)
	}
	candidate.TargetAcknowledgement = acknowledgement
	candidate.Receipt, err = types.NewStateSyncReceiptV2(candidate.Statement, acknowledgement, candidate.Statement.StateRoot, candidate.Statement.SnapshotDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	return candidate
}

func TestHistoricalStateSyncCertificateRejectsCryptographicallySelfConsistentAuthorityTupleSubstitution(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	base := *fixture.certificate.V2
	candidate := regeneratedStateSyncRootSubstitution(t, base)

	// The candidate is intentionally cryptographically self-consistent: all old
	// witness shares, the successor acknowledgement, and the durable receipt
	// were regenerated for the substituted statement.  An unbound verifier
	// therefore accepts it, while the verifier-owned context must reject it.
	if !fixture.registry.VerifyHistoricalStateSyncCertificateV2(candidate, []uint64{1, 2, 3, 4}, base.Quorum) {
		t.Fatal("regenerated substitution was not cryptographically self-consistent")
	}
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion:       base.Statement.TransitionVersion,
		OldConfigID:             base.Statement.OldDomain.ConfigID,
		NewConfigID:             base.Statement.NewDomain.ConfigID,
		OldDomain:               base.Statement.OldDomain,
		NewDomain:               base.Statement.NewDomain,
		TransitionDigest:        append([]byte(nil), base.Statement.TransitionDigest...),
		CommittedHeight:         base.Statement.CommittedHeight,
		CommittedBlockHash:      append([]byte(nil), base.Statement.CommittedBlockHash...),
		StateRoot:               append([]byte(nil), base.Statement.StateRoot...),
		SnapshotStart:           base.Statement.SnapshotStart,
		SnapshotEnd:             base.Statement.SnapshotEnd,
		SnapshotDigest:          append([]byte(nil), base.Statement.SnapshotDigest...),
		PredecessorPrefixDigest: append([]byte(nil), base.Statement.PredecessorPrefixDigest...),
		TargetIdentity:          base.Statement.TargetIdentity,
		RequestID:               append([]byte(nil), base.Statement.RequestID...),
		OldMembers:              []uint64{1, 2, 3, 4},
		ExpectedQuorum:          base.Quorum,
	}
	if fixture.registry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(candidate, context) {
		t.Fatal("cryptographically self-consistent tuple substitution bypassed the authoritative context")
	}
	if fixture.registry.VerifyHistoricalProductionStateSyncCertificateWithAuthorityContext((types.StateSyncCertificate{}).WithV2(candidate), context) {
		t.Fatal("production envelope accepted a cryptographically self-consistent tuple substitution")
	}
}

func TestLiveStateSyncCertificateRejectsCryptographicallySelfConsistentAuthorityTupleSubstitution(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	base := *fixture.certificate.V2
	candidate := regeneratedStateSyncRootSubstitution(t, base)
	if !fixture.registry.VerifyStateSyncCertificateV2(candidate, []uint64{1, 2, 3, 4}, base.Quorum) {
		t.Fatal("regenerated live substitution was not cryptographically self-consistent")
	}
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion:       base.Statement.TransitionVersion,
		OldConfigID:             base.Statement.OldDomain.ConfigID,
		NewConfigID:             base.Statement.NewDomain.ConfigID,
		OldDomain:               base.Statement.OldDomain,
		NewDomain:               base.Statement.NewDomain,
		TransitionDigest:        append([]byte(nil), base.Statement.TransitionDigest...),
		CommittedHeight:         base.Statement.CommittedHeight,
		CommittedBlockHash:      append([]byte(nil), base.Statement.CommittedBlockHash...),
		StateRoot:               append([]byte(nil), base.Statement.StateRoot...),
		SnapshotStart:           base.Statement.SnapshotStart,
		SnapshotEnd:             base.Statement.SnapshotEnd,
		SnapshotDigest:          append([]byte(nil), base.Statement.SnapshotDigest...),
		PredecessorPrefixDigest: append([]byte(nil), base.Statement.PredecessorPrefixDigest...),
		TargetIdentity:          base.Statement.TargetIdentity,
		RequestID:               append([]byte(nil), base.Statement.RequestID...),
		OldMembers:              []uint64{1, 2, 3, 4},
		ExpectedQuorum:          base.Quorum,
	}
	if fixture.registry.VerifyStateSyncCertificateV2WithAuthorityContext(candidate, context) {
		t.Fatal("live verifier accepted a cryptographically self-consistent tuple substitution")
	}
}

func TestStateSyncContextBuilderCannotUseCertificateTupleAsAuthority(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	base := *fixture.certificate.V2
	tx := Transition{
		Version:       base.Statement.TransitionVersion,
		OldConfigID:   base.Statement.OldDomain.ConfigID,
		NewConfigID:   base.Statement.NewDomain.ConfigID,
		OldMembers:    []uint64{1, 2, 3, 4},
		NewMembers:    []uint64{1},
		OldDecisionQC: DecisionCertificate{Domain: base.Statement.OldDomain, Height: base.Statement.CommittedHeight},
	}
	transitionDigest := CanonicalTransitionDigest(tx)
	authoritative := base.Statement
	authoritative.TransitionDigest = append([]byte(nil), transitionDigest[:]...)
	candidate := base
	candidate.Statement = authoritative
	candidate.Statement.StateRoot = append([]byte(nil), authoritative.StateRoot...)
	candidate.Statement.StateRoot[0] ^= 1
	receipt, receiptErr := types.NewStateSyncReceiptV2(candidate.Statement, candidate.TargetAcknowledgement, candidate.Statement.StateRoot, candidate.Statement.SnapshotDigest, true)
	if receiptErr != nil {
		t.Fatal(receiptErr)
	}
	candidate.Receipt = receipt
	certificate := (types.StateSyncCertificate{}).WithV2(candidate)

	// The builder receives only the target selector and reconstructs every
	// statement field from authoritative transition inputs. It has no access to
	// the substituted certificate root, so the candidate must be rejected.
	authoritativeContext := types.StateSyncAuthorityContextV2{
		TransitionVersion:       authoritative.TransitionVersion,
		OldConfigID:             authoritative.OldDomain.ConfigID,
		NewConfigID:             authoritative.NewDomain.ConfigID,
		OldDomain:               authoritative.OldDomain,
		NewDomain:               authoritative.NewDomain,
		TransitionDigest:        append([]byte(nil), authoritative.TransitionDigest...),
		CommittedHeight:         authoritative.CommittedHeight,
		CommittedBlockHash:      append([]byte(nil), authoritative.CommittedBlockHash...),
		StateRoot:               append([]byte(nil), authoritative.StateRoot...),
		SnapshotStart:           authoritative.SnapshotStart,
		SnapshotEnd:             authoritative.SnapshotEnd,
		SnapshotDigest:          append([]byte(nil), authoritative.SnapshotDigest...),
		PredecessorPrefixDigest: append([]byte(nil), authoritative.PredecessorPrefixDigest...),
		TargetIdentity:          authoritative.TargetIdentity,
		RequestID:               append([]byte(nil), authoritative.RequestID...),
		OldMembers:              append([]uint64(nil), tx.OldMembers...),
		ExpectedQuorum:          3,
	}
	contextBuilder := StateSyncAuthorityContextBuilder(func(targetIdentity uint64, _ Transition, _ CertifiedFaultBudget) (types.StateSyncAuthorityContextV2, error) {
		if targetIdentity != authoritativeContext.TargetIdentity {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unexpected target %d", targetIdentity)
		}
		return authoritativeContext, nil
	})
	if stateSyncCertificatesValidForModeWithAuthority([]types.StateSyncCertificate{certificate}, tx, CertifiedFaultBudget{}, func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool {
		return true
	}, true, contextBuilder) {
		t.Fatal("self-consistent substituted tuple bypassed the certificate-independent context")
	}
}

func TestStateSyncCertificateSetRejectsV2TupleDisagreementWithoutAuthorityBuilder(t *testing.T) {
	tx := Transition{
		Version:       2,
		OldConfigID:   10,
		NewConfigID:   11,
		OldMembers:    []uint64{1, 2, 3, 4},
		NewMembers:    []uint64{1, 2},
		OldDecisionQC: DecisionCertificate{Domain: coordinatorDomain(10, 0), Height: 40},
	}
	certificates := coordinatorStateSyncCertificates(tx, 0, 40, 3)
	if len(certificates) != len(tx.NewMembers) {
		t.Fatalf("fixture certificates=%d, want %d", len(certificates), len(tx.NewMembers))
	}

	// Regenerate the complete V2 tuple so the candidate remains structurally
	// valid and cryptographically admissible to the injected certificate
	// validator. The only difference between the two target certificates is the
	// committed block hash, which must nevertheless be one canonical snapshot.
	candidate := certificates[1]
	v2 := *candidate.V2
	v2.Statement = candidate.V2.Statement
	v2.Statement.CommittedBlockHash = append([]byte(nil), v2.Statement.CommittedBlockHash...)
	v2.Statement.CommittedBlockHash[0] ^= 0x01
	ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(v2.Statement)
	if err != nil {
		t.Fatal(err)
	}
	v2.TargetAcknowledgement, err = coordinatorSigner(v2.Statement.TargetIdentity, v2.Statement.NewDomain).Sign(types.SigningPurposeStateSyncAck, ackPayload)
	if err != nil {
		t.Fatal(err)
	}
	v2.Receipt, err = types.NewStateSyncReceiptV2(v2.Statement, v2.TargetAcknowledgement, v2.Statement.StateRoot, v2.Statement.SnapshotDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	witnessPayload, err := types.StateSyncStatementV2SigningBytes(v2.Statement)
	if err != nil {
		t.Fatal(err)
	}
	v2.Signatures = nil
	for _, signerID := range tx.OldMembers[:v2.Quorum] {
		signature, signErr := coordinatorSigner(signerID, v2.Statement.OldDomain).Sign(types.SigningPurposeStateSync, witnessPayload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		v2.Signatures = append(v2.Signatures, signature)
	}
	candidate.V2 = &v2
	certificates[1] = candidate

	validator := func(certificate types.StateSyncCertificate, _ Transition, _ CertifiedFaultBudget) bool {
		v2, err := certificate.V2Certificate()
		return err == nil && types.ValidateStateSyncCertificateV2Shape(v2) == nil
	}
	if stateSyncCertificatesValidForMode(certificates, tx, CertifiedFaultBudget{}, validator, true) {
		t.Fatal("context-free V2 validation accepted target certificates with different canonical tuple fields")
	}
}

func TestProductionActivationRequiresStateSyncAuthorityContextBuilder(t *testing.T) {
	mgr := newProductionActivationManager(baseInstalledConfiguration())
	mgr.SetGBCCertificateValidator(func(GBCCommitCertificate) bool { return true })
	mgr.SetDecisionCertificateValidator(func(DecisionCertificate, []uint64, int, bool) bool { return true })
	mgr.SetStateSyncCertificateValidator(func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool { return true })

	tx := validTransition()
	if err := mgr.Begin(tx); err != nil {
		t.Fatalf("begin transition: %v", err)
	}
	activation := validActivationCertificate()
	if err := mgr.Anchor(tx.Version, activation.GBC); err != nil {
		t.Fatalf("anchor transition: %v", err)
	}
	preparation := Preparation{
		StateSyncCertificates: coordinatorStateSyncCertificates(tx, 0, tx.OldDecisionQC.Height, len(tx.OldMembers)-baseInstalledConfiguration().Budget.Value),
		Bridge:                activation.Bridge,
	}
	if err := mgr.Prepare(tx.Version, preparation); err == nil {
		t.Fatal("strict production activation accepted V2 certificates without an authority context builder")
	}
}
