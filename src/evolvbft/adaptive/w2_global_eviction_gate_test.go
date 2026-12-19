package adaptive

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func w2TransitionDigest(successor []uint64) [32]byte {
	return reconfig.CanonicalTransitionDigest(reconfig.Transition{
		Version:     2,
		OldConfigID: 1,
		NewConfigID: 2,
		OldMembers:  []uint64{1, 2, 3, 4, 5, 6, 7},
		NewMembers:  append([]uint64(nil), successor...),
	})
}

func w2PrefixEvidence(successor []uint64) reconfig.CertifiedGBCPrefixEvidence {
	transitionDigest := w2TransitionDigest(successor)
	entryDigest := sha256.Sum256([]byte("w2-certified-retirement-entry"))
	prefixDigest := sha256.Sum256([]byte("w2-fresh-committed-prefix"))
	return reconfig.CertifiedGBCPrefixEvidence{
		Version:               1,
		DeploymentVersion:     1,
		OldConfigID:           1,
		NewConfigID:           2,
		TransitionDigest:      append([]byte(nil), transitionDigest[:]...),
		PrefixHeight:          11,
		PrefixDigest:          append([]byte(nil), prefixDigest[:]...),
		CommitteeVersion:      1,
		CommitteeDomain:       types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: reconfig.GBCLane},
		RetirementEntryDigest: append([]byte(nil), entryDigest[:]...),
	}
}

func w2RetirementCertificate(t *testing.T, privateKey ed25519.PrivateKey, identityID uint64, prefix reconfig.CertifiedGBCPrefixEvidence) types.IdentityRetirementCertificate {
	t.Helper()
	evidenceDigest := prefix.RetirementEvidenceDigest(identityID)
	certificate := types.IdentityRetirementCertificate{
		DeploymentVersion: 1,
		OldConfigID:       1,
		NewConfigID:       2,
		IdentityID:        identityID,
		EvidenceDigest:    append([]byte(nil), evidenceDigest[:]...),
		IssuerKeyID:       testDeploymentAuthorityKeyID,
	}
	if err := types.SignIdentityRetirementCertificate(&certificate, privateKey); err != nil {
		t.Fatalf("sign W2 retirement certificate: %v", err)
	}
	return certificate
}

func w2RetirementLedger(t *testing.T, proven []uint64) (DeploymentFaultLedger, ed25519.PrivateKey) {
	t.Helper()
	authority, privateKey := testDeploymentFaultAuthority(1)
	ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{{
		InstanceID: 0,
		Members:    []uint64{1, 2, 3, 4, 5, 6, 7},
		Budget:     CertifiedFaultBudget{Value: 1, Version: 1, ProvenByzantine: append([]uint64(nil), proven...)},
	}}, 1, []uint64{101, 102, 103, 104}, 1, 0, authority)
	if err != nil {
		t.Fatalf("construct W2 retirement ledger: %v", err)
	}
	return ledger, privateKey
}

func w2LedgerBytes(t *testing.T, ledger DeploymentFaultLedger) []byte {
	t.Helper()
	payload, err := ledger.MarshalCanonical()
	if err != nil {
		t.Fatalf("marshal W2 ledger: %v", err)
	}
	return payload
}

func w2InstallPrefixGate(t *testing.T, ledger *DeploymentFaultLedger, prefix *reconfig.CertifiedGBCPrefixEvidence, expected reconfig.CertifiedGBCPrefixEvidence, calls *int) {
	t.Helper()
	err := ledger.SetCertifiedGBCPrefixEvidence(prefix, func(actual reconfig.CertifiedGBCPrefixEvidence, certificate types.IdentityRetirementCertificate) error {
		*calls++
		if actual.Version != expected.Version || actual.DeploymentVersion != expected.DeploymentVersion ||
			actual.OldConfigID != expected.OldConfigID || actual.NewConfigID != expected.NewConfigID ||
			actual.PrefixHeight != expected.PrefixHeight || actual.CommitteeVersion != expected.CommitteeVersion ||
			actual.CommitteeDomain != expected.CommitteeDomain ||
			!bytes.Equal(actual.TransitionDigest, expected.TransitionDigest) ||
			!bytes.Equal(actual.PrefixDigest, expected.PrefixDigest) ||
			!bytes.Equal(actual.RetirementEntryDigest, expected.RetirementEntryDigest) {
			return errors.New("W2 verifier observed a stale or substituted GBC prefix")
		}
		expectedDigest := expected.RetirementEvidenceDigest(certificate.IdentityID)
		if !bytes.Equal(certificate.EvidenceDigest, expectedDigest[:]) {
			return errors.New("W2 verifier observed an unbound retirement certificate")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("configure W2 prefix gate: %v", err)
	}
}

func w2StageRetirement(t *testing.T, ledger *DeploymentFaultLedger, successor []uint64, certificate types.IdentityRetirementCertificate) error {
	t.Helper()
	next, err := ledger.NextPipelineBudget(0, 1, 2, successor, []types.IdentityRetirementCertificate{certificate})
	if err != nil {
		return err
	}
	return ledger.ValidateIdentityTransition(0, 1, 2, successor, next, []types.IdentityRetirementCertificate{certificate})
}

func TestW2GlobalRetirementRequiresFreshCertifiedGBCPrefix(t *testing.T) {
	successor := []uint64{2, 3, 4, 5, 6, 7}
	cases := []struct {
		name   string
		mutate func(*reconfig.CertifiedGBCPrefixEvidence)
	}{
		{name: "missing-prefix", mutate: nil},
		{name: "stale-transition", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.OldConfigID = 9 }},
		{name: "tampered-prefix-digest", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.PrefixDigest[0] ^= 0xff }},
		{name: "tampered-committee-domain", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.CommitteeDomain.Lane = 0 }},
		{name: "tampered-retirement-entry", mutate: func(e *reconfig.CertifiedGBCPrefixEvidence) { e.RetirementEntryDigest[0] ^= 0xff }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ledger, privateKey := w2RetirementLedger(t, []uint64{1})
			expected := w2PrefixEvidence(successor)
			certificate := w2RetirementCertificate(t, privateKey, 1, expected)
			var calls int
			var configured *reconfig.CertifiedGBCPrefixEvidence
			if tc.mutate != nil {
				mutated := expected
				mutated.TransitionDigest = append([]byte(nil), expected.TransitionDigest...)
				mutated.PrefixDigest = append([]byte(nil), expected.PrefixDigest...)
				mutated.RetirementEntryDigest = append([]byte(nil), expected.RetirementEntryDigest...)
				tc.mutate(&mutated)
				configured = &mutated
			}
			w2InstallPrefixGate(t, &ledger, configured, expected, &calls)
			before := w2LedgerBytes(t, ledger)
			err := w2StageRetirement(t, &ledger, successor, certificate)
			if err == nil {
				t.Fatalf("%s evidence unexpectedly authorized global retirement", tc.name)
			}
			after := w2LedgerBytes(t, ledger)
			if !bytes.Equal(before, after) {
				t.Fatalf("rejected %s transition mutated the installed ledger", tc.name)
			}
			if tc.name == "missing-prefix" && calls != 0 {
				t.Fatalf("missing prefix reached verifier %d times", calls)
			}
		})
	}
}

func TestW2GlobalRetirementAcceptsVerifiedFreshPrefix(t *testing.T) {
	successor := []uint64{2, 3, 4, 5, 6, 7}
	ledger, privateKey := w2RetirementLedger(t, []uint64{1})
	prefix := w2PrefixEvidence(successor)
	certificate := w2RetirementCertificate(t, privateKey, 1, prefix)
	calls := 0
	w2InstallPrefixGate(t, &ledger, &prefix, prefix, &calls)
	if err := w2StageRetirement(t, &ledger, successor, certificate); err != nil {
		t.Fatalf("verified fresh GBC prefix should authorize retirement: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected one fresh-prefix verifier call, got %d", calls)
	}
	if ledger.GlobalReplicaBudget != 0 || !sameIdentitySet(ledger.GlobalReplicaMembers, successor) {
		t.Fatalf("global retirement recurrence was not applied: budget=%d members=%v", ledger.GlobalReplicaBudget, ledger.GlobalReplicaMembers)
	}
}

func TestW2AdditionAndSiblingRetentionDoNotRequireGlobalPrefix(t *testing.T) {
	t.Run("addition-only", func(t *testing.T) {
		ledger, _ := w2RetirementLedger(t, nil)
		if err := ledger.SetCertifiedGBCPrefixEvidence(nil, nil); err != nil {
			t.Fatal(err)
		}
		successor := []uint64{1, 2, 3, 4, 5, 6, 7, 8}
		next, err := ledger.NextPipelineBudget(0, 1, 2, successor, nil)
		if err != nil {
			t.Fatalf("derive addition-only budget: %v", err)
		}
		if err := ledger.ValidateIdentityTransition(0, 1, 2, successor, next, nil); err != nil {
			t.Fatalf("addition-only transition must not require a retirement prefix: %v", err)
		}
		if ledger.GlobalReplicaBudget != 2 || next.Value != 2 {
			t.Fatalf("addition-only recurrence is wrong: global=%d next=%+v", ledger.GlobalReplicaBudget, next)
		}
	})

	t.Run("sibling-retains-identity", func(t *testing.T) {
		authority, privateKey := testDeploymentFaultAuthority(1)
		ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
			{InstanceID: 0, Members: []uint64{1, 2, 3, 4, 5, 6, 7}, Budget: CertifiedFaultBudget{Value: 1, Version: 1, ProvenByzantine: []uint64{5}}},
			{InstanceID: 1, Members: []uint64{5, 6, 7, 8, 9, 10, 11}, Budget: CertifiedFaultBudget{Value: 1, Version: 1}},
		}, 1, []uint64{101, 102, 103, 104}, 1, 0, authority)
		if err != nil {
			t.Fatalf("construct sibling ledger: %v", err)
		}
		successor := []uint64{1, 2, 3, 4, 6, 7}
		prefix := w2PrefixEvidence(successor)
		certificate := w2RetirementCertificate(t, privateKey, 5, prefix)
		calls := 0
		w2InstallPrefixGate(t, &ledger, &prefix, prefix, &calls)
		next, err := ledger.NextPipelineBudget(0, 1, 2, successor, []types.IdentityRetirementCertificate{certificate})
		if err != nil {
			t.Fatalf("derive sibling-retention budget: %v", err)
		}
		if err := ledger.ValidateIdentityTransition(0, 1, 2, successor, next, []types.IdentityRetirementCertificate{certificate}); err != nil {
			t.Fatalf("sibling-retained identity must not require global prefix verification: %v", err)
		}
		if calls != 0 || ledger.GlobalReplicaBudget != 1 || !containsIdentity(ledger.GlobalReplicaMembers, 5) {
			t.Fatalf("sibling-retained identity was treated as global retirement: calls=%d budget=%d members=%v", calls, ledger.GlobalReplicaBudget, ledger.GlobalReplicaMembers)
		}
	})
}
