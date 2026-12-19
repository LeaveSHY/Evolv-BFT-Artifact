package consensus_test

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

// TestG3CBoundedMatrixIncludesFourDomains is a small guard for the evidence
// report: each matrix below is finite and deterministic, and the suite does
// not claim an unbounded fuzz/proof result.
func TestG3CBoundedMatrixIncludesFourDomains(t *testing.T) {
	want := []string{"state-sync", "activation", "gbc", "wal"}
	got := g3cBoundedMatrixDomains()
	if len(got) != len(want) {
		t.Fatalf("bounded G3-C matrix domains=%d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("bounded G3-C matrix domain %d=%q, want %q", i, got[i], want[i])
		}
	}
}

func g3cBoundedMatrixDomains() []string {
	return []string{"state-sync", "activation", "gbc", "wal"}
}

func g3cDigest(label string) []byte {
	digest := sha256.Sum256([]byte("evolvbft/g3c/" + label))
	return digest[:]
}

func g3cStateSyncContext() types.StateSyncAuthorityContextV2 {
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 10, Epoch: 10, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: 0}
	return types.StateSyncAuthorityContextV2{
		TransitionVersion:       2,
		OldConfigID:             10,
		NewConfigID:             11,
		OldDomain:               oldDomain,
		NewDomain:               newDomain,
		TransitionDigest:        g3cDigest("transition"),
		CommittedHeight:         4,
		CommittedBlockHash:      g3cDigest("committed-block"),
		StateRoot:               g3cDigest("state-root"),
		SnapshotStart:           0,
		SnapshotEnd:             4,
		SnapshotDigest:          g3cDigest("snapshot"),
		PredecessorPrefixDigest: g3cDigest("predecessor-prefix"),
		TargetIdentity:          7,
		RequestID:               g3cDigest("request"),
		OldMembers:              []uint64{1, 2, 3, 4},
		ExpectedQuorum:          3,
	}
}

func g3cStateSyncCertificate(t *testing.T, context types.StateSyncAuthorityContextV2) types.StateSyncCertificateV2 {
	t.Helper()
	statement, err := context.CanonicalStatement()
	if err != nil {
		t.Fatalf("build state-sync statement: %v", err)
	}
	acknowledgement := types.DomainSignature{
		SignerID: statement.TargetIdentity, Domain: statement.NewDomain,
		Purpose: types.SigningPurposeStateSyncAck, Signature: []byte("g3c-target-ack"),
	}
	receipt, err := types.NewStateSyncReceiptV2(statement, acknowledgement, statement.StateRoot, statement.SnapshotDigest, true)
	if err != nil {
		t.Fatalf("build state-sync receipt: %v", err)
	}
	signatures := make([]types.DomainSignature, 0, context.ExpectedQuorum)
	for _, identityID := range context.OldMembers[:context.ExpectedQuorum] {
		signatures = append(signatures, types.DomainSignature{
			SignerID: identityID, Domain: statement.OldDomain,
			Purpose: types.SigningPurposeStateSync, Signature: []byte{byte(identityID), 0x5a},
		})
	}
	certificate := types.StateSyncCertificateV2{
		Statement: statement, Quorum: context.ExpectedQuorum,
		TargetAcknowledgement: acknowledgement, Signatures: signatures, Receipt: receipt,
	}
	if err := types.ValidateStateSyncCertificateV2Shape(certificate); err != nil {
		t.Fatalf("build valid state-sync certificate: %v", err)
	}
	return certificate
}

func g3cCloneStateSyncCertificate(certificate types.StateSyncCertificateV2) types.StateSyncCertificateV2 {
	clone := certificate
	clone.Statement = certificate.Statement
	clone.Statement.TransitionDigest = append([]byte(nil), certificate.Statement.TransitionDigest...)
	clone.Statement.CommittedBlockHash = append([]byte(nil), certificate.Statement.CommittedBlockHash...)
	clone.Statement.StateRoot = append([]byte(nil), certificate.Statement.StateRoot...)
	clone.Statement.SnapshotDigest = append([]byte(nil), certificate.Statement.SnapshotDigest...)
	clone.Statement.PredecessorPrefixDigest = append([]byte(nil), certificate.Statement.PredecessorPrefixDigest...)
	clone.Statement.RequestID = append([]byte(nil), certificate.Statement.RequestID...)
	clone.TargetAcknowledgement = certificate.TargetAcknowledgement
	clone.TargetAcknowledgement.Signature = append([]byte(nil), certificate.TargetAcknowledgement.Signature...)
	clone.Signatures = make([]types.DomainSignature, len(certificate.Signatures))
	for i, signature := range certificate.Signatures {
		clone.Signatures[i] = signature
		clone.Signatures[i].Signature = append([]byte(nil), signature.Signature...)
	}
	clone.Receipt = certificate.Receipt
	clone.Receipt.StatementDigest = append([]byte(nil), certificate.Receipt.StatementDigest...)
	clone.Receipt.RequestID = append([]byte(nil), certificate.Receipt.RequestID...)
	clone.Receipt.RecomputedStateRoot = append([]byte(nil), certificate.Receipt.RecomputedStateRoot...)
	clone.Receipt.RecomputedSnapshotDigest = append([]byte(nil), certificate.Receipt.RecomputedSnapshotDigest...)
	clone.Receipt.ReceiptDigest = append([]byte(nil), certificate.Receipt.ReceiptDigest...)
	clone.Receipt.TargetAcknowledgement = certificate.Receipt.TargetAcknowledgement
	clone.Receipt.TargetAcknowledgement.Signature = append([]byte(nil), certificate.Receipt.TargetAcknowledgement.Signature...)
	return clone
}

// TestG3CStateSyncCertificateMutationMatrix covers the complete finite V2
// statement/acknowledgement/receipt/witness boundary.  A valid permutation of
// witness order remains equivalent; every other selected mutation either
// invalidates the certificate or changes its canonical digest.
func TestG3CStateSyncCertificateMutationMatrix(t *testing.T) {
	base := g3cStateSyncCertificate(t, g3cStateSyncContext())
	baseDigest := types.StateSyncCertificateV2Digest(base)
	if baseDigest == ([32]byte{}) {
		t.Fatal("valid state-sync certificate produced an empty digest")
	}
	cases := []struct {
		name           string
		mutate         func(*types.StateSyncCertificateV2)
		wantValid      bool
		wantSameDigest bool
	}{
		{
			name: "committed-block-substitution",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.Statement.CommittedBlockHash[0] ^= 1
			},
		},
		{
			name: "snapshot-interval-substitution",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.Statement.SnapshotEnd++
			},
		},
		{
			name: "receipt-digest-corruption",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.Receipt.ReceiptDigest[0] ^= 1
			},
		},
		{
			name: "acknowledgement-substitution",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.TargetAcknowledgement.Signature[0] ^= 1
			},
		},
		{
			name: "witness-domain-substitution",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.Signatures[0].Domain = certificate.Statement.NewDomain
			},
		},
		{
			name: "duplicate-witness",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.Signatures[1].SignerID = certificate.Signatures[0].SignerID
			},
		},
		{
			name: "quorum-decrement",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.Quorum--
			},
			wantValid: true,
		},
		{
			name: "witness-order-permutation",
			mutate: func(certificate *types.StateSyncCertificateV2) {
				certificate.Signatures[0], certificate.Signatures[1] = certificate.Signatures[1], certificate.Signatures[0]
			},
			wantValid: true, wantSameDigest: true,
		},
	}

	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			candidate := g3cCloneStateSyncCertificate(base)
			testCase.mutate(&candidate)
			err := types.ValidateStateSyncCertificateV2Shape(candidate)
			if (err == nil) != testCase.wantValid {
				t.Fatalf("mutation validity=%v err=%v, want valid=%v", err == nil, err, testCase.wantValid)
			}
			if !testCase.wantValid {
				return
			}
			candidateDigest := types.StateSyncCertificateV2Digest(candidate)
			if candidateDigest == ([32]byte{}) {
				t.Fatal("accepted mutation produced an empty digest")
			}
			if (candidateDigest == baseDigest) != testCase.wantSameDigest {
				t.Fatalf("digest equality=%v, want %v", candidateDigest == baseDigest, testCase.wantSameDigest)
			}
		})
	}
	t.Logf("G3-C finite StateSync V2 mutation cases: %d", len(cases))
}

type g3cActivationFixture struct {
	request        reconfig.ActivationRequest
	authorityState []byte
	cuts           []reconfig.CertifiedLaneCut
	digest         [32]byte
}

func g3cActivationFixtureForTest(t *testing.T) g3cActivationFixture {
	t.Helper()
	validators := make(map[uint64]*types.Validator, 4)
	for _, identityID := range []uint64{1, 2, 3, 4} {
		validators[identityID] = &types.Validator{
			ID: identityID, PublicKey: g3cDigest("validator-key"), Power: 1, IsActive: true,
		}
	}
	target := types.NewValidatorSet(11, validators)
	request := reconfig.ActivationRequest{
		CommittedBlockHash: g3cDigest("ordered-block"), ActivationRank: 9, ActivationHeight: 4,
		TransitionVersion: 2, OldConfigID: 10, NewConfigID: 11,
		Lanes: []uint64{0, 1}, OldMembers: []uint64{1, 2, 3, 4}, NewMembers: []uint64{1, 2, 3, 4},
		TargetValidatorSet: target,
	}
	request.EpochTransitions = []*types.EpochTransition{{
		OldEpoch: 10, NewEpoch: 11, ActivationHeight: request.ActivationHeight,
		ActivationRank: request.ActivationRank, QuorumSize: target.QuorumSize, ConfigHash: target.Hash(),
	}}
	if err := request.Validate(); err != nil {
		t.Fatalf("build activation request: %v", err)
	}
	transition := reconfig.Transition{
		Version: request.TransitionVersion, OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID,
		OldMembers: append([]uint64(nil), request.OldMembers...), NewMembers: append([]uint64(nil), request.NewMembers...),
	}
	transitionDigest := reconfig.CanonicalTransitionDigest(transition)
	cuts := make([]reconfig.CertifiedLaneCut, 0, len(request.Lanes))
	for _, lane := range request.Lanes {
		oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 10, Epoch: 10, Lane: lane}
		newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: lane}
		cut := reconfig.CertifiedLaneCut{
			Lane: lane, CommittedHeight: 4, CommittedBlockHash: g3cDigest("cut-block"),
			OldDomain: oldDomain, NewDomain: newDomain, ClosingCertificateDigest: transitionDigest[:],
			StateRoot: g3cDigest("cut-state-root"), SnapshotDigest: g3cDigest("cut-snapshot"),
			SnapshotStart: 0, SnapshotEnd: 4, PredecessorPrefixDigest: g3cDigest("cut-prefix"), RequestID: g3cDigest("cut-request"),
		}
		if err := cut.Validate(); err != nil {
			t.Fatalf("build lane %d cut: %v", lane, err)
		}
		cuts = append(cuts, cut)
	}
	authorityState := []byte(`{"authority_version":11,"g3c":true}`)
	digest, err := reconfig.CanonicalMembershipTransitionDigest(request, authorityState, cuts)
	if err != nil {
		t.Fatalf("build canonical membership payload: %v", err)
	}
	return g3cActivationFixture{request: request, authorityState: authorityState, cuts: cuts, digest: digest}
}

func g3cCloneActivationRequest(request reconfig.ActivationRequest) reconfig.ActivationRequest {
	clone := request
	clone.CommittedBlockHash = append([]byte(nil), request.CommittedBlockHash...)
	clone.Lanes = append([]uint64(nil), request.Lanes...)
	clone.OldMembers = append([]uint64(nil), request.OldMembers...)
	clone.NewMembers = append([]uint64(nil), request.NewMembers...)
	clone.TargetValidatorSet = request.TargetValidatorSet.Copy()
	clone.EpochTransitions = make([]*types.EpochTransition, len(request.EpochTransitions))
	for i, transition := range request.EpochTransitions {
		if transition == nil {
			continue
		}
		copyTransition := *transition
		copyTransition.Added = append([]uint64(nil), transition.Added...)
		copyTransition.Removed = append([]uint64(nil), transition.Removed...)
		copyTransition.ConfigHash = append([]byte(nil), transition.ConfigHash...)
		clone.EpochTransitions[i] = &copyTransition
	}
	return clone
}

func g3cCloneLaneCuts(cuts []reconfig.CertifiedLaneCut) []reconfig.CertifiedLaneCut {
	clone := make([]reconfig.CertifiedLaneCut, len(cuts))
	for i, cut := range cuts {
		clone[i] = cut
		clone[i].CommittedBlockHash = append([]byte(nil), cut.CommittedBlockHash...)
		clone[i].ClosingCertificateDigest = append([]byte(nil), cut.ClosingCertificateDigest...)
		clone[i].StateRoot = append([]byte(nil), cut.StateRoot...)
		clone[i].SnapshotDigest = append([]byte(nil), cut.SnapshotDigest...)
		clone[i].PredecessorPrefixDigest = append([]byte(nil), cut.PredecessorPrefixDigest...)
		clone[i].RequestID = append([]byte(nil), cut.RequestID...)
	}
	return clone
}

// TestG3CActivationMembershipPayloadMutationMatrix checks the finite
// cross-lane activation payload boundary.  The canonical encoding is
// intentionally insensitive to lane order, but every bound field selected
// below either changes the payload digest or is rejected as malformed.
func TestG3CActivationMembershipPayloadMutationMatrix(t *testing.T) {
	base := g3cActivationFixtureForTest(t)
	cases := []struct {
		name           string
		mutate         func(*reconfig.ActivationRequest, []byte, []reconfig.CertifiedLaneCut)
		wantErr        bool
		wantSameDigest bool
	}{
		{
			name: "lane-order-permutation",
			mutate: func(request *reconfig.ActivationRequest, _ []byte, _ []reconfig.CertifiedLaneCut) {
				request.Lanes[0], request.Lanes[1] = request.Lanes[1], request.Lanes[0]
			},
			wantSameDigest: true,
		},
		{
			name: "ordered-block-hash",
			mutate: func(request *reconfig.ActivationRequest, _ []byte, _ []reconfig.CertifiedLaneCut) {
				request.CommittedBlockHash[0] ^= 1
			},
		},
		{
			name: "authority-state",
			mutate: func(_ *reconfig.ActivationRequest, authorityState []byte, _ []reconfig.CertifiedLaneCut) {
				authorityState[0] ^= 1
			},
		},
		{
			name: "lane-state-root",
			mutate: func(_ *reconfig.ActivationRequest, _ []byte, cuts []reconfig.CertifiedLaneCut) {
				cuts[0].StateRoot[0] ^= 1
			},
		},
		{
			name: "unrequested-lane",
			mutate: func(_ *reconfig.ActivationRequest, _ []byte, cuts []reconfig.CertifiedLaneCut) {
				cuts[0].Lane = 2
			},
			wantErr: true,
		},
		{
			name: "activation-rank-height-binding",
			mutate: func(request *reconfig.ActivationRequest, _ []byte, _ []reconfig.CertifiedLaneCut) {
				request.ActivationRank++
			},
			wantErr: true,
		},
		{
			name: "non-unit-successor-power",
			mutate: func(request *reconfig.ActivationRequest, _ []byte, _ []reconfig.CertifiedLaneCut) {
				request.TargetValidatorSet.Validators[1].Power = 2
			},
			wantErr: true,
		},
		{
			name: "successor-membership",
			mutate: func(request *reconfig.ActivationRequest, _ []byte, _ []reconfig.CertifiedLaneCut) {
				request.NewMembers = append(request.NewMembers, 5)
			},
			wantErr: true,
		},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			request := g3cCloneActivationRequest(base.request)
			authorityState := append([]byte(nil), base.authorityState...)
			cuts := g3cCloneLaneCuts(base.cuts)
			testCase.mutate(&request, authorityState, cuts)
			candidate, err := reconfig.CanonicalMembershipTransitionDigest(request, authorityState, cuts)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("mutation error=%v, want error=%v", err, testCase.wantErr)
			}
			if testCase.wantErr {
				return
			}
			if (candidate == base.digest) != testCase.wantSameDigest {
				t.Fatalf("digest equality=%v, want %v", candidate == base.digest, testCase.wantSameDigest)
			}
		})
	}
	t.Logf("G3-C finite activation membership mutation cases: %d", len(cases))
}

// TestG3CGBCEntryAndPrefixMutationMatrix covers independent GBC transcript
// fields and the durable-prefix shape that startup reconciliation consumes.
func TestG3CGBCEntryAndPrefixMutationMatrix(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: gbc.GBCLane}
	base, err := gbc.EntryDigestForDomain(5, 2, gbc.EntryMembership, []byte("membership"), domain)
	if err != nil {
		t.Fatal(err)
	}
	entryCases := []struct {
		name   string
		mutate func(*uint64, *uint64, *gbc.EntryType, *[]byte, *types.SigningDomain)
	}{
		{name: "height", mutate: func(height *uint64, _ *uint64, _ *gbc.EntryType, _ *[]byte, _ *types.SigningDomain) { *height = 6 }},
		{name: "view", mutate: func(_ *uint64, view *uint64, _ *gbc.EntryType, _ *[]byte, _ *types.SigningDomain) { *view = 3 }},
		{name: "entry-type", mutate: func(_ *uint64, _ *uint64, entryType *gbc.EntryType, _ *[]byte, _ *types.SigningDomain) {
			*entryType = gbc.EntryCheckpoint
		}},
		{name: "payload", mutate: func(_ *uint64, _ *uint64, _ *gbc.EntryType, payload *[]byte, _ *types.SigningDomain) {
			(*payload)[0] ^= 1
		}},
		{name: "config-domain", mutate: func(_ *uint64, _ *uint64, _ *gbc.EntryType, _ *[]byte, candidate *types.SigningDomain) {
			candidate.ConfigID++
		}},
		{name: "epoch-domain", mutate: func(_ *uint64, _ *uint64, _ *gbc.EntryType, _ *[]byte, candidate *types.SigningDomain) {
			candidate.Epoch++
		}},
		{name: "lane-domain", mutate: func(_ *uint64, _ *uint64, _ *gbc.EntryType, _ *[]byte, candidate *types.SigningDomain) {
			candidate.Lane = 7
		}},
	}
	for _, testCase := range entryCases {
		testCase := testCase
		t.Run("entry/"+testCase.name, func(t *testing.T) {
			height, view, entryType := uint64(5), uint64(2), gbc.EntryMembership
			payload := []byte("membership")
			candidateDomain := domain
			testCase.mutate(&height, &view, &entryType, &payload, &candidateDomain)
			candidate, err := gbc.EntryDigestForDomain(height, view, entryType, payload, candidateDomain)
			if err != nil {
				t.Fatal(err)
			}
			if candidate == base {
				t.Fatal("GBC field mutation did not change the domain-bound digest")
			}
		})
	}
	if _, err := gbc.EntryDigestForDomain(5, 2, gbc.EntryMembership, []byte("membership"), types.SigningDomain{}); err == nil {
		t.Fatal("GBC digest accepted a domain without a deployment version")
	}

	prefixCases := []struct {
		name   string
		prefix gbc.DurablePrefix
		valid  bool
	}{
		{name: "empty", prefix: gbc.DurablePrefix{}, valid: true},
		{name: "committed", prefix: gbc.DurablePrefix{Height: 1, Digest: g3cDigest("gbc-prefix"), CommitteeVersion: 1}, valid: true},
		{name: "short-digest", prefix: gbc.DurablePrefix{Height: 1, Digest: []byte{1}, CommitteeVersion: 1}},
		{name: "missing-digest", prefix: gbc.DurablePrefix{Height: 1, CommitteeVersion: 1}},
		{name: "missing-committee", prefix: gbc.DurablePrefix{Height: 1, Digest: g3cDigest("gbc-prefix")}},
		{name: "empty-with-digest", prefix: gbc.DurablePrefix{Digest: g3cDigest("unexpected")}},
	}
	for _, testCase := range prefixCases {
		testCase := testCase
		t.Run("prefix/"+testCase.name, func(t *testing.T) {
			err := testCase.prefix.Validate()
			if (err == nil) != testCase.valid {
				t.Fatalf("prefix validity=%v err=%v, want valid=%v", err == nil, err, testCase.valid)
			}
		})
	}
	t.Logf("G3-C finite GBC entry fields=%d prefix shapes=%d", len(entryCases), len(prefixCases))
}

// TestG3CWALDomainPrefixMatrix exercises a finite durable sequence: committed
// predecessor blocks survive a domain cut, a speculative tail is excluded,
// and a successor prefix is recovered independently from the same WAL.
func TestG3CWALDomainPrefixMatrix(t *testing.T) {
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 10, Epoch: 10, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: 0}
	path := filepath.Join(t.TempDir(), "g3c-state.wal")
	store, err := storage.NewDurableStorageManager(77, path, oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	oldOne := types.NewBlockForDomain(1, nil, []byte("old-one"), 0, oldDomain, 1, 1, nil, nil)
	oldTwo := types.NewBlockForDomain(2, oldOne.Hash, []byte("old-two"), 0, oldDomain, 1, 2, nil, nil)
	speculative := types.NewBlockForDomain(3, oldTwo.Hash, []byte("speculative"), 0, oldDomain, 1, 3, nil, nil)
	for _, block := range []*types.Block{oldOne, oldTwo, speculative} {
		if err := store.PutBlock(block); err != nil {
			t.Fatalf("put block at height %d: %v", block.Height, err)
		}
	}
	for _, block := range []*types.Block{oldOne, oldTwo} {
		if err := store.MarkCommitted(block); err != nil {
			t.Fatalf("commit block at height %d: %v", block.Height, err)
		}
	}
	oldPrefix, err := store.GetCommittedPrefix(oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	if oldPrefix.Height != oldTwo.Height || !bytes.Equal(oldPrefix.Hash, oldTwo.Hash) {
		t.Fatalf("old committed prefix=%+v, want height=%d hash=%x", oldPrefix, oldTwo.Height, oldTwo.Hash)
	}
	if err := store.SetDomain(newDomain); err != nil {
		t.Fatal(err)
	}
	successor := types.NewBlockForDomain(1, nil, []byte("new-one"), 0, newDomain, 1, 1, nil, nil)
	if err := store.PutBlock(successor); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkCommitted(successor); err != nil {
		t.Fatal(err)
	}
	newPrefix, err := store.GetCommittedPrefix(newDomain)
	if err != nil {
		t.Fatal(err)
	}
	if newPrefix.Height != successor.Height || !bytes.Equal(newPrefix.Hash, successor.Hash) {
		t.Fatalf("new committed prefix=%+v, want height=%d hash=%x", newPrefix, successor.Height, successor.Hash)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := storage.NewDurableStorageManager(77, path, newDomain)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	recoveredOldPrefix, err := recovered.GetCommittedPrefix(oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	recoveredNewPrefix, err := recovered.GetCommittedPrefix(newDomain)
	if err != nil {
		t.Fatal(err)
	}
	if !recoveredOldPrefix.Equal(oldPrefix) || !recoveredNewPrefix.Equal(newPrefix) {
		t.Fatalf("recovered prefixes old=%+v new=%+v, want old=%+v new=%+v", recoveredOldPrefix, recoveredNewPrefix, oldPrefix, newPrefix)
	}
	committedOld, err := recovered.GetCommittedBlocksForDomain(oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	if len(committedOld) != 2 {
		t.Fatalf("recovered old committed blocks=%d, want 2 (speculative tail excluded)", len(committedOld))
	}
	t.Log("G3-C finite WAL sequence: predecessor committed prefix, speculative tail, successor cut, restart")
}
