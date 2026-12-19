package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func g0HandoffFenceStatement(oldDomain types.SigningDomain) types.HandoffFenceStatement {
	newDomain := oldDomain
	newDomain.ConfigID++
	newDomain.Epoch++
	digest := sha256.Sum256([]byte("g0/handoff-fence-statement"))
	copyDigest := func() []byte { return append([]byte(nil), digest[:]...) }
	return types.HandoffFenceStatement{
		TransitionVersion:        1,
		ActivationRank:           2,
		ActivationHeight:         3,
		ClosingHeight:            2,
		OldConfigID:              oldDomain.ConfigID,
		NewConfigID:              newDomain.ConfigID,
		OldDomain:                oldDomain,
		NewDomain:                newDomain,
		TransitionDigest:         copyDigest(),
		ClosingQCDigest:          copyDigest(),
		GBCPayloadDigest:         copyDigest(),
		GBCCertificateDigest:     copyDigest(),
		StateRoot:                copyDigest(),
		SnapshotSetDigest:        copyDigest(),
		AuthorityStateDigest:     copyDigest(),
		TargetValidatorSetDigest: copyDigest(),
	}
}

func g0HandoffFencePrivateKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("g0/handoff-fence-signer"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func TestHandoffFenceBlocksEveryProductionActiveConsensusPurpose(t *testing.T) {
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 7, Epoch: 7, Lane: 3}
	privateKey := g0HandoffFencePrivateKey()
	fencePath := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	fenceStore, err := NewFileHandoffFenceStore(fencePath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519ConsensusSignerWithFenceStore(9, oldDomain, privateKey, fenceStore)
	if err != nil {
		t.Fatal(err)
	}

	activePurposes := []types.SigningPurpose{
		types.SigningPurposeProposal,
		types.SigningPurposeVote,
		types.SigningPurposeQC,
		types.SigningPurposeTimeout,
		types.SigningPurposeNewView,
		types.SigningPurposeGBCPrepare,
		types.SigningPurposeGBCCommit,
		types.SigningPurposeRotationAuthoritySeed,
	}
	for _, purpose := range activePurposes {
		if _, err := signer.Sign(purpose, []byte("pre-fence/"+string(purpose))); err != nil {
			t.Fatalf("pre-fence %s signing failed: %v", purpose, err)
		}
	}
	if _, err := signer.FenceAndSign(g0HandoffFenceStatement(oldDomain)); err != nil {
		t.Fatalf("persist handoff fence: %v", err)
	}

	// Reopen the append-only store to exercise the durable restart boundary,
	// rather than relying only on the in-memory signer state.
	restartedStore, err := NewFileHandoffFenceStore(fencePath)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewEd25519ConsensusSignerWithFenceStore(9, oldDomain, privateKey, restartedStore)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := restarted.HandoffFenceRecord(); err != nil || record == nil {
		t.Fatalf("durable handoff fence was not recovered: record=%+v err=%v", record, err)
	}
	for _, purpose := range activePurposes {
		if signature, err := restarted.Sign(purpose, []byte("post-fence/"+string(purpose))); err == nil || len(signature.Signature) != 0 {
			t.Fatalf("post-fence active purpose %s was still signable: signature=%+v err=%v", purpose, signature, err)
		}
	}
}

func TestHandoffFencePreservesNonConsensusSigningAndHistoricalVerification(t *testing.T) {
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 8, Epoch: 8, Lane: 3}
	privateKey := g0HandoffFencePrivateKey()
	signer, err := NewEd25519ConsensusSigner(9, oldDomain, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	registry := NewKeyRegistry(nil)
	if err := registry.InstallGenesis(9, oldDomain, signer.PublicKey()); err != nil {
		t.Fatal(err)
	}
	historicalPayload := []byte("state-sync-witness-before-fence")
	historicalSignature, err := signer.Sign(types.SigningPurposeStateSync, historicalPayload)
	if err != nil {
		t.Fatalf("pre-fence state-sync signing failed: %v", err)
	}
	if _, err := signer.FenceAndSign(g0HandoffFenceStatement(oldDomain)); err != nil {
		t.Fatalf("persist handoff fence: %v", err)
	}

	// GBC synchronization traffic is not a decision vote and must remain
	// available to the historical/non-consensus paths after this fence.
	for _, purpose := range []types.SigningPurpose{types.SigningPurposeGBCSync, types.SigningPurposeGBCSyncResponse, types.SigningPurposeStateSync} {
		if signature, err := signer.Sign(purpose, []byte("post-fence/"+string(purpose))); err != nil || len(signature.Signature) == 0 {
			t.Fatalf("non-consensus purpose %s changed after fence: signature=%+v err=%v", purpose, signature, err)
		}
	}
	if !registry.VerifyHistorical(oldDomain, types.SigningPurposeStateSync, historicalPayload, historicalSignature) {
		t.Fatal("historical state-sync verification changed after handoff fence")
	}
}

func TestFileHandoffFenceReconcilesPostAppendDirectorySyncFailure(t *testing.T) {
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 17, Epoch: 17, Lane: 4}
	statement := g0HandoffFenceStatement(oldDomain)
	digest := types.HandoffFenceStatementDigest(statement)
	record := types.HandoffFenceRecord{
		OldDomain:         oldDomain,
		TransitionVersion: statement.TransitionVersion,
		ActivationRank:    statement.ActivationRank,
		ClosingHeight:     statement.ClosingHeight,
		StatementDigest:   append([]byte(nil), digest[:]...),
	}
	fencePath := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	store, err := NewFileHandoffFenceStore(fencePath)
	if err != nil {
		t.Fatal(err)
	}

	injected := errors.New("injected handoff fence directory sync failure")
	originalSync := store.syncDirectory
	var syncCalls int
	store.syncDirectory = func(path string) error {
		syncCalls++
		if syncCalls == 1 {
			return injected
		}
		return originalSync(path)
	}
	t.Cleanup(func() { store.syncDirectory = originalSync })

	firstErr := store.CompareAndFence(record)
	if firstErr == nil || !errors.Is(firstErr, injected) {
		t.Fatalf("first append should report the injected post-append sync error: %v", firstErr)
	}
	if syncCalls < 2 {
		t.Fatalf("directory sync calls after first append = %d, want initial failure plus reconciliation retry", syncCalls)
	}
	if payload, readErr := os.ReadFile(fencePath); readErr != nil || len(payload) == 0 {
		t.Fatalf("first failed call did not leave the complete durable frame: bytes=%d err=%v", len(payload), readErr)
	}

	// An exact retry may either reconcile and succeed or remain fail-closed, but
	// it must never append a second frame for the same durable record.
	if err := store.CompareAndFence(record); err != nil {
		t.Fatalf("exact retry after reconciliation should be idempotent: %v", err)
	}
	restarted, err := NewFileHandoffFenceStore(fencePath)
	if err != nil {
		t.Fatalf("reopen after post-append failure: %v", err)
	}
	records, err := restarted.LoadAll()
	if err != nil {
		t.Fatalf("replayed journal after post-append failure: %v", err)
	}
	if len(records) != 1 || !handoffFenceRecordsEqual(records[0], record) {
		t.Fatalf("replayed records after post-append failure = %+v, want one exact record", records)
	}
}

func TestActiveConsensusSigningPurposeClassificationIsExplicit(t *testing.T) {
	cases := []struct {
		purpose types.SigningPurpose
		active  bool
	}{
		{types.SigningPurposeProposal, true},
		{types.SigningPurposeVote, true},
		{types.SigningPurposeQC, true},
		{types.SigningPurposeTimeout, true},
		{types.SigningPurposeNewView, true},
		{types.SigningPurposeGBCPrepare, true},
		{types.SigningPurposeGBCCommit, true},
		{types.SigningPurposeRotationAuthoritySeed, true},
		{types.SigningPurposeGBCSync, false},
		{types.SigningPurposeGBCSyncResponse, false},
		{types.SigningPurposeBridge, false},
		{types.SigningPurposeStateSync, false},
		{types.SigningPurposeStateSyncAck, false},
		{types.SigningPurposeHandoffFence, false},
		{types.SigningPurposeActivation, false},
		{types.SigningPurposeEpochKey, false},
		{types.SigningPurposeRecovery, false},
	}
	for _, tc := range cases {
		if got := activeConsensusSigningPurpose(tc.purpose); got != tc.active {
			t.Errorf("activeConsensusSigningPurpose(%q) = %v, want %v", tc.purpose, got, tc.active)
		}
	}
	if !activeConsensusSigningPurpose(types.SigningPurpose("future-unknown-purpose")) {
		t.Fatal("unknown signing purpose did not fail closed into the handoff fence")
	}
}
