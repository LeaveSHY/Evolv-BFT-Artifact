package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func safetyTestDomain(epoch, lane uint64) types.SigningDomain {
	return types.SigningDomain{DeploymentVersion: 7, ConfigID: epoch, Epoch: epoch, Lane: lane}
}

func safetyTestQC(domain types.SigningDomain, view uint64, label string) *types.QuorumCertificate {
	digest := sha256.Sum256([]byte(label))
	qc := types.NewQuorumCertificateForDomain(digest[:], view, domain, types.PhasePrepare)
	qc.Signatures = map[uint64][]byte{1: []byte("signature")}
	qc.NumSignatures = 1
	return qc
}

func TestFileConsensusSafetyStoreRejectsDoubleSignAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-0-safety.jsonl")
	domain := safetyTestDomain(1, 0)
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(9, domain); err != nil {
		t.Fatal(err)
	}
	first := sha256.Sum256([]byte("vote-a"))
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, 4, first[:]); err != nil {
		t.Fatalf("reserve first vote: %v", err)
	}
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, 4, first[:]); err != nil {
		t.Fatalf("exact replay must be idempotent: %v", err)
	}

	restarted, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := restarted.Load()
	if err != nil {
		t.Fatalf("reload journal: %v", err)
	}
	if state == nil || state.HighestSignedVote == nil || state.HighestSignedVote.View != 4 || !bytes.Equal(state.HighestSignedVote.PayloadDigest, first[:]) {
		t.Fatalf("durable vote reservation was not recovered: %+v", state)
	}
	conflict := sha256.Sum256([]byte("vote-b"))
	if err := restarted.ReserveStatement(domain, types.SigningPurposeVote, 4, conflict[:]); err == nil {
		t.Fatal("conflicting same-view vote survived restart")
	}
	if err := restarted.ReserveStatement(domain, types.SigningPurposeVote, 3, first[:]); err == nil {
		t.Fatal("stale vote survived restart")
	}
}

func TestFileConsensusSafetyStoreRefreshesAcrossIndependentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-0-safety.jsonl")
	domain := safetyTestDomain(1, 0)
	left, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := left.InitializeGenesis(9, domain); err != nil {
		t.Fatal(err)
	}
	right, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := right.Load(); err != nil {
		t.Fatal(err)
	}
	leftDigest := sha256.Sum256([]byte("left-vote"))
	if err := left.ReserveStatement(domain, types.SigningPurposeVote, 8, leftDigest[:]); err != nil {
		t.Fatal(err)
	}
	rightDigest := sha256.Sum256([]byte("right-vote"))
	if err := right.ReserveStatement(domain, types.SigningPurposeVote, 8, rightDigest[:]); err == nil {
		t.Fatal("independent writer signed from a stale safety-state cache")
	}
}

func TestFileConsensusSafetyStoreRecoversOnlyCompleteFsyncedPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-0-safety.jsonl")
	domain := safetyTestDomain(1, 0)
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(3, domain); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("proposal"))
	if err := store.ReserveStatement(domain, types.SigningPurposeProposal, 2, digest[:]); err != nil {
		t.Fatal(err)
	}
	complete, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"sequence":3,"state":`)); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := restarted.Load()
	if err != nil {
		t.Fatalf("recover complete prefix: %v", err)
	}
	if state == nil || state.HighestSignedProposal == nil || state.HighestSignedProposal.View != 2 {
		t.Fatalf("complete prefix was not recovered: %+v", state)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != complete.Size() {
		t.Fatalf("torn suffix was not truncated: got=%d want=%d", after.Size(), complete.Size())
	}
}

func TestConsensusSafetyStoreRetainsLockAndRejectsRegressingSuccessorAnchor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-0-safety.jsonl")
	domain := safetyTestDomain(1, 0)
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(4, domain); err != nil {
		t.Fatal(err)
	}
	high := safetyTestQC(domain, 5, "high")
	locked := safetyTestQC(domain, 4, "locked")
	commit := safetyTestQC(domain, 3, "commit")
	if err := store.AdvanceQCs(domain, high, locked, commit, 10); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := restarted.LoadDomain(domain)
	if err != nil {
		t.Fatal(err)
	}
	if state == nil || state.LockedQC == nil || state.LockedQC.View != 4 || state.LastCommittedHeight != 10 {
		t.Fatalf("lock/commit watermark was not recovered: %+v", state)
	}
	bt := NewBlockTreeWithDomain(storage.NewStorageManager(4), NewExecutor(types.NewValidatorSet(1, map[uint64]*types.Validator{4: {ID: 4, Power: 1, IsActive: true}})), domain)
	if err := bt.AttachConsensusSafetyStore(restarted, 4, *state); err != nil {
		t.Fatal(err)
	}
	conflicting := types.NewBlockForDomain(11, bytes.Repeat([]byte{0xEE}, sha256.Size), []byte("conflict"), 5, domain, 4, 11, safetyTestQC(domain, 3, "other"), nil)
	if bt.SafeNode(conflicting) {
		t.Fatal("restart lost the prepared lock and admitted a conflicting branch")
	}

	successor := safetyTestDomain(2, 0)
	anchor := sha256.Sum256([]byte("successor-anchor"))
	if _, err := restarted.InstallCertifiedDomain(4, successor, anchor[:], 9); err == nil {
		t.Fatal("successor anchor regressed below the durable committed prefix")
	}
	if _, err := restarted.InstallCertifiedDomain(4, successor, anchor[:], 10); err != nil {
		t.Fatalf("non-regressing successor anchor rejected: %v", err)
	}
}

type rejectingConsensusSafetyStore struct {
	*MemoryConsensusSafetyStore
	err error
}

func (s *rejectingConsensusSafetyStore) ReserveStatement(types.SigningDomain, types.SigningPurpose, any, []byte) error {
	return s.err
}

func TestDurableSafetyFenceCannotBeClearedByActivationUnfence(t *testing.T) {
	engine := &Engine{
		allowLegacyExperimentKeys: true,
		consensusSafetyStore: &rejectingConsensusSafetyStore{
			MemoryConsensusSafetyStore: NewMemoryConsensusSafetyStore(),
			err:                        errors.New("injected fsync failure"),
		},
	}
	domain := safetyTestDomain(1, 0)
	if err := engine.reserveConsensusStatement(types.SigningPurposeVote, domain, 1, []byte("vote")); err == nil {
		t.Fatal("injected durable write failure was accepted")
	}
	if !engine.VotingFenced() || engine.ConsensusSafetyReady() {
		t.Fatal("durable write failure did not fence signing")
	}
	engine.UnfenceVoting()
	if !engine.VotingFenced() {
		t.Fatal("activation unfence cleared an independent durable-safety failure")
	}
}

func TestFileConsensusSafetyStoreRejectsPreExistingEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "safety.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(1, safetyTestDomain(1, 0)); err == nil {
		t.Fatal("pre-existing empty consensus safety journal was accepted as fresh genesis")
	}
}

func TestFileConsensusSafetyStoreFirstFrameSyncsCreatedDirectoryChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "safety", "nested", "lane.jsonl")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var syncCalls []string
	store.syncDirectory = func(directory string) error {
		syncCalls = append(syncCalls, directory)
		return nil
	}
	if _, err := store.InitializeGenesis(1, safetyTestDomain(1, 0)); err != nil {
		t.Fatalf("initialize safety genesis: %v", err)
	}
	if len(syncCalls) < 2 {
		t.Fatalf("first safety frame did not consume created-directory provenance: sync calls=%v", syncCalls)
	}
	if syncCalls[0] != filepath.Dir(path) {
		t.Fatalf("first safety directory sync=%q, want journal parent %q", syncCalls[0], filepath.Dir(path))
	}
}

func safetyTestQCWithViewID(domain types.SigningDomain, vid types.ViewID, label string) *types.QuorumCertificate {
	digest := sha256.Sum256([]byte(label))
	qc := types.NewQuorumCertificateForDomain(digest[:], vid, domain, types.PhasePrepare)
	qc.Signatures = map[uint64][]byte{1: []byte("signature")}
	qc.NumSignatures = 1
	return qc
}

func TestFileConsensusSafetyStore_BigIntView_MonotonicityAndDoubleSign(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-0-bigint-safety.jsonl")
	domain := safetyTestDomain(1, 0)
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(9, domain); err != nil {
		t.Fatal(err)
	}

	// Construct view 2^64 (exceeds math.MaxUint64)
	vMax := types.ViewIDFromUint64(math.MaxUint64)
	vBig1 := vMax.Succ()
	vBig2 := vBig1.Succ()

	if _, err := vBig1.Uint64(); err == nil {
		t.Fatal("vBig1 must exceed uint64 representation")
	}
	if vBig1.Cmp(vMax) <= 0 {
		t.Fatalf("vBig1 (%s) must be strictly greater than vMax (%d)", vBig1.String(), uint64(math.MaxUint64))
	}

	firstDigest := sha256.Sum256([]byte("payload-big1-first"))
	// Reserve statement for view 2^64
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, vBig1, firstDigest[:]); err != nil {
		t.Fatalf("reserve vote at view 2^64 failed: %v", err)
	}

	// Idempotent replay of exact statement must succeed
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, vBig1, firstDigest[:]); err != nil {
		t.Fatalf("exact replay at view 2^64 must be idempotent: %v", err)
	}

	// Genuine double-sign with conflicting payload must be rejected
	conflictDigest := sha256.Sum256([]byte("payload-big1-conflict"))
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, vBig1, conflictDigest[:]); err == nil {
		t.Fatal("conflicting vote at view 2^64 must be rejected")
	}

	// Monotonic advance to view 2^64 + 1 must succeed
	secondDigest := sha256.Sum256([]byte("payload-big2-second"))
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, vBig2, secondDigest[:]); err != nil {
		t.Fatalf("advance to view 2^64 + 1 failed: %v", err)
	}

	// Stale view reservations must be rejected
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, vBig1, firstDigest[:]); err == nil {
		t.Fatal("stale vote at view 2^64 must be rejected after advancing to 2^64 + 1")
	}
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, vMax, firstDigest[:]); err == nil {
		t.Fatal("stale vote at view math.MaxUint64 must be rejected after advancing to 2^64 + 1")
	}
}

func TestFileConsensusSafetyStore_BigIntView_RestartRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-0-bigint-restart.jsonl")
	domain := safetyTestDomain(1, 0)
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(9, domain); err != nil {
		t.Fatal(err)
	}

	vBig1 := types.ViewIDFromUint64(math.MaxUint64).Succ() // 2^64
	vBig2 := vBig1.Succ()                                   // 2^64 + 1
	vBig3 := vBig2.Succ()                                   // 2^64 + 2
	vBig4 := vBig3.Succ()                                   // 2^64 + 3

	voteDigest := sha256.Sum256([]byte("vote-digest"))
	propDigest := sha256.Sum256([]byte("prop-digest"))
	toDigest := sha256.Sum256([]byte("to-digest"))
	nvDigest := sha256.Sum256([]byte("nv-digest"))

	if err := store.ReserveStatement(domain, types.SigningPurposeVote, vBig1, voteDigest[:]); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveStatement(domain, types.SigningPurposeProposal, vBig2, propDigest[:]); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveStatement(domain, types.SigningPurposeTimeout, vBig2, toDigest[:]); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveStatement(domain, types.SigningPurposeNewView, vBig3, nvDigest[:]); err != nil {
		t.Fatal(err)
	}

	commitQC := safetyTestQCWithViewID(domain, vBig1, "commit-qc")
	lockedQC := safetyTestQCWithViewID(domain, vBig2, "locked-qc")
	highQC := safetyTestQCWithViewID(domain, vBig3, "high-qc")
	if err := store.AdvanceQCs(domain, highQC, lockedQC, commitQC, 100); err != nil {
		t.Fatalf("advance QCs in large views: %v", err)
	}

	// Simulate crash & restart
	restarted, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := restarted.Load()
	if err != nil {
		t.Fatalf("reload journal after restart: %v", err)
	}
	if state == nil {
		t.Fatal("recovered state is nil")
	}

	// Verify statements recovered with exact big-int views
	if state.HighestSignedVote == nil || !state.HighestSignedVote.GetViewID().Equal(vBig1) || !bytes.Equal(state.HighestSignedVote.PayloadDigest, voteDigest[:]) {
		t.Fatalf("recovered vote statement mismatch: %+v, want view %s", state.HighestSignedVote, vBig1.String())
	}
	if state.HighestSignedProposal == nil || !state.HighestSignedProposal.GetViewID().Equal(vBig2) || !bytes.Equal(state.HighestSignedProposal.PayloadDigest, propDigest[:]) {
		t.Fatalf("recovered proposal statement mismatch: %+v, want view %s", state.HighestSignedProposal, vBig2.String())
	}
	if state.HighestSignedTimeout == nil || !state.HighestSignedTimeout.GetViewID().Equal(vBig2) || !bytes.Equal(state.HighestSignedTimeout.PayloadDigest, toDigest[:]) {
		t.Fatalf("recovered timeout statement mismatch: %+v, want view %s", state.HighestSignedTimeout, vBig2.String())
	}
	if state.HighestSignedNewView == nil || !state.HighestSignedNewView.GetViewID().Equal(vBig3) || !bytes.Equal(state.HighestSignedNewView.PayloadDigest, nvDigest[:]) {
		t.Fatalf("recovered new-view statement mismatch: %+v, want view %s", state.HighestSignedNewView, vBig3.String())
	}

	// Verify QCs recovered with exact big-int views
	if state.HighQC == nil || !state.HighQC.GetViewID().Equal(vBig3) {
		t.Fatalf("recovered HighQC view mismatch: got %s, want %s", state.HighQC.GetViewID().String(), vBig3.String())
	}
	if state.LockedQC == nil || !state.LockedQC.GetViewID().Equal(vBig2) {
		t.Fatalf("recovered LockedQC view mismatch: got %s, want %s", state.LockedQC.GetViewID().String(), vBig2.String())
	}
	if state.CommitQC == nil || !state.CommitQC.GetViewID().Equal(vBig1) {
		t.Fatalf("recovered CommitQC view mismatch: got %s, want %s", state.CommitQC.GetViewID().String(), vBig1.String())
	}

	// Exact replays must remain idempotent after restart
	if err := restarted.ReserveStatement(domain, types.SigningPurposeVote, vBig1, voteDigest[:]); err != nil {
		t.Fatalf("idempotent replay of vote after restart failed: %v", err)
	}

	// Genuine double-sign after restart must be rejected
	conflictDigest := sha256.Sum256([]byte("conflict-after-restart"))
	if err := restarted.ReserveStatement(domain, types.SigningPurposeVote, vBig1, conflictDigest[:]); err == nil {
		t.Fatal("conflicting vote at recovered view must be rejected")
	}

	// Advancing to view vBig4 (> vBig3) must succeed without false conflict!
	nextVoteDigest := sha256.Sum256([]byte("vote-vbig4"))
	if err := restarted.ReserveStatement(domain, types.SigningPurposeVote, vBig4, nextVoteDigest[:]); err != nil {
		t.Fatalf("advancing to view 2^64 + 3 falsely triggered double-sign conflict: %v", err)
	}
}

func TestEngine_BigIntView_NoFalseDoubleSignStall(t *testing.T) {
	memStore := NewMemoryConsensusSafetyStore()
	domain := safetyTestDomain(1, 0)
	if _, err := memStore.InitializeGenesis(1, domain); err != nil {
		t.Fatal(err)
	}
	engine := &Engine{
		nodeID:                    1,
		allowLegacyExperimentKeys: true,
		consensusSafetyStore:      memStore,
	}

	vBig1 := types.ViewIDFromUint64(math.MaxUint64).Succ() // 2^64
	vBig2 := vBig1.Succ()                                   // 2^64 + 1

	d1 := []byte("block-data-1")
	if err := engine.reserveConsensusStatement(types.SigningPurposeVote, domain, vBig1, d1); err != nil {
		t.Fatalf("reserve at view 2^64 failed: %v", err)
	}
	if engine.VotingFenced() {
		t.Fatal("engine falsely fenced on valid statement at view 2^64")
	}

	// Advance to 2^64 + 1
	d2 := []byte("block-data-2")
	if err := engine.reserveConsensusStatement(types.SigningPurposeVote, domain, vBig2, d2); err != nil {
		t.Fatalf("reserve at view 2^64 + 1 failed: %v", err)
	}
	if engine.VotingFenced() {
		t.Fatal("engine falsely fenced on advancing to view 2^64 + 1")
	}

	// Equivocating on 2^64 + 1 must cause genuine fence
	dConflict := []byte("block-data-conflict")
	if err := engine.reserveConsensusStatement(types.SigningPurposeVote, domain, vBig2, dConflict); err == nil {
		t.Fatal("expected conflict on equivocating statement at view 2^64 + 1")
	}
	if !engine.VotingFenced() {
		t.Fatal("engine must be fenced after genuine double-sign attempt")
	}
}

func TestBlockClone_PreservesViewID(t *testing.T) {
	vBig := types.ViewIDFromUint64(math.MaxUint64).Succ() // 2^64
	domain := safetyTestDomain(1, 0)
	block := types.NewBlockForDomain(10, []byte("parent"), []byte("data"), vBig, domain, 1, 0, nil, nil)
	if !block.GetViewID().Equal(vBig) {
		t.Fatalf("new block view mismatch: got %s, want %s", block.GetViewID().String(), vBig.String())
	}

	// Test store block cloning
	bs := storage.NewStorageManagerWithDomain(1, domain)
	if err := bs.PutBlock(block); err != nil {
		t.Fatalf("put block: %v", err)
	}
	retrieved, err := bs.GetBlock(block.Hash)
	if err != nil {
		t.Fatalf("get block: %v", err)
	}
	if !retrieved.GetViewID().Equal(vBig) {
		t.Fatalf("store clone lost ViewID: got %s, want %s", retrieved.GetViewID().String(), vBig.String())
	}

	// Test anchor block cloning
	anchorClone := cloneBlockForAnchor(block)
	if !anchorClone.GetViewID().Equal(vBig) {
		t.Fatalf("cloneBlockForAnchor lost ViewID: got %s, want %s", anchorClone.GetViewID().String(), vBig.String())
	}
}
