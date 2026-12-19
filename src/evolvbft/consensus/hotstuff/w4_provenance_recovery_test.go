package hotstuff

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/types"
)

// w4FailingGlobalOrdererStore models a durable WAL whose initial read failed.
// The orderer constructor is intentionally non-error-returning for this legacy
// boundary, so the failure must remain visible through RecoverySnapshot.
type w4FailingGlobalOrdererStore struct {
	err error
}

func (s *w4FailingGlobalOrdererStore) Load() ([]GlobalOrdererWALRecord, error) {
	return nil, s.err
}

func (s *w4FailingGlobalOrdererStore) Append(GlobalOrdererWALRecord) error {
	return s.err
}

type w4ToggleGlobalOrdererStore struct {
	*MemoryGlobalOrdererStore
	err error
}

func (s *w4ToggleGlobalOrdererStore) Load() ([]GlobalOrdererWALRecord, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.MemoryGlobalOrdererStore.Load()
}

func (s *w4ToggleGlobalOrdererStore) Append(record GlobalOrdererWALRecord) error {
	if s.err != nil {
		return s.err
	}
	return s.MemoryGlobalOrdererStore.Append(record)
}

type w4AppendThenFailGlobalOrdererStore struct {
	*MemoryGlobalOrdererStore
	err error
}

func (s *w4AppendThenFailGlobalOrdererStore) Load() ([]GlobalOrdererWALRecord, error) {
	return s.MemoryGlobalOrdererStore.Load()
}

func (s *w4AppendThenFailGlobalOrdererStore) Append(record GlobalOrdererWALRecord) error {
	if err := s.MemoryGlobalOrdererStore.Append(record); err != nil {
		return err
	}
	return s.err
}

func TestW4ConsensusSafetyReadDoesNotPublishMissingJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane", "safety.jsonl")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}

	state, err := store.Load()
	if err != nil {
		t.Fatalf("read-only safety load: %v", err)
	}
	if state != nil {
		t.Fatalf("fresh safety load returned state: %+v", state)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only safety load published a journal: %v", err)
	}

	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	if state, err := store.InitializeGenesis(7, domain); err != nil || state == nil {
		t.Fatalf("genesis after read-only missing-journal load: state=%+v err=%v", state, err)
	}
}

func TestW4ConsensusSafetyReadDoesNotPublishMissingParentDirectory(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "lane", "nested")
	path := filepath.Join(parent, "safety.jsonl")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := store.Load(); err != nil || state != nil {
		t.Fatalf("read-only safety load: state=%+v err=%v", state, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only safety load published a journal: %v", err)
	}
	if _, err := os.Stat(parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only safety load published a parent directory: %v", err)
	}
}

func TestW4ConsensusSafetyRequiresExplicitGenesisBeforeStatementWrite(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "lane", "nested")
	path := filepath.Join(parent, "safety.jsonl")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("w4-explicit-genesis"))
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	if err := store.ReserveStatement(domain, types.SigningPurposeVote, 1, digest[:]); err == nil {
		t.Fatal("statement reservation succeeded before explicit genesis initialization")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed pre-genesis statement write published a journal: %v", err)
	}
	if _, err := os.Stat(parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed pre-genesis statement write published a parent directory: %v", err)
	}
}

func TestW4ConsensusSafetyPreExistingZeroByteIsNeverFresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane", "safety.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("pre-existing zero-byte safety journal was accepted by read-only recovery")
	}
	if _, err := store.InitializeGenesis(7, types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}); err == nil {
		t.Fatal("pre-existing zero-byte safety journal was accepted as a new genesis")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("rejected zero-byte journal changed size: %d", info.Size())
	}
}

func TestW4ConsensusSafetyRetriesCreatedDirectorySyncAfterFirstFrameFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane", "nested", "safety.jsonl")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	syncErr := errors.New("injected safety parent-directory sync failure")
	var syncCalls []string
	store.syncDirectory = func(directory string) error {
		syncCalls = append(syncCalls, directory)
		if len(syncCalls) == 1 {
			return syncErr
		}
		return nil
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	if _, err := store.InitializeGenesis(7, domain); !errors.Is(err, syncErr) {
		t.Fatalf("first safety frame directory-sync failure was not returned: %v", err)
	}
	if len(syncCalls) != 1 || syncCalls[0] != filepath.Dir(path) {
		t.Fatalf("first safety frame sync calls=%v, want one call for %q", syncCalls, filepath.Dir(path))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("safety frame was not persisted before directory-sync failure: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("first safety frame directory-sync failure left a zero-byte journal")
	}
	state, err := store.Load()
	if err != nil {
		t.Fatalf("safety reload after directory-sync failure: %v", err)
	}
	if state == nil || !state.Domain.Equal(domain) {
		t.Fatalf("safety genesis did not replay after sync retry: %+v", state)
	}
	wantCalls := []string{filepath.Dir(path), filepath.Dir(path), filepath.Dir(filepath.Dir(path)), filepath.Dir(filepath.Dir(filepath.Dir(path)))}
	if !reflect.DeepEqual(syncCalls, wantCalls) {
		t.Fatalf("safety directory sync calls after required retry=%v, want %v", syncCalls, wantCalls)
	}
}

func TestW4ConsensusSafetyRetryPreservesFullFirstFrameDirectoryProvenance(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "level-one", "level-two", "safety.jsonl")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Dir(path)
	createdParent := filepath.Dir(leaf)
	var calls []string
	syncErr := errors.New("injected created-parent directory sync failure")
	failOnce := true
	store.syncDirectory = func(directory string) error {
		calls = append(calls, directory)
		if failOnce && directory == createdParent {
			failOnce = false
			return syncErr
		}
		return nil
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	if _, err := store.InitializeGenesis(7, domain); !errors.Is(err, syncErr) {
		t.Fatalf("first-frame created-parent sync failure was not returned: %v", err)
	}
	if want := []string{leaf, createdParent}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("first-frame sync calls=%v, want %v", calls, want)
	}
	calls = nil
	state, err := store.Load()
	if err != nil {
		t.Fatalf("safety reload after created-parent sync failure: %v", err)
	}
	if state == nil || !state.Domain.Equal(domain) {
		t.Fatalf("safety genesis did not replay after full provenance retry: %+v", state)
	}
	wantRetry := []string{leaf, createdParent, root}
	if !reflect.DeepEqual(calls, wantRetry) {
		t.Fatalf("retry lost first-frame directory provenance: calls=%v, want %v", calls, wantRetry)
	}
}

func TestW4ConsensusSafetyRestartReplaysFirstFrameDirectoryProvenance(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "level-one", "level-two", "safety.jsonl")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	createdParent := filepath.Dir(filepath.Dir(path))
	var firstCalls []string
	syncErr := errors.New("injected first-frame directory sync failure before restart")
	failOnce := true
	store.syncDirectory = func(directory string) error {
		firstCalls = append(firstCalls, directory)
		if failOnce && directory == createdParent {
			failOnce = false
			return syncErr
		}
		return nil
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	if _, err := store.InitializeGenesis(7, domain); !errors.Is(err, syncErr) {
		t.Fatalf("first-frame directory sync failure was not returned: %v", err)
	}
	if want := []string{filepath.Dir(path), createdParent}; !reflect.DeepEqual(firstCalls, want) {
		t.Fatalf("first-frame sync calls=%v, want %v", firstCalls, want)
	}

	restarted, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var restartCalls []string
	restarted.syncDirectory = func(directory string) error {
		restartCalls = append(restartCalls, directory)
		return nil
	}
	state, err := restarted.Load()
	if err != nil {
		t.Fatalf("restart load after first-frame directory sync failure: %v", err)
	}
	if state == nil || !state.Domain.Equal(domain) {
		t.Fatalf("safety genesis did not replay after restart: %+v", state)
	}
	wantRestart := []string{filepath.Dir(path), createdParent, root}
	if !reflect.DeepEqual(restartCalls, wantRestart) {
		t.Fatalf("restart lost persisted first-frame directory provenance: calls=%v, want %v", restartCalls, wantRestart)
	}
}

func TestW4GlobalOrdererRecoverySnapshotFencesStoreLoadError(t *testing.T) {
	sentinel := errors.New("injected global orderer WAL load failure")
	orderer := NewGlobalOrdererFromStore(&w4FailingGlobalOrdererStore{err: sentinel}, 2, time.Millisecond)

	snapshot := orderer.RecoverySnapshot()
	if !snapshot.RecoveryFence {
		t.Fatalf("WAL load failure was hidden by recovery snapshot: %+v", snapshot)
	}
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{Orderer: snapshot})
	if decision.Ready || decision.FenceCode != "orderer.recovery-fence" {
		t.Fatalf("startup reconciliation accepted store-failed orderer: decision=%+v snapshot=%+v", decision, snapshot)
	}
}

func TestW4GlobalOrdererRecoverySnapshotFencesRefreshLoadError(t *testing.T) {
	sentinel := errors.New("injected post-construction global orderer WAL load failure")
	store := &w4ToggleGlobalOrdererStore{MemoryGlobalOrdererStore: NewMemoryGlobalOrdererStore()}
	orderer := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	if err := orderer.SubmitCommitted(durableTestOutput(2, "w4-refresh-error")); err != nil {
		t.Fatal(err)
	}
	store.err = sentinel
	snapshot, snapshotErr := orderer.RecoverySnapshotWithError()
	if !errors.Is(snapshotErr, sentinel) {
		t.Fatalf("error-bearing recovery snapshot hid post-construction WAL load failure: %v", snapshotErr)
	}
	if !snapshot.RecoveryFence {
		t.Fatalf("post-construction WAL load failure was hidden by recovery snapshot: %+v", snapshot)
	}
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{Orderer: snapshot})
	if decision.Ready || decision.FenceCode != "orderer.recovery-fence" {
		t.Fatalf("startup reconciliation accepted post-construction store failure: decision=%+v snapshot=%+v", decision, snapshot)
	}
}

func TestW4GlobalOrdererRecoverySnapshotFencesAppendFailureAfterVisibleFrame(t *testing.T) {
	sentinel := errors.New("injected global orderer WAL append failure after visible frame")
	store := &w4AppendThenFailGlobalOrdererStore{
		MemoryGlobalOrdererStore: NewMemoryGlobalOrdererStore(),
		err:                      sentinel,
	}
	orderer := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	if err := orderer.SubmitCommitted(durableTestOutput(2, "w4-append-failure")); !errors.Is(err, sentinel) {
		t.Fatalf("append failure after visible frame was not returned: %v", err)
	}

	snapshot, snapshotErr := orderer.RecoverySnapshotWithError()
	if !errors.Is(snapshotErr, sentinel) {
		t.Fatalf("error-bearing recovery snapshot hid append uncertainty: %v", snapshotErr)
	}
	if !snapshot.RecoveryFence {
		t.Fatalf("append failure was cleared by a successful reload: %+v", snapshot)
	}
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{Orderer: snapshot})
	if decision.Ready || decision.FenceCode != "orderer.recovery-fence" {
		t.Fatalf("startup reconciliation accepted append-uncertain orderer: decision=%+v snapshot=%+v", decision, snapshot)
	}
}

func TestW4GlobalOrdererRecoverySnapshotReloadsDurablePrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global-orderer.jsonl")
	leftStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	rightStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	left := NewGlobalOrdererFromStore(leftStore, 2, time.Millisecond)
	right := NewGlobalOrdererFromStore(rightStore, 2, time.Millisecond)

	output := durableTestOutput(2, "w4-durable-reload")
	if err := left.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := left.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	snapshot := right.RecoverySnapshot()
	if snapshot.RecoveryFence {
		t.Fatalf("durable prefix reload unexpectedly fenced orderer: %+v", snapshot)
	}
	if snapshot.InFlight == nil {
		t.Fatalf("recovery snapshot did not reload durable in-flight delivery: snapshot=%+v delivery=%+v", snapshot, delivery)
	}
	if snapshot.InFlight.Rank != delivery.Rank || !bytes.Equal(snapshot.InFlight.Hash, delivery.Hash) {
		t.Fatalf("reloaded in-flight identity changed: snapshot=%+v delivery=%+v", snapshot.InFlight, delivery)
	}
}

func w4ApplicationExecutorOrdererVector(t *testing.T) StartupRecoveryVector {
	t.Helper()
	vector := applicationBoundStartupVector(t)
	hash := bytes.Repeat([]byte{0xb1}, 32)
	applicationReceipt := (ApplicationReceipt{
		FormatVersion: ApplicationReceiptFormatVersion,
		Rank:          1,
		BlockHeight:   1,
		BlockHash:     append([]byte(nil), hash...),
		Status:        ApplicationReceiptCommitted,
		PreStateRoot:  []byte("pre"),
		PostStateRoot: []byte("post"),
	}).WithDigest()
	applicationSnapshot := ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
		Sequence:      1,
		Receipts:      []ApplicationReceipt{applicationReceipt},
	}
	applicationSnapshot.PrefixDigest = ComputeApplicationRecoveryPrefixDigest(applicationSnapshot)
	application, err := ApplicationRecoverySnapshotV1FromSnapshot(applicationSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	executorReceipt := (ExecutorReceipt{
		FormatVersion:            ExecutorReceiptFormatVersion,
		Rank:                     1,
		BlockHeight:              1,
		BlockHash:                append([]byte(nil), hash...),
		Status:                   ReceiptCommitted,
		Disposition:              ReceiptDispositionCommitted,
		PreStateRoot:             []byte("pre"),
		PostStateRoot:            []byte("post"),
		ApplicationReceiptDigest: append([]byte(nil), applicationReceipt.ReceiptDigest...),
	}).WithDigest()
	vector.Application = application
	vector.ExecutorReceipts = []ExecutorReceipt{executorReceipt}
	vector.Orderer.AckedPrefix = []OrderedAckReceipt{g3bAckForReceipt(executorReceipt)}
	vector.Orderer.NextRank = vector.Orderer.InitialRank + 1
	if decision := ReconcileCertifiedStartup(vector); !decision.Ready {
		t.Fatalf("complete application/executor/orderer baseline was fenced: %+v", decision)
	}
	return vector
}

func TestW4StartupReconciliationBindsApplicationExecutorOrdererGBCAndLane(t *testing.T) {
	type mutation struct {
		name  string
		apply func(*StartupRecoveryVector)
		fence string
	}
	mutations := []mutation{
		{
			name: "application-prefix-digest",
			apply: func(vector *StartupRecoveryVector) {
				vector.Application.PrefixDigest[0] ^= 0x01
			},
			fence: "startup.completeness",
		},
		{
			name: "executor-application-digest",
			apply: func(vector *StartupRecoveryVector) {
				vector.ExecutorReceipts[0].ApplicationReceiptDigest[0] ^= 0x01
				vector.ExecutorReceipts[0].ReceiptDigest = ComputeExecutorReceiptDigest(vector.ExecutorReceipts[0])
			},
			fence: "application.binding",
		},
		{
			name: "orderer-executor-digest",
			apply: func(vector *StartupRecoveryVector) {
				vector.Orderer.AckedPrefix[0].ExecutorReceiptDigest[0] ^= 0x01
			},
			fence: "orderer.ack-prefix",
		},
		{
			name: "gbc-prefix-digest",
			apply: func(vector *StartupRecoveryVector) {
				vector.GBCPrefix = gbc.DurablePrefix{Height: 1, CommitteeVersion: 1, Digest: bytes.Repeat([]byte{0xb2}, 32)}
			},
			fence: "gbc.binding",
		},
		{
			name: "lane-prefix-tail",
			apply: func(vector *StartupRecoveryVector) {
				vector.LanePrefixes[0].Height = 1
				vector.LanePrefixes[0].Hash = bytes.Repeat([]byte{0xb3}, 32)
			},
			fence: "lane.prefix",
		},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			vector := w4ApplicationExecutorOrdererVector(t)
			tc.apply(&vector)
			decision := ReconcileCertifiedStartup(vector)
			if decision.Ready || decision.FenceCode != tc.fence {
				t.Fatalf("mutation %s was accepted: decision=%+v want fence %q", tc.name, decision, tc.fence)
			}
		})
	}
}
