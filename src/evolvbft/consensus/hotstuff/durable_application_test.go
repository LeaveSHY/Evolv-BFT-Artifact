package hotstuff

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestFileDurableApplicationPersistsPrepareCommitAndExactRecover(t *testing.T) {
	path := t.TempDir() + "\\application.jsonl"
	app, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	block := &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x51}, 32)}
	prepared, err := app.PrepareOrdered(1, block, []byte("pre"))
	if err != nil {
		t.Fatal(err)
	}
	committed, err := app.CompareAndApply(1, block, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if committed.Status != ApplicationReceiptCommitted || len(committed.PostStateRoot) == 0 {
		t.Fatalf("unexpected committed receipt: %+v", committed)
	}
	restarted, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restarted.Recover(prepared)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != ApplicationReceiptCommitted || !bytes.Equal(got.ReceiptDigest, committed.ReceiptDigest) {
		t.Fatalf("recovered receipt mismatch: %+v", got)
	}
	if _, err := restarted.PrepareOrdered(1, &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x52}, 32)}, []byte("pre")); err == nil {
		t.Fatal("conflicting exact rank must be rejected")
	}
}

func TestFileDurableApplicationRecoveryChecksIntentAndOutcomeReferences(t *testing.T) {
	app, err := NewFileDurableApplication(t.TempDir() + "\\recovery-reference.wal")
	if err != nil {
		t.Fatal(err)
	}
	block := &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x63}, 32)}
	prepared, err := app.PrepareOrdered(1, block, []byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	committed, err := app.CompareAndApply(1, block, prepared)
	if err != nil {
		t.Fatal(err)
	}
	appliedReference := cloneApplicationReceipt(committed)
	appliedReference.Status = ApplicationReceiptApplied
	wrongDigest := cloneApplicationReceipt(appliedReference)
	wrongDigest.ReceiptDigest = bytes.Repeat([]byte{0x64}, 32)
	missingDigest := cloneApplicationReceipt(appliedReference)
	missingDigest.ReceiptDigest = nil
	wrongBlock := cloneApplicationReceipt(appliedReference)
	wrongBlock.BlockHash = bytes.Repeat([]byte{0x65}, 32)
	wrongRoot := cloneApplicationReceipt(appliedReference)
	wrongRoot.PreStateRoot = []byte("another-before")
	wrongPostRoot := cloneApplicationReceipt(appliedReference)
	wrongPostRoot.PostStateRoot = []byte("another-after")
	unknownStatus := cloneApplicationReceipt(appliedReference)
	unknownStatus.Status = ApplicationReceiptStatus("unknown")
	for _, tc := range []struct {
		name    string
		request ApplicationReceipt
		wantErr error
	}{
		{"original-prepared-intent", prepared, nil},
		{"exact-committed-outcome", committed, nil},
		{"executor-applied-marker-with-committed-digest", appliedReference, nil},
		{"wrong-outcome-digest", wrongDigest, ErrApplicationReceiptDigestMismatch},
		{"missing-outcome-digest", missingDigest, ErrApplicationReceiptDigestMismatch},
		{"wrong-block", wrongBlock, ErrApplicationReceiptConflict},
		{"wrong-pre-root", wrongRoot, ErrApplicationReceiptConflict},
		{"wrong-post-root", wrongPostRoot, ErrApplicationReceiptConflict},
		{"unknown-status", unknownStatus, ErrApplicationReceiptConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := app.Recover(tc.request)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("recovery error=%v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && (actual.Status != ApplicationReceiptCommitted || !bytes.Equal(actual.ReceiptDigest, committed.ReceiptDigest)) {
				t.Fatalf("recovery changed the application-owned outcome: %+v", actual)
			}
		})
	}
}

func TestFileDurableApplicationRejectsTornTail(t *testing.T) {
	path := t.TempDir() + "\\application.jsonl"
	app, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	block := &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x61}, 32)}
	prepared, err := app.PrepareOrdered(1, block, []byte("pre"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.CompareAndApply(1, block, prepared); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, []byte("{\"torn\"")...), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Recover(prepared); err != nil {
		t.Fatalf("torn final frame should be truncated: %v", err)
	}
}

func TestFileDurableApplicationRejectsBlankLineFollowedByTornFirstFrame(t *testing.T) {
	path := t.TempDir() + "\\application.jsonl"
	if err := os.WriteFile(path, []byte("\n{\"sequence\":1"), 0o600); err != nil {
		t.Fatal(err)
	}
	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.RecoverySnapshot(); err == nil {
		t.Fatal("journal with only a torn first frame after a blank line was accepted")
	}
}

func TestFileDurableApplicationRecoverySnapshotSurvivesRestartAndIsDeepCopied(t *testing.T) {
	path := t.TempDir() + "\\application.jsonl"
	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	for rank := uint64(1); rank <= 2; rank++ {
		block := &types.Block{Height: rank, Hash: bytes.Repeat([]byte{byte(0x70 + rank)}, 32)}
		prepared, prepareErr := application.PrepareOrdered(rank, block, []byte{byte(0x20 + rank)})
		if prepareErr != nil {
			t.Fatal(prepareErr)
		}
		if _, applyErr := application.CompareAndApply(rank, block, prepared); applyErr != nil {
			t.Fatal(applyErr)
		}
	}

	snapshot, err := application.RecoverySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("fresh recovery snapshot did not validate: %v", err)
	}
	restarted, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	restartedSnapshot, err := restarted.RecoverySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snapshot, restartedSnapshot) {
		t.Fatalf("restarted snapshot differs from live snapshot: live=%+v restarted=%+v", snapshot, restartedSnapshot)
	}

	expected := snapshot.Clone()
	snapshot.PrefixDigest[0] ^= 0xff
	snapshot.Receipts[0].BlockHash[0] ^= 0xff
	snapshot.Receipts[0].PreStateRoot[0] ^= 0xff
	snapshot.Receipts[0].PostStateRoot[0] ^= 0xff
	snapshot.Receipts[0].ReceiptDigest[0] ^= 0xff
	unchanged, err := application.RecoverySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(expected, unchanged) {
		t.Fatalf("mutating returned snapshot changed application state: expected=%+v got=%+v", expected, unchanged)
	}

	digest, err := application.RecoveryPrefixDigest()
	if err != nil {
		t.Fatal(err)
	}
	expectedDigest := append([]byte(nil), digest...)
	digest[0] ^= 0xff
	refreshedDigest, err := application.RecoveryPrefixDigest()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expectedDigest, refreshedDigest) {
		t.Fatalf("mutating returned prefix digest changed application state: expected=%x got=%x", expectedDigest, refreshedDigest)
	}
}

func TestFileDurableApplicationReturnsFirstFrameDirectorySyncErrorAfterPersist(t *testing.T) {
	path := t.TempDir() + "\\application\\receipts.jsonl"
	syncErr := errors.New("injected application parent-directory sync failure")
	var syncCalls int
	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	application.syncParentDirectory = func(gotPath string) error {
		syncCalls++
		if gotPath != path {
			t.Errorf("directory sync path=%q, want %q", gotPath, path)
		}
		if syncCalls == 1 {
			return syncErr
		}
		return nil
	}
	block := &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x73}, 32)}
	prepared, err := application.PrepareOrdered(1, block, []byte("pre"))
	if !errors.Is(err, syncErr) {
		t.Fatalf("first-frame directory sync failure was not returned: %v", err)
	}
	if syncCalls != 1 {
		t.Fatalf("first-frame directory sync calls=%d, want 1 before retry", syncCalls)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("first application frame was not persisted before directory sync failure")
	}

	// The frame is already visible, but the original directory-sync failure
	// remains an unresolved durability result.  A retry must repeat the parent
	// sync before returning the existing receipt.
	snapshot, err := application.RecoverySnapshot()
	if err != nil {
		t.Fatalf("retry after first-frame directory sync failure: %v", err)
	}
	if syncCalls != 2 {
		t.Fatalf("directory sync calls after required retry=%d, want 2", syncCalls)
	}
	if snapshot.Sequence != 1 || len(snapshot.Receipts) != 1 || !reflect.DeepEqual(snapshot.Receipts[0], prepared) {
		t.Fatalf("persisted first frame did not replay after sync failure: sequence=%d receipts=%+v prepared=%+v", snapshot.Sequence, snapshot.Receipts, prepared)
	}
	restarted, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatalf("reopen after post-append sync retry: %v", err)
	}
	if _, err := restarted.RecoverySnapshot(); err != nil {
		t.Fatalf("replayed application prefix after sync retry: %v", err)
	}
}
