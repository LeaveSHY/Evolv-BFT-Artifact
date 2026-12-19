package hotstuff

import (
	"bytes"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"evolvbft/evolvbft/types"
)

// TestW4ApplicationRestartReplaysFirstFrameDirectoryProvenance exercises the
// recovery cut after the frame itself is file-synced but an ancestor directory
// sync fails. A fresh application handle stands in for a new process; the test
// does not claim power-loss or hardware-level fsync evidence.
func TestW4ApplicationRestartReplaysFirstFrameDirectoryProvenance(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "level-one", "level-two", "application.jsonl")
	leaf := filepath.Dir(path)
	createdParent := filepath.Dir(leaf)

	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}

	var firstCalls []string
	syncErr := errors.New("injected application ancestor directory sync failure")
	failOnce := true
	application.syncParentDirectory = func(journalPath string) error {
		firstCalls = append(firstCalls, filepath.Dir(journalPath))
		return nil
	}
	application.syncDirectory = func(directory string) error {
		firstCalls = append(firstCalls, directory)
		if failOnce && directory == createdParent {
			failOnce = false
			return syncErr
		}
		return nil
	}

	block := &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0xc1}, 32)}
	prepared, err := application.PrepareOrdered(1, block, []byte("pre"))
	if !errors.Is(err, syncErr) {
		t.Fatalf("first application frame ancestor-sync failure was not returned: %v", err)
	}
	if want := []string{leaf, createdParent}; !reflect.DeepEqual(firstCalls, want) {
		t.Fatalf("first-frame sync calls=%v, want %v", firstCalls, want)
	}

	// The frame is already durable at the file level even though its metadata
	// durability cut is unresolved. Reopening must preserve that distinction.
	restarted, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	var restartCalls []string
	restarted.syncParentDirectory = func(journalPath string) error {
		restartCalls = append(restartCalls, filepath.Dir(journalPath))
		return nil
	}
	restarted.syncDirectory = func(directory string) error {
		restartCalls = append(restartCalls, directory)
		return nil
	}
	snapshot, err := restarted.RecoverySnapshot()
	if err != nil {
		t.Fatalf("restart recovery after ancestor-sync failure: %v", err)
	}
	if snapshot.Sequence != 1 || len(snapshot.Receipts) != 1 || !reflect.DeepEqual(snapshot.Receipts[0], prepared) {
		t.Fatalf("restart did not recover first application frame: snapshot=%+v prepared=%+v", snapshot, prepared)
	}
	if want := []string{leaf, createdParent, root}; !reflect.DeepEqual(restartCalls, want) {
		t.Fatalf("restart lost first-frame directory provenance: calls=%v, want %v", restartCalls, want)
	}
}
