package hotstuff

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"evolvbft/evolvbft/types"
)

// Read-only files provide a native Windows OpenFile failure after the
// application intent has been loaded. The production per-handle directory
// seam places the fault precisely before the terminal append, without
// replacing the receipt store or fabricating an application outcome.
func TestFileApplicationFailedTerminalAppendHasNoCompletionEvidence(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows read-only append failure; Unix root bypasses chmod")
	}
	path := filepath.Join(t.TempDir(), "application.wal")
	app, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	block := &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x81}, 32)}
	prepared, err := app.PrepareOrdered(1, block, []byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	syncParent := app.syncParentDirectory
	app.syncParentDirectory = func(string) error { return os.Chmod(path, 0o400) }
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	returned, appendErr := app.CompareAndApply(1, block, prepared)
	if appendErr == nil {
		t.Fatal("native terminal append fault was not triggered")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	app.syncParentDirectory = syncParent
	reopened, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := reopened.Recover(prepared)
	if err != nil || actual.Status != ApplicationReceiptPrepared {
		t.Fatalf("terminal append must leave the original intent: status=%s err=%v", actual.Status, err)
	}
	if len(returned.ReceiptDigest) != 0 || applicationReceiptTerminal(returned.Status) {
		t.Fatalf("failed append returned false completion evidence: returned=%s durable=%s error=%v", returned.Status, actual.Status, appendErr)
	}
	// The same authenticated intent remains usable after the storage fault ends.
	completed, err := reopened.CompareAndApply(1, block, prepared)
	if err != nil || completed.Status != ApplicationReceiptCommitted {
		t.Fatalf("same-task retry did not complete: status=%s err=%v", completed.Status, err)
	}
	replayed, err := reopened.CompareAndApply(1, block, prepared)
	if err != nil || !bytes.Equal(completed.ReceiptDigest, replayed.ReceiptDigest) {
		t.Fatalf("completed retry changed the receipt: err=%v", err)
	}
}

func TestFileApplicationFailedNoOpAppendHasNoCompletionEvidence(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows read-only append failure; Unix root bypasses chmod")
	}
	path := filepath.Join(t.TempDir(), "application.wal")
	app, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	block := &types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x82}, 32)}
	prepared, err := app.PrepareOrdered(1, block, []byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	request := OrderedNoOpRequest{Rank: 2, InstanceID: 3, LocalHeight: 2,
		NoOpHash: ComputeOrderedNoOpHash(2, 3, 2), PreStateRoot: []byte("before"), ReasonCode: "stale-domain"}
	syncParent := app.syncParentDirectory
	app.syncParentDirectory = func(string) error { return os.Chmod(path, 0o400) }
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	returned, appendErr := app.ApplyOrderedNoOp(request)
	if appendErr == nil {
		t.Fatal("native no-op append fault was not triggered")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	app.syncParentDirectory = syncParent
	reopened, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := reopened.RecoverySnapshot()
	if err != nil || len(snapshot.Receipts) != 1 || snapshot.Receipts[0].Rank != prepared.Rank {
		t.Fatalf("failed no-op append changed the durable prefix: %+v err=%v", snapshot, err)
	}
	if len(returned.ReceiptDigest) != 0 || applicationReceiptTerminal(returned.Status) {
		t.Fatalf("failed no-op append returned false completion evidence: status=%s error=%v", returned.Status, appendErr)
	}
	completed, err := reopened.ApplyOrderedNoOp(request)
	if err != nil || completed.Status != ApplicationReceiptRejected {
		t.Fatalf("same no-op retry did not complete: status=%s err=%v", completed.Status, err)
	}
	replayed, err := reopened.ApplyOrderedNoOp(request)
	if err != nil || !bytes.Equal(completed.ReceiptDigest, replayed.ReceiptDigest) {
		t.Fatalf("no-op retry changed the durable receipt: err=%v", err)
	}
}
