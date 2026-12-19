package hotstuff

import (
	"path/filepath"
	"testing"
	"time"
)

func TestGlobalOrdererStrictV3StaleHandleReloadsDurablePrefixBeforeAppend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared-orderer.wal")
	leftStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	rightStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	left, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           leftStore,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}
	right, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           rightStore,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := left.SubmitCommitted(durableTestOutput(2, "left")); err != nil {
		t.Fatal(err)
	}
	if err := right.SubmitCommitted(durableTestOutput(3, "right")); err != nil {
		t.Fatalf("stale strict-V3 orderer handle failed to append after left advanced WAL: %v", err)
	}

	records, err := rightStore.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 || records[0].Sequence != 1 || records[1].Sequence != 2 || records[2].Sequence != 3 {
		t.Fatalf("shared WAL sequence=%+v, want contiguous 1..3", records)
	}
}

func TestGlobalOrdererStrictV3StaleHandleReplaysAckMetadataBeforeDuplicateAck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared-orderer-ack.wal")
	leftStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	rightStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	left, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           leftStore,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}
	right, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           rightStore,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}

	output := durableTestOutput(2, "stale-ack-metadata")
	if err := left.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := left.NextDelivery(nil)
	if err != nil {
		t.Fatal(err)
	}
	ack := delivery.AckReceipt()
	ack.ExecutorReceiptDigest = []byte("executor-receipt")
	ack.Disposition = string(ReceiptDispositionCommitted)
	ack.ReceiptDisposition = string(ReceiptDispositionCommitted)
	ack.ExecutorReceiptDisposition = string(ReceiptDispositionCommitted)
	if err := left.Ack(ack); err != nil {
		t.Fatal(err)
	}

	// right was opened before left appended any submitted/delivered/acked
	// records.  A duplicate ACK through this stale orderer handle must first
	// replay the durable prefix and preserve every strict metadata field.
	if err := right.Ack(ack); err != nil {
		t.Fatalf("stale handle did not accept exact duplicate ACK after durable replay: %v", err)
	}
	snapshot := right.RecoverySnapshot()
	if len(snapshot.AckedPrefix) != 1 {
		t.Fatalf("stale handle lost durable ACK prefix: %+v", snapshot)
	}
	got := snapshot.AckedPrefix[0]
	if string(got.ExecutorReceiptDigest) != string(ack.ExecutorReceiptDigest) ||
		got.Disposition != ack.Disposition ||
		got.ReceiptDisposition != ack.ReceiptDisposition ||
		got.ExecutorReceiptDisposition != ack.ExecutorReceiptDisposition {
		t.Fatalf("stale handle replay lost ACK metadata: got=%+v want=%+v", got, ack)
	}
}
