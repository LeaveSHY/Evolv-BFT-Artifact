package hotstuff

import (
	"errors"
	"testing"
	"time"
)

func TestOpenGlobalOrdererDurableV2RejectsIncompleteAckDuringReplay(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	output := durableTestOutput(2, "strict-replay-missing-receipt")
	for _, record := range []GlobalOrdererWALRecord{
		{Event: "init", NumInstances: 2, InitialRank: 2},
		{Event: "submitted", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
		{Event: "delivered", Rank: 2, Hash: append([]byte(nil), output.BlockHash...)},
		{Event: "acked", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
	} {
		record.FormatVersion = globalOrdererStoreFormatVersion
		record.ContractVersion = globalOrdererDurableV2ContractVersion
		record.AckContractMode = AckContractDurableV2
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	_, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV2,
	})
	if !errors.Is(err, ErrGlobalOrdererMissingReceipt) {
		t.Fatalf("durable V2 replay err=%v, want %v", err, ErrGlobalOrdererMissingReceipt)
	}
}

func TestOpenGlobalOrdererDurableV2RejectsAckForStaleSubmittedWithoutDelivery(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	output := durableTestOutput(1, "strict-stale-submitted")
	for _, record := range []GlobalOrdererWALRecord{
		{Event: "init", NumInstances: 2, InitialRank: 2},
		{Event: "submitted", Rank: 1, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
	} {
		record.FormatVersion = globalOrdererStoreFormatVersion
		record.ContractVersion = globalOrdererDurableV2ContractVersion
		record.AckContractMode = AckContractDurableV2
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Ack(OrderedAckReceipt{Rank: 1, Hash: append([]byte(nil), output.BlockHash...)}); !errors.Is(err, ErrGlobalOrdererNoInFlight) {
		t.Fatalf("strict V2 ACK without delivery err=%v, want %v", err, ErrGlobalOrdererNoInFlight)
	}
}

func TestOpenGlobalOrdererDurableV2RejectsAckBeforeDeliveryEvenWithMetadata(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	output := durableTestOutput(2, "strict-replay-ack-before-delivery")
	for _, record := range []GlobalOrdererWALRecord{
		{Event: "init", NumInstances: 2, InitialRank: 2},
		{Event: "submitted", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
		{Event: "acked", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output, ExecutorReceiptDigest: []byte("executor"), Disposition: "committed"},
	} {
		record.FormatVersion = globalOrdererStoreFormatVersion
		record.ContractVersion = globalOrdererDurableV2ContractVersion
		record.AckContractMode = AckContractDurableV2
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	_, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV2,
	})
	if !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("strict V2 replay accepted ACK before delivery: %v", err)
	}
}

func TestOpenGlobalOrdererDurableV2RejectsMismatchedInitContract(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	record := GlobalOrdererWALRecord{
		Event:           "init",
		NumInstances:    3,
		InitialRank:     3,
		FormatVersion:   globalOrdererStoreFormatVersion,
		ContractVersion: globalOrdererDurableV2ContractVersion,
		AckContractMode: AckContractDurableV2,
	}
	if err := store.Append(record); err != nil {
		t.Fatal(err)
	}
	_, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV2,
	})
	if !errors.Is(err, ErrGlobalOrdererContractMismatch) {
		t.Fatalf("strict V2 replay accepted WAL with a different instance count: %v", err)
	}
}

func TestOpenGlobalOrdererDurableV2RejectsMismatchedInitialRank(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	record := GlobalOrdererWALRecord{
		Event:           "init",
		NumInstances:    2,
		InitialRank:     4,
		FormatVersion:   globalOrdererStoreFormatVersion,
		ContractVersion: globalOrdererDurableV2ContractVersion,
		AckContractMode: AckContractDurableV2,
	}
	if err := store.Append(record); err != nil {
		t.Fatal(err)
	}
	_, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV2,
	})
	if !errors.Is(err, ErrGlobalOrdererContractMismatch) {
		t.Fatalf("strict V2 replay accepted WAL with an initial rank unrelated to the instance count: %v", err)
	}
}

func TestOpenGlobalOrdererDurableV2RejectsContractDowngradeAfterOpen(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		AckContractMode: AckContractDurableV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.SetRequireDurableAck(false); !errors.Is(err, ErrGlobalOrdererContractImmutable) {
		t.Fatalf("strict V2 contract could be downgraded after open: %v", err)
	}
}

func TestGlobalOrdererDurableV2NilOutputGeneratesTypedDurableNoOpReceipt(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	nilOutput := InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2, IsNil: true}
	if err := o.SubmitCommitted(nilOutput); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !delivery.InstanceOutput.IsNil {
		t.Fatalf("delivery=%+v, want typed nil output", delivery)
	}
	if err := o.Ack(delivery.AckReceipt()); err != nil {
		t.Fatalf("strict V2 nil output ACK was not converted to a durable no-op: %v", err)
	}
	var ack *GlobalOrdererWALRecord
	for _, record := range store.Records() {
		if record.Event == "acked" {
			copy := record
			ack = &copy
		}
	}
	if ack == nil || len(ack.ExecutorReceiptDigest) == 0 || ack.Disposition != string(ReceiptDispositionDeterministicNoOp) || ack.ReceiptDisposition != string(ReceiptDispositionDeterministicNoOp) {
		t.Fatalf("strict V2 nil output did not persist a typed durable no-op receipt: %+v", ack)
	}
}

func TestGlobalOrdererDurableV2RejectsAckReceiptDispositionMismatch(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		AckContractMode: AckContractDurableV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	output := durableTestOutput(2, "ack-receipt-disposition-mismatch")
	if err := o.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt := delivery.AckReceipt()
	receipt.ExecutorReceiptDigest = []byte("executor-receipt")
	receipt.Disposition = string(ReceiptDispositionCommitted)
	receipt.ReceiptDisposition = string(ReceiptDispositionDeterministicNoOp)
	if err := o.Ack(receipt); !errors.Is(err, ErrGlobalOrdererDispositionMismatch) {
		t.Fatalf("ACK/receipt disposition mismatch err=%v, want %v", err, ErrGlobalOrdererDispositionMismatch)
	}
	if _, err := o.NextDelivery(nil); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("orderer did not fence after ACK/receipt disposition mismatch: %v", err)
	}
}

func TestOpenGlobalOrdererDurableV2RejectsAckReplayWithoutReceiptDisposition(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	output := durableTestOutput(2, "strict-replay-missing-disposition")
	for _, record := range []GlobalOrdererWALRecord{
		{Event: "init", NumInstances: 2, InitialRank: 2},
		{Event: "submitted", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output},
		{Event: "delivered", Rank: 2, Hash: append([]byte(nil), output.BlockHash...)},
		{Event: "acked", Rank: 2, Hash: append([]byte(nil), output.BlockHash...), Output: &output, ExecutorReceiptDigest: []byte("executor"), Disposition: string(ReceiptDispositionCommitted)},
	} {
		record.FormatVersion = globalOrdererStoreFormatVersion
		record.ContractVersion = globalOrdererDurableV2ContractVersion
		record.AckContractMode = AckContractDurableV2
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	_, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV2,
	})
	if !errors.Is(err, ErrGlobalOrdererMissingReceipt) {
		t.Fatalf("strict V2 replay accepted ACK without receipt disposition: %v", err)
	}
}

func TestGlobalOrdererDurableV2RejectsDuplicateReceiptDispositionChange(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		AckContractMode: AckContractDurableV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := o.SubmitCommitted(durableTestOutput(2, "duplicate-receipt-disposition")); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(nil)
	if err != nil {
		t.Fatal(err)
	}
	receipt := delivery.AckReceipt()
	receipt.ExecutorReceiptDigest = []byte("executor")
	receipt.Disposition = string(ReceiptDispositionCommitted)
	receipt.ReceiptDisposition = string(ReceiptDispositionCommitted)
	if err := o.Ack(receipt); err != nil {
		t.Fatal(err)
	}
	tampered := receipt
	tampered.ReceiptDisposition = string(ReceiptDispositionRejected)
	if err := o.Ack(tampered); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("duplicate ACK receipt disposition change err=%v, want conflict", err)
	}
	if _, err := o.NextDelivery(nil); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("orderer continued after duplicate receipt disposition conflict: %v", err)
	}
}
