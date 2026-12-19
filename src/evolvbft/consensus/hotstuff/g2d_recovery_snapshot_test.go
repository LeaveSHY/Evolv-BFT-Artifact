package hotstuff

import (
	"bytes"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func TestGlobalOrdererRecoverySnapshotPreservesAllV3AckMetadata(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}
	output := g1cV3ActivationOutput()
	if err := o.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(nil)
	if err != nil {
		t.Fatal(err)
	}
	delivery.CutRank = delivery.Rank
	if err := o.BeginActivationFence(delivery); err != nil {
		t.Fatal(err)
	}
	ack := g1cV3Ack(delivery)
	if err := o.Ack(ack); err != nil {
		t.Fatal(err)
	}

	snapshot := o.RecoverySnapshot()
	if len(snapshot.AckedPrefix) != 1 {
		t.Fatalf("recovery snapshot ACK prefix length=%d, want 1: %+v", len(snapshot.AckedPrefix), snapshot)
	}
	got := snapshot.AckedPrefix[0]
	if !bytes.Equal(got.ExecutorReceiptDigest, ack.ExecutorReceiptDigest) ||
		!bytes.Equal(got.ActivationRecordDigest, ack.ActivationRecordDigest) ||
		!bytes.Equal(got.LaneCutDigest, ack.LaneCutDigest) ||
		!bytes.Equal(got.GBCCommitDigest, ack.GBCCommitDigest) ||
		!bytes.Equal(got.TransitionDigest, ack.TransitionDigest) ||
		got.Disposition != ack.Disposition ||
		got.ReceiptDisposition != ack.ReceiptDisposition ||
		got.ExecutorReceiptDisposition != ack.ExecutorReceiptDisposition {
		t.Fatalf("recovery snapshot lost V3 ACK metadata: got=%+v want=%+v", got, ack)
	}
}

func TestGlobalOrdererRecoverySnapshotPreservesV3TypedNoOpReceipt(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}
	output := g1cNoOpOutput()
	if err := o.SubmitCommitted(output); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(nil)
	if err != nil {
		t.Fatal(err)
	}
	application := newG1CNoOpApplication()
	executor, err := NewProductionExecutor(
		types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}}),
		NewMemoryReceiptStore(2), application, g1cInstallAuthority,
	)
	if err != nil {
		t.Fatal(err)
	}
	noOp, err := executor.ApplyOrderedNoOp(output, "predecessor-tail")
	if err != nil {
		t.Fatal(err)
	}
	ack := noOp.AckReceipt()
	ack.DeliveryID = delivery.DeliveryID
	ack.ReceiptID = delivery.ReceiptID
	if err := o.Ack(ack); err != nil {
		t.Fatal(err)
	}

	snapshot := o.RecoverySnapshot()
	if len(snapshot.AckedPrefix) != 1 || snapshot.AckedPrefix[0].NoOpReceipt == nil {
		t.Fatalf("recovery snapshot lost typed V3 no-op receipt: %+v", snapshot)
	}
	got := snapshot.AckedPrefix[0]
	if !bytes.Equal(got.GBCCommitDigest, ack.GBCCommitDigest) ||
		!bytes.Equal(got.TransitionDigest, ack.TransitionDigest) ||
		got.Disposition != ack.Disposition ||
		got.ReceiptDisposition != ack.ReceiptDisposition ||
		got.ExecutorReceiptDisposition != ack.ExecutorReceiptDisposition ||
		!orderedNoOpReceiptEqual(got.NoOpReceipt, ack.NoOpReceipt) {
		t.Fatalf("recovery snapshot lost typed V3 no-op metadata: got=%+v want=%+v", got, ack)
	}
}

func TestReconcileCertifiedStartupStrictV3RequiresReceiptDispositionFields(t *testing.T) {
	mutations := []struct {
		name   string
		mutate func(*OrderedAckReceipt)
	}{
		{name: "receipt-disposition", mutate: func(ack *OrderedAckReceipt) { ack.ReceiptDisposition = "" }},
		{name: "executor-receipt-disposition", mutate: func(ack *OrderedAckReceipt) { ack.ExecutorReceiptDisposition = "" }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			vector := strictStartupVector(t)
			hash := bytes.Repeat([]byte{0x61}, 32)
			receipt := startupReceipt(vector.Orderer.InitialRank, hash)
			ack := g3cAckForReceipt(receipt)
			tc.mutate(&ack)
			vector.ExecutorReceipts = []ExecutorReceipt{receipt}
			vector.Orderer.AckedPrefix = []OrderedAckReceipt{ack}
			vector.Orderer.NextRank = vector.Orderer.InitialRank + 1

			decision := ReconcileCertifiedStartup(vector)
			if decision.Ready || decision.FenceCode != "orderer.ack-prefix" {
				t.Fatalf("strict V3 accepted incomplete receipt disposition metadata: %+v", decision)
			}
		})
	}
}

func TestReconcileCertifiedStartupStrictV3RequiresTypedNoOpReceipt(t *testing.T) {
	vector := strictStartupVector(t)
	output := InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: vector.Orderer.InitialRank, IsNil: true}
	application := newG1CNoOpApplication()
	executor, err := NewProductionExecutor(
		types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}}),
		NewMemoryReceiptStore(1), application, g1cInstallAuthority,
	)
	if err != nil {
		t.Fatal(err)
	}
	noOp, err := executor.ApplyOrderedNoOp(output, "predecessor-tail")
	if err != nil {
		t.Fatal(err)
	}
	ack := noOp.AckReceipt()
	ack.NoOpReceipt = nil
	vector.ExecutorReceipts = []ExecutorReceipt{noOp.ExecutorReceipt}
	vector.Orderer.AckedPrefix = []OrderedAckReceipt{ack}
	vector.Orderer.NextRank = vector.Orderer.InitialRank + 1

	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "orderer.ack-prefix" {
		t.Fatalf("strict V3 accepted no-op ACK without typed terminal receipt: %+v", decision)
	}
}

func TestValidateOrdererAckPrefixStrictV3RequiresCrossJournalMetadata(t *testing.T) {
	hash := bytes.Repeat([]byte{0x62}, 32)
	receipt := startupReceipt(1, hash)
	record := reconfig.ClusterActivationRecord{
		Request: reconfig.ActivationRequest{
			ActivationRank:     receipt.Rank,
			CommittedBlockHash: hash,
		},
		RecordDigest: []byte("activation-record"),
		GBC: reconfig.GBCCommitCertificate{
			Digest:        []byte("gbc-commit"),
			PayloadDigest: []byte("transition"),
		},
		Lanes: []reconfig.LaneActivationRecord{{}},
	}
	laneCutDigest, err := activationCutDigest(record)
	if err != nil {
		t.Fatal(err)
	}
	ack := g3cAckForReceipt(receipt)
	ack.ActivationRecordDigest = append([]byte(nil), record.RecordDigest...)
	ack.LaneCutDigest = laneCutDigest

	err = validateOrdererAckPrefixForStartup([]OrderedAckReceipt{ack}, map[uint64]ExecutorReceipt{receipt.Rank: receipt}, []reconfig.ClusterActivationRecord{record}, true)
	if err == nil {
		t.Fatal("strict V3 accepted activation ACK without GBC/transition metadata")
	}
}
