package hotstuff

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

// g1cNoOpApplication is a small durable application double. Its no-op method
// is idempotent by rank, modeling the application-side terminal journal that
// survives an executor restart.
type g1cNoOpApplication struct {
	mu       sync.Mutex
	receipts map[uint64]ApplicationReceipt
	noOpCall int
}

func newG1CNoOpApplication() *g1cNoOpApplication {
	return &g1cNoOpApplication{receipts: make(map[uint64]ApplicationReceipt)}
}

func (a *g1cNoOpApplication) PrepareOrdered(rank uint64, block *types.Block, preStateRoot []byte) (ApplicationReceipt, error) {
	if block == nil {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	return ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: rank, BlockHeight: block.Height, BlockHash: append([]byte(nil), block.Hash...), Status: ApplicationReceiptPrepared, PreStateRoot: append([]byte(nil), preStateRoot...)}.WithDigest(), nil
}

func (a *g1cNoOpApplication) CompareAndApply(rank uint64, block *types.Block, prepared ApplicationReceipt) (ApplicationReceipt, error) {
	if block == nil {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	return ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: rank, BlockHeight: block.Height, BlockHash: append([]byte(nil), block.Hash...), Status: ApplicationReceiptCommitted, PreStateRoot: append([]byte(nil), prepared.PreStateRoot...), PostStateRoot: append([]byte(nil), prepared.PreStateRoot...)}.WithDigest(), nil
}

func (a *g1cNoOpApplication) Recover(expected ApplicationReceipt) (ApplicationReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	receipt, ok := a.receipts[expected.Rank]
	if !ok {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	return receipt, nil
}

func (a *g1cNoOpApplication) ApplyOrderedNoOp(request OrderedNoOpRequest) (ApplicationReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if receipt, ok := a.receipts[request.Rank]; ok {
		return receipt, nil
	}
	a.noOpCall++
	receipt := ApplicationReceipt{
		FormatVersion: ApplicationReceiptFormatVersion,
		Rank:          request.Rank,
		BlockHeight:   request.LocalHeight,
		BlockHash:     append([]byte(nil), request.NoOpHash...),
		Status:        ApplicationReceiptRejected,
		PreStateRoot:  append([]byte(nil), request.PreStateRoot...),
		PostStateRoot: append([]byte(nil), request.PreStateRoot...),
		FailureCode:   request.ReasonCode,
	}
	receipt = receipt.WithDigest()
	a.receipts[request.Rank] = receipt
	return receipt, nil
}

func (a *g1cNoOpApplication) calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.noOpCall
}

func g1cInstallAuthority(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
	return nil
}

func g1cNoOpOutput() InstanceOutput {
	return InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2, IsNil: true}
}

func g1cV3ActivationOutput() InstanceOutput {
	return InstanceOutput{
		InstanceID:  0,
		LocalHeight: 1,
		Rank:        2,
		BlockHash:   []byte("g1c-v3-activation"),
		EpochTransitions: []*types.EpochTransition{{
			OldEpoch:       1,
			NewEpoch:       2,
			ActivationRank: 2,
		}},
	}
}

func g1cV3Ack(delivery OrderedDelivery) OrderedAckReceipt {
	ack := delivery.AckReceipt()
	ack.ExecutorReceiptDigest = []byte("g1c-executor-receipt")
	ack.ActivationRecordDigest = []byte("g1c-activation-record")
	ack.LaneCutDigest = []byte("g1c-lane-cut")
	ack.GBCCommitDigest = []byte("g1c-gbc-commit")
	ack.TransitionDigest = []byte("g1c-transition")
	ack.Disposition = string(ReceiptDispositionCommitted)
	ack.ReceiptDisposition = string(ReceiptDispositionCommitted)
	ack.ExecutorReceiptDisposition = string(ReceiptDispositionCommitted)
	return ack
}

func TestNewProductionExecutorRequiresDurableNoOpApplication(t *testing.T) {
	_, err := NewProductionExecutor(
		types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}}),
		NewMemoryReceiptStore(2),
		newRecordingDurableApplication(),
		g1cInstallAuthority,
	)
	if !errors.Is(err, ErrDurableNoOpApplicationRequired) {
		t.Fatalf("production executor accepted an ordinary-only application: %v", err)
	}
}

func TestProductionExecutorCannotReenableUnsafeLegacyApplication(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, Power: 1, IsActive: true},
	})
	executor, err := NewProductionExecutor(initial, NewMemoryReceiptStore(2), newG1CNoOpApplication(), g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	if err := executor.AllowUnsafeLegacyApplication(); !errors.Is(err, ErrUnsafeLegacyApplicationPath) {
		t.Fatalf("production executor re-enabled unsafe legacy application path: %v", err)
	}
	executor.mu.RLock()
	unsafe := executor.allowUnsafeLegacyApplication
	executor.mu.RUnlock()
	if unsafe {
		t.Fatal("production executor exposed legacy application mode after the bypass attempt")
	}
}

func TestExecutorApplyOrderedNoOpPersistsTerminalReceiptAndIsIdempotentAfterRestart(t *testing.T) {
	store := NewMemoryReceiptStore(2)
	application := newG1CNoOpApplication()
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}})
	executor, err := NewProductionExecutor(initial, store, application, g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	output := g1cNoOpOutput()
	first, err := executor.ApplyOrderedNoOp(output, "predecessor-tail")
	if err != nil {
		t.Fatal(err)
	}
	if first.NoOpHash == nil || !bytes.Equal(first.NoOpHash, ComputeOrderedNoOpHash(output.Rank, output.InstanceID, output.LocalHeight)) {
		t.Fatalf("wrong canonical no-op hash: %+v", first)
	}
	if first.ExecutorReceipt.Status != ReceiptRejected || first.ExecutorReceipt.Disposition != ReceiptDispositionDeterministicNoOp {
		t.Fatalf("no-op did not produce a terminal executor receipt: %+v", first.ExecutorReceipt)
	}
	restarted, err := NewProductionExecutor(initial, store, application, g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	second, err := restarted.ApplyOrderedNoOp(output, "predecessor-tail")
	if err != nil {
		t.Fatal(err)
	}
	if application.calls() != 1 {
		t.Fatalf("restart re-applied durable no-op %d times", application.calls())
	}
	if !bytes.Equal(first.ExecutorReceipt.ReceiptDigest, second.ExecutorReceipt.ReceiptDigest) {
		t.Fatalf("restart changed terminal executor receipt: first=%x second=%x", first.ExecutorReceipt.ReceiptDigest, second.ExecutorReceipt.ReceiptDigest)
	}
}

func TestFileDurableApplicationOrderedNoOpSurvivesCloseReopen(t *testing.T) {
	path := t.TempDir() + "\\application.jsonl"
	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	request := OrderedNoOpRequest{
		Rank:         2,
		InstanceID:   0,
		LocalHeight:  1,
		NoOpHash:     ComputeOrderedNoOpHash(2, 0, 1),
		PreStateRoot: []byte("durable-state"),
		ReasonCode:   "predecessor-tail",
	}
	first, err := application.ApplyOrderedNoOp(request)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != ApplicationReceiptRejected || !bytes.Equal(first.PreStateRoot, first.PostStateRoot) {
		t.Fatalf("unexpected persisted no-op receipt: %+v", first)
	}
	if err := application.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := reopened.ApplyOrderedNoOp(request)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.ReceiptDigest, second.ReceiptDigest) {
		t.Fatalf("close/reopen changed durable no-op receipt: first=%x second=%x", first.ReceiptDigest, second.ReceiptDigest)
	}
	if _, err := reopened.Recover(first); err != nil {
		t.Fatalf("reopened application cannot recover its terminal no-op receipt: %v", err)
	}
}

func TestGlobalOrdererDurableV3RejectsSyntheticNilAck(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, AckContractMode: AckContractDurableV3})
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
	if err := o.Ack(delivery.AckReceipt()); !errors.Is(err, ErrGlobalOrdererMissingReceipt) {
		t.Fatalf("V3 accepted an orderer-synthesized nil ACK: %v", err)
	}
}

func TestGlobalOrdererDurableV3DeliveryDoesNotSynthesizeReceiptMetadata(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, AckContractMode: AckContractDurableV3})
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
	receipt := delivery.AckReceipt()
	if len(receipt.ExecutorReceiptDigest) != 0 || receipt.Disposition != "" || receipt.ReceiptDisposition != "" || receipt.ExecutorReceiptDisposition != "" || receipt.NoOpReceipt != nil {
		t.Fatalf("V3 delivery synthesized application receipt metadata: %+v", receipt)
	}
}

func TestGlobalOrdererDurableV3AcceptsExecutorTypedNoOpAck(t *testing.T) {
	store := NewMemoryReceiptStore(2)
	application := newG1CNoOpApplication()
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}})
	executor, err := NewProductionExecutor(initial, store, application, g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, AckContractMode: AckContractDurableV3})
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
	noOp, err := executor.ApplyOrderedNoOp(output, "predecessor-tail")
	if err != nil {
		t.Fatal(err)
	}
	if err := o.Ack(noOp.AckReceipt()); err != nil {
		t.Fatalf("V3 rejected executor typed no-op ACK: %v", err)
	}
	if len(o.Log()) != 1 || delivery.Rank != output.Rank {
		t.Fatalf("V3 did not commit typed no-op ACK: delivery=%+v log=%+v", delivery, o.Log())
	}
}

// A predecessor-domain tail has a real committed block identity, but must be
// consumed as an application-owned deterministic no-op after the successor is
// installed.  The ACK therefore carries both identities: Hash remains the
// delivered block hash used by the orderer, while the typed receipt carries the
// canonical no-op hash used by the executor/application journals.
func TestGlobalOrdererDurableV3AcceptsPredecessorTailNoOpWithSeparateDeliveredHash(t *testing.T) {
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}
	deliveredHash := bytes.Repeat([]byte{0x7a}, 32)
	delivered := InstanceOutput{
		InstanceID:  0,
		LocalHeight: 1,
		Rank:        2,
		BlockHash:   append([]byte(nil), deliveredHash...),
		Block:       &types.Block{Height: 1, Hash: append([]byte(nil), deliveredHash...)},
	}
	if err := o.SubmitCommitted(delivered); err != nil {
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
	noOpOutput := InstanceOutput{InstanceID: delivered.InstanceID, LocalHeight: delivered.LocalHeight, Rank: delivered.Rank, IsNil: true}
	noOp, err := executor.ApplyOrderedNoOp(noOpOutput, "ordered.block.outside-installed-domain")
	if err != nil {
		t.Fatal(err)
	}
	ack := noOp.AckReceipt()
	ack.Hash = append([]byte(nil), delivery.Hash...)
	ack.OutputHash = append([]byte(nil), delivery.Hash...)
	ack.Digest = append([]byte(nil), delivery.Hash...)
	ack.BlockHash = append([]byte(nil), delivery.Hash...)
	ack.DeliveryID = delivery.DeliveryID
	ack.ReceiptID = delivery.ReceiptID
	ack.InstanceOutput = noOpOutput
	ack.Output = noOpOutput
	ack.NoOpReceipt.DeliveredBlockHash = append([]byte(nil), delivery.Hash...)
	if bytes.Equal(ack.NoOpReceipt.NoOpHash, delivery.Hash) {
		t.Fatal("test fixture must keep delivered and canonical no-op hashes distinct")
	}
	if err := o.Ack(ack); err != nil {
		t.Fatalf("V3 rejected predecessor-tail no-op with distinct identities: %v", err)
	}
}

func TestGlobalOrdererDurableV3ReplaysPredecessorTailNoOpWithSeparateDeliveredHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer-v3-predecessor-tail.wal")
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatal(err)
	}
	deliveredHash := bytes.Repeat([]byte{0x7b}, 32)
	delivered := InstanceOutput{
		InstanceID:  0,
		LocalHeight: 1,
		Rank:        2,
		BlockHash:   append([]byte(nil), deliveredHash...),
		Block:       &types.Block{Height: 1, Hash: append([]byte(nil), deliveredHash...)},
	}
	if err := o.SubmitCommitted(delivered); err != nil {
		t.Fatal(err)
	}
	delivery, err := o.NextDelivery(nil)
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewProductionExecutor(
		types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}}),
		NewMemoryReceiptStore(2), newG1CNoOpApplication(), g1cInstallAuthority,
	)
	if err != nil {
		t.Fatal(err)
	}
	noOpOutput := InstanceOutput{InstanceID: delivered.InstanceID, LocalHeight: delivered.LocalHeight, Rank: delivered.Rank, IsNil: true}
	noOp, err := executor.ApplyOrderedNoOp(noOpOutput, "ordered.block.outside-installed-domain")
	if err != nil {
		t.Fatal(err)
	}
	ack := noOp.AckReceipt()
	ack.Hash = append([]byte(nil), delivery.Hash...)
	ack.OutputHash = append([]byte(nil), delivery.Hash...)
	ack.Digest = append([]byte(nil), delivery.Hash...)
	ack.BlockHash = append([]byte(nil), delivery.Hash...)
	ack.DeliveryID = delivery.DeliveryID
	ack.ReceiptID = delivery.ReceiptID
	ack.InstanceOutput = noOpOutput
	ack.Output = noOpOutput
	ack.NoOpReceipt.DeliveredBlockHash = append([]byte(nil), delivery.Hash...)
	if err := o.Ack(ack); err != nil {
		t.Fatal(err)
	}
	restartedStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           restartedStore,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatalf("predecessor-tail V3 WAL replay failed: %v", err)
	}
	snapshot := restarted.RecoverySnapshot()
	if len(snapshot.AckedPrefix) != 1 || snapshot.AckedPrefix[0].NoOpReceipt == nil {
		t.Fatalf("replay lost predecessor-tail no-op receipt: %+v", snapshot)
	}
	replayed := snapshot.AckedPrefix[0]
	if !bytes.Equal(replayed.Hash, deliveredHash) || !bytes.Equal(replayed.NoOpReceipt.DeliveredBlockHash, deliveredHash) || bytes.Equal(replayed.NoOpReceipt.NoOpHash, deliveredHash) {
		t.Fatalf("replay conflated delivered and no-op hashes: %+v", replayed)
	}
}

func TestStartupReconciliationAcceptsPredecessorTailNoOpWithSeparateDeliveredHash(t *testing.T) {
	deliveredHash := bytes.Repeat([]byte{0x7c}, 32)
	noOpOutput := InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2, IsNil: true}
	executor, err := NewProductionExecutor(
		types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}}),
		NewMemoryReceiptStore(2), newG1CNoOpApplication(), g1cInstallAuthority,
	)
	if err != nil {
		t.Fatal(err)
	}
	noOp, err := executor.ApplyOrderedNoOp(noOpOutput, "ordered.block.outside-installed-domain")
	if err != nil {
		t.Fatal(err)
	}
	ack := noOp.AckReceipt()
	ack.Hash = append([]byte(nil), deliveredHash...)
	ack.OutputHash = append([]byte(nil), deliveredHash...)
	ack.Digest = append([]byte(nil), deliveredHash...)
	ack.BlockHash = append([]byte(nil), deliveredHash...)
	ack.NoOpReceipt.DeliveredBlockHash = append([]byte(nil), deliveredHash...)
	err = validateOrdererAckPrefixForStartup(
		[]OrderedAckReceipt{ack},
		map[uint64]ExecutorReceipt{noOp.ExecutorReceipt.Rank: noOp.ExecutorReceipt},
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("startup reconciliation rejected separate predecessor-tail identities: %v", err)
	}
}

func TestGlobalOrdererDurableV3RejectsNoOpDigestNotOwnedByReceipt(t *testing.T) {
	store := NewMemoryReceiptStore(2)
	application := newG1CNoOpApplication()
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}})
	executor, err := NewProductionExecutor(initial, store, application, g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, AckContractMode: AckContractDurableV3})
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
	noOp, err := executor.ApplyOrderedNoOp(output, "predecessor-tail")
	if err != nil {
		t.Fatal(err)
	}
	ack := noOp.AckReceipt()
	ack.DeliveryID = delivery.DeliveryID
	ack.ReceiptID = delivery.ReceiptID
	ack.ExecutorReceiptDigest = []byte("orderer-invented-receipt")
	if err := o.Ack(ack); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("V3 accepted an ACK digest that differs from the typed no-op receipt: %v", err)
	}
}

func TestGlobalOrdererDurableV3ReplaysTypedNoOpReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer-v3-no-op.wal")
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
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
	executor, err := NewProductionExecutor(types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}}), NewMemoryReceiptStore(2), application, g1cInstallAuthority)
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
	records, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	var persisted *GlobalOrdererWALRecord
	for i := range records {
		if records[i].Event == "acked" {
			persisted = &records[i]
		}
	}
	if persisted == nil || persisted.NoOpReceipt == nil || len(persisted.NoOpReceipt.ApplicationReceiptDigest) == 0 || persisted.ExecutorReceiptDisposition != string(ReceiptDispositionDeterministicNoOp) {
		t.Fatalf("typed no-op receipt was not fully persisted: %+v", persisted)
	}
	restartedStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           restartedStore,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatalf("typed no-op WAL replay failed: %v", err)
	}
	if err := restarted.Ack(ack); err != nil {
		t.Fatalf("exact typed no-op ACK replay was not idempotent: %v", err)
	}
}

func TestOpenGlobalOrdererDurableV3RejectsV2WAL(t *testing.T) {
	store := NewMemoryGlobalOrdererStore()
	if err := store.Append(GlobalOrdererWALRecord{FormatVersion: globalOrdererStoreFormatVersion, ContractVersion: globalOrdererDurableV2ContractVersion, AckContractMode: AckContractDurableV2, Event: "init", NumInstances: 2, InitialRank: 2}); err != nil {
		t.Fatal(err)
	}
	_, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, Store: store, AckContractMode: AckContractDurableV3})
	if !errors.Is(err, ErrGlobalOrdererContractMismatch) {
		t.Fatalf("V3 opened a V2 WAL: %v", err)
	}
}

func TestOpenGlobalOrdererDurableV3RejectsLegacyWALOnDisk(t *testing.T) {
	contracts := []struct {
		name            string
		contractVersion uint64
		ackMode         AckContractMode
	}{
		{name: "v1", contractVersion: globalOrdererLegacyContractVersion, ackMode: AckContractLegacy},
		{name: "v2", contractVersion: globalOrdererDurableV2ContractVersion, ackMode: AckContractDurableV2},
	}
	for _, tc := range contracts {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "legacy-orderer.wal")
			writer, err := NewFileGlobalOrdererStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Append(GlobalOrdererWALRecord{
				FormatVersion:   globalOrdererStoreFormatVersion,
				ContractVersion: tc.contractVersion,
				AckContractMode: tc.ackMode,
				Event:           "init",
				NumInstances:    2,
				InitialRank:     2,
			}); err != nil {
				t.Fatal(err)
			}
			payload, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(payload) == 0 {
				t.Fatal("legacy WAL was not written to disk")
			}
			reader, err := NewFileGlobalOrdererStore(path)
			if err != nil {
				t.Fatal(err)
			}
			_, err = OpenGlobalOrderer(GlobalOrdererOptions{
				NumInstances:    2,
				BarTimeout:      time.Millisecond,
				Store:           reader,
				AckContractMode: AckContractDurableV3,
			})
			if !errors.Is(err, ErrGlobalOrdererContractMismatch) {
				t.Fatalf("V3 opened on-disk %s WAL: %v", tc.name, err)
			}
		})
	}
}

func TestGlobalOrdererDurableV3PersistsAndReplaysAllAckMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer-v3.wal")
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	o, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           store,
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
		t.Fatalf("V3 ACK rejected: %v", err)
	}
	records, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	var persisted *GlobalOrdererWALRecord
	for i := range records {
		if records[i].Event == "acked" {
			persisted = &records[i]
		}
	}
	if persisted == nil {
		t.Fatalf("V3 ACK missing from WAL: %+v", records)
	}
	if !bytes.Equal(persisted.ExecutorReceiptDigest, ack.ExecutorReceiptDigest) ||
		!bytes.Equal(persisted.ActivationRecordDigest, ack.ActivationRecordDigest) ||
		!bytes.Equal(persisted.LaneCutDigest, ack.LaneCutDigest) ||
		!bytes.Equal(persisted.GBCCommitDigest, ack.GBCCommitDigest) ||
		!bytes.Equal(persisted.TransitionDigest, ack.TransitionDigest) ||
		persisted.Disposition != ack.Disposition ||
		persisted.ReceiptDisposition != ack.ReceiptDisposition ||
		persisted.ExecutorReceiptDisposition != ack.ExecutorReceiptDisposition {
		t.Fatalf("V3 ACK/WAL metadata mismatch: ack=%+v wal=%+v", ack, *persisted)
	}
	restartedStore, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    2,
		BarTimeout:      time.Millisecond,
		Store:           restartedStore,
		AckContractMode: AckContractDurableV3,
	})
	if err != nil {
		t.Fatalf("V3 WAL replay rejected its own ACK: %v", err)
	}
	if err := restarted.Ack(ack); err != nil {
		t.Fatalf("exact replayed ACK was not idempotent: %v", err)
	}
}

func TestGlobalOrdererDurableV3DuplicateAckMetadataChangesFailClosed(t *testing.T) {
	mutations := []struct {
		name   string
		mutate func(*OrderedAckReceipt)
	}{
		{name: "executor-receipt-digest", mutate: func(ack *OrderedAckReceipt) { ack.ExecutorReceiptDigest = []byte("changed-executor") }},
		{name: "activation-record-digest", mutate: func(ack *OrderedAckReceipt) { ack.ActivationRecordDigest = []byte("changed-activation") }},
		{name: "lane-cut-digest", mutate: func(ack *OrderedAckReceipt) { ack.LaneCutDigest = []byte("changed-cut") }},
		{name: "gbc-commit-digest", mutate: func(ack *OrderedAckReceipt) { ack.GBCCommitDigest = []byte("changed-gbc") }},
		{name: "transition-digest", mutate: func(ack *OrderedAckReceipt) { ack.TransitionDigest = []byte("changed-transition") }},
		{name: "ack-disposition", mutate: func(ack *OrderedAckReceipt) { ack.Disposition = string(ReceiptDispositionRejected) }},
		{name: "receipt-disposition", mutate: func(ack *OrderedAckReceipt) { ack.ReceiptDisposition = string(ReceiptDispositionRejected) }},
		{name: "executor-receipt-disposition", mutate: func(ack *OrderedAckReceipt) { ack.ExecutorReceiptDisposition = string(ReceiptDispositionRejected) }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			o, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, AckContractMode: AckContractDurableV3})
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
			tampered := ack
			tc.mutate(&tampered)
			if err := o.Ack(tampered); !errors.Is(err, ErrGlobalOrdererConflict) {
				t.Fatalf("duplicate ACK metadata change err=%v, want conflict", err)
			}
			if _, err := o.NextDelivery(nil); !errors.Is(err, ErrGlobalOrdererConflict) {
				t.Fatalf("orderer continued after duplicate metadata change: %v", err)
			}
		})
	}
}

func TestGlobalOrdererDurableV3RejectsAckIdentitySubstitution(t *testing.T) {
	mutations := []struct {
		name       string
		mutate     func(*OrderedAckReceipt)
		want       error
		failClosed bool
	}{
		{name: "rank", mutate: func(ack *OrderedAckReceipt) { ack.Rank++ }, want: ErrGlobalOrdererNoInFlight},
		{name: "hash", mutate: func(ack *OrderedAckReceipt) { ack.Hash = []byte("changed-hash") }, want: ErrGlobalOrdererConflict, failClosed: true},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			o, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, AckContractMode: AckContractDurableV3})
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
			tampered := cloneOrderedAckReceipt(ack)
			tc.mutate(&tampered)
			if err := o.Ack(tampered); !errors.Is(err, tc.want) {
				t.Fatalf("ACK identity substitution err=%v, want %v", err, tc.want)
			}
			if tc.failClosed {
				if _, err := o.NextDelivery(nil); !errors.Is(err, ErrGlobalOrdererConflict) {
					t.Fatalf("orderer continued after ACK hash substitution: %v", err)
				}
			}
		})
	}
}

func TestGlobalOrdererDurableV3DuplicateTypedNoOpMetadataChangesFailClosed(t *testing.T) {
	mutations := []struct {
		name   string
		mutate func(*OrderedAckReceipt)
	}{
		{name: "format-version", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.FormatVersion++ }},
		{name: "rank", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.Rank++ }},
		{name: "instance-id", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.InstanceID++ }},
		{name: "local-height", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.LocalHeight++ }},
		{name: "no-op-hash", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.NoOpHash = []byte("changed-no-op-hash") }},
		{name: "delivered-block-hash", mutate: func(ack *OrderedAckReceipt) {
			ack.NoOpReceipt.DeliveredBlockHash = append([]byte(nil), ack.NoOpReceipt.NoOpHash...)
		}},
		{name: "pre-state-root", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.PreStateRoot = []byte("changed-pre-state") }},
		{name: "post-state-root", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.PostStateRoot = []byte("changed-post-state") }},
		{name: "reason-code", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.ReasonCode = "changed-reason" }},
		{name: "application-receipt-digest", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.ApplicationReceiptDigest = []byte("changed-application") }},
		{name: "executor-receipt-format", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.ExecutorReceipt.FormatVersion++ }},
		{name: "executor-receipt-rank", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.ExecutorReceipt.Rank++ }},
		{name: "executor-receipt-block-hash", mutate: func(ack *OrderedAckReceipt) {
			ack.NoOpReceipt.ExecutorReceipt.BlockHash = []byte("changed-executor-block")
		}},
		{name: "executor-receipt-status", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.ExecutorReceipt.Status = ReceiptCommitted }},
		{name: "executor-receipt-disposition", mutate: func(ack *OrderedAckReceipt) {
			ack.NoOpReceipt.ExecutorReceipt.Disposition = ReceiptDispositionCommitted
		}},
		{name: "executor-receipt-pre-state-root", mutate: func(ack *OrderedAckReceipt) {
			ack.NoOpReceipt.ExecutorReceipt.PreStateRoot = []byte("changed-executor-pre")
		}},
		{name: "executor-receipt-post-state-root", mutate: func(ack *OrderedAckReceipt) {
			ack.NoOpReceipt.ExecutorReceipt.PostStateRoot = []byte("changed-executor-post")
		}},
		{name: "executor-receipt-execution-applied", mutate: func(ack *OrderedAckReceipt) { ack.NoOpReceipt.ExecutorReceipt.ExecutionApplied = false }},
		{name: "executor-receipt-application-digest", mutate: func(ack *OrderedAckReceipt) {
			ack.NoOpReceipt.ExecutorReceipt.ApplicationReceiptDigest = []byte("changed-executor-application")
		}},
		{name: "executor-receipt-digest", mutate: func(ack *OrderedAckReceipt) {
			ack.NoOpReceipt.ExecutorReceipt.ReceiptDigest = []byte("changed-executor-receipt")
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			o, err := OpenGlobalOrderer(GlobalOrdererOptions{NumInstances: 2, BarTimeout: time.Millisecond, AckContractMode: AckContractDurableV3})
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
			executor, err := NewProductionExecutor(
				types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}}),
				NewMemoryReceiptStore(2), newG1CNoOpApplication(), g1cInstallAuthority,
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
			tampered := cloneOrderedAckReceipt(ack)
			tc.mutate(&tampered)
			if err := o.Ack(tampered); !errors.Is(err, ErrGlobalOrdererConflict) {
				t.Fatalf("duplicate typed no-op metadata change err=%v, want conflict", err)
			}
			if _, err := o.NextDelivery(nil); !errors.Is(err, ErrGlobalOrdererConflict) {
				t.Fatalf("orderer continued after typed no-op metadata change: %v", err)
			}
		})
	}
}

func TestFileGlobalOrdererStoreRefreshesAcrossIndependentHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer-shared.wal")
	left, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	leftRecords := []GlobalOrdererWALRecord{{Event: "left-1"}, {Event: "left-2"}}
	for _, record := range leftRecords {
		if err := left.Append(record); err != nil {
			t.Fatalf("left append: %v", err)
		}
	}
	if records, err := right.Load(); err != nil || len(records) != 2 || records[1].Sequence != 2 {
		t.Fatalf("right handle did not refresh left prefix: records=%+v err=%v", records, err)
	}
	if err := right.Append(GlobalOrdererWALRecord{Event: "right-3"}); err != nil {
		t.Fatalf("right append: %v", err)
	}
	if err := left.Append(GlobalOrdererWALRecord{Event: "left-4"}); err != nil {
		t.Fatalf("left stale handle overwrote right prefix: %v", err)
	}
	records, err := right.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 4 || records[0].Sequence != 1 || records[1].Sequence != 2 || records[2].Sequence != 3 || records[3].Sequence != 4 {
		t.Fatalf("shared orderer WAL sequence=%+v, want contiguous 1..4", records)
	}
}
