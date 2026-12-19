package hotstuff

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func ownPrefixFixture(t *testing.T) (*Executor, *FileReceiptStore, *FileDurableApplication, []OwnPrefixPosition, []*types.Block) {
	t.Helper()
	directory := t.TempDir()
	store, err := NewFileReceiptStore(filepath.Join(directory, "executor.wal"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	application, err := NewFileDurableApplication(filepath.Join(directory, "application.wal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { application.Close() })
	set := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true}})
	executor := NewExecutorWithReceiptStore(set, store)
	if err := executor.SetDurableApplication(application); err != nil {
		t.Fatal(err)
	}
	domains := make(map[uint64]types.SigningDomain)
	for lane := uint64(0); lane < 2; lane++ {
		domains[lane] = types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: lane}
	}
	if err := executor.SetInstalledDomains(domains); err != nil {
		t.Fatal(err)
	}
	var positions []OwnPrefixPosition
	var blocks []*types.Block
	for rank := uint64(2); rank < 6; rank++ {
		data, _ := json.Marshal(types.Transaction{Type: types.TxTypeNormal, Payload: []byte{byte(rank)}})
		block := types.NewBlockForDomain(rank/2, nil, data, rank, domains[rank%2], 0, int64(rank), nil, nil)
		blocks = append(blocks, block)
		positions = append(positions, OwnPrefixPosition{Rank: rank, Height: rank / 2, Domain: domains[rank%2], BlockHash: append([]byte(nil), block.Hash...)})
	}
	return executor, store, application, positions, blocks
}

type ownPrefixReadStore struct{ records []ExecutorReceipt }

func (s ownPrefixReadStore) LoadReceipts() ([]ExecutorReceipt, error) { return s.records, nil }
func (s ownPrefixReadStore) AppendReceipt(ExecutorReceipt) error      { return errors.New("read only") }

type ownPrefixRecoverOverride struct {
	DurableApplication
	receipt ApplicationReceipt
}

func (a ownPrefixRecoverOverride) Recover(ApplicationReceipt) (ApplicationReceipt, error) {
	return cloneApplicationReceipt(a.receipt), nil
}

func TestOwnPrefixRejectsReencodedCarrierAndNonterminalApplication(t *testing.T) {
	e, store, app, positions, blocks := ownPrefixFixture(t)
	if _, err := e.ApplyOrderedBlock(blocks[0], 2); err != nil {
		t.Fatal(err)
	}
	records, err := store.LoadReceipts()
	if err != nil || len(records) != 1 {
		t.Fatalf("original records: %v", err)
	}
	original := cloneExecutorReceipt(records[0])
	application, err := app.Recover(applicationReceiptFromExecutorReceipt(original))
	if err != nil {
		t.Fatal(err)
	}
	// A self-consistent journal digest does not authenticate a substituted
	// original carrier, or turn a nonterminal independent record into completion.
	for _, mode := range []string{"carrier", "application-applied", "original-domain"} {
		t.Run(mode, func(t *testing.T) {
			record := cloneExecutorReceipt(original)
			actual := cloneApplicationReceipt(application)
			switch mode {
			case "carrier":
				var carrier types.Block
				if err := json.Unmarshal(record.RecoveryMaterial.BlockJSON, &carrier); err != nil {
					t.Fatal(err)
				}
				carrier.Data = []byte("substituted after execution")
				record.RecoveryMaterial.BlockJSON, _ = json.Marshal(carrier)
			case "application-applied":
				actual.Status = ApplicationReceiptApplied
				actual = actual.WithDigest()
				record.ApplicationReceiptDigest = actual.ReceiptDigest
			case "original-domain":
				record.RecoveryMaterial.OriginalDomain.ConfigID++
			}
			e.mu.Lock()
			e.receiptStore = ownPrefixReadStore{records: []ExecutorReceipt{record.WithDigest()}}
			e.durableApplication = ownPrefixRecoverOverride{DurableApplication: app, receipt: actual}
			e.mu.Unlock()
			result, err := e.InspectOwnPrefix(positions[:1])
			if err == nil || result.State == OwnPrefixComplete {
				t.Fatalf("accepted %s: %+v %v", mode, result, err)
			}
		})
	}
}

func TestOwnPrefixRequiresEveryOriginalPosition(t *testing.T) {
	e, _, _, positions, blocks := ownPrefixFixture(t)
	for i := range blocks {
		before, err := e.InspectOwnPrefix(positions)
		if err != nil || before.State != OwnPrefixWaiting || before.Rank != uint64(i+2) {
			t.Fatalf("before %d: %+v %v", i, before, err)
		}
		if _, err := e.ApplyOrderedBlock(blocks[i], uint64(i+2)); err != nil {
			t.Fatal(err)
		}
	}
	result, err := e.InspectOwnPrefix(positions)
	if err != nil || result.State != OwnPrefixComplete || len(result.Executions) != 4 || len(result.Applications) != 4 {
		t.Fatalf("complete: %+v %v", result, err)
	}
	for name, change := range map[string]func([]OwnPrefixPosition){
		"missing-middle": func(p []OwnPrefixPosition) { p[1].Rank++ },
		"wrong-context":  func(p []OwnPrefixPosition) { p[1].Domain.ConfigID++ },
		"wrong-hash":     func(p []OwnPrefixPosition) { p[1].BlockHash = bytes.Repeat([]byte{7}, 32) },
		"wrong-height":   func(p []OwnPrefixPosition) { p[1].Height++ },
	} {
		t.Run(name, func(t *testing.T) {
			p := append([]OwnPrefixPosition(nil), positions...)
			change(p)
			r, err := e.InspectOwnPrefix(p)
			if err == nil || r.State != OwnPrefixConflict {
				t.Fatalf("accepted conflict: %+v %v", r, err)
			}
		})
	}
}

func TestOwnPrefixPreparedAndForeignEvidenceDoNotComplete(t *testing.T) {
	e, store, application, positions, blocks := ownPrefixFixture(t)
	if _, err := e.ApplyOrderedBlock(blocks[0], 2); err != nil {
		t.Fatal(err)
	}
	// Actual application completion exists, but no terminal executor commit.
	prepared := newExecutorPreparedReceipt(3, blocks[1], e.stateRoot, executorValidatorDigest(e.currentValSet), executorInstalledDomainDigest(blocks[1], e.currentValSet))
	material, err := e.captureExecutorRecoveryMaterial(blocks[1])
	if err != nil {
		t.Fatal(err)
	}
	prepared.RecoveryMaterial = material
	intent, err := application.PrepareOrdered(3, blocks[1], prepared.PreStateRoot)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := application.CompareAndApply(3, blocks[1], intent)
	if err != nil {
		t.Fatal(err)
	}
	prepared.ExecutionApplied = true
	prepared.ApplicationReceiptDigest = actual.ReceiptDigest
	prepared.PostStateRoot = actual.PostStateRoot
	if err := store.AppendReceipt(prepared.WithDigest()); err != nil {
		t.Fatal(err)
	}
	r, err := e.InspectOwnPrefix(positions[:2])
	if err != nil || r.State != OwnPrefixRecovery {
		t.Fatalf("prepared accepted: %+v %v", r, err)
	}
	// A different executor with a public application history but no own
	// executor journal still has no own completion, irrespective of cursor.
	other := NewExecutorWithReceiptStore(e.currentValSet.Copy(), NewMemoryReceiptStore(2))
	if err := other.SetDurableApplication(application); err != nil {
		t.Fatal(err)
	}
	r, err = other.InspectOwnPrefix(positions[:2])
	if err != nil || r.State != OwnPrefixWaiting {
		t.Fatalf("foreign history accepted: %+v %v", r, err)
	}
}

func TestOwnPrefixReadsOriginalAfterRestartWithoutRepeatingEffect(t *testing.T) {
	e, store, application, positions, blocks := ownPrefixFixture(t)
	for i, block := range blocks {
		if _, err := e.ApplyOrderedBlock(block, uint64(i+2)); err != nil {
			t.Fatal(err)
		}
	}
	before, err := application.RecoverySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	store2, err := NewFileReceiptStore(store.path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	app2, err := NewFileDurableApplication(application.path)
	if err != nil {
		t.Fatal(err)
	}
	defer app2.Close()
	restarted := NewExecutorWithReceiptStore(e.currentValSet.Copy(), store2)
	if err := restarted.SetDurableApplication(app2); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		r, err := restarted.InspectOwnPrefix(positions)
		if err != nil || r.State != OwnPrefixComplete {
			t.Fatalf("restart: %+v %v", r, err)
		}
		r.Executions[0].BlockHash[0] ^= 1 // Returned material cannot change originals.
	}
	after, err := app2.RecoverySnapshot()
	if err != nil || !bytes.Equal(before.PrefixDigest, after.PrefixDigest) {
		t.Fatalf("lookup changed effects: %v", err)
	}
	if b, tx := restarted.Stats(); b != 0 || tx != 0 {
		t.Fatal("lookup repeated application")
	}
}
