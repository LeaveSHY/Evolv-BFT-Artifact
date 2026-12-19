package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type countedBatchSigner struct {
	crypto.ConsensusSigner
	mu    sync.Mutex
	calls int
}

func (s *countedBatchSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return s.ConsensusSigner.Sign(purpose, payload)
}

func TestBatchRejectsChangedCanonicalCarrierBeforeEffect(t *testing.T) {
	app, _, _, block := batchFixture(t, filepath.Join(t.TempDir(), "application"))
	changed := referenceClone(*block)
	changed.Timestamp++
	if _, err := app.PrepareOrdered(2, &changed, app.InitialApplicationStateRoot()); err == nil {
		t.Fatal("noncanonical original carrier accepted")
	}
	if snapshot, err := app.RecoverySnapshot(); err != nil || len(snapshot.Receipts) != 0 {
		t.Fatal("invalid carrier published intent", err)
	}
}

func TestBatchTwoLanesAndEmptyPositionKeepOriginalOrder(t *testing.T) {
	app, contract, _, first := batchFixture(t, filepath.Join(t.TempDir(), "application"))
	one := applyBatch(t, app, first, 2)
	data, _ := EncodeReferenceBatchInput(nil)
	second := types.NewBlockForDomain(1, nil, data, 1, contract.Domains[1], 1, 1, nil, nil)
	if _, err := app.PrepareOrdered(4, second, one.PostStateRoot); err == nil {
		t.Fatal("missing middle/original lane accepted")
	}
	prepared, err := app.PrepareOrdered(3, second, one.PostStateRoot)
	if err != nil {
		t.Fatal(err)
	}
	two, err := app.CompareAndApply(3, second, prepared)
	if err != nil {
		t.Fatal(err)
	}
	firstRecords, _ := app.OriginalBatches(2)
	secondRecords, err := app.OriginalBatches(3)
	if err != nil || len(secondRecords) != 1 || secondRecords[0].Descriptor.ResultCount != 0 ||
		!secondRecords[0].Descriptor.BlockEnd || !bytes.Equal(secondRecords[0].Descriptor.Predecessor, firstRecords[len(firstRecords)-1].Descriptor.Digest()) {
		t.Fatal("empty block did not preserve original batch/order boundary", err)
	}
	request := OrderedNoOpRequest{Rank: 4, InstanceID: 0, LocalHeight: 2, NoOpHash: ComputeOrderedNoOpHash(4, 0, 2), PreStateRoot: two.PostStateRoot, ReasonCode: "authorized-empty-fixture"}
	three, err := app.ApplyOrderedNoOp(request)
	if err != nil || !bytes.Equal(three.PostStateRoot, two.PostStateRoot) {
		t.Fatal("empty state changed", err)
	}
	if _, err := app.PrepareOrdered(4, &types.Block{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, LaneID: 0, Height: 2, Hash: request.NoOpHash, Data: data}, two.PostStateRoot); err == nil {
		t.Fatal("synthetic empty bypassed ordinary block hash check")
	}
	positions, err := app.OriginalPositionsThrough(4)
	if err != nil || len(positions) != 3 || positions[0].Domain.Lane != 0 || positions[1].Domain.Lane != 1 || positions[2].Rank != 4 {
		t.Fatal("all-lane prefix incomplete", err)
	}
}

func TestBatchLocalSignerChecksOriginalIdentityAndKey(t *testing.T) {
	for _, test := range []string{"unknown", "wrong-key", "inactive"} {
		t.Run(test, func(t *testing.T) {
			path := t.TempDir()
			app, _, _, block := batchFixture(t, filepath.Join(path, "application"))
			executor, key, _ := batchExecutor(t, app, 1, path)
			if test == "inactive" {
				executor.mu.Lock()
				executor.currentValSet.Validators[1].IsActive = false
				executor.mu.Unlock()
			}
			if _, err := executor.ApplyOrderedBlock(block, 2); err != nil {
				t.Fatal(err)
			}
			id := uint64(1)
			if test == "unknown" {
				id = 9
			}
			if test != "inactive" {
				wrongKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{99}, ed25519.SeedSize))
				var err error
				key, err = crypto.NewEd25519ConsensusSigner(id, key.Domain(), wrongKey)
				if err != nil {
					t.Fatal(err)
				}
			}
			boundary, err := NewOriginalBatchSigner(executor, app, key, filepath.Join(path, "signatures"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := boundary.SignOrRetrieve(2, 0); err == nil {
				t.Fatal("non-original member signed")
			}
		})
	}
}

func TestBatchSignatureFrameRecoveryPreservesBytesWithoutResigning(t *testing.T) {
	path := t.TempDir()
	app, _, _, block := batchFixture(t, filepath.Join(path, "application"))
	executor, key, _ := batchExecutor(t, app, 1, path)
	if _, err := executor.ApplyOrderedBlock(block, 2); err != nil {
		t.Fatal(err)
	}
	counted := &countedBatchSigner{ConsensusSigner: key}
	boundary, err := NewOriginalBatchSigner(executor, app, counted, filepath.Join(path, "signatures"))
	if err != nil {
		t.Fatal(err)
	}
	boundary.afterFrame = func() error { return errors.New("signature frame crash") }
	if _, err := boundary.SignOrRetrieve(2, 0); err == nil {
		t.Fatal("signature crash not reached")
	}
	before, committed, err := boundary.record(2, 0).InspectFrame()
	if err != nil || committed {
		t.Fatal("signature frame recovery state", err)
	}
	if _, err := boundary.Retrieve(2, 0); err == nil {
		t.Fatal("uncommitted signature retrieved")
	}
	restarted, err := NewOriginalBatchSigner(executor, app, counted, filepath.Join(path, "signatures"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.SignOrRetrieve(2, 0); err != nil {
		t.Fatal(err)
	}
	after, _, err := restarted.record(2, 0).InspectFrame()
	if err != nil || !bytes.Equal(before, after) || counted.calls != 1 {
		t.Fatal("original signature regenerated", err, counted.calls)
	}
	// Public successor membership must not grant or erase original qualification.
	executor.mu.Lock()
	delete(executor.currentValSet.Validators, 1)
	executor.mu.Unlock()
	if _, err := restarted.Retrieve(2, 0); err != nil {
		t.Fatal("original roster replaced by successor", err)
	}
}

func TestBatchConcurrentExecutionReturnsOriginalEffectsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application")
	app, contract, f, block := batchFixture(t, path)
	other, err := NewFreshBatchApplication(path, contract, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	errorsByHandle := make([]error, 2)
	for i, handle := range []*FreshBatchApplication{app, other} {
		group.Add(1)
		go func(i int, handle *FreshBatchApplication) {
			defer group.Done()
			prepared, err := handle.PrepareOrdered(2, block, handle.InitialApplicationStateRoot())
			if err == nil {
				_, err = handle.CompareAndApply(2, block, prepared)
			}
			errorsByHandle[i] = err
		}(i, handle)
	}
	group.Wait()
	for _, err := range errorsByHandle {
		if err != nil {
			t.Fatal(err)
		}
	}
	records, err := app.OriginalBatches(2)
	if err != nil || len(records[2].State.Effects) != 1 || records[2].State.Cursor != 5 {
		t.Fatal("duplicate concurrent effect", err)
	}
}
