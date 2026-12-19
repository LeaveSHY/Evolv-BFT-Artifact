package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func batchFixture(t *testing.T, path string) (*FreshBatchApplication, BatchExecutionContract, referenceFixture, *types.Block) {
	t.Helper()
	f := newReferenceFixture()
	machine, err := newReferenceMachine(f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	contract := BatchExecutionContract{Version: BatchExecutionVersion, Domains: []types.SigningDomain{{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}, {DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}}, PolicyVersion: 1, Generation: 1, FirstRank: 2, Handler: ReferenceBatchHandler, Schema: ReferenceBatchSchema, Cap: 2,
		RecordTypes: []string{"open", "resolve", "leave", "rejoin", "rotate", "recover", "remove", "invalid"}, ReferenceConfiguration: bytes.Clone(machine.digest), BaseCharge: 7, InputByteCharge: 2, OutputByteCharge: 3}
	app, err := NewFreshBatchApplication(path, contract, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	open := f.sign(t, f.open(machine.initial(), "payload"))
	resolve := f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: open.Open, Value: &ReferenceValue{Bytes: []byte{1}, PayloadDigest: open.Open.PayloadDigest, Observer: 5}})
	one, _ := EncodeReferenceEntry(open)
	two, _ := EncodeReferenceEntry(resolve)
	data, err := EncodeReferenceBatchInput([][]byte{one, two, two, []byte("malformed"), two})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlockForDomain(1, nil, data, 1, contract.Domains[0], 1, 1, nil, nil)
	// Replicas consume the same original consensus carrier, not separately
	// timestamped proposals generated on each replica.
	block.Timestamp = 1
	block.Hash = block.ComputeHash()
	return app, contract, f, block
}

func applyBatch(t *testing.T, app *FreshBatchApplication, block *types.Block, rank uint64) ApplicationReceipt {
	t.Helper()
	prepared, err := app.PrepareOrdered(rank, block, app.InitialApplicationStateRoot())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := app.CompareAndApply(rank, block, prepared)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func batchExecutor(t *testing.T, app *FreshBatchApplication, node uint64, path string) (*Executor, crypto.HandoffFenceSigner, map[uint64]ed25519.PublicKey) {
	t.Helper()
	roster := make(map[uint64]ed25519.PublicKey)
	validators := make(map[uint64]*types.Validator)
	for id := uint64(1); id <= 4; id++ {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(70 + id)}, ed25519.SeedSize))
		roster[id] = key.Public().(ed25519.PublicKey)
		validators[id] = &types.Validator{ID: id, PublicKey: roster[id], Power: 1, IsActive: true}
	}
	store, err := NewFileReceiptStore(filepath.Join(path, "executor"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	executor, err := NewFreshBatchExecutor(types.NewValidatorSet(1, validators), store, app, func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
		return errors.New("no installation in ordinary batch test")
	})
	if err != nil {
		t.Fatal(err)
	}
	domains := map[uint64]types.SigningDomain{0: app.contract.Domains[0], 1: app.contract.Domains[1]}
	fences, err := crypto.NewFileHandoffFenceStore(filepath.Join(path, "fences"))
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(70 + node)}, ed25519.SeedSize))
	signer, err := crypto.NewEd25519ConsensusSignerWithFenceStore(node, domains[0], key, fences)
	if err != nil {
		t.Fatal(err)
	}
	return executor, signer, roster
}

func TestBatchOriginalEffectsTreesChargesAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application")
	app, contract, f, block := batchFixture(t, path)
	receipt := applyBatch(t, app, block, 2)
	records, err := app.OriginalBatches(2)
	if err != nil || len(records) != 3 {
		t.Fatalf("original batches %d: %v", len(records), err)
	}
	last := records[2]
	if len(last.State.Effects) != 1 || last.State.Cursor != 5 || !last.Descriptor.BlockEnd {
		t.Fatalf("real effect/duplicate fold: %+v", last.State)
	}
	for i, record := range records {
		if i > 0 && !bytes.Equal(record.Descriptor.Predecessor, records[i-1].Descriptor.Digest()) {
			t.Fatal("descriptor chain")
		}
		for j, result := range record.Results {
			charge, err := applicationCharge(contract, result.Input, result.Output)
			if err != nil || charge != result.Charge {
				t.Fatal("original charge")
			}
			proof, err := OriginalBatchProof(record.Results, uint64(j))
			if err != nil || VerifyBatchInclusion(record.Descriptor, proof) != nil {
				t.Fatal("original inclusion")
			}
			proof.Result.Output = []byte("replacement")
			if VerifyBatchInclusion(record.Descriptor, proof) == nil {
				t.Fatal("changed output accepted")
			}
		}
	}
	before, _ := json.Marshal(records)
	restarted, err := NewFreshBatchApplication(path, contract, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := restarted.PrepareOrdered(2, block, app.InitialApplicationStateRoot())
	if err != nil {
		t.Fatal(err)
	}
	again, err := restarted.CompareAndApply(2, block, prepared)
	if err != nil || !bytes.Equal(again.ReceiptDigest, receipt.ReceiptDigest) {
		t.Fatal("lost-return replay", err)
	}
	retrieved, err := restarted.OriginalBatches(2)
	after, _ := json.Marshal(retrieved)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("original results changed")
	}
	changed := contract
	changed.Cap++
	if _, err := NewFreshBatchApplication(path, changed, f.config, f.policy); err == nil {
		t.Fatal("contract changed in place")
	}
	legacy := filepath.Join(t.TempDir(), "legacy")
	if err := os.WriteFile(legacy, []byte("old application state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFreshBatchApplication(legacy, contract, f.config, f.policy); err == nil {
		t.Fatal("legacy upgraded")
	}
}

func TestBatchCrashPrefixesRecoverOriginalWithoutDuplicateEffect(t *testing.T) {
	for crash := 1; crash <= 5; crash++ {
		t.Run(string(rune('0'+crash)), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "application")
			app, contract, f, block := batchFixture(t, path)
			calls := 0
			app.afterFrame = func() error {
				calls++
				if calls == crash {
					return errors.New("injected crash after frame")
				}
				return nil
			}
			prepared, err := app.PrepareOrdered(2, block, app.InitialApplicationStateRoot())
			if err == nil {
				_, err = app.CompareAndApply(2, block, prepared)
			}
			if err == nil {
				t.Fatal("crash seam not reached")
			}
			restarted, err := NewFreshBatchApplication(path, contract, f.config, f.policy)
			if err != nil {
				t.Fatal(err)
			}
			applyBatch(t, restarted, block, 2)
			records, err := restarted.OriginalBatches(2)
			if err != nil || len(records) != 3 || len(records[2].State.Effects) != 1 || records[2].State.Cursor != 5 {
				t.Fatalf("recovery duplicated/lost effect: %v", err)
			}
		})
	}
}

func TestBatchOwnSignatureClientAndRetirementRetrieval(t *testing.T) {
	var shares []OriginalBatchDone
	var proof BatchInclusionProof
	var descriptor BatchDescriptor
	var roster map[uint64]ed25519.PublicKey
	for node := uint64(1); node <= 2; node++ {
		path := t.TempDir()
		app, _, _, block := batchFixture(t, filepath.Join(path, "application"))
		executor, key, keys := batchExecutor(t, app, node, path)
		boundary, err := NewOriginalBatchSigner(executor, app, key, filepath.Join(path, "signatures"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := boundary.SignOrRetrieve(2, 0); err == nil {
			t.Fatal("unexecuted prefix signed")
		}
		if _, err := executor.ApplyOrderedBlock(block, 2); err != nil {
			t.Fatal(err)
		}
		share, err := boundary.SignOrRetrieve(2, 0)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, share)
		records, _ := app.OriginalBatches(2)
		proof, _ = OriginalBatchProof(records[0].Results, 1)
		descriptor, roster = records[0].Descriptor, keys
		domain := key.Domain()
		successor := domain
		successor.ConfigID++
		digest := bytes.Repeat([]byte{3}, 32)
		statement := types.HandoffFenceStatement{TransitionVersion: 1, ActivationRank: 6, ActivationHeight: 2, ClosingHeight: 1, OldConfigID: domain.ConfigID, NewConfigID: successor.ConfigID, OldDomain: domain, NewDomain: successor,
			TransitionDigest: digest, ClosingQCDigest: digest, GBCPayloadDigest: digest, GBCCertificateDigest: digest, StateRoot: digest, SnapshotSetDigest: digest, AuthorityStateDigest: digest, TargetValidatorSetDigest: digest}
		if _, err := key.FenceAndSign(statement); err != nil {
			t.Fatal(err)
		}
		original, err := boundary.Retrieve(2, 0)
		if err != nil || !bytes.Equal(original.Signature.Signature, share.Signature.Signature) {
			t.Fatal("retirement lost original signature", err)
		}
		if _, err := boundary.SignOrRetrieve(2, 2); err == nil {
			t.Fatal("fresh signature after old closure")
		}
	}
	if err := VerifyBatchConfirmation(descriptor, proof.Result.Input, proof, shares, roster, 1); err != nil {
		for i, share := range shares {
			t.Logf("share %d descriptor %x original %x signature-domain %+v", i, share.Descriptor.Digest(), descriptor.Digest(), share.Signature.Domain)
		}
		t.Fatalf("confirmation: %v, inclusion=%v identity=%v", err, VerifyBatchInclusion(descriptor, proof), bytes.Equal(proof.Result.Identity, batchDigest("evolvbft.batch.identity.v3", proof.Result.Input)))
	}
	if VerifyBatchConfirmation(descriptor, proof.Result.Input, proof, shares[:1], roster, 1) == nil {
		t.Fatal("insufficient distinct shares")
	}
	if VerifyBatchConfirmation(descriptor, proof.Result.Input, proof, []OriginalBatchDone{shares[0], shares[0]}, roster, 1) == nil {
		t.Fatal("duplicate executor counted")
	}
	wrong := referenceClone(shares)
	wrong[1].Signature.Domain.ConfigID++
	if VerifyBatchConfirmation(descriptor, proof.Result.Input, proof, wrong, roster, 1) == nil {
		t.Fatal("wrong original domain")
	}
	duplicateKeys := make(map[uint64]ed25519.PublicKey)
	for id, key := range roster {
		duplicateKeys[id] = key
	}
	duplicateKeys[4] = duplicateKeys[3]
	if VerifyBatchConfirmation(descriptor, proof.Result.Input, proof, shares, duplicateKeys, 1) == nil {
		t.Fatal("independent identity labels concealed duplicate keys")
	}
}

func TestBatchForeignApplicationCompletionDoesNotGrantOwnSignature(t *testing.T) {
	path := t.TempDir()
	app, _, _, block := batchFixture(t, filepath.Join(path, "application"))
	executor, key, _ := batchExecutor(t, app, 1, path)
	applyBatch(t, app, block, 2)
	boundary, err := NewOriginalBatchSigner(executor, app, key, filepath.Join(path, "signatures"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boundary.SignOrRetrieve(2, 0); err == nil {
		t.Fatal("public application material created executor qualification")
	}
}
