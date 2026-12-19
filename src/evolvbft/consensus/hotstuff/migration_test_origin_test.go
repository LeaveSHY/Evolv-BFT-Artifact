package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func signedBatchTestOrigin(t *testing.T, contract BatchExecutionContract, change func(*reconfig.MigrationTestGenesisV3)) reconfig.VerifiedMigrationTestGenesisV3 {
	t.Helper()
	contractBytes, err := json.Marshal(contract)
	if err != nil {
		t.Fatal(err)
	}
	origin := reconfig.MigrationOriginV3{Version: 3, Domains: contract.Domains, Contract: contract.Digest(), FirstRank: contract.FirstRank,
		Policy: contract.PolicyVersion, Generation: contract.Generation, SourceVersion: 1, Faults: 1, ControlFaults: 1,
		ControlDomain: types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 10}, ControlKeys: map[uint64][]byte{}, Consumers: []string{"executor", "router"}}
	for lane := range origin.Domains {
		keys := map[uint64][]byte{}
		for id := uint64(0); id < 4; id++ {
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(20 + lane*4 + int(id))}, ed25519.SeedSize))
			keys[id] = key.Public().(ed25519.PublicKey)
		}
		origin.DataKeys = append(origin.DataKeys, keys)
		origin.LeaderOrder = append(origin.LeaderOrder, []uint64{0, 1, 2, 3})
		origin.LeaderOffsets = append(origin.LeaderOffsets, uint64(lane))
	}
	for id := uint64(100); id < 104; id++ {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(id)}, ed25519.SeedSize))
		origin.ControlKeys[id] = key.Public().(ed25519.PublicKey)
	}
	body := reconfig.MigrationTestGenesisV3{Version: 3, Purpose: "isolated-test-only", Origin: origin, Contract: contractBytes}
	if change != nil {
		change(&body)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	signed := reconfig.SignedMigrationTestGenesisV3{Body: raw, Signature: ed25519.Sign(key, reconfig.MigrationTestGenesisSigningBytesV3(raw))}
	verified, err := reconfig.VerifyMigrationTestGenesisV3(key.Public().(ed25519.PublicKey), signed, filepath.Join(t.TempDir(), "test-genesis"))
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func TestOriginalMigrationTestGenesisUsesActualContractBeforeHistory(t *testing.T) {
	_, contract, fixture, _ := batchFixture(t, filepath.Join(t.TempDir(), "fixture-application"))
	genesis := signedBatchTestOrigin(t, contract, nil)
	origin, err := NewOriginalMigrationTestOriginV3(genesis)
	if err != nil {
		t.Fatal(err)
	}
	application, err := origin.NewApplication(filepath.Join(t.TempDir(), "application"), fixture.config, fixture.policy)
	if err != nil || !bytes.Equal(application.ExecutionContract().Digest(), contract.Digest()) {
		t.Fatal("actual original execution contract was not installed", err)
	}
	path := filepath.Join(t.TempDir(), "history")
	history, err := origin.NewHistory(path, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := history.Reserve(types.SigningPurposeVote, types.ViewIDFromUint64(1), []byte("original")); err != nil {
		t.Fatal(err)
	}
	if _, err := origin.NewHistory(path, 0, 0); err != nil {
		t.Fatal("same origin restart", err)
	}
	changed, err := NewOriginalMigrationTestOriginV3(signedBatchTestOrigin(t, contract, func(body *reconfig.MigrationTestGenesisV3) {
		body.Origin.Consumers[0] = "different-consumer"
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changed.NewHistory(path, 0, 0); err == nil {
		t.Fatal("same contract digest replaced original migration context")
	}
	if _, err := changed.NewApplication(application.path, fixture.config, fixture.policy); err == nil {
		t.Fatal("application origin changed with the same contract")
	}
	old := filepath.Join(t.TempDir(), "unbound-history")
	unbound, err := NewOriginalConsensusHistory(old, 0, contract.Domains[0], contract.Digest())
	if err != nil {
		t.Fatal(err)
	}
	if err := unbound.Reserve(types.SigningPurposeVote, types.ViewIDFromUint64(1), []byte("earlier unbound input")); err != nil {
		t.Fatal(err)
	}
	if _, err := origin.NewHistory(old, 0, 0); err == nil {
		t.Fatal("existing unbound execution history upgraded")
	}
	for _, change := range []func(*reconfig.MigrationTestGenesisV3){
		func(body *reconfig.MigrationTestGenesisV3) {
			body.Contract = json.RawMessage(`{"example":"not a BatchExecutionContract"}`)
			body.Origin.Contract = reconfig.MigrationDigest("evolvbft.batch.contract.v3", body.Contract)
		},
		func(body *reconfig.MigrationTestGenesisV3) { body.Origin.Policy++ },
		func(body *reconfig.MigrationTestGenesisV3) { body.Origin.FirstRank += 2 },
	} {
		if _, err := NewOriginalMigrationTestOriginV3(signedBatchTestOrigin(t, contract, change)); err == nil {
			t.Fatal("signed envelope substituted for a valid matching execution contract")
		}
	}
	if _, err := (OriginalMigrationTestOriginV3{}).Origin(); err == nil {
		t.Fatal("zero original context accepted")
	}
}

func TestOriginalMigrationReportUsesOwnedGlobalExecutor(t *testing.T) {
	directory := t.TempDir()
	_, contract, fixture, block := batchFixture(t, filepath.Join(directory, "fixture"))
	origin, err := NewOriginalMigrationTestOriginV3(signedBatchTestOrigin(t, contract, nil))
	if err != nil {
		t.Fatal(err)
	}
	public, _ := origin.Origin()
	app, err := origin.NewApplication(filepath.Join(directory, "application"), fixture.config, fixture.policy)
	if err != nil {
		t.Fatal(err)
	}
	validators := map[uint64]*types.Validator{}
	for id, key := range public.DataKeys[0] {
		validators[id] = &types.Validator{ID: id, PublicKey: key, Power: 1, IsActive: true}
	}
	store, err := NewFileReceiptStore(filepath.Join(directory, "executor"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	executor, err := NewFreshBatchExecutor(types.NewValidatorSet(1, validators), store, app,
		func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
			return errors.New("no install during report test")
		})
	if err != nil {
		t.Fatal(err)
	}
	options := func(node, lane uint64) EngineOptions {
		registry := crypto.NewKeyRegistry(nil)
		for id, key := range public.DataKeys[lane] {
			if err := registry.InstallGenesis(id, contract.Domains[lane], key); err != nil {
				t.Fatal(err)
			}
		}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(20 + lane*4 + node)}, ed25519.SeedSize))
		signer, err := crypto.NewEd25519ConsensusSigner(node, contract.Domains[lane], key)
		if err != nil {
			t.Fatal(err)
		}
		safety, err := NewFileConsensusSafetyStore(filepath.Join(directory, "safety", string(rune('a'+lane*4+node))))
		if err != nil {
			t.Fatal(err)
		}
		base := DefaultEngineOptions()
		base.ConsensusSigner, base.KeyRegistry, base.ConsensusSafetyStore = signer, registry, safety
		base.VotingGroup = NewCertifiedVotingGroup()
		return base
	}
	var engines []*Engine
	for lane := uint64(0); lane < 2; lane++ {
		opts, err := origin.EngineOptions(options(0, lane), 0, lane, filepath.Join(directory, "history", string(rune('a'+lane))), executor)
		if err != nil {
			t.Fatal(err)
		}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(20 + lane*4)}, ed25519.SeedSize))
		keypair := &types.Keypair{PrivateKey: key, PublicKey: key.Public().(ed25519.PublicKey)}
		set := map[uint64]*types.Validator{}
		for id, key := range public.DataKeys[lane] {
			set[id] = &types.Validator{ID: id, PublicKey: key, Power: 1, IsActive: true}
		}
		engine := NewEngineWithInstanceAndOptions(0, keypair, types.NewValidatorSet(1, set), nil,
			storage.NewStorageManagerWithDomain(0, contract.Domains[lane]), lane, 2, "isolated-original-report", nil, opts)
		if engine.durableSafetyFenced.Load() {
			t.Fatal("fresh original engine was fenced", engine.ConsensusSafetyError())
		}
		engines = append(engines, engine)
	}
	if _, err := origin.EngineOptions(options(1, 0), 1, 0, filepath.Join(directory, "foreign-history"), executor); err == nil {
		t.Fatal("another node acquired this executor's local history")
	}
	if _, err := executor.ApplyOrderedBlock(block, 2); err != nil {
		t.Fatal(err)
	}
	attempt := bytes.Repeat([]byte{8}, 32)
	first, err := engines[0].FreezeOriginalMigrationReportV3(attempt, types.ViewIDFromUint64(2))
	if err != nil {
		t.Fatal(err)
	}
	var report reconfig.MigrationLaneReportV3
	if err := json.Unmarshal(first.Body, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Consumed) != 1 || report.ConsumedHeight != 1 || report.Consumed[0].Rank != 2 || !bytes.Equal(report.Consumed[0].BlockHash, block.Hash) {
		t.Fatal("report did not read the global original executor", report.Consumed)
	}
	again, err := engines[0].FreezeOriginalMigrationReportV3(attempt, types.ViewIDFromUint64(2))
	if err != nil || !bytes.Equal(first.Body, again.Body) || !bytes.Equal(first.Signature.Signature, again.Signature.Signature) {
		t.Fatal("original report retry changed", err)
	}
	other, err := engines[1].FreezeOriginalMigrationReportV3(attempt, types.ViewIDFromUint64(2))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(other.Body, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Consumed) != 0 || report.ConsumedHeight != 0 {
		t.Fatal("other lane inherited a cursor", report)
	}
	if _, err := engines[0].FreezeOriginalMigrationReportV3(bytes.Repeat([]byte{9}, 32), types.ViewIDFromUint64(2)); err == nil {
		t.Fatal("fixed attempt replaced")
	}
	// A fresh target must recheck the original owner and recovery fence.
	executor.mu.Lock()
	executor.recoveryFence = true
	executor.mu.Unlock()
	if _, err := engines[1].FreezeOriginalMigrationReportV3(attempt, types.ViewIDFromUint64(3)); err == nil {
		t.Fatal("recovery-fenced executor supplied a fresh report")
	}
}
