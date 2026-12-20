package sea

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/mpa"
	crypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func TestFeedbackV1RealExecutionOriginalSignaturesAndRestart(t *testing.T) {
	key := func(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)) }
	user, observer, adapter, recovery := key(21), key(22), key(23), key(24)
	config := mpa.ReferenceConfig{Domain: 9, Selector: bytes.Repeat([]byte{3}, 32), Detector: []byte("isolated-feedback-sum"), Width: 1, Threshold: 1,
		Genesis:      []mpa.ReferenceLineage{{Group: 1, Device: 2, Generation: 1, Credential: 1, Present: true, Mode: "active"}},
		Users:        []mpa.ReferenceUserKey{{Domain: 9, Group: 1, Device: 2, Credential: 1, Key: user.Public().(ed25519.PublicKey)}},
		Groups:       []mpa.ReferenceGroupAuthority{{Group: 1, Observer: 5, Adapter: 6, ObserverKey: observer.Public().(ed25519.PublicKey), AdapterKey: adapter.Public().(ed25519.PublicKey), Policy: bytes.Repeat([]byte{4}, 32)}},
		RecoveryKeys: []mpa.ReferenceRecoveryAuthority{{Group: 1, Device: 2, Key: recovery.Public().(ed25519.PublicKey)}}}
	// Exact current reference encoding, not an alternative production contract.
	encoded, _ := json.Marshal(struct {
		Domain string
		Object any
	}{"evolvbft.application.config.v1", config})
	configHash := sha256.Sum256(encoded)
	contract := mpa.BatchExecutionContract{Version: 3, Domains: []types.SigningDomain{{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}}, PolicyVersion: 1, Generation: 1, FirstRank: 1, Handler: mpa.ReferenceBatchHandler, Schema: mpa.ReferenceBatchSchema, Cap: 3, RecordTypes: []string{"open", "resolve", "leave", "rejoin", "rotate", "recover", "remove", "invalid"}, ReferenceConfiguration: configHash[:], BaseCharge: 1}
	policy := mpa.ReferencePolicy{Score: func([]mpa.ReferenceValueRecord) uint64 { return 0 }, Eligible: func(mpa.ReferenceOpen) bool { return true }}
	roster := map[uint64]ed25519.PublicKey{}
	validators := map[uint64]*types.Validator{}
	for node := uint64(1); node <= 4; node++ {
		pub := key(byte(70 + node)).Public().(ed25519.PublicKey)
		roster[node] = pub
		validators[node] = &types.Validator{ID: node, PublicKey: pub, Power: 1, IsActive: true}
	}
	var apps []*mpa.FreshBatchApplication
	var signers []*mpa.OriginalBatchSigner
	for node := uint64(1); node <= 2; node++ {
		dir := t.TempDir()
		app, err := mpa.NewFreshBatchApplication(filepath.Join(dir, "application"), contract, config, policy)
		if err != nil {
			t.Fatal(err)
		}
		open := mpa.ReferenceOpen{Subject: mpa.ReferenceSubject{Domain: 9, Group: 1, Device: 2, Generation: 1, Credential: 1}, Purpose: "payload", Payload: []byte("original"), Selector: config.Selector, Root: app.InitialApplicationStateRoot(), Deadline: 10}
		open.PayloadDigest = mpa.ReferencePayloadDigest(open.Payload)
		open.Challenge = mpa.ReferenceOpenChallenge(open)
		entry := mpa.ReferenceEntry{Version: 1, Kind: "open", Open: &open}
		raw, _ := mpa.ReferenceSigningBytes(entry)
		entry.Signature = ed25519.Sign(user, raw)
		one, _ := mpa.EncodeReferenceEntry(entry)
		entry = mpa.ReferenceEntry{Version: 1, Kind: "resolve", Open: &open, Value: &mpa.ReferenceValue{Bytes: []byte{1}, PayloadDigest: open.PayloadDigest, Observer: 5}}
		raw, _ = mpa.ReferenceSigningBytes(entry)
		entry.Value.Signature = ed25519.Sign(observer, raw)
		two, _ := mpa.EncodeReferenceEntry(entry)
		data, _ := mpa.EncodeReferenceBatchInput([][]byte{one, two, two})
		block := types.NewBlockForDomain(1, nil, data, 1, contract.Domains[0], 1, 1, nil, nil)
		block.Timestamp = 1
		block.Hash = block.ComputeHash()
		store, err := mpa.NewFileReceiptStore(filepath.Join(dir, "executor"), 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		executor, err := mpa.NewFreshBatchExecutor(types.NewValidatorSet(1, validators), store, app, func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
			return errors.New("no migration in ordinary request")
		})
		if err != nil {
			t.Fatal(err)
		}
		fences, err := crypto.NewFileHandoffFenceStore(filepath.Join(dir, "fences"))
		if err != nil {
			t.Fatal(err)
		}
		signer, err := crypto.NewEd25519ConsensusSignerWithFenceStore(node, contract.Domains[0], key(byte(70+node)), fences)
		if err != nil {
			t.Fatal(err)
		}
		original, err := mpa.NewOriginalBatchSigner(executor, app, signer, filepath.Join(dir, "signatures"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = original.SignOrRetrieve(1, 0); err == nil {
			t.Fatal("public contract granted own qualification")
		}
		if _, err = executor.ApplyOrderedBlock(block, 1); err != nil {
			t.Fatal(err)
		}
		if _, err = original.SignOrRetrieve(1, 0); err != nil {
			t.Fatal(err)
		}
		apps = append(apps, app)
		signers = append(signers, original)
	}
	source := OriginalBatchFeedbackSourceV1{Application: apps[0], Signers: signers, Positions: []mpa.BatchCursor{{Rank: 1, Position: 1}, {Rank: 1, Position: 2}}}
	input, err := source.CollectFeedbackV1()
	if err != nil {
		t.Fatal(err)
	}
	m := newEffectMachineV1()
	dir := filepath.Join(t.TempDir(), "feedback")
	s, err := OpenIsolatedEffectsV1(dir, "fresh-test", m, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.BindContractV1("feedback", FeedbackContractV1{History: "fresh-test", Success: 10, Failure: 4, Work: 1, BatchContract: contract.Digest(), Roster: roster, FaultBound: 1}); err != nil {
		t.Fatal(err)
	}
	sample, err := s.Account(input)
	if err != nil || sample == nil || sample.Reward != 8 {
		t.Fatal(sample, err)
	}
	_ = s.Close()
	s, err = OpenIsolatedEffectsV1(dir, "fresh-test", m, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if sample, err = s.Account(input); err != nil || sample != nil {
		t.Fatal("duplicate credit", sample, err)
	}
	// The same independently executed and originally signed evidence may feed
	// a fresh V2 history with a real successor observation. Its original
	// identity and reward survive restart; a new observation grants no recredit.
	v2dir := filepath.Join(t.TempDir(), "observed-feedback")
	feedback := FeedbackContractV1{History: "fresh-test", Success: 10, Failure: 4, Work: 1, BatchContract: contract.Digest(), Roster: roster, FaultBound: 1}
	v2, err := OpenIsolatedEffectsV2(v2dir, "fresh-test", m, "observed-contract", feedback, true)
	if err != nil {
		t.Fatal(err)
	}
	next := Observation{Timestamp: time.Unix(2, 0), CurrentConfigID: 1, Epoch: 1, LastOrderedRank: 1, ThroughputTPS: 2}
	observed, err := v2.AccountObserved(input, next)
	if err != nil || observed == nil || observed.Reward != 8 || observed.NextObservationV2 == nil || observed.NextObservationV2.ThroughputTPS != 2 {
		t.Fatal("original feedback lost its actual successor observation", observed, err)
	}
	if err = v2.Deliver(v2.Inbox()); err != nil {
		t.Fatal(err)
	}
	_ = v2.Close()
	v2, err = OpenIsolatedEffectsV2(v2dir, "fresh-test", m, "observed-contract", feedback, false)
	if err != nil {
		t.Fatal(err)
	}
	defer v2.Close()
	next.Timestamp = time.Unix(3, 0)
	if again, err := v2.AccountObserved(input, next); err != nil || again != nil {
		t.Fatal("new observation duplicated original credit", again, err)
	}
	input.Batches[0].Shares = input.Batches[0].Shares[:1]
	if _, err = s.Account(input); err == nil {
		t.Fatal("insufficient original executors")
	}
}
