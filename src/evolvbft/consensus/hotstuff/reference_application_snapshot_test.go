package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func referenceSnapshotTestConfig(f referenceFixture, id uint64) ReferenceConfig {
	config := referenceClone(f.config)
	config.Domain = id
	for i := range config.Users {
		config.Users[i].Domain = id
	}
	return config
}

// This unit fixture uses an immutable trusted configuration table. Real
// deployment signatures are exercised separately by the command runtime.
func referenceSnapshotTestApplication(t *testing.T, path string) (*FileDurableApplication, referenceFixture, map[uint64][]byte) {
	t.Helper()
	f := newReferenceFixture()
	configurations := make(map[uint64][]byte)
	for _, id := range []uint64{9, 10, 11} {
		configurations[id], _ = json.Marshal(referenceSnapshotTestConfig(f, id))
	}
	resolver := func(raw []byte, domain types.SigningDomain) (ReferenceConfig, ReferencePolicy, error) {
		if domain.DeploymentVersion != 1 || domain.Lane != 0 || domain.Epoch != domain.ConfigID || !bytes.Equal(raw, configurations[domain.ConfigID]) {
			return ReferenceConfig{}, ReferencePolicy{}, errors.New("untrusted reference snapshot configuration")
		}
		return referenceSnapshotTestConfig(f, domain.ConfigID), f.policy, nil
	}
	app, err := NewFileReferenceApplication(path, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.ConfigureReferenceSnapshots(types.SigningDomain{DeploymentVersion: 1, ConfigID: 9, Epoch: 9}, configurations[9], resolver); err != nil {
		t.Fatal(err)
	}
	return app, f, configurations
}

func referenceSnapshotTestBinding(old, next uint64) reconfig.StateSnapshot {
	return reconfig.StateSnapshot{TransitionVersion: next - 8, OldConfigID: old, NewConfigID: next,
		CommittedHeight: 40, CommittedBlockHash: bytes.Repeat([]byte{1}, 32), TransitionDigest: bytes.Repeat([]byte{2}, 32),
		PredecessorPrefixDigest: bytes.Repeat([]byte{3}, 32), RequestID: bytes.Repeat([]byte{4}, 32), SnapshotEnd: 40,
		OldDomain: types.SigningDomain{DeploymentVersion: 1, ConfigID: old, Epoch: old},
		NewDomain: types.SigningDomain{DeploymentVersion: 1, ConfigID: next, Epoch: next}}
}

func referenceSnapshotTestEffect(t *testing.T, app *FileDurableApplication, f referenceFixture, rank uint64) {
	t.Helper()
	state, err := app.ReferenceStateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	f.config.Domain = app.reference.config.Domain
	open := f.sign(t, f.open(state, "payload"))
	resolve := f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: open.Open, Value: &ReferenceValue{Observer: 5, PayloadDigest: open.Open.PayloadDigest, Bytes: []byte{1}}})
	for index, entry := range []ReferenceEntry{open, resolve} {
		raw, err := EncodeReferenceEntry(entry)
		if err != nil {
			t.Fatal(err)
		}
		block := &types.Block{Height: rank + uint64(index), Hash: ReferencePayloadDigest(raw), Data: raw}
		state, err = app.ReferenceStateSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := app.PrepareOrdered(rank+uint64(index), block, state.Root)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := app.CompareAndApply(rank+uint64(index), block, prepared); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReferenceSnapshotThreeGenerationsPreserveEffectsTasksAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reference.wal")
	app, f, configs := referenceSnapshotTestApplication(t, path)
	referenceSnapshotTestEffect(t, app, f, 1)
	parent, _ := app.ReferenceStateSnapshot()
	originalReceipts, err := app.RecoverySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	first, err := app.ExportReferenceStateSnapshot(referenceSnapshotTestBinding(9, 10), configs[10])
	if err != nil {
		t.Fatal(err)
	}
	if first.Validate() == nil {
		t.Fatal("business root accepted without exact replay")
	}
	opaque := reconfig.StateSnapshotRoot(first.Payload)
	if bytes.Equal(opaque[:], first.StateRoot) {
		t.Fatal("business root confused with transfer payload hash")
	}
	if err := app.InstallStateSnapshot(first); err != nil {
		t.Fatal(err)
	}
	seed, err := app.ReferenceStateSnapshot()
	expected := referenceSeedState(parent)
	if err != nil || !reflect.DeepEqual(seed, expected) {
		t.Fatalf("complete parent seed not preserved: %v", err)
	}
	for _, receipt := range originalReceipts.Receipts {
		actual, err := app.Recover(receipt)
		if err != nil || !bytes.Equal(actual.ReceiptDigest, receipt.ReceiptDigest) {
			t.Fatal("original completed task changed", err)
		}
	}
	app, _, _ = referenceSnapshotTestApplication(t, path)
	referenceSnapshotTestEffect(t, app, f, 3)
	secondParent, err := app.ReferenceStateSnapshot()
	if err != nil || len(secondParent.Effects) != 2 || secondParent.Cursor != 2 {
		t.Fatal("successor business did not execute exactly once", err)
	}
	if err := app.InstallStateSnapshot(first); err != nil {
		t.Fatal(err)
	}
	unchanged, _ := app.ReferenceStateSnapshot()
	if !reflect.DeepEqual(unchanged, secondParent) {
		t.Fatal("repeated historical installation erased successor business")
	}
	second, err := app.ExportReferenceStateSnapshot(referenceSnapshotTestBinding(10, 11), configs[11])
	if err != nil {
		t.Fatal(err)
	}
	if err := app.InstallStateSnapshot(second); err != nil {
		t.Fatal(err)
	}
	app, _, _ = referenceSnapshotTestApplication(t, path)
	referenceSnapshotTestEffect(t, app, f, 5)
	final, err := app.ReferenceStateSnapshot()
	if err != nil || len(final.Effects) != 3 || final.Cursor != 2 || len(final.Applied) != 6 {
		t.Fatal("three-generation business history changed", err)
	}
	for _, snapshot := range []reconfig.StateSnapshot{first, second} {
		if err := app.InstallStateSnapshot(snapshot); err != nil {
			t.Fatal(err)
		}
	}
	actual, _ := app.ReferenceStateSnapshot()
	if !reflect.DeepEqual(actual, final) {
		t.Fatal("repeated installation changed the final business state")
	}
	app, _, _ = referenceSnapshotTestApplication(t, path)
	actual, err = app.ReferenceStateSnapshot()
	if err != nil || !reflect.DeepEqual(actual, final) {
		t.Fatal("reopened file journal lost actual business history", err)
	}
	// A lagging receiver imports the whole authenticated original prefix, with
	// the same ranks and receipt digests, rather than manufacturing new tasks.
	lagging, _, _ := referenceSnapshotTestApplication(t, filepath.Join(t.TempDir(), "lagging.wal"))
	if err := lagging.InstallStateSnapshot(second); err != nil {
		t.Fatal(err)
	}
	remote, _ := lagging.ReferenceStateSnapshot()
	if !reflect.DeepEqual(remote, referenceSeedState(secondParent)) {
		t.Fatal("lagging receiver did not install exact replay")
	}
}

func TestReferenceSnapshotRejectsTamperedReplayAndKeepsOriginalJournal(t *testing.T) {
	app, f, configs := referenceSnapshotTestApplication(t, filepath.Join(t.TempDir(), "reference.wal"))
	referenceSnapshotTestEffect(t, app, f, 1)
	valid, err := app.ExportReferenceStateSnapshot(referenceSnapshotTestBinding(9, 10), configs[10])
	if err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(app.Path())
	mutations := map[string]func(*reconfig.StateSnapshot, *ReferenceBusinessSnapshot){
		"self-reported state": func(_ *reconfig.StateSnapshot, p *ReferenceBusinessSnapshot) { p.State.Effects = nil },
		"missing original bytes": func(_ *reconfig.StateSnapshot, p *ReferenceBusinessSnapshot) {
			p.Epochs[0].Records[1].OriginalEntry = nil
		},
		"skipped task": func(_ *reconfig.StateSnapshot, p *ReferenceBusinessSnapshot) {
			p.Epochs[0].Records = p.Epochs[0].Records[2:]
		},
		"wrong target configuration": func(_ *reconfig.StateSnapshot, p *ReferenceBusinessSnapshot) { p.TargetConfiguration = configs[11] },
		"mixed parent lane":          func(_ *reconfig.StateSnapshot, p *ReferenceBusinessSnapshot) { p.Epochs[0].Domain.Lane++ },
		"wrong business root":        func(s *reconfig.StateSnapshot, _ *ReferenceBusinessSnapshot) { s.StateRoot[0] ^= 1 },
		"unknown payload type":       func(s *reconfig.StateSnapshot, _ *ReferenceBusinessSnapshot) { s.PayloadFormat = "unknown" },
		"wrong successor":            func(s *reconfig.StateSnapshot, _ *ReferenceBusinessSnapshot) { s.NewDomain.Lane++ },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			snapshot := referenceClone(valid)
			payload, err := decodeReferenceBusinessSnapshot(snapshot.Payload)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&snapshot, &payload)
			snapshot.Payload, _ = json.Marshal(payload)
			if err := app.InstallStateSnapshot(snapshot); err == nil {
				t.Fatal("invalid snapshot installed")
			}
			bytesNow, _ := os.ReadFile(app.Path())
			if !bytes.Equal(bytesNow, original) {
				t.Fatal("rejected snapshot mutated original journal")
			}
		})
	}
}

func TestReferenceSnapshotFailedSeedSyncRecoversSameInstallation(t *testing.T) {
	source, f, configs := referenceSnapshotTestApplication(t, filepath.Join(t.TempDir(), "source.wal"))
	referenceSnapshotTestEffect(t, source, f, 1)
	snapshot, err := source.ExportReferenceStateSnapshot(referenceSnapshotTestBinding(9, 10), configs[10])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "destination.wal")
	destination, _, _ := referenceSnapshotTestApplication(t, path)
	destination.syncParentDirectory = func(string) error { return errors.New("injected seed directory sync failure") }
	if err := destination.InstallStateSnapshot(snapshot); err == nil {
		t.Fatal("failed durability reported complete")
	}
	// Reopen the real file; normal lease recovery re-synchronizes the directory.
	reopened, _, _ := referenceSnapshotTestApplication(t, path)
	if err := reopened.InstallStateSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
	state, err := reopened.ReferenceStateSnapshot()
	if err != nil || len(state.Effects) != 1 || state.Cursor != 0 {
		t.Fatal("durable seed recovery duplicated or lost effect", err)
	}
}

func TestReferenceSnapshotConcurrentHandlesInstallOnlyOneSeedFrame(t *testing.T) {
	source, f, configs := referenceSnapshotTestApplication(t, filepath.Join(t.TempDir(), "source.wal"))
	referenceSnapshotTestEffect(t, source, f, 1)
	snapshot, err := source.ExportReferenceStateSnapshot(referenceSnapshotTestBinding(9, 10), configs[10])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "destination.wal")
	first, _, _ := referenceSnapshotTestApplication(t, path)
	second, _, _ := referenceSnapshotTestApplication(t, path)
	var wait sync.WaitGroup
	errors := make(chan error, 2)
	for _, app := range []*FileDurableApplication{first, second} {
		wait.Add(1)
		go func(app *FileDurableApplication) { defer wait.Done(); errors <- app.InstallStateSnapshot(snapshot) }(app)
	}
	wait.Wait()
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Count(raw, []byte{'\n'}) != 1 {
		t.Fatal("concurrent installation appended another seed frame", err)
	}
	reopened, _, _ := referenceSnapshotTestApplication(t, path)
	state, err := reopened.ReferenceStateSnapshot()
	if err != nil || state.Cursor != 0 || len(state.Effects) != 1 {
		t.Fatal("concurrent snapshot recovery changed effects", err)
	}
}

func TestReferenceSnapshotSeedFrameReplayRejectsRechecksummedTamper(t *testing.T) {
	source, f, configs := referenceSnapshotTestApplication(t, filepath.Join(t.TempDir(), "source.wal"))
	referenceSnapshotTestEffect(t, source, f, 1)
	snapshot, err := source.ExportReferenceStateSnapshot(referenceSnapshotTestBinding(9, 10), configs[10])
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"state", "target", "original", "parent"} {
		t.Run(field, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "destination.wal")
			app, _, _ := referenceSnapshotTestApplication(t, path)
			if err := app.InstallStateSnapshot(snapshot); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(path)
			var frame durableApplicationFrame
			if err := json.Unmarshal(bytes.TrimSpace(raw), &frame); err != nil {
				t.Fatal(err)
			}
			payload, err := decodeReferenceBusinessSnapshot(frame.Snapshot.Payload)
			if err != nil {
				t.Fatal(err)
			}
			switch field {
			case "state":
				payload.State.Cursor++
			case "target":
				payload.TargetConfiguration = configs[11]
			case "original":
				payload.Epochs[0].Records[1].OriginalEntry[0] ^= 1
			case "parent":
				payload.Epochs[0].Domain.ConfigID++
			}
			frame.Snapshot.Payload, _ = json.Marshal(payload)
			canonical, _ := json.Marshal(durableApplicationPayload{Sequence: frame.Sequence, Receipt: frame.Receipt, Version: frame.Version, Snapshot: frame.Snapshot})
			checksum := sha256.Sum256(canonical)
			frame.ChecksumHex = hex.EncodeToString(checksum[:])
			changed, _ := json.Marshal(frame)
			if err := os.WriteFile(path, append(changed, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			reopened, _, _ := referenceSnapshotTestApplication(t, path)
			if _, err := reopened.ReferenceStateSnapshot(); err == nil {
				t.Fatal("rechecksummed snapshot corruption became business evidence")
			}
		})
	}
}
