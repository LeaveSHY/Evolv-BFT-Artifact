package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"testing"

	"evolvbft/evolvbft/types"
)

type referenceFixture struct {
	config                            ReferenceConfig
	policy                            ReferencePolicy
	user, observer, adapter, recovery ed25519.PrivateKey
}

func newReferenceFixture() referenceFixture {
	key := func(seed byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	}
	f := referenceFixture{user: key(21), observer: key(22), adapter: key(23), recovery: key(24)}
	f.config = ReferenceConfig{Domain: 9, Selector: bytes.Repeat([]byte{3}, 32), Detector: []byte("test-value-byte-sum-v1"), Width: 1, Threshold: 1,
		Genesis:      []ReferenceLineage{{Group: 1, Device: 2, Generation: 1, Credential: 1}},
		Groups:       []ReferenceGroupAuthority{{Group: 1, Observer: 5, Adapter: 6, ObserverKey: f.observer.Public().(ed25519.PublicKey), AdapterKey: f.adapter.Public().(ed25519.PublicKey), Policy: bytes.Repeat([]byte{4}, 32)}},
		RecoveryKeys: []ReferenceRecoveryAuthority{{Group: 1, Device: 2, Key: f.recovery.Public().(ed25519.PublicKey)}}}
	for _, credential := range []uint64{1, 2, 3} {
		f.config.Users = append(f.config.Users, ReferenceUserKey{Domain: 9, Group: 1, Device: 2, Credential: credential, Key: f.user.Public().(ed25519.PublicKey)})
	}
	f.policy = ReferencePolicy{Score: func(records []ReferenceValueRecord) uint64 {
		var sum uint64
		for _, r := range records {
			for _, v := range r.Value.Bytes {
				sum += uint64(v)
			}
		}
		return sum
	}, Eligible: func(ReferenceOpen) bool { return true }}
	return f
}
func (f referenceFixture) sign(t *testing.T, entry ReferenceEntry) ReferenceEntry {
	t.Helper()
	raw, err := ReferenceSigningBytes(entry)
	if err != nil {
		t.Fatal(err)
	}
	key := f.user
	switch {
	case entry.Kind == "recover":
		key = f.recovery
	case entry.Value != nil:
		key = f.observer
	case entry.Missing != nil:
		key = f.adapter
	}
	signature := ed25519.Sign(key, raw)
	switch {
	case entry.Recovery != nil:
		entry.Recovery.Signature = signature
	case entry.Removal != nil:
		entry.Removal.Signature = signature
	case entry.Value != nil:
		entry.Value.Signature = signature
	case entry.Missing != nil:
		entry.Missing.Signature = signature
	default:
		entry.Signature = signature
	}
	return entry
}
func (f referenceFixture) open(state ReferenceState, purpose string) ReferenceEntry {
	l := state.Current[0]
	o := ReferenceOpen{Subject: ReferenceSubject{f.config.Domain, l.Group, l.Device, l.Generation, l.Credential}, Ordinal: l.Ordinal, Purpose: purpose, Selector: f.config.Selector, Cursor: state.Cursor, Root: state.Root, Deadline: 10}
	if purpose == "payload" {
		o.Payload = []byte("business-input")
	}
	o.PayloadDigest = ReferencePayloadDigest(o.Payload)
	o.Challenge = ReferenceOpenChallenge(o)
	return ReferenceEntry{Version: 1, Kind: "open", Open: &o}
}
func referenceApplyTest(t *testing.T, m *referenceMachine, s ReferenceState, e ReferenceEntry) ReferenceState {
	t.Helper()
	raw, err := EncodeReferenceEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	after, err := m.apply(s, []byte{byte(s.Cursor + 1)}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return after
}
func TestReferenceBusinessEffectRecoveryAndStaleRemoval(t *testing.T) {
	f := newReferenceFixture()
	m, err := newReferenceMachine(f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	s := m.initial()
	open := f.sign(t, f.open(s, "payload"))
	s = referenceApplyTest(t, m, s, open)
	resolve := f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: open.Open, Value: &ReferenceValue{Bytes: []byte{1}, PayloadDigest: open.Open.PayloadDigest, Observer: 5}})
	s = referenceApplyTest(t, m, s, resolve)
	if len(s.Effects) != 1 || len(s.Values) != 1 || s.Current[0].Mode != "removal-pending" || s.Current[0].Intent == nil {
		t.Fatalf("missing actual effect or removal intent: %+v", s)
	}
	intent := referenceClone(*s.Current[0].Intent)
	again := referenceApplyTest(t, m, s, resolve)
	if len(again.Effects) != 1 || again.Current[0].Ordinal != 1 || !reflect.DeepEqual(*again.Current[0].Intent, intent) {
		t.Fatal("duplicate resolve changed business effects or intent")
	}
	r := ReferenceRecovery{Subject: open.Open.Subject, NewGeneration: 2, NewCredential: 2, ID: 1, Cursor: again.Cursor, Root: again.Root}
	recovered := referenceApplyTest(t, m, again, f.sign(t, ReferenceEntry{Version: 1, Kind: "recover", Recovery: &r}))
	if len(recovered.Retained) != 1 || len(recovered.Stales) != 1 || recovered.Stales[0].Disposition != "stale" || recovered.Current[0].Present || recovered.Current[0].Ordinal != 0 || recovered.Current[0].Intent != nil || len(recovered.Effects) != 1 {
		t.Fatal("clean recovery lost history, repeated effect or retained stale authority")
	}
	removal := ReferenceRemoval{Intent: intent, OriginPosition: recovered.Cursor + 1, CarrierDomain: f.config.Domain}
	after := referenceApplyTest(t, m, recovered, f.sign(t, ReferenceEntry{Version: 1, Kind: "remove", Removal: &removal}))
	if len(after.Terminals) != 1 || after.Terminals[0].Disposition != "stale" || after.Current[0].Mode != "active" || len(after.Effects) != 1 {
		t.Fatal("old intent was not disposed as stale")
	}
	duplicate := referenceApplyTest(t, m, after, f.sign(t, ReferenceEntry{Version: 1, Kind: "remove", Removal: &removal}))
	if len(duplicate.Terminals) != 1 || len(duplicate.Effects) != 1 {
		t.Fatal("stale carrier executed twice")
	}
}
func TestReferenceMissingResumeLifecycleAndAppliedCut(t *testing.T) {
	f := newReferenceFixture()
	f.config.Width = 2
	m, _ := newReferenceMachine(f.config, f.policy)
	s := m.initial()
	o := f.sign(t, f.open(s, "payload"))
	s = referenceApplyTest(t, m, s, o)
	leave := f.sign(t, ReferenceEntry{Version: 1, Kind: "leave", Subject: &o.Open.Subject})
	s = referenceApplyTest(t, m, s, leave)
	if !s.Current[0].Present || s.Current[0].Pending == nil {
		t.Fatal("pending observation allowed leave")
	}
	missing := f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: o.Open, Missing: &ReferenceMissing{Adapter: 6, Policy: f.config.Groups[0].Policy, Deadline: 10, IssuedAt: 10}})
	s = referenceApplyTest(t, m, s, missing)
	if s.Current[0].Mode != "suspended" || len(s.Values) != 0 || len(s.Effects) != 0 {
		t.Fatal("missing outcome changed business history")
	}
	for i := 0; i < 2; i++ {
		o = f.sign(t, f.open(s, "resume"))
		s = referenceApplyTest(t, m, s, o)
		value := f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: o.Open, Value: &ReferenceValue{Observer: 5, PayloadDigest: o.Open.PayloadDigest, Bytes: []byte{1}}})
		s = referenceApplyTest(t, m, s, value)
		if len(s.Effects) != 0 {
			t.Fatal("resume executed payload")
		}
		if i == 0 && s.Current[0].Mode != "active" {
			t.Fatal("below-threshold resume did not reactivate")
		}
	}
	if s.Current[0].Mode != "removal-pending" || len(s.Values) != 2 {
		t.Fatal("resume crossing not persisted atomically")
	}
	subject := o.Open.Subject
	s = referenceApplyTest(t, m, s, f.sign(t, ReferenceEntry{Version: 1, Kind: "leave", Subject: &subject}))
	s = referenceApplyTest(t, m, s, f.sign(t, ReferenceEntry{Version: 1, Kind: "rejoin", Subject: &subject}))
	intent := *s.Current[0].Intent
	s = referenceApplyTest(t, m, s, f.sign(t, ReferenceEntry{Version: 1, Kind: "rotate", Subject: &subject, NewCredential: 2}))
	if !s.Current[0].Present || s.Current[0].Credential != 2 || !reflect.DeepEqual(intent, *s.Current[0].Intent) {
		t.Fatal("lifecycle discarded business history or intent")
	}
	removal := ReferenceRemoval{Intent: intent, OriginPosition: s.Cursor + 1, CarrierDomain: 9}
	s = referenceApplyTest(t, m, s, f.sign(t, ReferenceEntry{Version: 1, Kind: "remove", Removal: &removal}))
	if s.Current[0].Mode != "removed" || s.Current[0].Cut == nil || len(s.Terminals) != 1 || s.Terminals[0].Disposition != "applied" {
		t.Fatal("removal missing exact applied cut")
	}
}
func TestReferenceRejectsInvalidBytesAndAuthenticationWithoutBusinessEffect(t *testing.T) {
	f := newReferenceFixture()
	m, _ := newReferenceMachine(f.config, f.policy)
	s := m.initial()
	valid := f.sign(t, f.open(s, "payload"))
	raw, _ := EncodeReferenceEntry(valid)
	for _, label := range []string{"wrong-domain", "wrong-generation", "wrong-purpose", "signature", "payload", "mixed", "noncanonical", "duplicate-field", "unknown-field"} {
		t.Run(label, func(t *testing.T) {
			entry := referenceClone(valid)
			bad := raw
			switch label {
			case "wrong-domain":
				entry.Open.Subject.Domain++
			case "wrong-generation":
				entry.Open.Subject.Generation++
			case "wrong-purpose":
				entry.Open.Purpose = "resume"
			case "signature":
				entry.Signature[0] ^= 1
			case "payload":
				entry.Open.Payload[0] ^= 1
			case "mixed":
				entry.Subject = &entry.Open.Subject
			case "noncanonical":
				bad = append([]byte(" "), raw...)
			case "duplicate-field":
				bad = bytes.Replace(raw, []byte(`"Version":1`), []byte(`"Version":1,"Version":1`), 1)
			case "unknown-field":
				bad = append([]byte(`{"Unknown":1,`), raw[1:]...)
			}
			if label != "noncanonical" && label != "duplicate-field" && label != "unknown-field" {
				bad, _ = json.Marshal(entry)
			}
			after, err := m.apply(s, []byte{1}, bad)
			if err != nil {
				t.Fatal(err)
			}
			if after.Cursor != 1 || after.Current[0].Pending != nil || len(after.Effects) != 0 || after.Applied[0].Result.Kind != "noop" {
				t.Fatal("invalid carrier mutated business state")
			}
		})
	}
}

func TestFileReferenceBusinessAndReceiptSurviveRestartWithoutReexecution(t *testing.T) {
	f := newReferenceFixture()
	path := filepath.Join(t.TempDir(), "reference.wal")
	app, err := NewFileReferenceApplication(path, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := app.ReferenceStateSnapshot()
	open := f.sign(t, f.open(state, "payload"))
	var prepared ApplicationReceipt
	var block *types.Block
	for rank, entry := range []ReferenceEntry{open, f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: open.Open, Value: &ReferenceValue{Observer: 5, PayloadDigest: open.Open.PayloadDigest, Bytes: []byte{1}}})} {
		raw, _ := EncodeReferenceEntry(entry)
		block = &types.Block{Height: uint64(rank + 1), Data: raw, Hash: ReferencePayloadDigest(raw)}
		prepared, err = app.PrepareOrdered(uint64(rank+1), block, state.Root)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := app.CompareAndApply(uint64(rank+1), block, prepared)
		if err != nil {
			t.Fatal(err)
		}
		state, err = app.ReferenceStateSnapshot()
		if err != nil || !bytes.Equal(state.Root, receipt.PostStateRoot) {
			t.Fatal("receipt root is not actual business state")
		}
	}
	if len(state.Effects) != 1 {
		t.Fatal("business effect absent")
	}
	reopened, err := NewFileReferenceApplication(path, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopened.Recover(prepared)
	if err != nil || recovered.Status != ApplicationReceiptCommitted {
		t.Fatalf("exact completion recovery failed: %v", err)
	}
	replayed, err := reopened.CompareAndApply(2, block, prepared)
	if err != nil || !bytes.Equal(replayed.ReceiptDigest, recovered.ReceiptDigest) {
		t.Fatal("restart replay changed receipt")
	}
	actual, err := reopened.ReferenceStateSnapshot()
	if err != nil || !reflect.DeepEqual(actual, state) {
		t.Fatalf("restart changed actual business state: %v", err)
	}
	legacy, _ := NewFileDurableApplication(path)
	if _, err := legacy.RecoverySnapshot(); err == nil {
		t.Fatal("reference journal accepted as root-only legacy journal")
	}
	changed := referenceClone(f.config)
	changed.Threshold++
	conflict, _ := NewFileReferenceApplication(path, changed, f.policy)
	if _, err := conflict.RecoverySnapshot(); err == nil {
		t.Fatal("changed business context accepted historical state")
	}
}
func TestFileReferenceFailedCommitPreservesIntentAndNoFalseCompletion(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("native Windows file append fault")
	}
	f := newReferenceFixture()
	path := filepath.Join(t.TempDir(), "reference.wal")
	app, _ := NewFileReferenceApplication(path, f.config, f.policy)
	state, _ := app.ReferenceStateSnapshot()
	raw, _ := EncodeReferenceEntry(f.sign(t, f.open(state, "payload")))
	block := &types.Block{Height: 1, Data: raw, Hash: ReferencePayloadDigest(raw)}
	prepared, err := app.PrepareOrdered(1, block, state.Root)
	if err != nil {
		t.Fatal(err)
	}
	syncParent := app.syncParentDirectory
	app.syncParentDirectory = func(string) error { return os.Chmod(path, 0o400) }
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	falseCompletion, writeErr := app.CompareAndApply(1, block, prepared)
	if writeErr == nil || len(falseCompletion.ReceiptDigest) != 0 {
		t.Fatal("failed reference commit published completion")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	app.syncParentDirectory = syncParent
	reopen, _ := NewFileReferenceApplication(path, f.config, f.policy)
	actual, err := reopen.ReferenceStateSnapshot()
	if err != nil || !reflect.DeepEqual(actual, state) {
		t.Fatal("failed commit changed durable business state")
	}
	if _, err := reopen.CompareAndApply(1, block, prepared); err != nil {
		t.Fatal(err)
	}
	changed := *block
	changed.Data = []byte("substitute")
	if _, err := reopen.CompareAndApply(1, &changed, prepared); !errors.Is(err, ErrApplicationReceiptConflict) {
		t.Fatal("same block identity allowed different original task bytes")
	}
}

func TestReferenceProductionExecutorReopensActualBusinessAfterWriteCuts(t *testing.T) {
	for _, cut := range []int{3, 4} {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			f := newReferenceFixture()
			dir := t.TempDir()
			appPath := filepath.Join(dir, "reference.wal")
			storePath := filepath.Join(dir, "executor.wal")
			app, err := NewFileReferenceApplication(appPath, f.config, f.policy)
			if err != nil {
				t.Fatal(err)
			}
			store, err := NewFileReceiptStore(storePath)
			if err != nil {
				t.Fatal(err)
			}
			initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}})
			authority := CertifiedInstallationAuthority(func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
				return errors.New("ordinary business must not install membership")
			})
			executor, err := NewProductionExecutor(initial, store, app, authority)
			if err != nil {
				t.Fatal(err)
			}
			state, _ := app.ReferenceStateSnapshot()
			open := f.sign(t, f.open(state, "payload"))
			raw, _ := EncodeReferenceEntry(open)
			tx, _ := json.Marshal(types.Transaction{Type: types.TxTypeNormal, Payload: raw})
			first := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
			if _, err := executor.ApplyOrderedBlock(first, 1); err != nil {
				t.Fatal(err)
			}
			resolve := f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: open.Open, Value: &ReferenceValue{Observer: 5, PayloadDigest: open.Open.PayloadDigest, Bytes: []byte{1}}})
			raw, _ = EncodeReferenceEntry(resolve)
			tx, _ = json.Marshal(types.Transaction{Type: types.TxTypeNormal, Payload: raw})
			second := types.NewBlock(2, first.Hash, tx, 1, 1, 0, 1, nil, nil)
			// Replace only the executor writer after the first real task completed.
			executor.receiptStore = &failNthReceiptWriteStore{ReceiptStore: store, failAt: cut, err: errors.New("reference executor completion cut")}
			if _, err := executor.ApplyOrderedBlock(second, 2); err == nil {
				t.Fatal("executor write cut absent")
			}
			before, err := app.ReferenceStateSnapshot()
			if err != nil || len(before.Effects) != 1 || before.Current[0].Intent == nil {
				t.Fatal("actual business effect did not persist independently")
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopenedStore, err := NewFileReceiptStore(storePath)
			if err != nil {
				t.Fatal(err)
			}
			defer reopenedStore.Close()
			reopenedApp, err := NewFileReferenceApplication(appPath, f.config, f.policy)
			if err != nil {
				t.Fatal(err)
			}
			restarted, loadErr := NewProductionExecutor(initial, reopenedStore, reopenedApp, authority)
			if loadErr != nil && (restarted == nil || !restarted.RecoveryFenced()) {
				t.Fatal(loadErr)
			}
			if _, err := restarted.ApplyOrderedBlock(second, 2); err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.ApplyOrderedBlock(second, 2); err != nil {
				t.Fatal(err)
			}
			after, err := reopenedApp.ReferenceStateSnapshot()
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("executor recovery reexecuted or changed business state")
			}
			receipt, ok, err := reopenedStore.GetReceipt(2)
			if err != nil || !ok || receipt.Status != ReceiptCommitted || !bytes.Equal(receipt.PostStateRoot, before.Root) {
				t.Fatal("executor did not finish the exact business task")
			}
		})
	}
}

func TestReferenceProductionNoOpAndBusinessPrefixesSurviveRestart(t *testing.T) {
	f := newReferenceFixture()
	dir := t.TempDir()
	appPath, storePath := filepath.Join(dir, "business.wal"), filepath.Join(dir, "executor.wal")
	app, err := NewFileReferenceApplication(appPath, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileReceiptStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, Power: 1, IsActive: true}})
	authority := CertifiedInstallationAuthority(func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
		return errors.New("ordinary business cannot install membership")
	})
	e, err := NewProductionExecutor(initial, store, app, authority)
	if err != nil {
		t.Fatal(err)
	}
	genesis := app.InitialApplicationStateRoot()
	if !bytes.Equal(e.StateRoot(), genesis) {
		t.Fatal("executor has no application genesis root")
	}
	if _, err := e.ApplyOrderedNoOp(InstanceOutput{Rank: 1, InstanceID: 1, LocalHeight: 1}, "missing-output"); err != nil {
		t.Fatal(err)
	}
	s, err := app.ReferenceStateSnapshot()
	if err != nil || s.Cursor != 0 || !bytes.Equal(s.Root, genesis) {
		t.Fatal("global no-op changed local business prefix")
	}
	open := f.sign(t, f.open(s, "payload"))
	for i, entry := range []ReferenceEntry{open, f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: open.Open, Value: &ReferenceValue{Observer: 5, PayloadDigest: open.Open.PayloadDigest, Bytes: []byte{1}}})} {
		raw, err := EncodeReferenceEntry(entry)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := json.Marshal(types.Transaction{Type: types.TxTypeNormal, Payload: raw})
		if err != nil {
			t.Fatal(err)
		}
		block := types.NewBlock(uint64(i+2), nil, tx, 1, 1, 0, 1, nil, nil)
		if _, err := e.ApplyOrderedBlock(block, uint64(i+2)); err != nil {
			t.Fatal(err)
		}
	}
	before, err := app.ReferenceStateSnapshot()
	if err != nil || before.Cursor != 2 || len(before.Effects) != 1 || !bytes.Equal(e.StateRoot(), before.Root) {
		t.Fatal("business prefix or real effect mismatch")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = NewFileReceiptStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	app, err = NewFileReferenceApplication(appPath, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	e, err = NewProductionExecutor(initial, store, app, authority)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.StateRoot(), before.Root) || !bytes.Equal(app.InitialApplicationStateRoot(), genesis) {
		t.Fatal("restart substituted genesis for completed business root")
	}
	if _, err := e.ApplyOrderedNoOp(InstanceOutput{Rank: 4, InstanceID: 1, LocalHeight: 4}, "missing-output"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ApplyOrderedNoOp(InstanceOutput{Rank: 4, InstanceID: 1, LocalHeight: 4}, "missing-output"); err != nil {
		t.Fatal(err)
	}
	unchanged, err := app.ReferenceStateSnapshot()
	if err != nil || !reflect.DeepEqual(unchanged, before) {
		t.Fatal("repeated no-op changed business state")
	}
	raw, err := EncodeReferenceEntry(f.sign(t, f.open(unchanged, "payload")))
	if err != nil {
		t.Fatal(err)
	}
	next := types.NewBlock(5, nil, raw, 1, 1, 0, 1, nil, nil)
	if _, err := e.ApplyOrderedBlock(next, 5); err != nil {
		t.Fatal(err)
	}
	after, err := app.ReferenceStateSnapshot()
	if err != nil || after.Cursor != 3 || len(after.Effects) != 1 || after.Current[0].Pending == nil {
		t.Fatal("successor business after no-op used the wrong local position")
	}
}

func TestFileReferenceRejectsSemanticTamperingAfterChecksumsRecomputed(t *testing.T) {
	f := newReferenceFixture()
	path := filepath.Join(t.TempDir(), "original.wal")
	app, err := NewFileReferenceApplication(path, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	s, err := app.ReferenceStateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeReferenceEntry(f.sign(t, f.open(s, "payload")))
	if err != nil {
		t.Fatal(err)
	}
	b := &types.Block{Height: 1, Data: raw, Hash: ReferencePayloadDigest(raw)}
	prepared, err := app.PrepareOrdered(1, b, s.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.CompareAndApply(1, b, prepared); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"effect", "root", "cursor", "original-bytes", "context", "position"} {
		t.Run(kind, func(t *testing.T) {
			lines := bytes.Split(bytes.TrimSuffix(original, []byte{'\n'}), []byte{'\n'})
			var frame durableApplicationFrame
			if err := json.Unmarshal(lines[1], &frame); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "effect":
				frame.Business.Effects = append(frame.Business.Effects, ReferenceEffect{})
			case "root":
				frame.Receipt.PostStateRoot[0] ^= 1
				frame.Receipt = frame.Receipt.WithDigest()
			case "cursor":
				frame.Business.Cursor++
			case "original-bytes":
				frame.OriginalEntry[0] ^= 1
			case "context":
				frame.ContextDigest[0] ^= 1
			case "position":
				frame.Receipt.Rank++
				frame.Receipt = frame.Receipt.WithDigest()
			}
			payload, err := json.Marshal(durableApplicationPayload{Sequence: frame.Sequence, Receipt: frame.Receipt, Version: frame.Version, Business: frame.Business, OriginalEntry: frame.OriginalEntry, ContextDigest: frame.ContextDigest})
			if err != nil {
				t.Fatal(err)
			}
			checksum := sha256.Sum256(payload)
			frame.ChecksumHex = hex.EncodeToString(checksum[:])
			lines[1], err = json.Marshal(frame)
			if err != nil {
				t.Fatal(err)
			}
			badPath := filepath.Join(t.TempDir(), "tampered.wal")
			if err := os.WriteFile(badPath, append(bytes.Join(lines, []byte{'\n'}), '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileReferenceApplication(badPath, f.config, f.policy)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.RecoverySnapshot(); err == nil {
				t.Fatal("tampered task or business state survived full replay validation")
			}
		})
	}
}

func TestFileReferenceSharedHandlesExecuteOneEffect(t *testing.T) {
	f := newReferenceFixture()
	path := filepath.Join(t.TempDir(), "shared.wal")
	first, err := NewFileReferenceApplication(path, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewFileReferenceApplication(path, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	s, err := first.ReferenceStateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	open := f.sign(t, f.open(s, "payload"))
	raw, err := EncodeReferenceEntry(open)
	if err != nil {
		t.Fatal(err)
	}
	b := &types.Block{Height: 1, Data: raw, Hash: ReferencePayloadDigest(raw)}
	if _, err := first.PrepareOrdered(2, b, s.Root); err == nil {
		t.Fatal("application skipped an ordered position")
	}
	p, err := first.PrepareOrdered(1, b, s.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.CompareAndApply(1, b, p); err != nil {
		t.Fatal(err)
	}
	s, err = first.ReferenceStateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err = EncodeReferenceEntry(f.sign(t, ReferenceEntry{Version: 1, Kind: "resolve", Open: open.Open, Value: &ReferenceValue{Observer: 5, PayloadDigest: open.Open.PayloadDigest, Bytes: []byte{1}}}))
	if err != nil {
		t.Fatal(err)
	}
	b = &types.Block{Height: 2, Data: raw, Hash: ReferencePayloadDigest(raw)}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, handle := range []*FileDurableApplication{first, second} {
		wg.Add(1)
		go func(a *FileDurableApplication) {
			defer wg.Done()
			prepared, err := a.PrepareOrdered(2, b, s.Root)
			if err == nil {
				_, err = a.CompareAndApply(2, b, prepared)
			}
			results <- err
		}(handle)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	after, err := second.ReferenceStateSnapshot()
	if err != nil || after.Cursor != 2 || len(after.Effects) != 1 || len(after.Values) != 1 {
		t.Fatal("shared handles duplicated the actual business effect")
	}
}
