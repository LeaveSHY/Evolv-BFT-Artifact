package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func crossJournalTestDigest(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return append([]byte(nil), digest[:]...)
}

func crossJournalTestRecord(phase CrossJournalPhase) CrossJournalCommitRecordV1 {
	return CrossJournalCommitRecordV1{
		FormatVersion:     CrossJournalCommitRecordFormatVersion,
		Rank:              1,
		BlockHash:         crossJournalTestDigest("block"),
		PreStateRoot:      crossJournalTestDigest("pre-state"),
		PostStateRoot:     crossJournalTestDigest("post-state"),
		ApplicationDigest: crossJournalTestDigest("application"),
		ActivationDigest:  crossJournalTestDigest("activation"),
		ExecutorDigest:    crossJournalTestDigest("executor"),
		OrdererDigest:     crossJournalTestDigest("orderer"),
		LaneVectorDigest:  crossJournalTestDigest("lane-vector"),
		GBCDigest:         crossJournalTestDigest("gbc"),
		TransitionDigest:  crossJournalTestDigest("transition"),
		Phase:             phase,
	}
}

func newCrossJournalTestStore(t *testing.T) (*FileCrossJournalStore, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nested", "cross-journal.log")
	store, err := NewFileCrossJournalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return store, path
}

func TestFileCrossJournalStoreBaselineAndLegalPhases(t *testing.T) {
	store, path := newCrossJournalTestStore(t)
	if record, err := store.Load(); err != nil || record != nil {
		t.Fatalf("baseline load record=%+v err=%v, want absent clean prefix", record, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("baseline read materialized journal: stat err=%v", err)
	}

	phases := []CrossJournalPhase{
		CrossJournalPhasePrepared,
		CrossJournalPhaseApplicationCommitted,
		CrossJournalPhaseActivationCommitted,
		CrossJournalPhaseExecutorCommitted,
		CrossJournalPhaseOrdererAcked,
	}
	for _, phase := range phases {
		record := crossJournalTestRecord(phase)
		if err := store.Append(record); err != nil {
			t.Fatalf("append %s: %v", phase, err)
		}
	}
	history, err := store.LoadHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != len(phases) {
		t.Fatalf("history length=%d, want %d", len(history), len(phases))
	}
	for index, record := range history {
		if record.Sequence != uint64(index+1) || record.Phase != phases[index] {
			t.Fatalf("history[%d]=%+v, want sequence/phase %d/%s", index, record, index+1, phases[index])
		}
		if len(record.RecordDigest) != sha256.Size || len(record.RecordChecksum) != sha256.Size {
			t.Fatalf("history[%d] lacks digest/checksum chain: %+v", index, record)
		}
		if index == 0 && len(record.PreviousRecordDigest) != 0 {
			t.Fatalf("first record has predecessor digest %x", record.PreviousRecordDigest)
		}
		if index > 0 && !bytes.Equal(record.PreviousRecordDigest, history[index-1].RecordDigest) {
			t.Fatalf("history[%d] predecessor=%x, want %x", index, record.PreviousRecordDigest, history[index-1].RecordDigest)
		}
	}
	latest, err := store.Load()
	if err != nil || latest == nil || latest.Phase != CrossJournalPhaseOrdererAcked {
		t.Fatalf("latest=%+v err=%v, want terminal orderer ACK", latest, err)
	}
	if err := store.RecoveryFence(); err != nil {
		t.Fatalf("valid prefix unexpectedly fenced: %v", err)
	}
}

func TestFileCrossJournalStoreReloadsAfterRestart(t *testing.T) {
	store, path := newCrossJournalTestStore(t)
	for _, phase := range []CrossJournalPhase{CrossJournalPhasePrepared, CrossJournalPhaseApplicationCommitted, CrossJournalPhaseActivationCommitted} {
		if err := store.Append(crossJournalTestRecord(phase)); err != nil {
			t.Fatalf("append %s: %v", phase, err)
		}
	}
	restarted, err := NewFileCrossJournalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	history, err := restarted.LoadHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 3 || history[2].Phase != CrossJournalPhaseActivationCommitted || history[2].Sequence != 3 {
		t.Fatalf("reloaded history=%+v, want three durable phases", history)
	}
}

func TestFileCrossJournalStoreAllowsProgressivePhaseBinding(t *testing.T) {
	store, _ := newCrossJournalTestStore(t)
	prepared := crossJournalTestRecord(CrossJournalPhasePrepared)
	prepared.PostStateRoot = nil
	prepared.StateRoot = nil
	prepared.ApplicationDigest = nil
	prepared.ActivationDigest = nil
	prepared.ExecutorDigest = nil
	prepared.OrdererDigest = nil
	prepared.LaneVectorDigest = nil
	prepared.GBCDigest = nil
	prepared.TransitionDigest = nil
	if err := store.Append(prepared); err != nil {
		t.Fatalf("append prepared prefix: %v", err)
	}

	application := prepared
	application.Phase = CrossJournalPhaseApplicationCommitted
	application.PostStateRoot = crossJournalTestDigest("post-state")
	application.ApplicationDigest = crossJournalTestDigest("application")
	if err := store.Append(application); err != nil {
		t.Fatalf("append application phase: %v", err)
	}

	activation := application
	activation.Phase = CrossJournalPhaseActivationCommitted
	activation.ActivationDigest = crossJournalTestDigest("activation")
	activation.LaneVectorDigest = crossJournalTestDigest("lane-vector")
	activation.GBCDigest = crossJournalTestDigest("gbc")
	activation.TransitionDigest = crossJournalTestDigest("transition")
	if err := store.Append(activation); err != nil {
		t.Fatalf("append activation phase: %v", err)
	}

	executor := activation
	executor.Phase = CrossJournalPhaseExecutorCommitted
	executor.ExecutorDigest = crossJournalTestDigest("executor")
	if err := store.Append(executor); err != nil {
		t.Fatalf("append executor phase: %v", err)
	}

	orderer := executor
	orderer.Phase = CrossJournalPhaseOrdererAcked
	orderer.OrdererDigest = crossJournalTestDigest("orderer")
	if err := store.Append(orderer); err != nil {
		t.Fatalf("append orderer phase: %v", err)
	}
	history, err := store.LoadHistory()
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 5 || history[1].PostStateRoot == nil || history[4].OrdererDigest == nil {
		t.Fatalf("progressive binding history=%+v, want five complete phases", history)
	}
}

func TestFileCrossJournalStoreRejectsBoundComponentRemoval(t *testing.T) {
	store, _ := newCrossJournalTestStore(t)
	prepared := crossJournalTestRecord(CrossJournalPhasePrepared)
	prepared.ActivationDigest = nil
	prepared.ExecutorDigest = nil
	prepared.OrdererDigest = nil
	prepared.LaneVectorDigest = nil
	prepared.GBCDigest = nil
	prepared.TransitionDigest = nil
	if err := store.Append(prepared); err != nil {
		t.Fatal(err)
	}
	application := prepared
	application.Phase = CrossJournalPhaseApplicationCommitted
	application.ApplicationDigest = crossJournalTestDigest("application")
	if err := store.Append(application); err != nil {
		t.Fatal(err)
	}
	activation := application
	activation.Phase = CrossJournalPhaseActivationCommitted
	activation.ApplicationDigest = nil
	activation.ActivationDigest = crossJournalTestDigest("activation")
	activation.LaneVectorDigest = crossJournalTestDigest("lane-vector")
	activation.GBCDigest = crossJournalTestDigest("gbc")
	activation.TransitionDigest = crossJournalTestDigest("transition")
	if err := store.Append(activation); !errors.Is(err, ErrCrossJournalRecoveryFence) || !errors.Is(err, ErrCrossJournalComponentConflict) {
		t.Fatalf("component removal error=%v, want recovery fence/component conflict", err)
	}
}

func TestFileCrossJournalStorePredecessorMismatchFences(t *testing.T) {
	store, path := newCrossJournalTestStore(t)
	for _, phase := range []CrossJournalPhase{CrossJournalPhasePrepared, CrossJournalPhaseApplicationCommitted} {
		if err := store.Append(crossJournalTestRecord(phase)); err != nil {
			t.Fatal(err)
		}
	}
	history, err := store.LoadHistory()
	if err != nil {
		t.Fatal(err)
	}
	tampered := history[1]
	tampered.PreviousRecordDigest = crossJournalTestDigest("wrong-predecessor")
	tampered.RecordDigest = nil
	tampered.RecordChecksum = nil
	tampered.Digest = nil
	tampered.Checksum = nil
	tampered.PrevDigest = nil
	tampered.PreviousDigest = nil
	tampered.RecordDigest = ComputeCrossJournalCommitRecordDigest(tampered)
	tampered.RecordChecksum = ComputeCrossJournalCommitRecordChecksum(tampered)
	tampered, err = normalizeCrossJournalRecord(tampered)
	if err != nil {
		t.Fatal(err)
	}
	recordBytes, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	frame := crossJournalFrame{Sequence: tampered.Sequence, Record: recordBytes}
	frame.ChecksumHex = hex.EncodeToString(crossJournalFrameChecksum(frame.Sequence, frame.Record))
	frameBytes, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	newline := bytes.IndexByte(payload, '\n')
	if newline < 0 {
		t.Fatal("journal has no first frame newline")
	}
	rewritten := append(append(append([]byte(nil), payload[:newline+1]...), frameBytes...), '\n')
	if err := os.WriteFile(path, rewritten, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileCrossJournalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.LoadHistory(); !errors.Is(err, ErrCrossJournalRecoveryFence) || !errors.Is(err, ErrCrossJournalPreviousDigest) {
		t.Fatalf("predecessor mismatch error=%v, want recovery fence/previous digest", err)
	}
}

func TestFileCrossJournalStoreSameIdentityPhaseRetryIsByteIdempotent(t *testing.T) {
	store, path := newCrossJournalTestStore(t)
	record := crossJournalTestRecord(CrossJournalPhasePrepared)
	if err := store.Append(record); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	retry := record
	retry.Sequence = 999
	retry.PreviousRecordDigest = crossJournalTestDigest("stale-tail")
	retry.RecordDigest = crossJournalTestDigest("stale-record")
	retry.RecordChecksum = crossJournalTestDigest("stale-checksum")
	if err := store.Append(retry); err != nil {
		t.Fatalf("same identity/phase retry: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("same identity/phase retry appended a duplicate frame")
	}
	history, err := store.LoadHistory()
	if err != nil || len(history) != 1 {
		t.Fatalf("history=%+v err=%v, want one frame", history, err)
	}
}

func TestFileCrossJournalStoreTornTailIsTruncated(t *testing.T) {
	store, path := newCrossJournalTestStore(t)
	if err := store.Append(crossJournalTestRecord(CrossJournalPhasePrepared)); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"sequence":2,"record":`); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileCrossJournalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	history, err := restarted.LoadHistory()
	if err != nil || len(history) != 1 {
		t.Fatalf("torn-tail reload history=%+v err=%v, want one complete frame", history, err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) == 0 || payload[len(payload)-1] != '\n' {
		t.Fatalf("torn tail was not truncated to newline-terminated prefix: %q", payload)
	}
}

func TestFileCrossJournalStoreChecksumTamperFences(t *testing.T) {
	store, path := newCrossJournalTestStore(t)
	if err := store.Append(crossJournalTestRecord(CrossJournalPhasePrepared)); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	index := bytes.Index(payload, []byte(`"checksum_hex":"`))
	if index < 0 {
		t.Fatalf("serialized frame has no outer checksum: %q", payload)
	}
	index += len(`"checksum_hex":"`)
	payload[index] ^= 1
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileCrossJournalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.LoadHistory(); !errors.Is(err, ErrCrossJournalRecoveryFence) || !errors.Is(err, ErrCrossJournalChecksum) {
		t.Fatalf("checksum tamper error=%v, want recovery fence/checksum", err)
	}
	if !restarted.RecoveryFenced() {
		t.Fatal("checksum tamper did not retain recovery fence")
	}
}

func crossJournalRewriteFirstFrame(t *testing.T, path string, mutate func([]byte) []byte) {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	newline := bytes.IndexByte(payload, '\n')
	if newline < 0 {
		t.Fatal("test journal has no complete frame newline")
	}
	first := mutate(append([]byte(nil), payload[:newline]...))
	rewritten := append(first, payload[newline:]...)
	if err := os.WriteFile(path, rewritten, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFileCrossJournalStoreRejectsUnknownDuplicateAndTrailingJSON(t *testing.T) {
	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "unknown-field",
			mutate: func(frame []byte) []byte {
				at := len(frame) - 1
				return append(append(append([]byte(nil), frame[:at]...), []byte(`,"unknown":1}`)...), nil...)
			},
		},
		{
			name: "duplicate-field",
			mutate: func(frame []byte) []byte {
				at := len(frame) - 1
				return append(append(append([]byte(nil), frame[:at]...), []byte(`,"sequence":1}`)...), nil...)
			},
		},
		{
			name: "trailing-json",
			mutate: func(frame []byte) []byte {
				return append(frame, []byte(` {}`)...)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, path := newCrossJournalTestStore(t)
			if err := store.Append(crossJournalTestRecord(CrossJournalPhasePrepared)); err != nil {
				t.Fatal(err)
			}
			crossJournalRewriteFirstFrame(t, path, tc.mutate)
			restarted, err := NewFileCrossJournalStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.LoadHistory(); !errors.Is(err, ErrCrossJournalRecoveryFence) {
				t.Fatalf("malformed %s error=%v, want recovery fence", tc.name, err)
			}
		})
	}
}

func TestFileCrossJournalStorePhaseAndComponentFences(t *testing.T) {
	tests := []struct {
		name       string
		first      CrossJournalPhase
		second     CrossJournalPhase
		mutate     func(*CrossJournalCommitRecordV1)
		wantReason error
	}{
		{
			name:       "activation-leading",
			first:      CrossJournalPhaseActivationCommitted,
			wantReason: ErrCrossJournalActivationLeading,
		},
		{
			name:       "orderer-leading",
			first:      CrossJournalPhaseOrdererAcked,
			wantReason: ErrCrossJournalOrdererLeading,
		},
		{
			name:       "phase-bypass",
			first:      CrossJournalPhaseExecutorCommitted,
			wantReason: ErrCrossJournalPhaseBypass,
		},
		{
			name:       "component-replacement",
			first:      CrossJournalPhasePrepared,
			second:     CrossJournalPhaseApplicationCommitted,
			mutate:     func(record *CrossJournalCommitRecordV1) { record.ActivationDigest[0] ^= 1 },
			wantReason: ErrCrossJournalComponentConflict,
		},
		{
			name:  "ambiguous-prepared",
			first: CrossJournalPhasePrepared,
			mutate: func(record *CrossJournalCommitRecordV1) {
				record.PreStateRoot = nil
				record.PostStateRoot = nil
				record.StateRoot = nil
			},
			wantReason: ErrCrossJournalAmbiguousPrepared,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := newCrossJournalTestStore(t)
			first := crossJournalTestRecord(tc.first)
			if tc.second != "" {
				// The first append in this case is a valid Prepared frame; the
				// component replacement is the fenced operation.
				if err := store.Append(first); err != nil {
					t.Fatal(err)
				}
				second := crossJournalTestRecord(tc.second)
				tc.mutate(&second)
				if err := store.Append(second); !errors.Is(err, ErrCrossJournalRecoveryFence) || !errors.Is(err, tc.wantReason) {
					t.Fatalf("component replacement error=%v, want recovery fence/%v", err, tc.wantReason)
				}
			} else {
				// An ambiguous Prepared frame must be malformed before the first
				// append; otherwise the valid frame would be durably accepted.
				if tc.mutate != nil {
					tc.mutate(&first)
				}
				if err := store.Append(first); !errors.Is(err, ErrCrossJournalRecoveryFence) || !errors.Is(err, tc.wantReason) {
					t.Fatalf("first %s append error=%v, want recovery fence/%v", tc.first, err, tc.wantReason)
				}
			}
			if !store.RecoveryFenced() {
				t.Fatal("fence reason did not persist on store handle")
			}
		})
	}
}

func TestFileCrossJournalStoreObjectReplacementIsNotInherited(t *testing.T) {
	store, path := newCrossJournalTestStore(t)
	if err := store.Append(crossJournalTestRecord(CrossJournalPhasePrepared)); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileCrossJournalStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.LoadHistory(); err == nil {
		t.Fatal("replacement journal inherited stale provenance")
	}
}
