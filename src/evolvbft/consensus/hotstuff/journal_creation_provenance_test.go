package hotstuff

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReceiptStoreReadDoesNotPublishMissingJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor", "receipts.jsonl")
	store, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only receipt-store construction published a journal: %v", err)
	}
}

func TestReceiptStoreRejectsPreExistingEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileReceiptStore(path); err == nil {
		t.Fatal("pre-existing empty executor receipt journal was accepted")
	}
}

func TestGlobalOrdererReadDoesNotPublishMissingJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer", "global.jsonl")
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only orderer load published a journal: %v", err)
	}
}

func TestGlobalOrdererRejectsPreExistingEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("pre-existing empty global orderer journal was accepted")
	}
}

func TestGlobalOrdererRejectsBlankOnlyAndTornOnlyJournal(t *testing.T) {
	for name, payload := range map[string][]byte{
		"blank-only": []byte("\n\n"),
		"torn-only":  []byte("{\"sequence\":1"),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "global.jsonl")
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := NewFileGlobalOrdererStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Load(); err == nil {
				t.Fatalf("%s global-orderer journal was accepted without a complete frame", name)
			}
		})
	}
}

func TestDurableApplicationReadDoesNotPublishMissingJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application", "receipts.jsonl")
	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.Recover(ApplicationReceipt{Rank: 1}); !errors.Is(err, ErrApplicationReceiptMissing) {
		t.Fatalf("missing application receipt returned %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only application recovery published a journal: %v", err)
	}
}

func TestDurableApplicationRejectsPreExistingEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.Recover(ApplicationReceipt{Rank: 1}); err == nil || errors.Is(err, ErrApplicationReceiptMissing) {
		t.Fatalf("pre-existing empty application journal was treated as a clean missing receipt: %v", err)
	}
}

func TestDurableApplicationRejectsBlankOnlyAndTornOnlyJournal(t *testing.T) {
	for name, payload := range map[string][]byte{
		"blank-only": []byte("\n\n"),
		"torn-only":  []byte("{\"sequence\":1"),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "application.jsonl")
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			application, err := NewFileDurableApplication(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := application.Recover(ApplicationReceipt{Rank: 1}); err == nil {
				t.Fatalf("%s application journal was accepted without a complete frame", name)
			}
		})
	}
}

func TestStartupDecisionReadDoesNotPublishMissingJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "startup", "decision.jsonl")
	store, err := NewFileStartupDecisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := store.Load(); err != nil || record != nil {
		t.Fatalf("fresh startup decision load: record=%+v err=%v", record, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only startup decision load published a journal: %v", err)
	}
}

func TestStartupDecisionRejectsPreExistingEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "decision.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("pre-existing empty startup decision journal was accepted")
	}
}

func TestStartupDecisionRejectsBlankOnlyAndTornOnlyJournal(t *testing.T) {
	for name, payload := range map[string][]byte{
		"blank-only": []byte("\n\n"),
		"torn-only":  []byte("{\"sequence\":1"),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "decision.jsonl")
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := NewFileStartupDecisionStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Load(); err == nil {
				t.Fatalf("%s startup-decision journal was accepted without a complete frame", name)
			}
		})
	}
}

func TestConsensusSafetyRejectsBlankOnlyAndTornOnlyJournal(t *testing.T) {
	for name, payload := range map[string][]byte{
		"blank-only": []byte("\n\n"),
		"torn-only":  []byte("{\"sequence\":1"),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "safety.jsonl")
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := NewFileConsensusSafetyStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Load(); err == nil {
				t.Fatalf("%s safety journal was accepted without a complete frame", name)
			}
		})
	}
}

func TestReceiptStoreRetriesParentDirectorySyncAfterFirstFrameFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor", "nested", "receipts.jsonl")
	store, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	syncErr := errors.New("injected executor parent-directory sync failure")
	var syncCalls []string
	store.syncDirectory = func(gotPath string) error {
		syncCalls = append(syncCalls, gotPath)
		if len(syncCalls) == 1 {
			return syncErr
		}
		return nil
	}
	receipt := startupReceipt(1, bytes.Repeat([]byte{0xa1}, 32))
	if err := store.AppendReceipt(receipt); !errors.Is(err, syncErr) {
		t.Fatalf("first executor frame directory-sync failure was not returned: %v", err)
	}
	if len(syncCalls) != 1 {
		t.Fatalf("executor first-frame directory sync calls=%d, want 1 before retry", len(syncCalls))
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("executor frame was not persisted before directory-sync failure: %v", err)
	}

	receipts, err := store.LoadReceipts()
	if err != nil {
		t.Fatalf("executor reload after directory-sync failure: %v", err)
	}
	if len(syncCalls) != 2 {
		t.Fatalf("executor directory sync calls after required retry=%d, want 2", len(syncCalls))
	}
	if len(receipts) != 1 || !bytes.Equal(receipts[0].ReceiptDigest, receipt.ReceiptDigest) {
		t.Fatalf("executor receipt did not replay after sync retry: receipts=%+v want=%+v", receipts, receipt)
	}
}

func TestGlobalOrdererRetriesParentDirectorySyncAfterFirstFrameFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer", "nested", "global.jsonl")
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	syncErr := errors.New("injected global-orderer parent-directory sync failure")
	var syncCalls []string
	store.syncDirectory = func(gotPath string) error {
		syncCalls = append(syncCalls, gotPath)
		if len(syncCalls) == 1 {
			return syncErr
		}
		return nil
	}
	record := GlobalOrdererWALRecord{Event: "init", NumInstances: 1, InitialRank: 1}
	if err := store.Append(record); !errors.Is(err, syncErr) {
		t.Fatalf("first global-orderer frame directory-sync failure was not returned: %v", err)
	}
	if len(syncCalls) != 1 {
		t.Fatalf("global-orderer first-frame directory sync calls=%d, want 1 before retry", len(syncCalls))
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("global-orderer frame was not persisted before directory-sync failure: %v", err)
	}

	records, err := store.Load()
	if err != nil {
		t.Fatalf("global-orderer reload after directory-sync failure: %v", err)
	}
	if len(syncCalls) < 2 {
		t.Fatalf("global-orderer directory sync calls after required retry=%d, want at least 2", len(syncCalls))
	}
	if len(records) != 1 || records[0].Sequence != 1 || records[0].Event != record.Event {
		t.Fatalf("global-orderer record did not replay after sync retry: records=%+v", records)
	}
}

func TestStartupDecisionRetriesParentDirectorySyncAfterFirstFrameFailure(t *testing.T) {
	vector := strictStartupVector(t)
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready {
		t.Fatalf("startup fixture was not ready: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV1(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "startup", "nested", "decision.jsonl")
	store, err := NewFileStartupDecisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	syncErr := errors.New("injected startup-decision parent-directory sync failure")
	var syncCalls []string
	store.syncDirectory = func(gotPath string) error {
		syncCalls = append(syncCalls, gotPath)
		if len(syncCalls) == 1 {
			return syncErr
		}
		return nil
	}
	if err := store.Append(record); !errors.Is(err, syncErr) {
		t.Fatalf("first startup-decision frame directory-sync failure was not returned: %v", err)
	}
	if len(syncCalls) != 1 {
		t.Fatalf("startup-decision first-frame directory sync calls=%d, want 1 before retry", len(syncCalls))
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("startup-decision frame was not persisted before directory-sync failure: %v", err)
	}

	reloaded, err := store.Load()
	if err != nil {
		t.Fatalf("startup-decision reload after directory-sync failure: %v", err)
	}
	if len(syncCalls) < 2 {
		t.Fatalf("startup-decision directory sync calls after required retry=%d, want at least 2", len(syncCalls))
	}
	if reloaded == nil || !bytes.Equal(reloaded.RecordDigest, record.RecordDigest) {
		t.Fatalf("startup-decision record did not replay after sync retry: reloaded=%+v want=%+v", reloaded, record)
	}
}
