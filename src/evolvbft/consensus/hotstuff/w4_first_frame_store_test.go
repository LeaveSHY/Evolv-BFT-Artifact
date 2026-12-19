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

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

func w4WriteApplicationFrame(t *testing.T, path string, sequence uint64) {
	t.Helper()
	receipt := (ApplicationReceipt{
		FormatVersion: ApplicationReceiptFormatVersion,
		Rank:          1,
		BlockHeight:   1,
		BlockHash:     bytes.Repeat([]byte{0xa1}, sha256.Size),
		Status:        ApplicationReceiptPrepared,
		PreStateRoot:  []byte("pre"),
	}).WithDigest()
	payload, err := json.Marshal(durableApplicationPayload{Sequence: sequence, Receipt: receipt})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	frame, err := json.Marshal(durableApplicationFrame{Sequence: sequence, Receipt: receipt, ChecksumHex: hex.EncodeToString(digest[:])})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func w4WriteGlobalOrdererFrame(t *testing.T, path string, sequence uint64) {
	t.Helper()
	record := GlobalOrdererWALRecord{
		Sequence:      sequence,
		FormatVersion: globalOrdererStoreFormatVersion,
		Event:         "init",
		NumInstances:  1,
		InitialRank:   1,
	}
	canonical, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	frame, err := json.Marshal(globalOrdererFileFrame{Record: record, ChecksumHex: hex.EncodeToString(digest[:])})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func w4WriteSafetyFrame(t *testing.T, path string, sequence uint64, provenance []string) {
	t.Helper()
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	state := newGenesisConsensusSafetyState(7, domain)
	payload := consensusSafetyFramePayload{Sequence: sequence, State: state, CreatedDirectoryProvenance: provenance}
	canonical, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	frame, err := json.Marshal(consensusSafetyFrame{
		Sequence:                   sequence,
		State:                      state,
		CreatedDirectoryProvenance: provenance,
		ChecksumHex:                hex.EncodeToString(digest[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestW4ApplicationRejectsFirstFrameSequenceOtherThanOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application.jsonl")
	w4WriteApplicationFrame(t, path, 2)
	application, err := NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.RecoverySnapshot(); err == nil {
		t.Fatal("application accepted a first frame with sequence 2")
	}
}

func TestW4GlobalOrdererRejectsFirstFrameSequenceOtherThanOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "global-orderer.jsonl")
	w4WriteGlobalOrdererFrame(t, path, 2)
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("global orderer accepted a first frame with sequence 2")
	}
}

func TestW4ConsensusSafetyRejectsFirstFrameSequenceOtherThanOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "safety.jsonl")
	w4WriteSafetyFrame(t, path, 2, nil)
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store.syncDirectory = func(string) error { return nil }
	if _, err := store.Load(); err == nil {
		t.Fatal("consensus safety accepted a first frame with sequence 2")
	}
}

func TestW4ApplicationReadWithMissingParentDoesNotPublishDirectory(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "missing", "nested")
	path := filepath.Join(parent, "application.jsonl")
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
	if _, err := os.Stat(parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only application recovery published a parent directory: %v", err)
	}
}

func TestW4GlobalOrdererReadWithMissingParentDoesNotPublishDirectory(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "missing", "nested")
	path := filepath.Join(parent, "global-orderer.jsonl")
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if records, err := store.Load(); err != nil || records != nil {
		t.Fatalf("missing global-orderer load: records=%+v err=%v", records, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only global-orderer load published a journal: %v", err)
	}
	if _, err := os.Stat(parent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only global-orderer load published a parent directory: %v", err)
	}
}

func TestW4ConsensusSafetyRejectsBlankFirstFrameProvenanceAgainstLease(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "level-one", "level-two", "safety.jsonl")
	lease, err := durable.AcquireJournalLease(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	// The durable lease sidecar proves the containing directories were created.
	// A first frame that omits that provenance is therefore an unexplained,
	// checksummed mutation and must not fall back to a leaf-only directory sync.
	w4WriteSafetyFrame(t, path, 1, nil)
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store.syncDirectory = func(string) error { return nil }
	if _, err := store.Load(); err == nil {
		t.Fatal("consensus safety accepted a blank first-frame provenance with a non-empty lease sidecar")
	}
}
