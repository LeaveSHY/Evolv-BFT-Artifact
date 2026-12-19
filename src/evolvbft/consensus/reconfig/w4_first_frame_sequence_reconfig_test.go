package reconfig

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeActivationSequenceFrameForTest(t *testing.T, path string, sequence uint64, record ActivationRecord) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(activationFramePayload{Sequence: sequence, Record: record})
	if err != nil {
		t.Fatal(err)
	}
	digest := g2bSHA256DigestBytes(payload)
	frame, err := json.Marshal(activationFrame{Sequence: sequence, Record: record, ChecksumHex: hex.EncodeToString(digest)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeClusterSequenceFrameForTest(t *testing.T, path string, sequence uint64, record ClusterActivationRecord) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(clusterActivationFramePayload{Sequence: sequence, Record: record})
	if err != nil {
		t.Fatal(err)
	}
	digest := g2bSHA256DigestBytes(payload)
	frame, err := json.Marshal(clusterActivationFrame{Sequence: sequence, Record: record, ChecksumHex: hex.EncodeToString(digest)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestW4ActivationStoreRejectsSequenceTwoAsFirstFrame(t *testing.T) {
	memory := NewMemoryActivationStore()
	manager := configureDurableTestManager(t, memory)
	_ = driveValidActivation(t, manager)
	record, err := memory.Load()
	if err != nil || record == nil {
		t.Fatalf("load activation fixture: record=%v err=%v", record, err)
	}
	path := filepath.Join(t.TempDir(), "activation", "journal")
	writeActivationSequenceFrameForTest(t, path, 2, *record)
	store, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("activation journal accepted a suffix-only sequence-2 first frame")
	}
}

func TestW4ClusterActivationStoreRejectsSequenceTwoAsFirstFrame(t *testing.T) {
	first, _ := durableClusterStoreRecords(t)
	path := filepath.Join(t.TempDir(), "cluster", "journal")
	writeClusterSequenceFrameForTest(t, path, 2, first)
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("cluster activation journal accepted a suffix-only sequence-2 first frame")
	}
}
