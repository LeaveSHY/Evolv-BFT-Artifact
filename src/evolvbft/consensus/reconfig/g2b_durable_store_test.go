package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const reconfigStoreHelperMode = "RECONFIG_STORE_HELPER_MODE"

func nextActivationStoreRecord(previous ActivationRecord) ActivationRecord {
	next := cloneActivationRecord(previous)
	next.TransitionVersion++
	next.OldConfigID = previous.NewConfigID
	next.NewConfigID = previous.NewConfigID + 1
	next.GBCHeight++
	next.KeyDomain.ConfigID = next.NewConfigID
	next.KeyDomain.Epoch = next.NewConfigID
	next.Installed.Version = next.TransitionVersion
	next.Installed.ID = next.NewConfigID
	next.Installed.Domain = next.KeyDomain
	return next
}

func TestReconfigStoreHelperProcess(t *testing.T) {
	mode := os.Getenv(reconfigStoreHelperMode)
	if mode != "activation-append" && mode != "cluster-append" {
		return
	}
	path := os.Getenv("RECONFIG_STORE_HELPER_PATH")
	ready := os.Getenv("RECONFIG_STORE_HELPER_READY")
	recordBytes, err := base64.StdEncoding.DecodeString(os.Getenv("RECONFIG_STORE_HELPER_RECORD"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ready, []byte("ready"), 0o600); err != nil {
		t.Fatal(err)
	}
	switch os.Getenv(reconfigStoreHelperMode) {
	case "activation-append":
		var record ActivationRecord
		if err := json.Unmarshal(recordBytes, &record); err != nil {
			t.Fatal(err)
		}
		store, err := NewFileActivationStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CompareAndInstall(1, record); err != nil {
			t.Fatal(err)
		}
	case "cluster-append":
		var record ClusterActivationRecord
		if err := json.Unmarshal(recordBytes, &record); err != nil {
			t.Fatal(err)
		}
		expected, err := strconv.ParseUint(os.Getenv("RECONFIG_STORE_HELPER_EXPECTED"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		store, err := NewFileClusterActivationStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CompareAndInstall(expected, record); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown helper mode %q", os.Getenv(reconfigStoreHelperMode))
	}
}

func TestFileActivationStoreReloadsAndRejectsStaleHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "activation", "activation.journal")
	writer, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	manager := configureDurableTestManager(t, writer)
	driveValidActivation(t, manager)
	first, err := writer.Load()
	if err != nil || first == nil {
		t.Fatalf("load first activation: record=%v err=%v", first, err)
	}
	stale, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stale.Load(); err != nil {
		t.Fatalf("prime stale activation handle: %v", err)
	}
	next := nextActivationStoreRecord(*first)
	if err := writer.CompareAndInstall(first.Installed.Version, next); err != nil {
		t.Fatalf("append successor activation: %v", err)
	}
	conflict := cloneActivationRecord(next)
	conflict.NewConfigID++
	conflict.KeyDomain.ConfigID = conflict.NewConfigID
	conflict.KeyDomain.Epoch = conflict.NewConfigID
	conflict.Installed.ID = conflict.NewConfigID
	conflict.Installed.Domain = conflict.KeyDomain
	if err := stale.CompareAndInstall(first.Installed.Version, conflict); err == nil {
		t.Fatal("stale activation handle appended against an externally advanced journal")
	}
	reopened, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := reopened.Load()
	if err != nil || latest == nil || latest.NewConfigID != next.NewConfigID {
		t.Fatalf("stale handle corrupted activation journal: record=%v err=%v", latest, err)
	}
}

func TestFileActivationStoreSerializesAcrossProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "activation", "activation.journal")
	memory := NewMemoryActivationStore()
	manager := configureDurableTestManager(t, memory)
	driveValidActivation(t, manager)
	record, err := memory.Load()
	if err != nil || record == nil {
		t.Fatalf("load helper activation record: record=%v err=%v", record, err)
	}
	recordBytes, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireClusterActivationJournalLock(path)
	if err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(t.TempDir(), "helper-ready")
	command := exec.Command(os.Args[0], "-test.run", "^TestReconfigStoreHelperProcess$", "-test.v")
	command.Env = append(os.Environ(),
		reconfigStoreHelperMode+"=activation-append",
		"RECONFIG_STORE_HELPER_PATH="+path,
		"RECONFIG_STORE_HELPER_READY="+ready,
		"RECONFIG_STORE_HELPER_RECORD="+base64.StdEncoding.EncodeToString(recordBytes),
	)
	if err := command.Start(); err != nil {
		_ = unlock()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, statErr := os.Stat(ready); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = unlock()
			<-done
			t.Fatal("helper process did not reach the lock boundary")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-done:
		_ = unlock()
		if err == nil {
			t.Fatal("helper process bypassed the activation journal OS lock")
		}
		t.Fatalf("helper process failed before lock release: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("helper append after lock release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("helper process remained blocked after lock release")
	}
	reopened, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded, err := reopened.Load(); err != nil || loaded == nil || !bytes.Equal(loaded.ActivationDigest, record.ActivationDigest) {
		t.Fatalf("cross-process activation append was not durable: record=%v err=%v", loaded, err)
	}
}

func TestFileActivationStoreReloadsAfterInteriorCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "activation", "activation.journal")
	store, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	manager := configureDurableTestManager(t, store)
	driveValidActivation(t, manager)
	if _, err := store.Load(); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	newline := bytes.IndexByte(payload, '\n')
	if newline < 1 {
		t.Fatal("activation journal fixture has no complete frame")
	}
	payload[newline-1] ^= 0xff
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("cached activation handle accepted complete interior corruption")
	}
}

func TestFileActivationStoreReloadsAfterCompactionReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "activation", "activation.journal")
	store, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	manager := configureDurableTestManager(t, store)
	driveValidActivation(t, manager)
	original, err := store.Load()
	if err != nil || original == nil {
		t.Fatalf("load original activation: record=%v err=%v", original, err)
	}
	replacement := nextActivationStoreRecord(*original)
	replacementPath := filepath.Join(filepath.Dir(path), "activation.compacted.tmp")
	if err := writeActivationStoreJournal(replacementPath, []ActivationRecord{replacement}); err != nil {
		t.Fatal(err)
	}
	// A compaction replacement is a new filesystem object.  The old
	// provenance sidecar is therefore part of the object being replaced and
	// must be removed/recreated by the compactor; retaining it would (correctly)
	// fail the durable object-identity check.
	if err := os.Remove(path + ".provenance"); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Rename(replacementPath, path); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil || loaded == nil || loaded.NewConfigID != replacement.NewConfigID {
		t.Fatalf("activation handle trusted pre-compaction cache after atomic replacement: record=%v err=%v", loaded, err)
	}
}

func writeActivationStoreJournal(path string, records []ActivationRecord) error {
	if len(records) == 0 {
		return errors.New("activation journal replacement has no records")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	for index, record := range records {
		sequence := uint64(index + 1)
		payload, err := json.Marshal(activationFramePayload{Sequence: sequence, Record: record})
		if err != nil {
			_ = file.Close()
			return err
		}
		digest := g2bSHA256DigestBytes(payload)
		frame, err := json.Marshal(activationFrame{Sequence: sequence, Record: record, ChecksumHex: hex.EncodeToString(digest)})
		if err != nil {
			_ = file.Close()
			return err
		}
		if _, err := file.Write(append(frame, '\n')); err != nil {
			_ = file.Close()
			return err
		}
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func durableClusterStoreRecords(t *testing.T) (ClusterActivationRecord, ClusterActivationRecord) {
	t.Helper()
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	first, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	secondFixture := newSuccessorCoordinatorFixture(t, first, fixture)
	second, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, secondFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.AuthorizeAndInstall(secondFixture.request); err != nil {
		t.Fatal(err)
	}
	history, err := store.LoadHistory()
	if err != nil || len(history) != 2 {
		t.Fatalf("build two cluster activation records: len=%d err=%v", len(history), err)
	}
	return history[0], history[1]
}

func TestFileClusterActivationStoreSerializesAcrossProcesses(t *testing.T) {
	first, second := durableClusterStoreRecords(t)
	path := filepath.Join(t.TempDir(), "activation", "cluster.journal")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompareAndInstall(first.Request.TransitionVersion-1, first); err != nil {
		t.Fatalf("persist first cluster activation: %v", err)
	}
	recordBytes, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireClusterActivationJournalLock(path)
	if err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(t.TempDir(), "helper-ready")
	command := exec.Command(os.Args[0], "-test.run", "^TestReconfigStoreHelperProcess$", "-test.v")
	command.Env = append(os.Environ(),
		reconfigStoreHelperMode+"=cluster-append",
		"RECONFIG_STORE_HELPER_PATH="+path,
		"RECONFIG_STORE_HELPER_READY="+ready,
		"RECONFIG_STORE_HELPER_EXPECTED="+strconv.FormatUint(first.Request.TransitionVersion, 10),
		"RECONFIG_STORE_HELPER_RECORD="+base64.StdEncoding.EncodeToString(recordBytes),
	)
	if err := command.Start(); err != nil {
		_ = unlock()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, statErr := os.Stat(ready); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = unlock()
			<-done
			t.Fatal("cluster helper process did not reach the lock boundary")
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-done:
		_ = unlock()
		if err == nil {
			t.Fatal("cluster helper process bypassed the activation journal OS lock")
		}
		t.Fatalf("cluster helper process failed before lock release: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("cluster helper append after lock release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cluster helper process remained blocked after lock release")
	}
	reopened, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	history, err := reopened.LoadHistory()
	if err != nil || len(history) != 2 || history[1].Request.TransitionVersion != second.Request.TransitionVersion {
		t.Fatalf("cross-process cluster append was not durable: len=%d history=%v err=%v", len(history), history, err)
	}
}

func TestFileClusterActivationStoreReloadsAfterInteriorCorruption(t *testing.T) {
	first, _ := durableClusterStoreRecords(t)
	path := filepath.Join(t.TempDir(), "activation", "cluster.journal")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompareAndInstall(first.Request.TransitionVersion-1, first); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	newline := bytes.IndexByte(payload, '\n')
	if newline < 1 {
		t.Fatal("cluster activation journal fixture has no complete frame")
	}
	payload[newline-1] ^= 0xff
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("cached cluster activation handle accepted complete interior corruption")
	}
}

func TestFileClusterActivationStoreReloadsAfterCompactionReplacement(t *testing.T) {
	first, second := durableClusterStoreRecords(t)
	path := filepath.Join(t.TempDir(), "activation", "cluster.journal")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompareAndInstall(first.Request.TransitionVersion-1, first); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err != nil {
		t.Fatal(err)
	}
	replacementPath := filepath.Join(filepath.Dir(path), "cluster.compacted.tmp")
	if err := writeClusterActivationStoreJournal(replacementPath, []ClusterActivationRecord{second}); err != nil {
		t.Fatal(err)
	}
	// See the activation-store compaction test above: a replacement object
	// cannot inherit the previous object's identity-bound provenance sidecar.
	if err := os.Remove(path + ".provenance"); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Rename(replacementPath, path); err != nil {
		t.Fatal(err)
	}
	history, err := store.LoadHistory()
	if err != nil || len(history) != 1 || history[0].Request.TransitionVersion != second.Request.TransitionVersion {
		t.Fatalf("cluster activation handle trusted pre-compaction cache: len=%d history=%v err=%v", len(history), history, err)
	}
}

func writeClusterActivationStoreJournal(path string, records []ClusterActivationRecord) error {
	if len(records) == 0 {
		return errors.New("cluster activation journal replacement has no records")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	for index, record := range records {
		sequence := uint64(index + 1)
		payload, err := json.Marshal(clusterActivationFramePayload{Sequence: sequence, Record: record})
		if err != nil {
			_ = file.Close()
			return err
		}
		digest := g2bSHA256DigestBytes(payload)
		frame, err := json.Marshal(clusterActivationFrame{Sequence: sequence, Record: record, ChecksumHex: hex.EncodeToString(digest)})
		if err != nil {
			_ = file.Close()
			return err
		}
		if _, err := file.Write(append(frame, '\n')); err != nil {
			_ = file.Close()
			return err
		}
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func g2bSHA256DigestBytes(payload []byte) []byte {
	digest := sha256.Sum256(payload)
	return digest[:]
}
