package durable

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestImmutableRecordRequiresPreservedJSONBytes(t *testing.T) {
	for _, raw := range [][]byte{[]byte(` {"x":1}`), []byte("{\"x\":1}\n"), []byte(`{"x":"<"}`), []byte(`{"x":`)} {
		path := filepath.Join(t.TempDir(), "record")
		if err := (ImmutableRecord{Path: path, Format: "test/v1"}).Save(raw); !errors.Is(err, ErrImmutableRecovery) {
			t.Fatalf("changed encoding accepted %q: %v", raw, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid input created evidence", err)
		}
	}
	raw, _ := json.Marshal(struct{ X string }{"<"})
	cell := ImmutableRecord{Path: filepath.Join(t.TempDir(), "record"), Format: "test/v1"}
	if err := cell.Save(raw); err != nil {
		t.Fatal(err)
	}
	got, err := cell.Load()
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("original JSON lost", err)
	}
	got[0] = 'x'
	again, err := cell.Load()
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("returned bytes alias storage", err)
	}
}

func TestImmutableRecordFrameAndDirectoryFailuresRecoverOnlyOriginal(t *testing.T) {
	cell := ImmutableRecord{Path: filepath.Join(t.TempDir(), "nested", "record"), Format: "test/v1"}
	raw := []byte(`{"value":1}`)
	cell.AfterFrame = func() error { return errors.New("frame crash") }
	if err := cell.Save(raw); err == nil {
		t.Fatal("frame seam not reached")
	}
	if _, err := cell.Load(); err == nil {
		t.Fatal("uncommitted frame published")
	}
	if got, complete, err := cell.InspectFrame(); err != nil || complete || !bytes.Equal(got, raw) {
		t.Fatal("original recovery frame lost", err)
	}
	if err := cell.Save([]byte(`{"value":2}`)); !errors.Is(err, ErrImmutableConflict) {
		t.Fatal("uncommitted original replaced", err)
	}
	cell.AfterFrame = nil
	cell.SyncDirectory = func(string) error { return errors.New("directory publication failed") }
	if err := cell.Save(raw); err == nil {
		t.Fatal("directory seam not reached")
	}
	if _, err := cell.Load(); err == nil {
		t.Fatal("failed publication accepted")
	}
	cell.SyncDirectory = nil
	if err := cell.Save(raw); err != nil {
		t.Fatal(err)
	}
	if got, err := cell.Load(); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("exact repair failed", err)
	}
	if _, err := (ImmutableRecord{Path: cell.Path, Format: "different/v1"}).Load(); err == nil {
		t.Fatal("cross-format record accepted")
	}
}

func TestImmutableRecordConcurrentHandlesAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record")
	raws := [][]byte{[]byte(`{"value":1}`), []byte(`{"value":2}`)}
	var group sync.WaitGroup
	errorsByWriter := make([]error, 2)
	for i := range errorsByWriter {
		group.Add(1)
		go func(i int) {
			defer group.Done()
			errorsByWriter[i] = (ImmutableRecord{Path: path, Format: "test/v1"}).Save(raws[i])
		}(i)
	}
	group.Wait()
	winner := -1
	for i, err := range errorsByWriter {
		if err == nil {
			if winner != -1 {
				t.Fatal("two conflicting writes succeeded")
			}
			winner = i
		} else if !errors.Is(err, ErrImmutableConflict) {
			t.Fatal(err)
		}
	}
	cell := ImmutableRecord{Path: path, Format: "test/v1"}
	if winner == -1 {
		t.Fatal("neither writer committed")
	}
	if got, err := cell.Load(); err != nil || !bytes.Equal(got, raws[winner]) {
		t.Fatal("wrong original winner", err)
	}
	rawFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range [][]byte{rawFile[:len(rawFile)-1], append(bytes.Clone(rawFile), []byte("{}\n")...), bytes.Replace(rawFile, []byte(`"value":`), []byte(`"other":`), 1)} {
		if err := os.WriteFile(path, corrupt, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := cell.Load(); err == nil {
			t.Fatal("corrupted original accepted")
		}
		if err := cell.Save(raws[winner]); err == nil {
			t.Fatal("corruption silently overwritten")
		}
	}
}
