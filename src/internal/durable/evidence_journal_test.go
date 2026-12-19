package durable

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
)

func TestEvidenceJournalOriginalSignatureRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "original")
	j, err := OpenEvidenceJournal(path, []byte(`{"version":3}`))
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("original domain, purpose and exact input")
	id, _ := json.Marshal(struct {
		Label string
		Key   []byte
	}{"prepare", key})
	d := sha256.Sum256(id)
	cell := j.cell("original-signature-" + hex.EncodeToString(d[:]))
	raw, _ := json.Marshal(struct {
		Label     string
		Key       []byte
		Signature []byte
	}{"prepare", key, []byte("actual original bytes")})
	cut := errors.New("power loss after original frame")
	cell.AfterFrame = func() error { return cut }
	if !errors.Is(cell.Save(raw), cut) {
		t.Fatal("crash seam did not cut before commit")
	}
	j, err = OpenEvidenceJournal(path, []byte(`{"version":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Snapshot(); !errors.Is(err, ErrImmutableRecovery) {
		t.Fatalf("uncommitted original signature was omitted from full history: %v", err)
	}
	value, err := j.SignOnce("prepare", key, func() ([]byte, error) { t.Fatal("recovery re-signed original input"); return nil, nil })
	if err != nil || !bytes.Equal(value, []byte("actual original bytes")) {
		t.Fatalf("original recovery: %q %v", value, err)
	}
	value[0] = 'x'
	again, err := j.SignOnce("prepare", key, func() ([]byte, error) { t.Fatal("retry re-signed"); return nil, nil })
	if err != nil || !bytes.Equal(again, []byte("actual original bytes")) {
		t.Fatal("returned memory changed original")
	}
	items, err := j.Snapshot()
	if err != nil || len(items) != 1 || items[0].Label != "original-signature" {
		t.Fatalf("original signature frame missing from history: %+v %v", items, err)
	}
}

func TestEvidenceJournalFreshSignatureDoesNotRetainBootstrapLock(t *testing.T) {
	j, err := OpenEvidenceJournal(filepath.Join(t.TempDir(), "original"), []byte(`{"version":3}`))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	first, err := j.SignOnce("prepare", []byte("first signing input"), func() ([]byte, error) { calls++; return []byte("original"), nil })
	if err != nil || !bytes.Equal(first, []byte("original")) {
		t.Fatal(err)
	}
	_, err = j.SignOnce("prepare", []byte("first signing input"), func() ([]byte, error) { calls++; return []byte("replacement"), nil })
	if err != nil || calls != 1 {
		t.Fatalf("fresh/retry: %d %v", calls, err)
	}
}

func TestEvidenceJournalBindingAndCompleteSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "original")
	j, err := OpenEvidenceJournal(path, []byte(`{"version":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Put("proposal", []byte("raw signed envelope")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenEvidenceJournal(path, []byte(`{"version":4}`)); !errors.Is(err, ErrImmutableConflict) {
		t.Fatalf("origin replaced: %v", err)
	}
	items, err := j.Snapshot()
	if err != nil || len(items) != 1 || items[0].Label != "proposal" || !bytes.Equal(items[0].Original, []byte("raw signed envelope")) {
		t.Fatalf("original snapshot: %+v %v", items, err)
	}
	if err := j.Put("../escape", nil); err == nil {
		t.Fatal("invalid record path accepted")
	}
}

func TestEvidenceJournalReservationSurvivesIncompleteWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "original")
	j, err := OpenEvidenceJournal(path, []byte(`{"version":3}`))
	if err != nil {
		t.Fatal(err)
	}
	key := []byte("node/domain/height/view/phase")
	id, _ := json.Marshal(struct {
		Label string
		Key   []byte
	}{"phase", key})
	d := sha256.Sum256(id)
	cell := j.cell("reservation-" + hex.EncodeToString(d[:]))
	raw, _ := json.Marshal(ProtocolReservation{"phase", key, []byte("original digest")})
	cut := errors.New("loss after reservation frame")
	cell.AfterFrame = func() error { return cut }
	if !errors.Is(cell.Save(raw), cut) {
		t.Fatal("did not reach reservation crash seam")
	}
	j, err = OpenEvidenceJournal(path, []byte(`{"version":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Snapshot(); !errors.Is(err, ErrImmutableRecovery) {
		t.Fatalf("incomplete reservation omitted: %v", err)
	}
	if err := j.Reserve("phase", key, []byte("different digest")); !errors.Is(err, ErrImmutableConflict) {
		t.Fatalf("original reservation replaced after restart: %v", err)
	}
	if err := j.Reserve("phase", key, []byte("original digest")); err != nil {
		t.Fatal(err)
	}
	items, err := j.Snapshot()
	if err != nil || len(items) != 1 || items[0].Label != "reservation" {
		t.Fatalf("missing durable reservation: %+v %v", items, err)
	}
}
