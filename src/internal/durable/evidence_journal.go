package durable

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// EvidenceJournal preserves original protocol records under a fixed origin.
// It cannot import a pre-existing directory lacking that origin. Snapshot
// refuses incomplete frames; callers must finish their exact original writes.
type EvidenceJournal struct{ root string }

func OpenEvidenceJournal(root string, origin []byte) (*EvidenceJournal, error) {
	if root == "" || filepath.Clean(root) == "." || !json.Valid(origin) {
		return nil, ErrImmutableRecovery
	}
	j := &EvidenceJournal{root: filepath.Clean(root)}
	if info, err := os.Stat(j.root); err == nil {
		if !info.IsDir() {
			return nil, ErrImmutableConflict
		}
		if _, err := os.Stat(filepath.Join(j.root, "origin")); err != nil {
			return nil, ErrImmutableRecovery
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := j.cell("origin").Save(origin); err != nil {
		return nil, err
	}
	// Publish this outer lock before any operation can create a child record.
	// Creating both while holding the shared bootstrap lock self-deadlocks.
	if err := j.cell("signature-lock").Save([]byte(`{"Version":3}`)); err != nil {
		return nil, err
	}
	return j, nil
}
func (j *EvidenceJournal) cell(name string) ImmutableRecord {
	return ImmutableRecord{Path: filepath.Join(j.root, name), Format: "evolvbft.protocol-evidence.v3"}
}

func (j *EvidenceJournal) locked(action func() error) (err error) {
	if j == nil {
		return ErrImmutableRecovery
	}
	lease, err := AcquireJournalLease(filepath.Join(j.root, "signature-lock"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	return action()
}

func (j *EvidenceJournal) Put(label string, original []byte) error {
	if j == nil || label == "" || strings.ContainsAny(label, "/\\.") {
		return ErrImmutableRecovery
	}
	encoded, err := json.Marshal(struct {
		Label    string
		Original []byte
	}{label, original})
	if err != nil {
		return err
	}
	d := sha256.Sum256(encoded)
	return j.locked(func() error { return j.cell("evidence-" + hex.EncodeToString(d[:])).Save(encoded) })
}

type ProtocolEvidence struct {
	Label    string
	Original []byte
}

type ProtocolReservation struct {
	Label    string
	Key      []byte
	Original []byte
}

// Reserve fixes the first value for a semantic protocol position. Unlike Put,
// a competing value does not select another content-addressed record.
func (j *EvidenceJournal) Reserve(label string, key, original []byte) error {
	if j == nil || label == "" || len(key) == 0 || len(original) == 0 {
		return ErrImmutableRecovery
	}
	id, err := json.Marshal(struct {
		Label string
		Key   []byte
	}{label, key})
	if err != nil {
		return err
	}
	d := sha256.Sum256(id)
	raw, err := json.Marshal(ProtocolReservation{label, bytes.Clone(key), bytes.Clone(original)})
	if err != nil {
		return err
	}
	return j.locked(func() error {
		return j.cell("reservation-" + hex.EncodeToString(d[:])).Save(raw)
	})
}

type originalSignatureRecord struct {
	Label     string
	Key       []byte
	Signature []byte
}

// SignOnce preserves the actual first returned bytes under a semantic key.
// A crash after the frame is durable finishes that frame without re-signing.
// The key includes original domain, signer, purpose and exact signing input.
func (j *EvidenceJournal) SignOnce(label string, key []byte, sign func() ([]byte, error)) (value []byte, err error) {
	if j == nil || label == "" || len(key) == 0 || sign == nil {
		return nil, ErrImmutableRecovery
	}
	err = j.locked(func() error {
		id, _ := json.Marshal(struct {
			Label string
			Key   []byte
		}{label, key})
		d := sha256.Sum256(id)
		cell := j.cell("original-signature-" + hex.EncodeToString(d[:]))
		if raw, _, loadErr := cell.InspectFrame(); loadErr == nil {
			var record originalSignatureRecord
			if canonicalJSON(raw, &record) != nil || record.Label != label || !bytes.Equal(record.Key, key) || len(record.Signature) == 0 {
				return ErrImmutableConflict
			}
			if err := cell.Save(raw); err != nil {
				return err
			}
			value = bytes.Clone(record.Signature)
			return nil
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			return loadErr
		}
		value, err = sign()
		if err != nil {
			return err
		}
		if len(value) == 0 {
			return ErrImmutableRecovery
		}
		raw, err := json.Marshal(originalSignatureRecord{label, bytes.Clone(key), bytes.Clone(value)})
		if err != nil {
			return err
		}
		return cell.Save(raw)
	})
	if err != nil {
		return nil, err
	}
	return bytes.Clone(value), nil
}

func (j *EvidenceJournal) Snapshot() (result []ProtocolEvidence, err error) {
	if j == nil {
		return nil, ErrImmutableRecovery
	}
	err = j.locked(func() error {
		entries, err := os.ReadDir(j.root)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			prefix := "evidence-"
			if strings.HasPrefix(name, "original-signature-") {
				prefix = "original-signature-"
			} else if strings.HasPrefix(name, "reservation-") {
				prefix = "reservation-"
			}
			if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+64 {
				continue
			}
			if _, err := hex.DecodeString(name[len(prefix):]); err != nil {
				return ErrImmutableRecovery
			}
			raw, err := j.cell(name).Load()
			if err != nil {
				return err
			}
			if prefix == "original-signature-" {
				var record originalSignatureRecord
				if canonicalJSON(raw, &record) != nil || record.Label == "" || len(record.Key) == 0 || len(record.Signature) == 0 {
					return ErrImmutableRecovery
				}
				id, _ := json.Marshal(struct {
					Label string
					Key   []byte
				}{record.Label, record.Key})
				d := sha256.Sum256(id)
				if name != prefix+hex.EncodeToString(d[:]) {
					return ErrImmutableRecovery
				}
				result = append(result, ProtocolEvidence{Label: "original-signature", Original: bytes.Clone(raw)})
				continue
			}
			if prefix == "reservation-" {
				var record ProtocolReservation
				if canonicalJSON(raw, &record) != nil || record.Label == "" || len(record.Key) == 0 || len(record.Original) == 0 {
					return ErrImmutableRecovery
				}
				id, _ := json.Marshal(struct {
					Label string
					Key   []byte
				}{record.Label, record.Key})
				d := sha256.Sum256(id)
				if name != prefix+hex.EncodeToString(d[:]) {
					return ErrImmutableRecovery
				}
				result = append(result, ProtocolEvidence{Label: "reservation", Original: bytes.Clone(raw)})
				continue
			}
			var item ProtocolEvidence
			if canonicalJSON(raw, &item) != nil {
				return ErrImmutableRecovery
			}
			d := sha256.Sum256(raw)
			if !bytes.Equal([]byte(hex.EncodeToString(d[:])), []byte(name[9:])) {
				return ErrImmutableRecovery
			}
			result = append(result, item)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
