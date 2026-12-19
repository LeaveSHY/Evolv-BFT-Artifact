package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// OriginalConsensusHistory is an opt-in, fresh-history journal. It retains
// every original reservation and signed payload, not just the highest view.
// The lock file serializes separate handles and freeze with fresh reservations.
// Old safety journals are neither imported nor promoted into this history.
type OriginalConsensusHistory struct {
	path     string
	node     uint64
	domain   types.SigningDomain
	contract []byte
}

type OriginalConsensusRecord = reconfig.MigrationHistoryRecordV3

func NewOriginalConsensusHistory(path string, node uint64, domain types.SigningDomain, contract []byte) (*OriginalConsensusHistory, error) {
	if path == "" || filepath.Clean(path) == "." || domain.Validate() != nil || len(contract) != sha256.Size {
		return nil, ErrBatchContract
	}
	h := &OriginalConsensusHistory{path: filepath.Clean(path), node: node, domain: domain, contract: bytes.Clone(contract)}
	if info, err := os.Stat(h.path); err == nil {
		if !info.IsDir() {
			return nil, ErrBatchContract
		}
		if _, err := os.Stat(filepath.Join(h.path, "origin")); err != nil {
			return nil, ErrBatchContract
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	origin, err := json.Marshal(struct {
		Version  uint64
		Node     uint64
		Domain   types.SigningDomain
		Contract []byte
	}{3, node, domain, contract})
	if err != nil {
		return nil, err
	}
	if err := h.cell("origin").Save(origin); err != nil {
		return nil, err
	}
	// Materialize the outer serialization object before taking its lease.
	// A newly created lease retains the parent bootstrap lock; taking that
	// lease while inspecting a missing child would wait on the same lock.
	if err := h.cell("history-lock").Save([]byte(`{"Version":3}`)); err != nil {
		return nil, err
	}
	return h, nil
}

func (h *OriginalConsensusHistory) cell(name string) durable.ImmutableRecord {
	return durable.ImmutableRecord{Path: filepath.Join(h.path, name), Format: "evolvbft.original-consensus-history.v3"}
}

func (h *OriginalConsensusHistory) locked(action func() error) (err error) {
	if h == nil {
		return ErrBatchMaterial
	}
	lease, err := durable.AcquireJournalLease(filepath.Join(h.path, "history-lock"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	return action()
}

func originalRecordName(kind string, raw []byte) string {
	d := sha256.Sum256(raw)
	return kind + "-" + hex.EncodeToString(d[:])
}

// Reserve is called in the actual engine before signing. A frozen history
// permits exact retained retries, never a fresh ordinary reservation.
func (h *OriginalConsensusHistory) Reserve(purpose types.SigningPurpose, view types.ViewID, payload []byte) error {
	return h.locked(func() error {
		key, _ := json.Marshal(struct {
			Purpose types.SigningPurpose
			View    types.ViewID
		}{purpose, view})
		cell := h.cell(originalRecordName("reservation", key))
		record := OriginalConsensusRecord{Kind: "reservation", Purpose: purpose, View: view, Payload: bytes.Clone(payload)}
		raw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if old, _, err := cell.InspectFrame(); err == nil {
			if !bytes.Equal(old, raw) {
				return durable.ErrImmutableConflict
			}
			return cell.Save(raw)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, _, err := h.cell("ordinary-freeze").InspectFrame(); err == nil {
			return errors.New("migration history: fresh ordinary reservation after freeze")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return cell.Save(raw)
	})
}

// SignOriginal persists the actual signature bytes before the engine can
// publish them. A retained frame is completed without invoking the signer.
func (h *OriginalConsensusHistory) SignOriginal(purpose types.SigningPurpose, payload []byte, sign func() ([]byte, error)) (signature []byte, err error) {
	err = h.locked(func() error {
		key, _ := json.Marshal(struct {
			Purpose types.SigningPurpose
			Payload []byte
		}{purpose, payload})
		cell := h.cell(originalRecordName("signature", key))
		if raw, _, loadErr := cell.InspectFrame(); loadErr == nil {
			var record OriginalConsensusRecord
			if strictBatchJSON(raw, &record) != nil || record.Kind != "signature" || record.Purpose != purpose || !bytes.Equal(record.Payload, payload) {
				return ErrBatchMaterial
			}
			if err := cell.Save(raw); err != nil {
				return err
			}
			signature = bytes.Clone(record.Signature)
			return nil
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			return loadErr
		}
		var signErr error
		signature, signErr = sign()
		if signErr != nil {
			return signErr
		}
		record := OriginalConsensusRecord{Kind: "signature", Purpose: purpose, Payload: bytes.Clone(payload), Signature: bytes.Clone(signature)}
		raw, encodeErr := json.Marshal(record)
		if encodeErr != nil {
			return encodeErr
		}
		return cell.Save(raw)
	})
	if err != nil {
		return nil, err
	}
	return signature, nil
}

// Remember preserves the original verified envelope or QC received/generated
// by the engine. It never synthesizes a leader signature from a stored Block.
func (h *OriginalConsensusHistory) Remember(kind string, raw []byte) error {
	if kind != "message" && kind != "qc" {
		return ErrBatchMaterial
	}
	return h.locked(func() error {
		record := OriginalConsensusRecord{Kind: kind, Payload: bytes.Clone(raw)}
		encoded, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return h.cell(originalRecordName(kind, raw)).Save(encoded)
	})
}

func (h *OriginalConsensusHistory) recordsLocked() ([]OriginalConsensusRecord, error) {
	files, err := os.ReadDir(h.path)
	if err != nil {
		return nil, err
	}
	var result []OriginalConsensusRecord
	for _, file := range files {
		name := file.Name()
		if file.IsDir() || !(strings.HasPrefix(name, "reservation-") || strings.HasPrefix(name, "signature-") || strings.HasPrefix(name, "message-") || strings.HasPrefix(name, "qc-")) || strings.Contains(name, ".") {
			continue
		}
		raw, _, err := h.cell(name).InspectFrame()
		if err != nil {
			return nil, err
		}
		var record OriginalConsensusRecord
		if strictBatchJSON(raw, &record) != nil {
			return nil, ErrBatchMaterial
		}
		// Reconcile an interrupted exact record before claiming full history.
		if err := h.cell(name).Save(raw); err != nil {
			return nil, err
		}
		result = append(result, record)
	}
	sort.Slice(result, func(i, j int) bool {
		a, _ := json.Marshal(result[i])
		b, _ := json.Marshal(result[j])
		return bytes.Compare(a, b) < 0
	})
	return result, nil
}

func (h *OriginalConsensusHistory) Records() (records []OriginalConsensusRecord, err error) {
	err = h.locked(func() error { var e error; records, e = h.recordsLocked(); return e })
	return
}

// Freeze is an irreversible, attempt-bound barrier. The caller's report is
// built while reservations are serialized, so no lower intent can disappear
// between the complete snapshot and the durable freeze.
func (h *OriginalConsensusHistory) Freeze(attempt []byte) ([]OriginalConsensusRecord, error) {
	if len(attempt) != sha256.Size {
		return nil, ErrBatchMaterial
	}
	var records []OriginalConsensusRecord
	err := h.locked(func() error {
		var err error
		records, err = h.recordsLocked()
		if err != nil {
			return err
		}
		raw, _ := json.Marshal(struct {
			Version uint64
			Attempt []byte
		}{3, attempt})
		if err := h.cell("ordinary-freeze").Save(raw); err != nil {
			return fmt.Errorf("migration history freeze: %w", err)
		}
		return nil
	})
	return records, err
}
