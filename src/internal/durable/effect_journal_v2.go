package durable

// EffectJournalV2 is an opt-in, fresh-history journal at an actual effect
// boundary. Acceptance is durable before application; completion is separate.
// It supplies evidence, not authorization: the component checks its original
// binding and operation before Begin and before recovering an incomplete entry.
import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

const effectJournalFormatV2 = "evolvbft.effect-boundary/v2"

type EffectEntryV2 struct {
	Sequence  uint64
	Identity  string
	Previous  [32]byte
	Payload   json.RawMessage
	Completed bool `json:"-"`
}

type EffectJournalV2 struct {
	mu               sync.Mutex
	dir              string
	lease            JournalLease
	entries          []EffectEntryV2
	closed, poisoned bool
	// Same-package crash tests can fail either barrier without changing callers.
	beforeSave func(string, *ImmutableRecord)
}

func OpenEffectJournalV2(dir string, contract []byte, fresh bool) (*EffectJournalV2, error) {
	if dir == "" || filepath.Clean(dir) == "." || !json.Valid(contract) {
		return nil, ErrImmutableConflict
	}
	files, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if (fresh && len(files) != 0) || (!fresh && err != nil) {
		return nil, ErrImmutableConflict
	}
	owner := ImmutableRecord{Path: filepath.Join(dir, "owner"), Format: effectJournalFormatV2 + "/owner"}
	if fresh {
		if err = owner.Save(contract); err != nil {
			return nil, err
		}
	} else {
		raw, err := recoverEffectCellV2(owner)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(raw, contract) {
			return nil, ErrImmutableConflict
		}
	}
	lease, err := AcquireExistingJournalLease(owner.Path)
	if err != nil {
		return nil, err
	}
	j := &EffectJournalV2{dir: dir, lease: lease}
	if err = j.load(); err != nil {
		_ = lease.Close()
		return nil, err
	}
	return j, nil
}

func recoverEffectCellV2(cell ImmutableRecord) ([]byte, error) {
	raw, err := cell.Load()
	if errors.Is(err, ErrImmutableRecovery) {
		raw, _, err = cell.InspectFrame()
		if err == nil {
			err = cell.Save(raw)
		}
	}
	return raw, err
}

func (j *EffectJournalV2) cell(name string) ImmutableRecord {
	return ImmutableRecord{Path: filepath.Join(j.dir, name), Format: effectJournalFormatV2 + "/" + name}
}
func effectEntryDigestV2(e EffectEntryV2) [32]byte { b, _ := json.Marshal(e); return sha256.Sum256(b) }
func (j *EffectJournalV2) load() error {
	paths, err := filepath.Glob(filepath.Join(j.dir, "accepted-*.json"))
	if err != nil {
		return err
	}
	sort.Strings(paths)
	seen := map[string]bool{}
	var previous [32]byte
	for i, path := range paths {
		name := fmt.Sprintf("accepted-%020d.json", i+1)
		if filepath.Base(path) != name {
			return ErrImmutableRecovery
		}
		raw, err := recoverEffectCellV2(j.cell(name))
		if err != nil {
			return err
		}
		var e EffectEntryV2
		if canonicalJSON(raw, &e) != nil || e.Sequence != uint64(i+1) || e.Identity == "" || seen[e.Identity] || e.Previous != previous || !json.Valid(e.Payload) {
			return ErrImmutableConflict
		}
		seen[e.Identity] = true
		digest := effectEntryDigestV2(e)
		doneName := fmt.Sprintf("done-%020d.json", i+1)
		// Stat separates an absent completion from an unreadable/torn record.
		if _, err := os.Stat(j.cell(doneName).Path); err == nil {
			b, err := recoverEffectCellV2(j.cell(doneName))
			if err != nil {
				return err
			}
			var got [32]byte
			if canonicalJSON(b, &got) != nil || got != digest {
				return ErrImmutableConflict
			}
			e.Completed = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if i < len(paths)-1 && !e.Completed {
			return ErrImmutableRecovery
		}
		j.entries = append(j.entries, e)
		previous = digest
	}
	// An orphan completion must not silently become a new sequence number.
	done, err := filepath.Glob(filepath.Join(j.dir, "done-*.json"))
	if err != nil {
		return err
	}
	for _, p := range done {
		found := false
		for _, e := range j.entries {
			if filepath.Base(p) == fmt.Sprintf("done-%020d.json", e.Sequence) {
				found = true
				break
			}
		}
		if !found {
			return ErrImmutableRecovery
		}
	}
	return nil
}
func (j *EffectJournalV2) save(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	cell := j.cell(name)
	if j.beforeSave != nil {
		j.beforeSave(name, &cell)
	}
	if err := cell.Save(raw); err != nil {
		j.poisoned = true
		return err
	}
	return nil
}
func cloneEffectEntryV2(e EffectEntryV2) EffectEntryV2 { e.Payload = bytes.Clone(e.Payload); return e }

// Begin returns the original accepted entry on retry. A pending acceptance
// blocks later work, so recovery cannot overwrite a newer accepted operation.
func (j *EffectJournalV2) Begin(id string, payload []byte) (EffectEntryV2, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.poisoned {
		return EffectEntryV2{}, ErrImmutableRecovery
	}
	if id == "" || !json.Valid(payload) {
		return EffectEntryV2{}, ErrImmutableConflict
	}
	for _, e := range j.entries {
		if e.Identity == id {
			if !bytes.Equal(e.Payload, payload) {
				return EffectEntryV2{}, ErrImmutableConflict
			}
			return cloneEffectEntryV2(e), nil
		}
	}
	var previous [32]byte
	if len(j.entries) > 0 {
		last := j.entries[len(j.entries)-1]
		if !last.Completed {
			return EffectEntryV2{}, ErrImmutableRecovery
		}
		previous = effectEntryDigestV2(last)
	}
	e := EffectEntryV2{Sequence: uint64(len(j.entries)) + 1, Identity: id, Previous: previous, Payload: bytes.Clone(payload)}
	if err := j.save(fmt.Sprintf("accepted-%020d.json", e.Sequence), e); err != nil {
		return EffectEntryV2{}, err
	}
	j.entries = append(j.entries, e)
	return cloneEffectEntryV2(e), nil
}
func (j *EffectJournalV2) Complete(id string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.poisoned {
		return ErrImmutableRecovery
	}
	for i, e := range j.entries {
		if e.Identity == id {
			if e.Completed {
				return nil
			}
			if err := j.save(fmt.Sprintf("done-%020d.json", e.Sequence), effectEntryDigestV2(e)); err != nil {
				return err
			}
			j.entries[i].Completed = true
			return nil
		}
	}
	return ErrImmutableConflict
}
func (j *EffectJournalV2) Entries() ([]EffectEntryV2, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.poisoned {
		return nil, ErrImmutableRecovery
	}
	result := make([]EffectEntryV2, len(j.entries))
	for i, e := range j.entries {
		result[i] = cloneEffectEntryV2(e)
	}
	return result, nil
}
func (j *EffectJournalV2) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	return j.lease.Close()
}
