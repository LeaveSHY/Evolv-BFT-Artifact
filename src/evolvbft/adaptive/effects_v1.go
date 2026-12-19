package adaptive

// This opt-in path is for fresh isolated histories. Legacy Apply, reward and
// trajectory records retain their original interpretation.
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
	"sync"

	"evolvbft/internal/durable"
)

const EffectsVersionV1 = "evolvbft-isolated-effects/v1"

func effectMissingV1(err error) bool {
	if err == nil {
		return false
	}
	if missing, ok := err.(*durable.JournalNotFoundError); ok {
		return missing.CleanupErr == nil && errors.Is(missing.Cause, os.ErrNotExist)
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, e := range children {
			if !effectMissingV1(e) {
				return false
			}
		}
		return true
	}
	return os.IsNotExist(err)
}

var (
	ErrEffectConflictV1    = errors.New("adaptive effects: conflicting original binding")
	ErrEffectUncertainV1   = errors.New("adaptive effects: original effect requires recovery")
	ErrEffectUnsupportedV1 = errors.New("adaptive effects: recovery adapter unavailable")
	// Rejected is returned only before any effect by the serialized runtime.
	ErrEffectRejectedV1 = errors.New("adaptive effects: rejected before effect")
)

type EffectBindingV1 struct {
	History               string
	Config, Epoch, Policy uint64
}

type EffectV1 struct {
	Lane          uint64
	Kind          string
	Before, After int64
	// Present only in explicitly versioned V2 histories. V1 admission rejects it.
	PayloadV2 string `json:",omitempty"`
}

// Plan includes the original whole allocation, not merely a legal final state.
// NotBefore is a scheduling boundary, not a new configuration authorization.
type EffectPlanV1 struct {
	Binding   EffectBindingV1
	NotBefore uint64
	Budget    ServiceBudgetV1
	Effects   []EffectV1
	Edits     []ServiceEditV1
}

type EffectReceiptV1 struct {
	Identity string
	Binding  EffectBindingV1
	Effect   EffectV1
	Result   string
}

type EffectResultV1 struct {
	Identity           string
	Status             string // NotApplied, Applied, Partial, Failed
	Receipts           []EffectReceiptV1
	Pending, Uncertain bool
	Reason             string
}

// Execute must recheck the entire plan and actual preceding state while holding
// the same authority lock as version changes. An error may follow an effect.
// Recover must query original evidence, never infer completion from equality.
type EffectRuntimeV1 interface {
	PlanEffectsV1(Action) (EffectPlanV1, error)
	ExecuteEffectV1(EffectPlanV1, int, string) (EffectReceiptV1, error)
	RecoverEffectV1(EffectPlanV1, int, string) (EffectReceiptV1, error)
}

type effectIntentV1 struct {
	Version, Identity string
	Observation       Observation
	Raw, Checked      Action
	Plan              EffectPlanV1
	Rejection         string
}

// EffectsV1 holds one OS identity lease for its lifetime. Records have separate
// frame/commit barriers. No recovery path truncates or upgrades an old record.
type EffectsV1 struct {
	mu               sync.Mutex
	dir, history     string
	version          string
	lease            durable.JournalLease
	runtime          EffectRuntimeV1
	closed, poisoned bool
	epoch            uint64
	// Unexported seams are used only by package-local crash tests.
	afterEffect func(string) error
	beforeSave  func(string, *durable.ImmutableRecord)
}

func OpenIsolatedEffectsV1(dir, history string, runtime EffectRuntimeV1, fresh bool) (*EffectsV1, error) {
	return openIsolatedEffects(dir, history, runtime, fresh, EffectsVersionV1)
}

func openIsolatedEffects(dir, history string, runtime EffectRuntimeV1, fresh bool, version string) (*EffectsV1, error) {
	if dir == "" || history == "" || runtime == nil {
		return nil, ErrEffectConflictV1
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !effectMissingV1(err) {
		return nil, err
	}
	if fresh && len(entries) != 0 {
		return nil, ErrEffectConflictV1
	}
	if !fresh && effectMissingV1(err) {
		return nil, ErrEffectConflictV1
	}
	// Creation holds the directory bootstrap lease. Publish and release that
	// lease before retaining only the existing owner's identity lock; otherwise
	// creation of the first child record would wait on our own bootstrap lock.
	owner := durable.ImmutableRecord{Path: filepath.Join(dir, "owner"), Format: version + "/owner"}
	if fresh {
		if err = owner.Save(effectBytesV1(history)); err != nil {
			return nil, err
		}
	}
	lease, err := durable.AcquireExistingJournalLease(filepath.Join(dir, "owner"))
	if err != nil {
		return nil, err
	}
	s := &EffectsV1{dir: dir, history: history, runtime: runtime, lease: lease, version: version}
	genesis := struct{ Version, History string }{version, history}
	if fresh {
		err = s.save("genesis", genesis)
	} else {
		var old struct{ Version, History string }
		if err = s.read("genesis", &old); err == nil && old != genesis {
			err = ErrEffectConflictV1
		}
	}
	if err != nil {
		_ = lease.Close()
		return nil, err
	}
	if created, ok := lease.(interface{ CreatedDirectories() []string }); ok {
		if err = durable.SyncCreatedDirectoryChain(filepath.Join(dir, "owner"), created.CreatedDirectories(), durable.SyncDirectory); err != nil {
			_ = lease.Close()
			return nil, err
		}
	}
	if version == EffectsVersionV2 {
		names, loadErr := s.names("epoch-")
		for _, name := range names {
			var epoch uint64
			if loadErr == nil {
				loadErr = s.read(name, &epoch)
			}
			if loadErr == nil && name != fmt.Sprintf("epoch-%020d", epoch) {
				loadErr = ErrEffectConflictV1
			}
			if loadErr != nil {
				break
			}
			if epoch > s.epoch {
				s.epoch = epoch
			}
		}
		if loadErr != nil {
			_ = lease.Close()
			return nil, loadErr
		}
	}
	return s, nil
}

func (s *EffectsV1) formatVersion() string {
	if s.version == "" {
		return EffectsVersionV1
	}
	return s.version
}

func (s *EffectsV1) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.lease.Close()
}

func effectBytesV1(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}
func effectIDV1(v any) string { h := sha256.Sum256(effectBytesV1(v)); return hex.EncodeToString(h[:]) }

func (s *EffectsV1) record(name string) durable.ImmutableRecord {
	return durable.ImmutableRecord{Path: filepath.Join(s.dir, name+".json"), Format: s.formatVersion() + "/" + name}
}
func (s *EffectsV1) save(name string, value any) error {
	r := s.record(name)
	if s.beforeSave != nil {
		s.beforeSave(name, &r)
	}
	if err := r.Save(effectBytesV1(value)); err != nil {
		s.poisoned = true
		return err
	}
	return nil
}
func (s *EffectsV1) read(name string, value any) error {
	r := s.record(name)
	b, err := r.Load()
	if errors.Is(err, durable.ErrImmutableRecovery) {
		// Only a complete, exact retained frame can finish its own barrier.
		// A missing effect record has no such frame and cannot become a receipt.
		var frame []byte
		frame, _, err = r.InspectFrame()
		if err == nil {
			err = r.Save(frame)
			b = frame
		}
	}
	if err != nil {
		return err
	}
	if json.Unmarshal(b, value) != nil || !bytes.Equal(b, effectBytesV1(value)) {
		return ErrEffectConflictV1
	}
	return nil
}
func (s *EffectsV1) usable() error {
	if s.closed || s.poisoned {
		return ErrEffectUncertainV1
	}
	return nil
}

func (s *EffectsV1) names(prefix string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(s.dir, prefix+"*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for i, p := range files {
		files[i] = filepath.Base(p[:len(p)-5])
	}
	return files, nil
}

// Submit registers the checked original plan before any effect. A rejected plan
// is also retained, but cannot be turned into a successful action by retry.
func (s *EffectsV1) Submit(obs Observation, raw, checked Action) (EffectResultV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return EffectResultV1{}, err
	}
	names, err := s.names("action-")
	if err != nil {
		return EffectResultV1{}, err
	}
	// Do not allow later work to pass an uncertain shared-resource effect.
	for _, name := range names {
		result, err := s.run(name, false)
		if err != nil || result.Uncertain {
			return result, errors.Join(err, ErrEffectUncertainV1)
		}
		if s.formatVersion() == EffectsVersionV2 && result.Pending {
			return result, ErrEffectPendingV2
		}
	}
	plan, planErr := s.runtime.PlanEffectsV1(cloneAction(checked))
	name := fmt.Sprintf("action-%020d", len(names)+1)
	intent := effectIntentV1{Version: s.formatVersion(), Identity: s.history + "/" + name, Observation: cloneObservation(obs), Raw: cloneAction(raw), Checked: cloneAction(checked), Plan: plan}
	if planErr != nil {
		intent.Rejection = planErr.Error()
	}
	if planErr == nil && (plan.Binding.History != s.history || plan.Binding.Config == 0 || plan.Binding.Epoch == 0 || plan.Binding.Policy == 0 || len(plan.Edits) != len(plan.Effects) || s.validatePlan(plan) != nil) {
		intent.Rejection = ErrEffectConflictV1.Error()
	}
	if err := s.save(name, intent); err != nil {
		return EffectResultV1{Identity: intent.Identity, Status: "Failed", Uncertain: true}, err
	}
	return s.run(name, true)
}

func (s *EffectsV1) run(name string, execute bool) (EffectResultV1, error) {
	var in effectIntentV1
	if err := s.read(name, &in); err != nil {
		return EffectResultV1{}, err
	}
	r := EffectResultV1{Identity: in.Identity, Status: "NotApplied", Reason: in.Rejection}
	if in.Version != s.formatVersion() || in.Identity != s.history+"/"+name {
		return r, ErrEffectConflictV1
	}
	if in.Rejection != "" {
		return r, nil
	}
	for i, effect := range in.Plan.Effects {
		id := in.Identity + fmt.Sprintf("/effect-%d", i)
		key := "receipt-" + effectIDV1(id)
		var receipt EffectReceiptV1
		err := s.read(key, &receipt)
		if err == nil {
			if receipt.Identity != id || receipt.Binding != in.Plan.Binding || receipt.Effect != effect || receipt.Result == "" {
				return r, ErrEffectConflictV1
			}
			r.Receipts = append(r.Receipts, receipt)
			r.Status = "Partial"
			continue
		}
		if !effectMissingV1(err) {
			r.Uncertain = true
			return r, err
		}
		var rejection string
		if stopErr := s.read("stopped-"+effectIDV1(id), &rejection); stopErr == nil {
			r.Reason = rejection
			return r, nil
		} else if !effectMissingV1(stopErr) {
			r.Uncertain = true
			return r, stopErr
		}
		var started string
		startErr := s.read("started-"+effectIDV1(id), &started)
		if startErr == nil {
			if started != effectIDV1(in.Plan) {
				r.Uncertain = true
				return r, ErrEffectConflictV1
			}
			if !execute {
				r.Uncertain = true
				if len(r.Receipts) == 0 {
					r.Status = "Failed"
				}
				return r, ErrEffectUncertainV1
			}
			receipt, err = s.runtime.RecoverEffectV1(in.Plan, i, id)
		} else if !effectMissingV1(startErr) {
			r.Uncertain = true
			return r, startErr
		} else {
			if !execute || s.epoch < in.Plan.NotBefore {
				r.Pending = true
				return r, nil
			}
			if err = s.save("started-"+effectIDV1(id), effectIDV1(in.Plan)); err != nil {
				r.Uncertain = true
				return r, err
			}
			receipt, err = s.runtime.ExecuteEffectV1(in.Plan, i, id)
			if s.afterEffect != nil && err == nil {
				err = s.afterEffect(id)
			}
		}
		if err != nil {
			if errors.Is(err, ErrEffectRejectedV1) {
				r.Reason = err.Error()
				if saveErr := s.save("stopped-"+effectIDV1(id), r.Reason); saveErr != nil {
					r.Uncertain = true
					return r, saveErr
				}
				return r, nil
			}
			r.Uncertain = true
			r.Reason = err.Error()
			if len(r.Receipts) == 0 {
				r.Status = "Failed"
			}
			return r, err
		}
		if receipt.Identity != id || receipt.Binding != in.Plan.Binding || receipt.Effect != effect || receipt.Result == "" {
			r.Uncertain = true
			return r, ErrEffectConflictV1
		}
		if err := s.save(key, receipt); err != nil {
			r.Uncertain = true
			return r, err
		}
		r.Receipts = append(r.Receipts, receipt)
		r.Status = "Partial"
	}
	r.Status = "Applied"
	return r, nil
}

// Resume and AdvanceEpoch take no controller/executor business lock and share
// run with immediate execution. A boundary never rewrites a stale plan binding.
func (s *EffectsV1) AdvanceEpoch(epoch uint64) ([]EffectResultV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	if epoch > s.epoch {
		if s.formatVersion() == EffectsVersionV2 {
			if err := s.save(fmt.Sprintf("epoch-%020d", epoch), epoch); err != nil {
				return nil, err
			}
		}
		s.epoch = epoch
	}
	names, err := s.names("action-")
	if err != nil {
		return nil, err
	}
	var results []EffectResultV1
	for _, name := range names {
		r, err := s.run(name, true)
		results = append(results, r)
		if err != nil {
			return results, err
		}
	}
	return results, nil
}

func (s *EffectsV1) Results() ([]EffectResultV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	names, err := s.names("action-")
	if err != nil {
		return nil, err
	}
	var results []EffectResultV1
	for _, name := range names {
		r, err := s.run(name, false)
		results = append(results, r)
		if err != nil {
			return results, err
		}
	}
	return results, nil
}
