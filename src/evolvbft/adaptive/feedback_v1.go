package adaptive

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"sync"

	"evolvbft/evolvbft/consensus/hotstuff"
)

// Contract is immutable before the first sample. Weights convert the declared
// integer units to reward; it is not the paper's complete damage objective.
type FeedbackContractV1 struct {
	History                         string
	Success, Failure, Work, Waiting float64
	Roster                          map[uint64]ed25519.PublicKey
	FaultBound                      uint64
	BatchContract                   []byte
	// Each local meter is explicitly trusted only for costs, never completions.
	Meters map[string]ed25519.PublicKey
}

type MeterChargeV1 struct {
	History, Meter, Owner, Kind   string
	Ordinal, Start, End, Quantity uint64
	Signature                     []byte
}

type BatchFeedbackV1 struct {
	Expected hotstuff.BatchDescriptor
	Input    []byte
	Proof    hotstuff.BatchInclusionProof
	Shares   []hotstuff.OriginalBatchDone
}

type FeedbackEvidenceV1 struct {
	Batches []BatchFeedbackV1
	Charges []MeterChargeV1
}

type accountingRowV1 struct {
	Identity, Owner, Kind, Evidence string
	Quantity, Start, End            uint64
}

type FeedbackSampleV1 struct {
	Version, History, Identity string
	Actions                    []effectIntentV1
	Results                    []EffectResultV1
	Rows                       []accountingRowV1
	Reward                     float64
	// V2 retains exact weighted integer accounting and declares any float
	// conversion. Omitted in V1, preserving its saved bytes and interpretation.
	RewardExact   string `json:",omitempty"`
	RewardRounded bool   `json:",omitempty"`
	// Captured by the owning runtime after collecting original outcomes. This
	// is a successor observation, not a copy of the original decision state.
	// Historical samples without it retain their exact original interpretation.
	NextObservationV2 *Observation `json:",omitempty"`
}

type FeedbackSourceV1 interface {
	CollectFeedbackV1() (FeedbackEvidenceV1, error)
}
type FeedbackSinkV1 interface{ AcceptFeedbackV1(FeedbackSampleV1) error }

func MeterSigningBytesV1(charge MeterChargeV1) []byte {
	charge.Signature = nil
	return effectBytesV1(struct {
		Domain string
		Charge MeterChargeV1
	}{EffectsVersionV1 + "/meter", charge})
}

func (s *EffectsV1) BindContractV1(name string, value any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name != "runtime" && name != "feedback" {
		return ErrEffectConflictV1
	}
	if err := s.usable(); err != nil {
		return err
	}
	return s.save("contract-"+name, value)
}

func (s *EffectsV1) verifyFeedback(input FeedbackEvidenceV1, contract FeedbackContractV1) ([]accountingRowV1, error) {
	if contract.History != s.history {
		return nil, ErrEffectConflictV1
	}
	for _, w := range []float64{contract.Success, contract.Failure, contract.Work, contract.Waiting} {
		if w < 0 || math.IsNaN(w) || math.IsInf(w, 0) {
			return nil, ErrEffectConflictV1
		}
	}
	var rows []accountingRowV1
	for _, b := range input.Batches {
		if string(b.Expected.ContractDigest) != string(contract.BatchContract) || hotstuff.VerifyBatchConfirmation(b.Expected, b.Input, b.Proof, b.Shares, contract.Roster, contract.FaultBound) != nil {
			return nil, ErrEffectConflictV1
		}
		var result hotstuff.ReferenceResult
		if json.Unmarshal(b.Proof.Result.Output, &result) != nil || result.Kind != b.Proof.Result.Outcome {
			return nil, ErrEffectConflictV1
		}
		position := struct {
			Descriptor []byte
			Index      uint64
		}{b.Expected.Digest(), b.Proof.Index}
		rows = append(rows, accountingRowV1{Identity: "work/" + effectIDV1(position), Owner: effectIDV1(b.Proof.Result.Identity), Kind: "work", Quantity: b.Proof.Result.Charge, Evidence: effectIDV1(b.Proof.Result)})
		// Only this implemented original handler is mapped. Lifecycle, opening,
		// duplicate/no-op and migration enqueue never earn business success.
		if result.Kind == "value-resolved" && result.Effect != nil && result.Effect.Open.Purpose == "payload" {
			owner := effectIDV1(result.Effect.Open)
			rows = append(rows, accountingRowV1{Identity: "terminal/" + owner, Owner: owner, Kind: "success", Quantity: 1, Evidence: effectIDV1(result.Effect)})
		} else if result.Kind == "missing-resolved" && result.Open != nil && result.Missing != nil && result.Open.Purpose == "payload" {
			owner := effectIDV1(*result.Open)
			rows = append(rows, accountingRowV1{Identity: "terminal/" + owner, Owner: owner, Kind: "failure", Quantity: 1, Evidence: effectIDV1(result)})
		}
	}
	for _, c := range input.Charges {
		key := contract.Meters[c.Meter]
		if c.History != s.history || c.Owner == "" || c.Ordinal == 0 || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, MeterSigningBytesV1(c), c.Signature) {
			return nil, ErrEffectConflictV1
		}
		if c.Kind != "work" && c.Kind != "wait" {
			return nil, ErrEffectConflictV1
		}
		if c.Kind == "wait" && (c.End <= c.Start || c.Quantity != c.End-c.Start) {
			return nil, ErrEffectConflictV1
		}
		if c.Kind == "work" && (c.Start != 0 || c.End != 0) {
			return nil, ErrEffectConflictV1
		}
		keyID := struct {
			Meter, Owner, Kind string
			Ordinal            uint64
		}{c.Meter, c.Owner, c.Kind, c.Ordinal}
		rows = append(rows, accountingRowV1{Identity: "meter/" + effectIDV1(keyID), Owner: c.Owner, Kind: c.Kind, Quantity: c.Quantity, Start: c.Start, End: c.End, Evidence: effectIDV1(c)})
	}
	return rows, nil
}

// Account atomically records the newly consumed identities and their outbox
// sample in ONE immutable object. Recovery derives consumption from samples,
// so there is no separate cursor/outbox transaction window.
func (s *EffectsV1) Account(input FeedbackEvidenceV1) (*FeedbackSampleV1, error) {
	return s.account(input, nil)
}

// AccountObservedV2 atomically binds the original results, newly consumed
// evidence and the actual successor observation in one immutable outbox row.
// It does not authenticate runtime sensors or install a learned policy.
func (s *EffectsV1) AccountObservedV2(input FeedbackEvidenceV1, next Observation) (*FeedbackSampleV1, error) {
	if s == nil || s.formatVersion() != EffectsVersionV2 || next.Timestamp.IsZero() {
		return nil, ErrEffectConflictV1
	}
	// Validate before cloning: JSON cannot encode nonfinite sensor values.
	raw, err := json.Marshal(next)
	if err != nil {
		return nil, ErrEffectConflictV1
	}
	var fixed Observation
	if json.Unmarshal(raw, &fixed) != nil {
		return nil, ErrEffectConflictV1
	}
	return s.account(input, &fixed)
}

func (s *EffectsV1) account(input FeedbackEvidenceV1, next *Observation) (*FeedbackSampleV1, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.usable(); err != nil {
		return nil, err
	}
	var contract FeedbackContractV1
	if err := s.read("contract-feedback", &contract); err != nil {
		return nil, err
	}
	rows, err := s.verifyFeedback(input, contract)
	if err != nil {
		return nil, err
	}
	names, err := s.names("sample-")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]accountingRowV1)
	seenActions := make(map[string]bool)
	for _, name := range names {
		var sample FeedbackSampleV1
		if err := s.read(name, &sample); err != nil {
			return nil, err
		}
		for _, r := range sample.Rows {
			seen[r.Identity] = r
		}
		for _, r := range sample.Results {
			seenActions[effectIDV1(r)] = true
		}
	}
	sample := FeedbackSampleV1{Version: s.formatVersion(), History: s.history, Identity: fmt.Sprintf("%s/sample-%020d", s.history, len(names)+1), NextObservationV2: next}
	exactReward := new(big.Rat)
	for _, row := range rows {
		if old, ok := seen[row.Identity]; ok {
			if old != row {
				return nil, ErrEffectConflictV1
			}
			continue
		}
		if row.Kind == "wait" {
			for _, old := range seen {
				if old.Kind == "wait" && old.Owner == row.Owner && old.Start < row.End && row.Start < old.End {
					return nil, ErrEffectConflictV1
				}
			}
		}
		seen[row.Identity] = row
		sample.Rows = append(sample.Rows, row)
		if s.formatVersion() == EffectsVersionV2 {
			weight := contract.Work
			switch row.Kind {
			case "success":
				weight = contract.Success
			case "failure":
				weight = contract.Failure
			case "wait":
				weight = contract.Waiting
			}
			term := new(big.Rat).Mul(new(big.Rat).SetFloat64(weight), new(big.Rat).SetInt(new(big.Int).SetUint64(row.Quantity)))
			if row.Kind != "success" {
				term.Neg(term)
			}
			exactReward.Add(exactReward, term)
			continue
		}
		q := float64(row.Quantity)
		switch row.Kind {
		case "success":
			sample.Reward += contract.Success * q
		case "failure":
			sample.Reward -= contract.Failure * q
		case "work":
			sample.Reward -= contract.Work * q
		case "wait":
			sample.Reward -= contract.Waiting * q
		}
	}
	actions, err := s.names("action-")
	if err != nil {
		return nil, err
	}
	for _, name := range actions {
		r, err := s.run(name, false)
		if err != nil && !errors.Is(err, ErrEffectUncertainV1) {
			return nil, err
		}
		if !seenActions[effectIDV1(r)] {
			var in effectIntentV1
			if err := s.read(name, &in); err != nil {
				return nil, err
			}
			if next != nil && (next.NodeID != in.Observation.NodeID ||
				!next.Timestamp.After(in.Observation.Timestamp) ||
				next.CurrentConfigID < in.Observation.CurrentConfigID || next.Epoch < in.Observation.Epoch ||
				next.LastOrderedRank < in.Observation.LastOrderedRank) {
				return nil, ErrEffectConflictV1
			}
			sample.Actions = append(sample.Actions, in)
			sample.Results = append(sample.Results, r)
		}
	}
	if len(sample.Rows) == 0 && len(sample.Results) == 0 {
		return nil, nil
	}
	if s.formatVersion() == EffectsVersionV2 {
		sample.RewardExact = exactReward.RatString()
		var exact bool
		sample.Reward, exact = exactReward.Float64()
		sample.RewardRounded = !exact
	}
	if math.IsNaN(sample.Reward) || math.IsInf(sample.Reward, 0) {
		return nil, ErrEffectConflictV1
	}
	sort.Slice(sample.Rows, func(i, j int) bool { return sample.Rows[i].Identity < sample.Rows[j].Identity })
	name := fmt.Sprintf("sample-%020d", len(names)+1)
	if err := s.save(name, sample); err != nil {
		return nil, err
	}
	return &sample, nil
}

// Deliver releases the effect mutex before calling the receiver. Retry after a
// lost return sends the same bytes and identity; the receiver must deduplicate.
func (s *EffectsV1) Deliver(sink FeedbackSinkV1) error {
	if sink == nil {
		return ErrEffectUnsupportedV1
	}
	s.mu.Lock()
	if err := s.usable(); err != nil {
		s.mu.Unlock()
		return err
	}
	names, err := s.names("sample-")
	var pending []FeedbackSampleV1
	if err == nil {
		for _, name := range names {
			var sample FeedbackSampleV1
			if err = s.read(name, &sample); err != nil {
				break
			}
			var ack string
			err = s.read("ack-"+effectIDV1(sample.Identity), &ack)
			if effectMissingV1(err) {
				pending = append(pending, sample)
				err = nil
			} else if err == nil && ack != effectIDV1(sample) {
				err = ErrEffectConflictV1
			}
			if err != nil {
				break
			}
		}
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	for _, sample := range pending {
		if err := sink.AcceptFeedbackV1(sample); err != nil {
			return err
		}
		s.mu.Lock()
		err = s.usable()
		if err == nil {
			err = s.save("ack-"+effectIDV1(sample.Identity), effectIDV1(sample))
		}
		s.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// Inbox persists samples only. It deliberately does NOT invoke a learner or
// promise exactly-once optimizer updates. Immutable identity conflicts reject.
type FeedbackInboxV1 struct {
	mu    sync.Mutex
	store *EffectsV1
}

func NewFeedbackInboxV1(store *EffectsV1) *FeedbackInboxV1 { return &FeedbackInboxV1{store: store} }
func (i *FeedbackInboxV1) AcceptFeedbackV1(sample FeedbackSampleV1) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.store == nil || sample.Version != i.store.formatVersion() || sample.History != i.store.history || sample.Identity == "" {
		return ErrEffectConflictV1
	}
	i.store.mu.Lock()
	defer i.store.mu.Unlock()
	if err := i.store.usable(); err != nil {
		return err
	}
	return i.store.save("inbox-"+effectIDV1(sample.Identity), sample)
}
