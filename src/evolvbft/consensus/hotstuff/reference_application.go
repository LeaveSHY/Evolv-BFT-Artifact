package hotstuff

// This reference business machine follows ApplicationFold.v. Its effects are
// local durable state changes. It cannot acknowledge external side effects.
// Policy execution and historical closure verification remain explicit inputs;
// their concrete source correspondence must be checked separately.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"evolvbft/evolvbft/types"
	"fmt"
	"io"
	"math"
	"reflect"
)

type ReferenceSubject struct{ Domain, Group, Device, Generation, Credential uint64 }
type ReferenceOpen struct {
	Subject                                           ReferenceSubject
	Ordinal                                           uint64
	Purpose                                           string
	Payload, PayloadDigest, Selector, Root, Challenge []byte
	Cursor, Deadline                                  uint64
}
type ReferenceValue struct {
	Bytes, PayloadDigest []byte
	Observer             uint64
	Signature            []byte
}
type ReferenceMissing struct {
	Adapter            uint64
	Policy             []byte
	Deadline, IssuedAt uint64
	Signature          []byte
}
type ReferenceValueRecord struct {
	Open     ReferenceOpen
	Value    ReferenceValue
	Position uint64
	Carrier  []byte
}
type ReferenceIntent struct {
	Subject             ReferenceSubject
	Detector            []byte
	Width, Threshold    uint64
	Window              []ReferenceValueRecord
	TriggerPosition     uint64
	TriggerRoot, Digest []byte
}
type ReferenceRecovery struct {
	Subject                                  ReferenceSubject
	NewGeneration, NewCredential, ID, Cursor uint64
	Root, Signature                          []byte
}
type ReferenceRemoval struct {
	Intent                        ReferenceIntent
	OriginPosition, CarrierDomain uint64
	Closure, Signature            []byte
}
type ReferenceRemovalIdentity struct {
	Intent         ReferenceIntent
	OriginPosition uint64
}
type ReferenceTerminal struct {
	Identity    ReferenceRemovalIdentity
	Disposition string
	Position    uint64
	Carrier     []byte
}
type ReferenceStale struct {
	Intent      ReferenceIntent
	Recovery    ReferenceRecovery
	Position    uint64
	Carrier     []byte
	Disposition string
}
type ReferenceEffect struct {
	Open     ReferenceOpen
	Value    ReferenceValue
	Position uint64
	Carrier  []byte
}
type ReferenceLineage struct {
	Group, Device, Generation, Credential, RecoveryID, Ordinal uint64
	Present                                                    bool
	Pending                                                    *ReferenceOpen
	Mode                                                       string
	Intent                                                     *ReferenceIntent
	Cut                                                        *uint64
	History                                                    []ReferenceValueRecord
	Consumed                                                   []ReferenceOpen
}

// Exactly one variant is present. Unknown, mixed and noncanonical payloads
// become a committed cursor-only no-op; they are never signed anew on receipt.
type ReferenceEntry struct {
	Version       uint64
	Kind          string
	Open          *ReferenceOpen     `json:",omitempty"`
	Value         *ReferenceValue    `json:",omitempty"`
	Missing       *ReferenceMissing  `json:",omitempty"`
	Subject       *ReferenceSubject  `json:",omitempty"`
	NewCredential uint64             `json:",omitempty"`
	Recovery      *ReferenceRecovery `json:",omitempty"`
	Removal       *ReferenceRemoval  `json:",omitempty"`
	Signature     []byte             `json:",omitempty"`
}
type ReferenceResult struct {
	Kind                                        string
	Open                                        *ReferenceOpen        `json:",omitempty"`
	Value                                       *ReferenceValueRecord `json:",omitempty"`
	Missing                                     *ReferenceMissing     `json:",omitempty"`
	Crossing                                    bool
	Intent                                      *ReferenceIntent   `json:",omitempty"`
	Effect                                      *ReferenceEffect   `json:",omitempty"`
	Terminal                                    *ReferenceTerminal `json:",omitempty"`
	Group, Device, OldGeneration, NewGeneration uint64
}
type ReferenceApply struct {
	Carrier, RawEntry         []byte
	BeforeCursor, AfterCursor uint64
	BeforeRoot, AfterRoot     []byte
	Result                    ReferenceResult
	Stales                    []ReferenceStale
}
type ReferenceState struct {
	Current, Retained []ReferenceLineage
	Cursor            uint64
	Root              []byte
	Applied           []ReferenceApply
	Effects           []ReferenceEffect
	Values            []ReferenceValueRecord
	Terminals         []ReferenceTerminal
	Stales            []ReferenceStale
}
type ReferenceUserKey struct {
	Domain, Group, Device, Credential uint64
	Key                               []byte
}
type ReferenceGroupAuthority struct {
	Group, Observer, Adapter        uint64
	ObserverKey, AdapterKey, Policy []byte
}
type ReferenceRecoveryAuthority struct {
	Group, Device uint64
	Key           []byte
}
type ReferenceConfig struct {
	Domain             uint64
	Genesis            []ReferenceLineage
	Selector, Detector []byte
	Width, Threshold   uint64
	Users              []ReferenceUserKey
	Groups             []ReferenceGroupAuthority
	RecoveryKeys       []ReferenceRecoveryAuthority
	InheritedRemovals  []ReferenceRemovalIdentity
	InheritedQueued    []ReferenceIntent
}
type ReferencePolicy struct {
	Score             func([]ReferenceValueRecord) uint64
	Eligible          func(ReferenceOpen) bool
	HistoricalClosure func(ReferenceRemoval) bool
}
type referenceMachine struct {
	config ReferenceConfig
	policy ReferencePolicy
	digest []byte
}

// canonicalReferenceBytes is an implementation encoding, not a claim that the
// old mathematical nat-list fixtures are the original wire format. The source
// parser/byte correspondence must be instantiated for these exact bytes.
func canonicalReferenceBytes(label string, object any) []byte {
	b, err := json.Marshal(struct {
		Domain string
		Object any
	}{label, object})
	if err != nil {
		panic(err)
	} // all callers pass closed data-only structs
	return b
}
func referenceHash(label string, object any) []byte {
	h := sha256.Sum256(canonicalReferenceBytes(label, object))
	return append([]byte(nil), h[:]...)
}
func referenceClone[T any](value T) T {
	b, _ := json.Marshal(value)
	var copy T
	if err := json.Unmarshal(b, &copy); err != nil {
		panic(err)
	}
	return copy
}

func ReferenceOpenChallenge(open ReferenceOpen) []byte {
	open.Challenge = nil
	return referenceHash("evolvbft.application.challenge.v1", open)
}
func ReferencePayloadDigest(payload []byte) []byte {
	h := sha256.Sum256(payload)
	return append([]byte(nil), h[:]...)
}

// ReferenceConfigurationDigest authenticates the normalized configuration used
// by the concrete deterministic policy. It performs the same validation as the
// original application constructor and never includes runtime execution state.
func ReferenceConfigurationDigest(config ReferenceConfig) ([]byte, error) {
	policy, err := ReferenceDeterministicPolicy(config)
	if err != nil {
		return nil, err
	}
	machine, err := newReferenceMachine(config, policy)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(machine.digest), nil
}
func ReferenceSigningBytes(entry ReferenceEntry) ([]byte, error) {
	if err := entry.validate(); err != nil {
		return nil, err
	}
	switch entry.Kind {
	case "open":
		return canonicalReferenceBytes("evolvbft.application.open.v1", entry.Open), nil
	case "resolve":
		if entry.Value != nil {
			value := *entry.Value
			value.Signature = nil
			return canonicalReferenceBytes("evolvbft.application.value.v1", struct {
				Open  ReferenceOpen
				Value ReferenceValue
			}{*entry.Open, value}), nil
		}
		missing := *entry.Missing
		missing.Signature = nil
		return canonicalReferenceBytes("evolvbft.application.missing.v1", struct {
			Open    ReferenceOpen
			Missing ReferenceMissing
		}{*entry.Open, missing}), nil
	case "leave", "rejoin", "rotate":
		return canonicalReferenceBytes("evolvbft.application.lifecycle.v1", struct {
			Kind          string
			Subject       ReferenceSubject
			NewCredential uint64
		}{entry.Kind, *entry.Subject, entry.NewCredential}), nil
	case "recover":
		recovery := *entry.Recovery
		recovery.Signature = nil
		return canonicalReferenceBytes("evolvbft.application.recovery.v1", recovery), nil
	case "remove":
		return canonicalReferenceBytes("evolvbft.application.removal.v1", ReferenceRemovalIdentity{entry.Removal.Intent, entry.Removal.OriginPosition}), nil
	}
	return nil, errors.New("reference application: unknown signature purpose")
}
func (entry ReferenceEntry) validate() error {
	if entry.Version != 1 {
		return errors.New("reference application: unsupported payload version")
	}
	base := ReferenceEntry{Version: 1, Kind: entry.Kind}
	switch entry.Kind {
	case "open":
		if entry.Open == nil {
			break
		}
		base.Open = entry.Open
		base.Signature = entry.Signature
	case "resolve":
		if entry.Open == nil || (entry.Value == nil) == (entry.Missing == nil) {
			break
		}
		base.Open = entry.Open
		base.Value = entry.Value
		base.Missing = entry.Missing
	case "leave", "rejoin":
		if entry.Subject == nil {
			break
		}
		base.Subject = entry.Subject
		base.Signature = entry.Signature
	case "rotate":
		if entry.Subject == nil {
			break
		}
		base.Subject = entry.Subject
		base.Signature = entry.Signature
		base.NewCredential = entry.NewCredential
	case "recover":
		if entry.Recovery == nil {
			break
		}
		base.Recovery = entry.Recovery
	case "remove":
		if entry.Removal == nil {
			break
		}
		base.Removal = entry.Removal
	default:
		return errors.New("reference application: unknown entry kind")
	}
	if !reflect.DeepEqual(base, entry) || (base.Open == nil && base.Subject == nil && base.Recovery == nil && base.Removal == nil) {
		return errors.New("reference application: mixed or missing entry fields")
	}
	return nil
}
func EncodeReferenceEntry(entry ReferenceEntry) ([]byte, error) {
	if err := entry.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(entry)
}
func DecodeReferenceEntry(raw []byte) (ReferenceEntry, error) {
	var entry ReferenceEntry
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&entry); err != nil {
		return entry, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return entry, errors.New("reference application: trailing input")
	}
	if err := entry.validate(); err != nil {
		return entry, err
	}
	canonical, err := json.Marshal(entry)
	if err != nil || !bytes.Equal(canonical, raw) {
		return entry, errors.New("reference application: noncanonical input")
	}
	return entry, nil
}

func decodeReferenceCarrier(raw []byte) (ReferenceEntry, error) {
	if entry, err := DecodeReferenceEntry(raw); err == nil {
		return entry, nil
	}
	var tx types.Transaction
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&tx); err != nil {
		return ReferenceEntry{}, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return ReferenceEntry{}, errors.New("reference application: trailing transaction input")
	}
	encoded, err := json.Marshal(tx)
	if err != nil || !bytes.Equal(encoded, raw) || tx.Type != types.TxTypeNormal {
		return ReferenceEntry{}, errors.New("reference application: noncanonical or nonbusiness transaction")
	}
	return DecodeReferenceEntry(tx.Payload)
}
func newReferenceMachine(config ReferenceConfig, policy ReferencePolicy) (*referenceMachine, error) {
	if policy.Score == nil || policy.Eligible == nil || len(config.Selector) != sha256.Size || len(config.Detector) == 0 {
		return nil, errors.New("reference application: explicit policy and fingerprints required")
	}
	config = referenceClone(config)
	seen := map[[2]uint64]bool{}
	for i, l := range config.Genesis {
		key := [2]uint64{l.Group, l.Device}
		if seen[key] {
			return nil, errors.New("reference application: duplicate genesis identity")
		}
		seen[key] = true
		if l.Pending != nil || l.Intent != nil || l.Cut != nil || len(l.History) != 0 || len(l.Consumed) != 0 {
			return nil, errors.New("reference application: genesis contains execution history")
		}
		l.Present = true
		l.Mode = "active"
		config.Genesis[i] = l
	}
	userKeys := map[[4]uint64]bool{}
	for _, k := range config.Users {
		key := [4]uint64{k.Domain, k.Group, k.Device, k.Credential}
		if userKeys[key] || len(k.Key) != ed25519.PublicKeySize {
			return nil, errors.New("reference application: invalid or duplicate user key")
		}
		userKeys[key] = true
	}
	groups := map[uint64]bool{}
	for _, g := range config.Groups {
		if groups[g.Group] || len(g.ObserverKey) != ed25519.PublicKeySize || len(g.AdapterKey) != ed25519.PublicKeySize || len(g.Policy) != sha256.Size {
			return nil, errors.New("reference application: invalid or duplicate group authority")
		}
		groups[g.Group] = true
	}
	recoveryKeys := map[[2]uint64]bool{}
	for _, k := range config.RecoveryKeys {
		key := [2]uint64{k.Group, k.Device}
		if recoveryKeys[key] || len(k.Key) != ed25519.PublicKeySize {
			return nil, errors.New("reference application: invalid or duplicate recovery authority")
		}
		recoveryKeys[key] = true
	}
	for _, l := range config.Genesis {
		if !userKeys[[4]uint64{config.Domain, l.Group, l.Device, l.Credential}] || !groups[l.Group] || !recoveryKeys[[2]uint64{l.Group, l.Device}] {
			return nil, errors.New("reference application: incomplete genesis authority")
		}
	}
	return &referenceMachine{config, policy, referenceHash("evolvbft.application.config.v1", config)}, nil
}
func (m *referenceMachine) initial() ReferenceState {
	return ReferenceState{Current: referenceClone(m.config.Genesis), Root: initialDurableStateRoot()}
}
func (m *referenceMachine) userKey(s ReferenceSubject) []byte {
	for _, k := range m.config.Users {
		if k.Domain == s.Domain && k.Group == s.Group && k.Device == s.Device && k.Credential == s.Credential {
			return k.Key
		}
	}
	return nil
}
func (m *referenceMachine) group(g uint64) (ReferenceGroupAuthority, bool) {
	for _, v := range m.config.Groups {
		if v.Group == g {
			return v, true
		}
	}
	return ReferenceGroupAuthority{}, false
}
func (m *referenceMachine) verify(entry ReferenceEntry, key, signature []byte) bool {
	raw, err := ReferenceSigningBytes(entry)
	return err == nil && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, raw, signature)
}
func referenceSubjectMatches(domain uint64, s ReferenceSubject, l ReferenceLineage) bool {
	return s.Domain == domain && s.Group == l.Group && s.Device == l.Device && s.Generation == l.Generation && s.Credential == l.Credential
}
func referenceIntentDigest(i ReferenceIntent) []byte {
	i.Digest = nil
	return referenceHash("evolvbft.application.intent.v1", i)
}

// apply consumes one certified carrier, including malformed or stale payloads.
// Verification rejection at the network boundary must not call this method.
func (m *referenceMachine) apply(before ReferenceState, carrier, raw []byte) (ReferenceState, error) {
	return m.applyOwned(referenceClone(before), carrier, raw)
}

// applyOwned consumes a private working state. The caller must not retain a
// snapshot sharing its slices or pointers. Batch replay clones its input once
// before the loop and clones every retained segment snapshot; it can then avoid
// serializing the entire accumulated history for each individual record.
func (m *referenceMachine) applyOwned(state ReferenceState, carrier, raw []byte) (ReferenceState, error) {
	if state.Cursor == math.MaxUint64 {
		return ReferenceState{}, errors.New("reference application: cursor exhausted")
	}
	beforeCursor, beforeRoot := state.Cursor, state.Root
	result := ReferenceResult{Kind: "noop"}
	var stales []ReferenceStale
	entry, parseErr := decodeReferenceCarrier(raw)
	if parseErr == nil {
		subject := ReferenceSubject{}
		switch entry.Kind {
		case "open", "resolve":
			subject = entry.Open.Subject
		case "leave", "rejoin", "rotate":
			subject = *entry.Subject
		case "recover":
			subject = entry.Recovery.Subject
		case "remove":
			subject = entry.Removal.Intent.Subject
		}
		index := -1
		for i, l := range state.Current {
			if l.Group == subject.Group && l.Device == subject.Device {
				index = i
				break
			}
		}
		if index >= 0 {
			l := state.Current[index]
			same := referenceSubjectMatches(m.config.Domain, subject, l)
			switch entry.Kind {
			case "open":
				o := *entry.Open
				allowed := (o.Purpose == "payload" && (l.Mode == "active" || l.Mode == "removal-pending")) || (o.Purpose == "resume" && (l.Mode == "active" || l.Mode == "suspended"))
				payloadOK := (o.Purpose == "payload" && len(o.Payload) > 0) || (o.Purpose == "resume" && len(o.Payload) == 0)
				if same && l.Present && l.Pending == nil && allowed && o.Ordinal == l.Ordinal && bytes.Equal(o.Selector, m.config.Selector) && o.Cursor == state.Cursor && bytes.Equal(o.Root, state.Root) && payloadOK && bytes.Equal(o.PayloadDigest, ReferencePayloadDigest(o.Payload)) && bytes.Equal(o.Challenge, ReferenceOpenChallenge(o)) && m.policy.Eligible(referenceClone(o)) && m.verify(entry, m.userKey(subject), entry.Signature) {
					l.Pending = &o
					result = ReferenceResult{Kind: "opened", Open: &o}
				}
			case "resolve":
				o := *entry.Open
				consumed := false
				for _, old := range l.Consumed {
					if reflect.DeepEqual(old, o) {
						consumed = true
					}
				}
				g, found := m.group(subject.Group)
				valid := false
				if entry.Value != nil {
					v := entry.Value
					valid = found && v.Observer == g.Observer && bytes.Equal(v.PayloadDigest, o.PayloadDigest) && m.verify(entry, g.ObserverKey, v.Signature)
				} else {
					missing := entry.Missing
					valid = found && missing.Adapter == g.Adapter && bytes.Equal(missing.Policy, g.Policy) && missing.Deadline == o.Deadline && missing.IssuedAt >= missing.Deadline && m.verify(entry, g.AdapterKey, missing.Signature)
				}
				if same && l.Present && l.Mode != "removed" && l.Pending != nil && reflect.DeepEqual(*l.Pending, o) && !consumed && o.Ordinal == l.Ordinal && l.Ordinal < math.MaxUint64 && valid {
					l.Pending = nil
					l.Ordinal++
					l.Consumed = append(l.Consumed, o)
					if entry.Value != nil {
						record := ReferenceValueRecord{o, *entry.Value, state.Cursor + 1, append([]byte(nil), carrier...)}
						l.History = append(l.History, record)
						width := m.config.Width
						crossing := false
						window := []ReferenceValueRecord(nil)
						if width > 0 && width <= uint64(len(l.History)) {
							window = referenceClone(l.History[len(l.History)-int(width):])
							crossing = m.policy.Score(referenceClone(window)) >= m.config.Threshold
						}
						if l.Intent == nil && crossing {
							intent := ReferenceIntent{Subject: o.Subject, Detector: append([]byte(nil), m.config.Detector...), Width: width, Threshold: m.config.Threshold, Window: window, TriggerPosition: state.Cursor + 1, TriggerRoot: append([]byte(nil), state.Root...)}
							intent.Digest = referenceIntentDigest(intent)
							l.Intent = &intent
						}
						if l.Intent != nil {
							l.Mode = "removal-pending"
						} else if o.Purpose == "resume" {
							l.Mode = "active"
						}
						result = ReferenceResult{Kind: "value-resolved", Value: &record, Crossing: crossing, Intent: l.Intent}
						state.Values = append(state.Values, record)
						if o.Purpose == "payload" {
							effect := ReferenceEffect{o, *entry.Value, state.Cursor + 1, append([]byte(nil), carrier...)}
							result.Effect = &effect
							state.Effects = append(state.Effects, effect)
						}
					} else {
						if l.Mode == "active" {
							l.Mode = "suspended"
						}
						result = ReferenceResult{Kind: "missing-resolved", Open: &o, Missing: entry.Missing}
					}
				}
			case "leave", "rejoin", "rotate":
				allowed := (entry.Kind == "leave" && l.Present) || (entry.Kind == "rejoin" && !l.Present && l.Mode != "removed") || (entry.Kind == "rotate" && entry.NewCredential > l.Credential)
				if same && l.Pending == nil && allowed && m.verify(entry, m.userKey(subject), entry.Signature) {
					switch entry.Kind {
					case "leave":
						l.Present = false
					case "rejoin":
						l.Present = true
					case "rotate":
						l.Credential = entry.NewCredential
					}
					result = ReferenceResult{Kind: "lifecycle", Group: l.Group, Device: l.Device}
				}
			case "recover":
				r := entry.Recovery
				var key []byte
				for _, k := range m.config.RecoveryKeys {
					if k.Group == l.Group && k.Device == l.Device {
						key = k.Key
					}
				}
				if same && l.Pending == nil && l.Generation < math.MaxUint64 && r.NewGeneration == l.Generation+1 && r.NewCredential > l.Credential && r.ID != l.RecoveryID && r.Cursor == state.Cursor && bytes.Equal(r.Root, state.Root) && m.verify(entry, key, r.Signature) {
					if l.Intent != nil {
						stales = append(stales, ReferenceStale{*l.Intent, *r, state.Cursor + 1, append([]byte(nil), carrier...), "stale"})
					}
					state.Retained = append(state.Retained, referenceClone(l))
					result = ReferenceResult{Kind: "recovered", Group: l.Group, Device: l.Device, OldGeneration: l.Generation, NewGeneration: r.NewGeneration}
					l = ReferenceLineage{Group: l.Group, Device: l.Device, Generation: r.NewGeneration, Credential: r.NewCredential, RecoveryID: r.ID, Mode: "active"}
				}
			case "remove":
				r := entry.Removal
				identity := ReferenceRemovalIdentity{r.Intent, r.OriginPosition}
				known := false
				for _, t := range state.Terminals {
					if reflect.DeepEqual(t.Identity, identity) {
						known = true
					}
				}
				binding := r.OriginPosition == state.Cursor+1
				if subject.Domain != m.config.Domain {
					binding = false
					for _, old := range m.config.InheritedRemovals {
						if reflect.DeepEqual(old, identity) {
							binding = true
						}
					}
					for _, old := range m.config.InheritedQueued {
						if reflect.DeepEqual(old, r.Intent) && r.OriginPosition == state.Cursor+1 {
							binding = true
						}
					}
					binding = binding && m.policy.HistoricalClosure != nil && m.policy.HistoricalClosure(referenceClone(*r))
				}
				if !known && r.CarrierDomain == m.config.Domain && binding && m.verify(entry, m.userKey(subject), r.Signature) {
					disposition := ""
					if subject.Generation == l.Generation && l.Intent != nil && reflect.DeepEqual(*l.Intent, r.Intent) && l.Pending == nil && l.Mode != "removed" {
						disposition = "applied"
						l.Mode = "removed"
						position := state.Cursor + 1
						l.Cut = &position
					}
					if subject.Generation < l.Generation {
						for _, old := range state.Retained {
							if old.Group == subject.Group && old.Device == subject.Device && old.Generation == subject.Generation && old.Intent != nil && reflect.DeepEqual(*old.Intent, r.Intent) {
								disposition = "stale"
								break
							}
						}
					}
					if disposition != "" {
						terminal := ReferenceTerminal{identity, disposition, state.Cursor + 1, append([]byte(nil), carrier...)}
						state.Terminals = append(state.Terminals, terminal)
						result = ReferenceResult{Kind: "removal-resolved", Terminal: &terminal}
					}
				}
			}
			state.Current[index] = l
		}
	}
	state.Cursor++
	state.Root = referenceHash("evolvbft.application.apply.v1", struct {
		Root         []byte
		Cursor       uint64
		Carrier, Raw []byte
		Result       ReferenceResult
		Stales       []ReferenceStale
	}{beforeRoot, beforeCursor, carrier, raw, result, stales})
	state.Stales = append(state.Stales, stales...)
	state.Applied = append(state.Applied, ReferenceApply{append([]byte(nil), carrier...), append([]byte(nil), raw...), beforeCursor, state.Cursor, append([]byte(nil), beforeRoot...), append([]byte(nil), state.Root...), result, stales})
	return state, nil
}

func (s ReferenceState) Validate() error {
	if len(s.Root) != sha256.Size {
		return fmt.Errorf("reference application: root size %d", len(s.Root))
	}
	seen := map[[2]uint64]bool{}
	for _, l := range s.Current {
		key := [2]uint64{l.Group, l.Device}
		if seen[key] {
			return errors.New("reference application: duplicate current lineage")
		}
		seen[key] = true
		switch l.Mode {
		case "active", "suspended", "removal-pending", "removed":
		default:
			return errors.New("reference application: invalid mode")
		}
	}
	return nil
}

// ReferenceDeterministicPolicy is the explicit reference baseline. It does not
// represent a trained policy. Both descriptors are bound in the configured
// genesis; callers using another detector must supply and verify its primitive.
func ReferenceDeterministicPolicy(config ReferenceConfig) (ReferencePolicy, error) {
	if !bytes.Equal(config.Detector, []byte("byte-sum-v1")) || !bytes.Equal(config.Selector, ReferencePayloadDigest([]byte("all-current-v1"))) {
		return ReferencePolicy{}, errors.New("reference application: unsupported concrete detector or selector")
	}
	if len(config.InheritedRemovals) != 0 || len(config.InheritedQueued) != 0 {
		return ReferencePolicy{}, errors.New("reference application: authenticated historical closure provider required")
	}
	return ReferencePolicy{Score: func(records []ReferenceValueRecord) uint64 {
		var score uint64
		for _, record := range records {
			for _, value := range record.Value.Bytes {
				if score > math.MaxUint64-uint64(value) {
					return math.MaxUint64
				}
				score += uint64(value)
			}
		}
		return score
	}, Eligible: func(ReferenceOpen) bool { return true }}, nil
}
