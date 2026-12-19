// Package refinement contains the deliberately narrow, read-only event
// boundary used by the Go-to-formal refinement checker.  It is not a second
// consensus authority: production journals remain authoritative, while this
// package gives their verified frames a deterministic, hash-chained carrier.
package refinement

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

const (
	formatVersion uint64 = 1
	digestSize           = sha256.Size
	eventDomain          = "evolvbft-canonical-safety-event-v1"
)

// EventKind identifies one observable safety transition.  The values are
// intentionally stable strings so traces can be consumed by tools outside
// the Go package without depending on iota assignments.
type EventKind string

const (
	// The orderer lifecycle kinds are deliberately independent of the
	// production WAL spelling. A decoder may map a verified wire event to one
	// of these values, but must reject a wire event it cannot classify.
	EventInitialized      EventKind = "initialized"
	EventSubmitted        EventKind = "submitted"
	EventDelivered        EventKind = "delivered"
	EventRetried          EventKind = "retried"
	EventFenced           EventKind = "fenced"
	EventAcked            EventKind = "acked"
	EventCut              EventKind = "cut"
	EventConflictRejected EventKind = "conflict_rejected"
	// EventUnknownRejected is retained as an explicit schema value for callers
	// that need to record a rejected classification. Strict decoders never
	// emit it for an unrecognised state-changing record; they return an error.
	EventUnknownRejected EventKind = "unknown_reject"
	EventUnknown         EventKind = EventUnknownRejected

	EventProposalAccepted    EventKind = "proposal_accepted"
	EventQCVerified          EventKind = "qc_verified"
	EventLockAdvanced        EventKind = "lock_advanced"
	EventDecisionCommitted   EventKind = "decision_committed"
	EventGBCEntryCommitted   EventKind = "gbc_entry_committed"
	EventStateSyncVerified   EventKind = "state_sync_v2_verified"
	EventActivationInstalled EventKind = "activation_durably_installed"
	EventApplicationReceipt  EventKind = "application_receipt"
	EventExecutorReceipt     EventKind = "executor_terminal_receipt"
	EventOrdererACK          EventKind = "orderer_ack_cut"
	EventStartupReconciled   EventKind = "startup_reconciled_fenced"
	EventVotingEnabled       EventKind = "voting_enabled"
	EventCrashTrace          EventKind = "crash_trace"
	EventNoOp                EventKind = "noop"
)

// TraceSourceV1 is a stable logical source identifier. It is intentionally a
// string alias rather than a filesystem path: source identity must remain
// unchanged when the same journal is copied to a different host or directory.
type TraceSourceV1 string

const (
	TraceSourceGlobalOrdererV1 TraceSourceV1 = "global_orderer"
	TraceSourceGlobalOrderer   TraceSourceV1 = TraceSourceGlobalOrdererV1
)

// NewTraceSourceV1 validates an explicit logical source identifier before it
// enters a canonical event. The accepted alphabet is deliberately narrow so
// a source ID cannot be confused with a platform-specific path.
func NewTraceSourceV1(logicalID string) (TraceSourceV1, error) {
	if err := validateTraceSourceID(logicalID); err != nil {
		return "", err
	}
	return TraceSourceV1(logicalID), nil
}

func (source TraceSourceV1) String() string { return string(source) }

func (source TraceSourceV1) Validate() error {
	return validateTraceSourceID(string(source))
}

func validateTraceSourceID(logicalID string) error {
	if logicalID == "" {
		return errors.New("refinement: trace source ID is empty")
	}
	if logicalID == "." || logicalID == ".." {
		return fmt.Errorf("refinement: trace source ID %q is a path component", logicalID)
	}
	if strings.TrimSpace(logicalID) != logicalID {
		return errors.New("refinement: trace source ID has surrounding whitespace")
	}
	for _, character := range logicalID {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '.' || character == '_' || character == '-' {
			continue
		}
		return fmt.Errorf("refinement: trace source ID contains forbidden character %q", character)
	}
	return nil
}

func logicalSourceID(source any) (string, error) {
	var logicalID string
	switch value := source.(type) {
	case TraceSourceV1:
		logicalID = string(value)
	case string:
		// Keep the constructor source-compatible with the original explicit
		// string parameter while applying the same path rejection rules.
		logicalID = value
	default:
		return "", fmt.Errorf("refinement: unsupported trace source type %T", source)
	}
	if err := validateTraceSourceID(logicalID); err != nil {
		return "", err
	}
	return logicalID, nil
}

// CanonicalSafetyJournalV1 identifies one durable journal by its concrete
// filesystem input and its stable logical source identity. The two values are
// intentionally separate so moving a journal does not change its trace ID.
type CanonicalSafetyJournalV1 struct {
	Path    string
	Source  TraceSourceV1
	Decoder CanonicalSafetyTraceDecoderV1
}

// CanonicalSafetyTraceDecoderV1 is the narrow adapter contract for a source
// journal. Implementations must return fully validated, source-homogeneous
// canonical events; the merger remains independent of production journal
// types and therefore cannot silently invent an event or stutter.
type CanonicalSafetyTraceDecoderV1 interface {
	DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error)
}

// CanonicalSafetyTraceDecoderFuncV1 adapts a typed decoder function to the
// source-journal interface without weakening its source argument to any.
type CanonicalSafetyTraceDecoderFuncV1 func(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error)

func (decoder CanonicalSafetyTraceDecoderFuncV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if decoder == nil {
		return nil, errors.New("refinement: nil canonical safety trace decoder")
	}
	return decoder(path, source)
}

// CanonicalSafetyEventV1 is the read-only event representation exported by a
// verified journal decoder.  EventDigest is SHA-256 over CanonicalBytes and
// therefore binds every field except itself.  Callers should construct events
// with NewCanonicalSafetyEventV1, which copies all byte slices before hashing.
type CanonicalSafetyEventV1 struct {
	FormatVersion       uint64
	Sequence            uint64
	Kind                EventKind
	SourceJournal       string
	SourceFrameDigest   [digestSize]byte
	PreviousEventDigest [digestSize]byte
	Payload             json.RawMessage
	EventDigest         [digestSize]byte
}

type canonicalSafetyEventFrameV1 struct {
	FormatVersion       uint64          `json:"format_version"`
	Sequence            uint64          `json:"sequence"`
	Kind                string          `json:"kind"`
	Source              string          `json:"source"`
	SourceFrameDigest   string          `json:"source_frame_digest"`
	PreviousEventDigest string          `json:"previous_event_digest"`
	Payload             json.RawMessage `json:"payload"`
	EventDigest         string          `json:"event_digest"`
}

// ErrUnknownCanonicalEventKind identifies a canonical event frame whose kind
// is outside the closed typed vocabulary. Unknown state-changing records are
// never converted into EventNoOp or another stuttering event.
var ErrUnknownCanonicalEventKind = errors.New("refinement: unknown canonical event kind")

// ParseCanonicalEventKindV1 parses the stable canonical kind vocabulary used
// by all bounded event-family decoders. Keeping this parser closed prevents a
// new state-changing string from silently entering the refinement trace.
func ParseCanonicalEventKindV1(value string) (EventKind, error) {
	kind := EventKind(value)
	if !validEventKind(kind) {
		return EventUnknownRejected, fmt.Errorf("%w: %q", ErrUnknownCanonicalEventKind, value)
	}
	return kind, nil
}

// DecodeCanonicalSafetyEventV1 decodes one canonical event envelope. It is an
// internal, schema-level decoder for block/QC, StateSync, activation,
// application/Executor, GBC, orderer, startup, and voting event kinds. It
// validates bytes and digests but does not claim a production call-path or a
// whole-program operational-semantics proof.
func DecodeCanonicalSafetyEventV1(raw []byte) (CanonicalSafetyEventV1, error) {
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return CanonicalSafetyEventV1{}, fmt.Errorf("refinement: canonical event frame: %w", err)
	}
	fields, err := decodeTraceJSONObject(canonical, "canonical event frame")
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	if err := validateCanonicalSafetyEventFrameFields(fields); err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	if err := requireTraceFields(fields,
		"format_version", "sequence", "kind", "source", "source_frame_digest",
		"previous_event_digest", "payload", "event_digest"); err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	var frame canonicalSafetyEventFrameV1
	if err := decodeTraceJSON(canonical, &frame, "canonical event frame"); err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return CanonicalSafetyEventV1{}, fmt.Errorf("refinement: marshal canonical event frame: %w", err)
	}
	if !bytes.Equal(raw, canonicalFrame) {
		return CanonicalSafetyEventV1{}, errors.New("refinement: canonical event frame bytes are not canonical")
	}
	if frame.FormatVersion != formatVersion {
		return CanonicalSafetyEventV1{}, fmt.Errorf("refinement: unsupported canonical event format version %d", frame.FormatVersion)
	}
	kind, err := ParseCanonicalEventKindV1(frame.Kind)
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	source, err := NewTraceSourceV1(frame.Source)
	if err != nil {
		return CanonicalSafetyEventV1{}, fmt.Errorf("refinement: canonical event source: %w", err)
	}
	sourceFrameDigest, err := decodeCanonicalDigest(frame.SourceFrameDigest, "source_frame_digest")
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	previousEventDigest, err := decodeCanonicalDigest(frame.PreviousEventDigest, "previous_event_digest")
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	providedEventDigest, err := decodeCanonicalDigest(frame.EventDigest, "event_digest")
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	event, err := NewCanonicalSafetyEventFromSourceV1(
		frame.Sequence,
		kind,
		source,
		sourceFrameDigest[:],
		previousEventDigest,
		frame.Payload,
	)
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	if event.EventDigest != providedEventDigest {
		return CanonicalSafetyEventV1{}, errors.New("refinement: canonical event digest does not match envelope")
	}
	return event, nil
}

func decodeCanonicalDigest(value string, label string) ([digestSize]byte, error) {
	if len(value) != digestSize*2 {
		return [digestSize]byte{}, fmt.Errorf("refinement: %s has length %d, want %d", label, len(value), digestSize*2)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return [digestSize]byte{}, fmt.Errorf("refinement: decode %s: %w", label, err)
	}
	if hex.EncodeToString(decoded) != value {
		return [digestSize]byte{}, fmt.Errorf("refinement: %s must use lowercase canonical hex", label)
	}
	var digest [digestSize]byte
	copy(digest[:], decoded)
	return digest, nil
}

func validateCanonicalSafetyEventFrameFields(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "format_version", "sequence", "kind", "source", "source_frame_digest",
			"previous_event_digest", "payload", "event_digest":
		default:
			return fmt.Errorf("refinement: unknown canonical event frame field %q", field)
		}
	}
	return nil
}

// NewCanonicalSafetyEventV1 validates and constructs one hash-chained event.
// The previous digest may be all zeroes only for the first event of a trace.
func NewCanonicalSafetyEventV1(
	sequence uint64,
	kind EventKind,
	source any,
	sourceFrameDigest []byte,
	previousEventDigest [digestSize]byte,
	payload json.RawMessage,
) (CanonicalSafetyEventV1, error) {
	sourceJournal, err := logicalSourceID(source)
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	frame, err := digestFromBytes(sourceFrameDigest)
	if err != nil {
		return CanonicalSafetyEventV1{}, fmt.Errorf("refinement: source frame digest: %w", err)
	}
	canonicalPayload, err := canonicalJSON(payload)
	if err != nil {
		return CanonicalSafetyEventV1{}, fmt.Errorf("refinement: canonical payload: %w", err)
	}
	event := CanonicalSafetyEventV1{
		FormatVersion:       formatVersion,
		Sequence:            sequence,
		Kind:                kind,
		SourceJournal:       sourceJournal,
		SourceFrameDigest:   frame,
		PreviousEventDigest: previousEventDigest,
		Payload:             append(json.RawMessage(nil), canonicalPayload...),
	}
	canonical, err := event.canonicalBytesWithoutDigest()
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	event.EventDigest = sha256.Sum256(canonical)
	return event, nil
}

// NewCanonicalSafetyEventFromSourceV1 is the typed constructor for callers
// that already carry a logical source. The compatibility constructor above
// accepts either this type or an explicit string and still rejects path-shaped
// values.
func NewCanonicalSafetyEventFromSourceV1(
	sequence uint64,
	kind EventKind,
	source TraceSourceV1,
	sourceFrameDigest []byte,
	previousEventDigest [digestSize]byte,
	payload json.RawMessage,
) (CanonicalSafetyEventV1, error) {
	return NewCanonicalSafetyEventV1(sequence, kind, source, sourceFrameDigest, previousEventDigest, payload)
}

func digestFromBytes(value []byte) ([digestSize]byte, error) {
	if len(value) != digestSize {
		return [digestSize]byte{}, fmt.Errorf("want %d bytes, got %d", digestSize, len(value))
	}
	var digest [digestSize]byte
	copy(digest[:], value)
	return digest, nil
}

func validEventKind(kind EventKind) bool {
	switch kind {
	case EventInitialized, EventSubmitted, EventDelivered, EventRetried,
		EventFenced, EventAcked, EventCut, EventConflictRejected,
		EventProposalAccepted, EventQCVerified, EventLockAdvanced,
		EventDecisionCommitted, EventGBCEntryCommitted, EventStateSyncVerified,
		EventActivationInstalled, EventApplicationReceipt, EventExecutorReceipt,
		EventOrdererACK, EventStartupReconciled, EventVotingEnabled, EventCrashTrace, EventNoOp:
		return true
	default:
		return false
	}
}

// CanonicalBytes returns the deterministic digest input.  It intentionally
// omits EventDigest, which is the hash of the returned bytes.
func (event CanonicalSafetyEventV1) CanonicalBytes() ([]byte, error) {
	if err := event.Validate(); err != nil {
		return nil, err
	}
	return event.canonicalBytesWithoutDigest()
}

func (event CanonicalSafetyEventV1) canonicalBytesWithoutDigest() ([]byte, error) {
	if event.FormatVersion != formatVersion {
		return nil, fmt.Errorf("refinement: unsupported event format version %d", event.FormatVersion)
	}
	if !validEventKind(event.Kind) {
		return nil, fmt.Errorf("refinement: unsupported event kind %q", event.Kind)
	}
	if err := validateTraceSourceID(event.SourceJournal); err != nil {
		return nil, err
	}
	payload, err := canonicalJSON(event.Payload)
	if err != nil {
		return nil, fmt.Errorf("refinement: canonical payload: %w", err)
	}

	var out bytes.Buffer
	out.WriteString(eventDomain)
	out.WriteByte(0)
	writeUint64(&out, event.FormatVersion)
	writeUint64(&out, event.Sequence)
	writeString(&out, string(event.Kind))
	writeString(&out, event.SourceJournal)
	out.Write(event.SourceFrameDigest[:])
	out.Write(event.PreviousEventDigest[:])
	writeBytes(&out, payload)
	return out.Bytes(), nil
}

func writeUint64(out *bytes.Buffer, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = out.Write(encoded[:])
}

func writeString(out *bytes.Buffer, value string) { writeBytes(out, []byte(value)) }

func writeBytes(out *bytes.Buffer, value []byte) {
	writeUint64(out, uint64(len(value)))
	_, _ = out.Write(value)
}

// Validate checks the complete event, including canonical JSON and digest.
func (event CanonicalSafetyEventV1) Validate() error {
	canonical, err := event.canonicalBytesWithoutDigest()
	if err != nil {
		return err
	}
	canonicalPayload, err := canonicalJSON(event.Payload)
	if err != nil {
		return fmt.Errorf("refinement: canonical payload: %w", err)
	}
	if !bytes.Equal(event.Payload, canonicalPayload) {
		return errors.New("refinement: event payload is not canonical")
	}
	expected := sha256.Sum256(canonical)
	if event.EventDigest != expected {
		return errors.New("refinement: event digest does not match canonical fields")
	}
	return nil
}

// CanonicalSafetyTrace is an append-only, hash-chained event sequence.  The
// first event starts a local trace with an all-zero predecessor; subsequent
// events must have adjacent sequence numbers and the exact preceding digest.
type CanonicalSafetyTrace struct {
	events []CanonicalSafetyEventV1
}

func NewCanonicalSafetyTrace() *CanonicalSafetyTrace { return &CanonicalSafetyTrace{} }

func (trace *CanonicalSafetyTrace) Append(event CanonicalSafetyEventV1) error {
	if trace == nil {
		return errors.New("refinement: nil safety trace")
	}
	if err := event.Validate(); err != nil {
		return err
	}
	if len(trace.events) == 0 {
		if event.PreviousEventDigest != ([digestSize]byte{}) {
			return errors.New("refinement: first event has a non-zero predecessor digest")
		}
	} else {
		previous := trace.events[len(trace.events)-1]
		if previous.Sequence == ^uint64(0) {
			return errors.New("refinement: event sequence overflow")
		}
		if event.Sequence != previous.Sequence+1 {
			return fmt.Errorf("refinement: non-adjacent sequence %d after %d", event.Sequence, previous.Sequence)
		}
		if event.PreviousEventDigest != previous.EventDigest {
			return errors.New("refinement: predecessor event digest does not match trace cursor")
		}
	}
	trace.events = append(trace.events, cloneEvent(event))
	return nil
}

func (trace *CanonicalSafetyTrace) Validate() error {
	if trace == nil {
		return errors.New("refinement: nil safety trace")
	}
	var checked CanonicalSafetyTrace
	for _, event := range trace.events {
		if err := checked.Append(event); err != nil {
			return err
		}
	}
	return nil
}

// Events returns a defensive copy suitable for a checker or trace exporter.
func (trace *CanonicalSafetyTrace) Events() []CanonicalSafetyEventV1 {
	if trace == nil {
		return nil
	}
	result := make([]CanonicalSafetyEventV1, len(trace.events))
	for index, event := range trace.events {
		result[index] = cloneEvent(event)
	}
	return result
}

// MergeCanonicalSafetyTracesV1 validates independent, source-homogeneous
// traces and returns a deterministic inter-journal order. Source-local
// sequence and predecessor digests are preserved; the returned slice is not
// presented as a new cross-journal hash chain or a physical transaction.
// Ordering is by source-local sequence, logical source ID, and event digest.
func MergeCanonicalSafetyTracesV1(traces ...[]CanonicalSafetyEventV1) ([]CanonicalSafetyEventV1, error) {
	if len(traces) == 0 {
		return nil, nil
	}
	merged := make([]CanonicalSafetyEventV1, 0)
	seenSources := make(map[string]struct{})
	for traceIndex, events := range traces {
		if len(events) == 0 {
			continue
		}
		checked := NewCanonicalSafetyTrace()
		source := events[0].SourceJournal
		for eventIndex, event := range events {
			if event.SourceJournal != source {
				return nil, fmt.Errorf("refinement: trace %d mixes logical sources %q and %q", traceIndex, source, event.SourceJournal)
			}
			if err := checked.Append(event); err != nil {
				return nil, fmt.Errorf("refinement: trace %d event %d: %w", traceIndex, eventIndex, err)
			}
		}
		if _, exists := seenSources[source]; exists {
			return nil, fmt.Errorf("refinement: logical source %q appears in more than one trace", source)
		}
		seenSources[source] = struct{}{}
		merged = append(merged, checked.Events()...)
	}
	sort.SliceStable(merged, func(left, right int) bool {
		if merged[left].Sequence != merged[right].Sequence {
			return merged[left].Sequence < merged[right].Sequence
		}
		if merged[left].SourceJournal != merged[right].SourceJournal {
			return merged[left].SourceJournal < merged[right].SourceJournal
		}
		return bytes.Compare(merged[left].EventDigest[:], merged[right].EventDigest[:]) < 0
	})
	result := make([]CanonicalSafetyEventV1, len(merged))
	for index, event := range merged {
		result[index] = cloneEvent(event)
	}
	return result, nil
}

func cloneEvent(event CanonicalSafetyEventV1) CanonicalSafetyEventV1 {
	event.Payload = append(json.RawMessage(nil), event.Payload...)
	return event
}

// canonicalJSON parses a JSON value, rejects duplicate object keys and emits
// deterministic compact bytes with lexicographically ordered object keys.
func canonicalJSON(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("payload is empty")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := decodeJSONValue(decoder)
	if err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("payload contains more than one JSON value")
		}
		return nil, fmt.Errorf("trailing JSON: %w", err)
	}
	var out bytes.Buffer
	if err := encodeCanonicalJSON(&out, value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decodeJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			object := make(map[string]any)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				if _, exists := object[key]; exists {
					return nil, fmt.Errorf("duplicate object key %q", key)
				}
				child, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				object[key] = child
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				return nil, errors.New("unterminated JSON object")
			}
			return object, nil
		case '[':
			array := make([]any, 0)
			for decoder.More() {
				child, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				array = append(array, child)
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				return nil, errors.New("unterminated JSON array")
			}
			return array, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", value)
		}
	default:
		return value, nil
	}
}

func encodeCanonicalJSON(out *bytes.Buffer, value any) error {
	switch value := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if value {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case string:
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		out.Write(encoded)
	case json.Number:
		if value.String() == "" {
			return errors.New("empty JSON number")
		}
		out.WriteString(value.String())
	case []any:
		out.WriteByte('[')
		for index, child := range value {
			if index > 0 {
				out.WriteByte(',')
			}
			if err := encodeCanonicalJSON(out, child); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				out.WriteByte(',')
			}
			encoded, err := json.Marshal(key)
			if err != nil {
				return err
			}
			out.Write(encoded)
			out.WriteByte(':')
			if err := encodeCanonicalJSON(out, value[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value %T", value)
	}
	return nil
}
