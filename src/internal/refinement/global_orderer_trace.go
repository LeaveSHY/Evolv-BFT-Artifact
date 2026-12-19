package refinement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"evolvbft/evolvbft/consensus/hotstuff"
)

// globalOrdererTraceFrame is deliberately private: the refinement boundary
// reads the production WAL wire shape without making the file-frame type a
// second production storage API.
type globalOrdererTraceFrame struct {
	Record      hotstuff.GlobalOrdererWALRecord `json:"record"`
	ChecksumHex string                          `json:"checksum_hex"`
}

// ErrUnknownGlobalOrdererEvent identifies a state-changing WAL record that
// the refinement decoder cannot classify. Such records are never mapped to a
// stuttering/no-op event.
var ErrUnknownGlobalOrdererEvent = errors.New("refinement: unknown global orderer event")

// classifyGlobalOrdererEvent is intentionally a closed mapping. Keep the
// production wire spellings here, and keep the canonical event vocabulary in
// events.go so the two layers cannot silently share an untyped string.
func classifyGlobalOrdererEvent(event string) (EventKind, error) {
	switch event {
	case "init":
		return EventInitialized, nil
	case "submitted":
		return EventSubmitted, nil
	case "delivered":
		return EventDelivered, nil
	case "retry_transient":
		return EventRetried, nil
	case "fence_recovery":
		return EventFenced, nil
	case "fence_cut":
		return EventCut, nil
	case "acked":
		return EventAcked, nil
	case "conflict":
		return EventConflictRejected, nil
	default:
		return EventUnknownRejected, fmt.Errorf("%w: %q", ErrUnknownGlobalOrdererEvent, event)
	}
}

// DecodeGlobalOrdererSafetyTrace reads a complete GlobalOrderer WAL into the
// narrow canonical event carrier. It never calls FileGlobalOrdererStore.Load,
// because that production API intentionally truncates an unterminated tail.
// A refinement trace instead requires every byte of every frame to be
// complete, canonical, checksum-valid, and ordered from sequence one.
func DecodeGlobalOrdererSafetyTrace(path string, explicitSources ...any) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: global orderer WAL path is empty")
	}
	if len(explicitSources) > 1 {
		return nil, errors.New("refinement: global orderer trace accepts at most one logical source ID")
	}
	sourceJournal := string(TraceSourceGlobalOrdererV1)
	if len(explicitSources) == 1 {
		var err error
		sourceJournal, err = logicalSourceID(explicitSources[0])
		if err != nil {
			return nil, fmt.Errorf("refinement: global orderer trace source: %w", err)
		}
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read global orderer WAL: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: global orderer WAL has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	expectedSequence := uint64(1)
	previousEventDigest := [digestSize]byte{}
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: global orderer WAL frame %d is empty", lineNumber+1)
		}
		record, frameDigest, err := decodeGlobalOrdererTraceFrame(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: global orderer WAL frame %d: %w", lineNumber+1, err)
		}
		if record.Sequence != expectedSequence {
			return nil, fmt.Errorf("refinement: global orderer WAL frame %d has sequence %d, expected %d", lineNumber+1, record.Sequence, expectedSequence)
		}

		kind, err := classifyGlobalOrdererEvent(record.Event)
		if err != nil {
			return nil, fmt.Errorf("refinement: global orderer WAL frame %d: %w", lineNumber+1, err)
		}
		tracePayload, err := json.Marshal(record)
		if err != nil {
			return nil, fmt.Errorf("marshal record payload: %w", err)
		}
		event, err := NewCanonicalSafetyEventFromSourceV1(
			record.Sequence,
			kind,
			TraceSourceV1(sourceJournal),
			frameDigest[:],
			previousEventDigest,
			tracePayload,
		)
		if err != nil {
			return nil, fmt.Errorf("construct canonical event: %w", err)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("append canonical event: %w", err)
		}
		previousEventDigest = event.EventDigest
		if expectedSequence == ^uint64(0) {
			return nil, errors.New("refinement: global orderer WAL sequence overflow")
		}
		expectedSequence++
	}
	return trace.Events(), nil
}

// DecodeGlobalOrdererSafetyTraceWithSource is the typed entry point for
// callers that already have a validated logical source identifier. The
// compatibility decoder above remains available for older callers, but this
// form keeps source identity out of an untyped variadic argument at new call
// sites.
func DecodeGlobalOrdererSafetyTraceWithSource(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: global orderer trace source: %w", err)
	}
	return DecodeGlobalOrdererSafetyTrace(path, source)
}

// GlobalOrdererSafetyTraceDecoderV1 is the built-in adapter for production
// GlobalOrderer WAL frames.
type GlobalOrdererSafetyTraceDecoderV1 struct{}

func (GlobalOrdererSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeGlobalOrdererSafetyTraceWithSource(path, source)
}

// CanonicalSafetyEventTraceDecoderV1 is the built-in adapter for the generic
// canonical-event envelope. It is useful for bounded source adapters for
// block/QC, StateSync, activation, application/Executor, GBC, startup, and
// voting journals while keeping their production readers outside this package.
type CanonicalSafetyEventTraceDecoderV1 struct{}

func (CanonicalSafetyEventTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: canonical event trace source: %w", err)
	}
	events, err := DecodeCanonicalSafetyEventTraceV1(path)
	if err != nil {
		return nil, err
	}
	for index, event := range events {
		if event.SourceJournal != source.String() {
			return nil, fmt.Errorf("refinement: canonical event trace frame %d source %q, want %q", index+1, event.SourceJournal, source)
		}
	}
	return events, nil
}

// DecodeCanonicalSafetyTraceV1 is the typed, versioned façade used by the
// refinement boundary. Its current bounded source implementation is the
// GlobalOrderer WAL decoder; callers may provide one logical source ID, while
// omitting it selects the stable global-orderer source.
func DecodeCanonicalSafetyTraceV1(path string, sources ...TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if len(sources) > 1 {
		return nil, errors.New("refinement: canonical safety trace accepts at most one logical source ID")
	}
	if len(sources) == 1 {
		return DecodeGlobalOrdererSafetyTraceWithSource(path, sources[0])
	}
	return DecodeGlobalOrdererSafetyTrace(path)
}

// DecodeAndMergeCanonicalSafetyTracesV1 decodes each typed journal descriptor
// and then applies the deterministic source-local merge. A failed journal
// never contributes a partial prefix to the returned result.
func DecodeAndMergeCanonicalSafetyTracesV1(journals ...CanonicalSafetyJournalV1) ([]CanonicalSafetyEventV1, error) {
	traces := make([][]CanonicalSafetyEventV1, 0, len(journals))
	seenSources := make(map[TraceSourceV1]struct{}, len(journals))
	for index, journal := range journals {
		if err := journal.Source.Validate(); err != nil {
			return nil, fmt.Errorf("refinement: journal %d source: %w", index, err)
		}
		if _, exists := seenSources[journal.Source]; exists {
			return nil, fmt.Errorf("refinement: logical source %q appears in more than one journal descriptor", journal.Source)
		}
		seenSources[journal.Source] = struct{}{}
		if strings.TrimSpace(journal.Path) == "" {
			return nil, fmt.Errorf("refinement: journal %d path is empty", index)
		}
		decoder := journal.Decoder
		if decoder == nil {
			decoder = GlobalOrdererSafetyTraceDecoderV1{}
		}
		trace, err := decoder.DecodeCanonicalSafetyTrace(journal.Path, journal.Source)
		if err != nil {
			return nil, fmt.Errorf("refinement: decode journal %d (%s): %w", index, journal.Source, err)
		}
		if err := validateCanonicalSafetyTraceForSource(trace, journal.Source); err != nil {
			return nil, fmt.Errorf("refinement: journal %d (%s) returned an unbound trace: %w", index, journal.Source, err)
		}
		traces = append(traces, trace)
	}
	return MergeCanonicalSafetyTracesV1(traces...)
}

// validateCanonicalSafetyTraceForSource closes the descriptor-to-decoder
// binding.  The decoder interface is intentionally extensible for source
// adapters, so the merger cannot rely solely on an implementation's promise
// that it used the requested source.  A trace that is internally
// source-homogeneous but names a different source is still a substitution and
// must fail before it reaches the cross-journal merge.
func validateCanonicalSafetyTraceForSource(events []CanonicalSafetyEventV1, source TraceSourceV1) error {
	if err := source.Validate(); err != nil {
		return err
	}
	want := source.String()
	for index, event := range events {
		if err := event.Validate(); err != nil {
			return fmt.Errorf("event %d: %w", index, err)
		}
		if event.SourceJournal != want {
			return fmt.Errorf("event %d source %q, want %q", index, event.SourceJournal, want)
		}
	}
	return nil
}

// DecodeCanonicalSafetyEventTraceV1 reads a journal of canonical event
// envelopes. It requires one logical source, sequence-one origin, a complete
// newline-terminated file, and the source-local predecessor digest chain.
// Multi-journal composition belongs to DecodeAndMergeCanonicalSafetyTracesV1.
func DecodeCanonicalSafetyEventTraceV1(path string) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: canonical event trace path is empty")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read canonical event trace: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: canonical event trace has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	var source string
	expectedSequence := uint64(1)
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: canonical event trace frame %d is empty", lineNumber+1)
		}
		event, err := DecodeCanonicalSafetyEventV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: canonical event trace frame %d: %w", lineNumber+1, err)
		}
		if event.Sequence != expectedSequence {
			return nil, fmt.Errorf("refinement: canonical event trace frame %d has sequence %d, expected %d", lineNumber+1, event.Sequence, expectedSequence)
		}
		if lineNumber == 0 {
			source = event.SourceJournal
		} else if event.SourceJournal != source {
			return nil, fmt.Errorf("refinement: canonical event trace mixes logical sources %q and %q", source, event.SourceJournal)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append canonical event trace frame %d: %w", lineNumber+1, err)
		}
		if expectedSequence == ^uint64(0) {
			return nil, errors.New("refinement: canonical event trace sequence overflow")
		}
		expectedSequence++
	}
	return trace.Events(), nil
}

// DecodeGlobalOrdererSafetyTraceV1 is the versioned spelling for callers that
// want the decoder name to be explicit in a refinement manifest. The optional
// source parameter is passed through unchanged and defaults to the canonical
// global-orderer source ID.
func DecodeGlobalOrdererSafetyTraceV1(path string, explicitSources ...any) ([]CanonicalSafetyEventV1, error) {
	return DecodeGlobalOrdererSafetyTrace(path, explicitSources...)
}

func decodeGlobalOrdererTraceFrame(line []byte) (hotstuff.GlobalOrdererWALRecord, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	outer, err := decodeTraceJSONObject(canonicalLine, "frame")
	if err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, err
	}
	if err := validateGlobalOrdererTraceFields(outer, false); err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, err
	}
	if err := requireTraceFields(outer, "record", "checksum_hex"); err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, err
	}
	if isJSONNull(outer["record"]) || isJSONNull(outer["checksum_hex"]) {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, errors.New("frame record and checksum_hex must not be null")
	}

	var frame globalOrdererTraceFrame
	if err := decodeTraceJSON(canonicalLine, &frame, "frame"); err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, fmt.Errorf("marshal canonical frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	recordFields, err := decodeTraceJSONObject(outer["record"], "record")
	if err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, err
	}
	if err := validateGlobalOrdererTraceFields(recordFields, true); err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, err
	}
	if err := requireTraceFields(recordFields, "sequence", "format_version", "event"); err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "format_version", "event"} {
		if isJSONNull(recordFields[field]) {
			return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, fmt.Errorf("record field %q must not be null", field)
		}
	}
	if frame.Record.Sequence == 0 {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, errors.New("record sequence is zero")
	}
	if frame.Record.FormatVersion != 1 {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, fmt.Errorf("unsupported record format version %d", frame.Record.FormatVersion)
	}
	if len(frame.ChecksumHex) != sha256.Size*2 {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), sha256.Size*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalRecord, err := json.Marshal(frame.Record)
	if err != nil {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, fmt.Errorf("marshal record for checksum: %w", err)
	}
	digest := sha256.Sum256(canonicalRecord)
	if !bytes.Equal(provided, digest[:]) {
		return hotstuff.GlobalOrdererWALRecord{}, [digestSize]byte{}, errors.New("record checksum does not match canonical record")
	}
	// The record checksum authenticates the record payload. The refinement
	// event must additionally bind the complete source frame, including the
	// checksum field and frame envelope, so SourceFrameDigest is not merely an
	// alias for a production record checksum.
	frameDigest := sha256.Sum256(canonicalFrame)
	return frame.Record, frameDigest, nil
}

func decodeTraceJSONObject(raw []byte, label string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&fields); err != nil {
		return nil, fmt.Errorf("%s is not a JSON object: %w", label, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%s contains trailing JSON", label)
		}
		return nil, fmt.Errorf("%s has trailing JSON: %w", label, err)
	}
	if fields == nil {
		return nil, fmt.Errorf("%s must be a JSON object", label)
	}
	return fields, nil
}

func decodeTraceJSON(raw []byte, target any, label string) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode %s: %w", label, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%s contains trailing JSON", label)
		}
		return fmt.Errorf("%s has trailing JSON: %w", label, err)
	}
	return nil
}

func requireTraceFields(fields map[string]json.RawMessage, required ...string) error {
	for _, field := range required {
		if _, ok := fields[field]; !ok {
			return fmt.Errorf("missing required field %q", field)
		}
	}
	return nil
}

func validateGlobalOrdererTraceFields(fields map[string]json.RawMessage, record bool) error {
	for field := range fields {
		allowed := false
		if record {
			switch field {
			case "sequence", "format_version", "contract_version", "ack_contract_mode", "event", "num_instances", "initial_rank", "rank", "hash", "cut_rank", "output", "cause", "fence", "cut", "executor_receipt_digest", "activation_record_digest", "lane_cut_digest", "gbc_commit_digest", "transition_digest", "disposition", "receipt_disposition", "executor_receipt_disposition", "no_op_receipt":
				allowed = true
			}
		} else {
			switch field {
			case "record", "checksum_hex":
				allowed = true
			}
		}
		if !allowed {
			kind := "frame"
			if record {
				kind = "record"
			}
			return fmt.Errorf("unknown %s field %q", kind, field)
		}
	}
	return nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}
