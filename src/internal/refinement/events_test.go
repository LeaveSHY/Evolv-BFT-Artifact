package refinement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalSafetyEventBindsFrameAndPreviousDigest(t *testing.T) {
	frame := bytes.Repeat([]byte{0x11}, digestSize)
	previous := [digestSize]byte{}
	copy(previous[:], bytes.Repeat([]byte{0x22}, digestSize))
	event, err := NewCanonicalSafetyEventV1(
		1,
		EventOrdererACK,
		"orderer.wal",
		frame,
		previous,
		[]byte(`{"rank":1,"block_hash":"aa"}`),
	)
	if err != nil {
		t.Fatalf("construct canonical event: %v", err)
	}
	if err := event.Validate(); err != nil {
		t.Fatalf("validate canonical event: %v", err)
	}
	if event.EventDigest == ([digestSize]byte{}) {
		t.Fatal("canonical event has no digest")
	}

	mutated := event
	mutated.SourceFrameDigest[0] ^= 0xff
	if err := mutated.Validate(); err == nil {
		t.Fatal("frame digest substitution was accepted")
	}

	mutated = event
	mutated.PreviousEventDigest[0] ^= 0xff
	if err := mutated.Validate(); err == nil {
		t.Fatal("previous event digest substitution was accepted")
	}
}

func TestDecodeCanonicalSafetyEventV1PreservesTypedStateSyncEvent(t *testing.T) {
	frameDigest := bytes.Repeat([]byte{0xa1}, digestSize)
	event, err := NewCanonicalSafetyEventFromSourceV1(
		3,
		EventStateSyncVerified,
		TraceSourceV1("state_sync"),
		frameDigest,
		zeroDigest(),
		json.RawMessage(`{"receipt_durable":true,"statement_digest":"abc"}`),
	)
	if err != nil {
		t.Fatalf("construct typed state-sync event: %v", err)
	}
	raw, err := json.Marshal(struct {
		FormatVersion       uint64          `json:"format_version"`
		Sequence            uint64          `json:"sequence"`
		Kind                string          `json:"kind"`
		Source              string          `json:"source"`
		SourceFrameDigest   string          `json:"source_frame_digest"`
		PreviousEventDigest string          `json:"previous_event_digest"`
		Payload             json.RawMessage `json:"payload"`
		EventDigest         string          `json:"event_digest"`
	}{
		FormatVersion:       event.FormatVersion,
		Sequence:            event.Sequence,
		Kind:                string(event.Kind),
		Source:              event.SourceJournal,
		SourceFrameDigest:   hex.EncodeToString(event.SourceFrameDigest[:]),
		PreviousEventDigest: hex.EncodeToString(event.PreviousEventDigest[:]),
		Payload:             event.Payload,
		EventDigest:         hex.EncodeToString(event.EventDigest[:]),
	})
	if err != nil {
		t.Fatalf("marshal typed event frame: %v", err)
	}
	decoded, err := DecodeCanonicalSafetyEventV1(raw)
	if err != nil {
		t.Fatalf("decode typed state-sync event: %v", err)
	}
	if decoded.Kind != EventStateSyncVerified || decoded.SourceJournal != "state_sync" || decoded.EventDigest != event.EventDigest {
		t.Fatalf("decoded event=%+v, want typed state-sync event", decoded)
	}
}

func TestDecodeCanonicalSafetyEventV1RejectsUnknownStateChangingKind(t *testing.T) {
	frameDigest := bytes.Repeat([]byte{0xb1}, digestSize)
	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventStateSyncVerified,
		TraceSourceV1("state_sync"),
		frameDigest,
		zeroDigest(),
		json.RawMessage(`{"statement_digest":"abc"}`),
	)
	if err != nil {
		t.Fatalf("construct typed event: %v", err)
	}
	raw := marshalCanonicalSafetyEventFrameForTest(t, event)
	raw = bytes.Replace(raw, []byte(`"kind":"state_sync_v2_verified"`), []byte(`"kind":"mystery_state_change"`), 1)
	if _, err := DecodeCanonicalSafetyEventV1(raw); err == nil {
		t.Fatal("unknown state-changing canonical kind was accepted")
	}
}

func TestDecodeCanonicalSafetyEventV1RejectsGenericFrameTampering(t *testing.T) {
	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventExecutorReceipt,
		TraceSourceV1("executor"),
		bytes.Repeat([]byte{0xb2}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"rank":1,"status":"committed"}`),
	)
	if err != nil {
		t.Fatalf("construct event: %v", err)
	}
	raw := marshalCanonicalSafetyEventFrameForTest(t, event)
	tampered := bytes.Replace(raw, []byte(`"status":"committed"`), []byte(`"status":"rejected"`), 1)
	if bytes.Equal(raw, tampered) {
		t.Fatal("test frame did not contain the expected payload marker")
	}
	if _, err := DecodeCanonicalSafetyEventV1(tampered); err == nil {
		t.Fatal("payload-tampered generic frame was accepted")
	}
}

func TestDecodeCanonicalSafetyEventV1RejectsUnknownDuplicateAndNonCanonicalFields(t *testing.T) {
	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventExecutorReceipt,
		TraceSourceV1("executor"),
		bytes.Repeat([]byte{0xb3}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"rank":1}`),
	)
	if err != nil {
		t.Fatalf("construct event: %v", err)
	}
	raw := marshalCanonicalSafetyEventFrameForTest(t, event)
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "unknown field",
			mutate: func(frame []byte) []byte {
				return appendJSONBeforeObjectEnd(frame, `,"unknown":true`)
			},
		},
		{
			name: "duplicate field",
			mutate: func(frame []byte) []byte {
				return appendJSONBeforeObjectEnd(frame, `,"kind":"executor_receipt"`)
			},
		},
		{
			name: "uppercase digest",
			mutate: func(frame []byte) []byte {
				return bytes.Replace(frame, []byte(`"event_digest":"`), []byte(`"event_digest":"`), 1)
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			mutated := testCase.mutate(append([]byte(nil), raw...))
			if testCase.name == "uppercase digest" {
				marker := []byte(`"event_digest":"`)
				index := bytes.Index(mutated, marker)
				if index < 0 {
					t.Fatal("event digest marker not found")
				}
				digestIndex := index + len(marker)
				for mutated[digestIndex] == '0' {
					digestIndex++
					if digestIndex >= len(mutated) || mutated[digestIndex] == '"' {
						t.Fatal("event digest has no non-zero hex digit")
					}
				}
				if mutated[digestIndex] >= 'a' && mutated[digestIndex] <= 'f' {
					mutated[digestIndex] -= 'a' - 'A'
				} else {
					mutated[digestIndex] = 'A'
				}
			}
			if _, err := DecodeCanonicalSafetyEventV1(mutated); err == nil {
				t.Fatalf("malformed generic frame %s was accepted", testCase.name)
			}
		})
	}
}

func TestDecodeCanonicalSafetyEventV1CoversBoundedTypedEventFamilies(t *testing.T) {
	kinds := []EventKind{
		EventProposalAccepted,
		EventQCVerified,
		EventLockAdvanced,
		EventDecisionCommitted,
		EventStateSyncVerified,
		EventActivationInstalled,
		EventApplicationReceipt,
		EventExecutorReceipt,
		EventGBCEntryCommitted,
		EventOrdererACK,
		EventStartupReconciled,
		EventCrashTrace,
	}
	for index, kind := range kinds {
		t.Run(string(kind), func(t *testing.T) {
			source, err := NewTraceSourceV1("family-" + string(kind))
			if err != nil {
				t.Fatalf("construct source: %v", err)
			}
			event, err := NewCanonicalSafetyEventFromSourceV1(
				uint64(index+1),
				kind,
				source,
				bytes.Repeat([]byte{byte(0xe0 + index)}, digestSize),
				zeroDigest(),
				json.RawMessage(`{"family":"bounded"}`),
			)
			if err != nil {
				t.Fatalf("construct %q event: %v", kind, err)
			}
			decoded, err := DecodeCanonicalSafetyEventV1(marshalCanonicalSafetyEventFrameForTest(t, event))
			if err != nil {
				t.Fatalf("decode %q event: %v", kind, err)
			}
			if decoded.Kind != kind {
				t.Fatalf("decoded kind=%q, want %q", decoded.Kind, kind)
			}
		})
	}
}

func TestDecodeCanonicalSafetyEventTraceV1VerifiesTypedEventChain(t *testing.T) {
	source := TraceSourceV1("state_sync")
	frameDigest := bytes.Repeat([]byte{0xc1}, digestSize)
	first, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventStateSyncVerified,
		source,
		frameDigest,
		zeroDigest(),
		json.RawMessage(`{"statement_digest":"abc"}`),
	)
	if err != nil {
		t.Fatalf("construct first event: %v", err)
	}
	second, err := NewCanonicalSafetyEventFromSourceV1(
		2,
		EventActivationInstalled,
		source,
		frameDigest,
		first.EventDigest,
		json.RawMessage(`{"activation_digest":"def"}`),
	)
	if err != nil {
		t.Fatalf("construct second event: %v", err)
	}
	path := filepath.Join(t.TempDir(), "canonical-events.wal")
	payload := append(marshalCanonicalSafetyEventFrameForTest(t, first), '\n')
	payload = append(payload, marshalCanonicalSafetyEventFrameForTest(t, second)...)
	payload = append(payload, '\n')
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("write canonical event trace: %v", err)
	}
	events, err := DecodeCanonicalSafetyEventTraceV1(path)
	if err != nil {
		t.Fatalf("decode canonical event trace: %v", err)
	}
	if len(events) != 2 || events[0].Kind != EventStateSyncVerified || events[1].Kind != EventActivationInstalled {
		t.Fatalf("decoded events=%+v, want typed state-sync then activation chain", events)
	}
}

func TestDecodeCanonicalSafetyEventTraceV1RejectsMixedSources(t *testing.T) {
	leftSource := TraceSourceV1("left")
	rightSource := TraceSourceV1("right")
	first, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventStateSyncVerified,
		leftSource,
		bytes.Repeat([]byte{0xc2}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"statement_digest":"left"}`),
	)
	if err != nil {
		t.Fatalf("construct first event: %v", err)
	}
	second, err := NewCanonicalSafetyEventFromSourceV1(
		2,
		EventActivationInstalled,
		rightSource,
		bytes.Repeat([]byte{0xc3}, digestSize),
		first.EventDigest,
		json.RawMessage(`{"activation_digest":"right"}`),
	)
	if err != nil {
		t.Fatalf("construct second event: %v", err)
	}
	path := filepath.Join(t.TempDir(), "mixed-sources.wal")
	payload := append(marshalCanonicalSafetyEventFrameForTest(t, first), '\n')
	payload = append(payload, marshalCanonicalSafetyEventFrameForTest(t, second)...)
	payload = append(payload, '\n')
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("write mixed-source trace: %v", err)
	}
	if _, err := DecodeCanonicalSafetyEventTraceV1(path); err == nil {
		t.Fatal("mixed-source canonical event trace was accepted")
	}
}

func TestCanonicalSafetyTraceRejectsNonAdjacentOrReorderedEvents(t *testing.T) {
	frame := bytes.Repeat([]byte{0x31}, digestSize)
	first, err := NewCanonicalSafetyEventV1(7, EventProposalAccepted, "block.wal", frame, zeroDigest(), []byte(`{"height":1}`))
	if err != nil {
		t.Fatalf("first event: %v", err)
	}
	second, err := NewCanonicalSafetyEventV1(8, EventQCVerified, "safety.wal", frame, first.EventDigest, []byte(`{"view":2}`))
	if err != nil {
		t.Fatalf("second event: %v", err)
	}
	trace := NewCanonicalSafetyTrace()
	if err := trace.Append(first); err != nil {
		t.Fatalf("append first event: %v", err)
	}
	if err := trace.Append(second); err != nil {
		t.Fatalf("append second event: %v", err)
	}
	if err := trace.Validate(); err != nil {
		t.Fatalf("validate adjacent trace: %v", err)
	}

	bad := second
	bad.Sequence = 10
	if err := trace.Append(bad); err == nil {
		t.Fatal("non-adjacent event was accepted")
	}

	reordered := NewCanonicalSafetyTrace()
	if err := reordered.Append(second); err == nil {
		t.Fatal("trace accepted a non-root event with a predecessor digest")
	}
}

func TestCanonicalSafetyTraceRejectsSequenceOverflow(t *testing.T) {
	frame := bytes.Repeat([]byte{0x39}, digestSize)
	first, err := NewCanonicalSafetyEventV1(^uint64(0), EventProposalAccepted, TraceSourceGlobalOrdererV1, frame, zeroDigest(), []byte(`{"height":1}`))
	if err != nil {
		t.Fatalf("first event: %v", err)
	}
	second, err := NewCanonicalSafetyEventV1(0, EventQCVerified, TraceSourceGlobalOrdererV1, frame, first.EventDigest, []byte(`{"view":2}`))
	if err != nil {
		t.Fatalf("wrapped event: %v", err)
	}
	trace := NewCanonicalSafetyTrace()
	if err := trace.Append(first); err != nil {
		t.Fatalf("append first event: %v", err)
	}
	if err := trace.Append(second); err == nil {
		t.Fatal("sequence wraparound was accepted as adjacent")
	}
}

func TestCanonicalSafetyEventNormalizesObjectOrderAndRejectsDuplicateKeys(t *testing.T) {
	frame := bytes.Repeat([]byte{0x41}, digestSize)
	first, err := NewCanonicalSafetyEventV1(0, EventApplicationReceipt, "executor.wal", frame, zeroDigest(), []byte(`{"z":2,"a":{"b":true,"a":1}}`))
	if err != nil {
		t.Fatalf("construct first payload: %v", err)
	}
	second, err := NewCanonicalSafetyEventV1(0, EventApplicationReceipt, "executor.wal", frame, zeroDigest(), []byte(`{"a":{"a":1,"b":true},"z":2}`))
	if err != nil {
		t.Fatalf("construct reordered payload: %v", err)
	}
	firstBytes, err := first.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical first payload: %v", err)
	}
	secondBytes, err := second.CanonicalBytes()
	if err != nil {
		t.Fatalf("canonical reordered payload: %v", err)
	}
	if !bytes.Equal(firstBytes, secondBytes) || first.EventDigest != second.EventDigest {
		t.Fatalf("equivalent object order changed canonical digest: first=%x second=%x", first.EventDigest, second.EventDigest)
	}
	if _, err := NewCanonicalSafetyEventV1(0, EventApplicationReceipt, "executor.wal", frame, zeroDigest(), []byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("duplicate JSON object key was accepted")
	}
}

func TestCanonicalSafetyEventStoresCanonicalPayloadForRoundTrip(t *testing.T) {
	event, err := NewCanonicalSafetyEventV1(
		1,
		EventApplicationReceipt,
		TraceSourceV1("executor"),
		bytes.Repeat([]byte{0x49}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"z":2,"a":{"b":true,"a":1}}`),
	)
	if err != nil {
		t.Fatalf("construct event with reordered payload: %v", err)
	}
	wantPayload := json.RawMessage(`{"a":{"a":1,"b":true},"z":2}`)
	if !bytes.Equal(event.Payload, wantPayload) {
		t.Fatalf("stored payload=%s, want canonical payload=%s", event.Payload, wantPayload)
	}
	decoded, err := DecodeCanonicalSafetyEventV1(marshalCanonicalSafetyEventFrameForTest(t, event))
	if err != nil {
		t.Fatalf("decode constructor output: %v", err)
	}
	if !bytes.Equal(decoded.Payload, wantPayload) || decoded.EventDigest != event.EventDigest {
		t.Fatalf("decoded event=%+v, want canonical payload and stable digest", decoded)
	}

	nonCanonical := event
	nonCanonical.Payload = json.RawMessage(`{"z":2,"a":{"b":true,"a":1}}`)
	canonicalBytes, err := nonCanonical.canonicalBytesWithoutDigest()
	if err != nil {
		t.Fatalf("canonicalize non-canonical event: %v", err)
	}
	nonCanonical.EventDigest = sha256.Sum256(canonicalBytes)
	if err := nonCanonical.Validate(); err == nil {
		t.Fatal("event with non-canonical payload was accepted after digest recomputation")
	}
}

func TestCanonicalSafetyEventDefensivelyCopiesPayloadAndFrame(t *testing.T) {
	frame := bytes.Repeat([]byte{0x51}, digestSize)
	payload := []byte(`{"rank":1}`)
	event, err := NewCanonicalSafetyEventV1(1, EventExecutorReceipt, "executor.wal", frame, zeroDigest(), payload)
	if err != nil {
		t.Fatalf("construct event: %v", err)
	}
	payload[2] = 'X'
	frame[0] ^= 0xff
	if err := event.Validate(); err != nil {
		t.Fatalf("caller mutation changed constructed event: %v", err)
	}
	trace := NewCanonicalSafetyTrace()
	if err := trace.Append(event); err != nil {
		t.Fatalf("append event: %v", err)
	}
	returned := trace.Events()
	returned[0].Payload[2] = 'X'
	if err := trace.Validate(); err != nil {
		t.Fatalf("mutating exported trace copy changed stored event: %v", err)
	}
}

func TestCanonicalSafetyEventRejectsAbsoluteSourceJournalPath(t *testing.T) {
	frame := bytes.Repeat([]byte{0x61}, digestSize)
	if _, err := NewCanonicalSafetyEventV1(
		1,
		EventExecutorReceipt,
		`C:\\temp\\executor.wal`,
		frame,
		zeroDigest(),
		[]byte(`{"rank":1}`),
	); err == nil {
		t.Fatal("absolute source journal path was accepted as a logical source ID")
	}
}

func TestTraceSourceRejectsDotPathComponents(t *testing.T) {
	for _, logicalID := range []string{".", ".."} {
		t.Run(logicalID, func(t *testing.T) {
			if _, err := NewTraceSourceV1(logicalID); err == nil {
				t.Fatalf("path component %q was accepted as a logical source ID", logicalID)
			}
		})
	}
}

func TestCanonicalSafetyEventRejectsUnknownKind(t *testing.T) {
	frame := bytes.Repeat([]byte{0x71}, digestSize)
	if _, err := NewCanonicalSafetyEventV1(
		1,
		EventUnknown,
		TraceSourceGlobalOrdererV1,
		frame,
		zeroDigest(),
		[]byte(`{"event":"mystery"}`),
	); err == nil {
		t.Fatal("unknown event kind was accepted as a canonical event")
	}
}

func TestMergeCanonicalSafetyTracesV1IsDeterministicAcrossInputOrder(t *testing.T) {
	left := newCanonicalTestTrace(t, "journal-a", 0x81)
	right := newCanonicalTestTrace(t, "journal-b", 0x82)

	mergedLeftFirst, err := MergeCanonicalSafetyTracesV1(left, right)
	if err != nil {
		t.Fatalf("merge left-first traces: %v", err)
	}
	mergedRightFirst, err := MergeCanonicalSafetyTracesV1(right, left)
	if err != nil {
		t.Fatalf("merge right-first traces: %v", err)
	}
	if len(mergedLeftFirst) != 4 || len(mergedRightFirst) != 4 {
		t.Fatalf("merged lengths=%d/%d, want four events", len(mergedLeftFirst), len(mergedRightFirst))
	}
	for index := range mergedLeftFirst {
		if mergedLeftFirst[index].EventDigest != mergedRightFirst[index].EventDigest {
			t.Fatalf("input order changed merged event %d: left=%x right=%x", index, mergedLeftFirst[index].EventDigest, mergedRightFirst[index].EventDigest)
		}
	}
	wantSources := []string{"journal-a", "journal-b", "journal-a", "journal-b"}
	for index, want := range wantSources {
		if mergedLeftFirst[index].SourceJournal != want {
			t.Fatalf("merged event %d source=%q, want %q", index, mergedLeftFirst[index].SourceJournal, want)
		}
	}
}

func newCanonicalTestTrace(t *testing.T, sourceID string, frameByte byte) []CanonicalSafetyEventV1 {
	t.Helper()
	source, err := NewTraceSourceV1(sourceID)
	if err != nil {
		t.Fatalf("construct source %q: %v", sourceID, err)
	}
	frame := bytes.Repeat([]byte{frameByte}, digestSize)
	first, err := NewCanonicalSafetyEventFromSourceV1(1, EventInitialized, source, frame, zeroDigest(), []byte(`{"journal":1}`))
	if err != nil {
		t.Fatalf("construct first event for %q: %v", sourceID, err)
	}
	second, err := NewCanonicalSafetyEventFromSourceV1(2, EventSubmitted, source, frame, first.EventDigest, []byte(`{"journal":2}`))
	if err != nil {
		t.Fatalf("construct second event for %q: %v", sourceID, err)
	}
	return []CanonicalSafetyEventV1{first, second}
}

func marshalCanonicalSafetyEventFrameForTest(t *testing.T, event CanonicalSafetyEventV1) []byte {
	t.Helper()
	raw, err := json.Marshal(canonicalSafetyEventFrameV1{
		FormatVersion:       event.FormatVersion,
		Sequence:            event.Sequence,
		Kind:                string(event.Kind),
		Source:              event.SourceJournal,
		SourceFrameDigest:   hex.EncodeToString(event.SourceFrameDigest[:]),
		PreviousEventDigest: hex.EncodeToString(event.PreviousEventDigest[:]),
		Payload:             event.Payload,
		EventDigest:         hex.EncodeToString(event.EventDigest[:]),
	})
	if err != nil {
		t.Fatalf("marshal canonical safety event frame: %v", err)
	}
	return raw
}

func zeroDigest() [digestSize]byte { return [digestSize]byte{} }
