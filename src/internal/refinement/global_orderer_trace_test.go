package refinement

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/hotstuff"
)

func TestDecodeGlobalOrdererSafetyTraceReadsDurableFrames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orderer.wal")
	store, err := hotstuff.NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2}); err != nil {
		t.Fatal(err)
	}
	events, err := DecodeGlobalOrdererSafetyTrace(path)
	if err != nil {
		t.Fatalf("decode durable orderer trace: %v", err)
	}
	if len(events) != 1 || events[0].Sequence != 1 || events[0].SourceJournal == path {
		t.Fatalf("decoded events=%+v, want one source-bound event", events)
	}
	if err := events[0].Validate(); err != nil {
		t.Fatalf("decoded event is not canonical: %v", err)
	}
}

func TestDecodeGlobalOrdererSafetyTraceUsesStableLogicalSourceID(t *testing.T) {
	write := func(t *testing.T) []CanonicalSafetyEventV1 {
		t.Helper()
		path := filepath.Join(t.TempDir(), "nested", "orderer.wal")
		store, err := hotstuff.NewFileGlobalOrdererStore(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Append(hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2}); err != nil {
			t.Fatal(err)
		}
		events, err := DecodeGlobalOrdererSafetyTrace(path)
		if err != nil {
			t.Fatal(err)
		}
		return events
	}
	left, right := write(t), write(t)
	if len(left) != 1 || len(right) != 1 {
		t.Fatalf("unexpected decoded traces: left=%d right=%d", len(left), len(right))
	}
	if left[0].SourceJournal != right[0].SourceJournal {
		t.Fatalf("source ID depends on filesystem path: left=%q right=%q", left[0].SourceJournal, right[0].SourceJournal)
	}
	if left[0].EventDigest != right[0].EventDigest {
		t.Fatalf("event digest depends on filesystem path: left=%x right=%x", left[0].EventDigest, right[0].EventDigest)
	}
}

func TestDecodeGlobalOrdererSafetyTraceWithSourceUsesTypedLogicalSource(t *testing.T) {
	path, _ := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	source, err := NewTraceSourceV1("node-0.orderer")
	if err != nil {
		t.Fatalf("construct logical source: %v", err)
	}
	events, err := DecodeGlobalOrdererSafetyTraceWithSource(path, source)
	if err != nil {
		t.Fatalf("decode typed-source trace: %v", err)
	}
	if len(events) != 1 || events[0].SourceJournal != source.String() {
		t.Fatalf("decoded events=%+v, want source %q", events, source)
	}
}

func TestDecodeCanonicalSafetyTraceV1UsesTypedSource(t *testing.T) {
	path, _ := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	source, err := NewTraceSourceV1("node-1.orderer")
	if err != nil {
		t.Fatalf("construct logical source: %v", err)
	}
	events, err := DecodeCanonicalSafetyTraceV1(path, source)
	if err != nil {
		t.Fatalf("decode canonical safety trace: %v", err)
	}
	if len(events) != 1 || events[0].SourceJournal != source.String() {
		t.Fatalf("decoded events=%+v, want source %q", events, source)
	}
}

func TestDecodeAndMergeCanonicalSafetyTracesV1UsesTypedJournalDescriptors(t *testing.T) {
	leftPath, _ := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	rightPath, _ := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	leftSource, err := NewTraceSourceV1("journal-a")
	if err != nil {
		t.Fatalf("construct left source: %v", err)
	}
	rightSource, err := NewTraceSourceV1("journal-b")
	if err != nil {
		t.Fatalf("construct right source: %v", err)
	}
	merged, err := DecodeAndMergeCanonicalSafetyTracesV1(
		CanonicalSafetyJournalV1{Path: rightPath, Source: rightSource},
		CanonicalSafetyJournalV1{Path: leftPath, Source: leftSource},
	)
	if err != nil {
		t.Fatalf("decode and merge typed journals: %v", err)
	}
	if len(merged) != 2 || merged[0].SourceJournal != leftSource.String() || merged[1].SourceJournal != rightSource.String() {
		t.Fatalf("merged events=%+v, want deterministic journal-a then journal-b order", merged)
	}
}

func TestDecodeAndMergeCanonicalSafetyTracesV1UsesInjectedTypedDecoder(t *testing.T) {
	source, err := NewTraceSourceV1("state_sync")
	if err != nil {
		t.Fatalf("construct source: %v", err)
	}
	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventStateSyncVerified,
		source,
		bytes.Repeat([]byte{0xd1}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"statement_digest":"abc"}`),
	)
	if err != nil {
		t.Fatalf("construct canonical event: %v", err)
	}
	path := filepath.Join(t.TempDir(), "canonical-events.wal")
	payload := append(marshalCanonicalSafetyEventFrameForTest(t, event), '\n')
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("write canonical event journal: %v", err)
	}
	merged, err := DecodeAndMergeCanonicalSafetyTracesV1(CanonicalSafetyJournalV1{
		Path:    path,
		Source:  source,
		Decoder: CanonicalSafetyEventTraceDecoderV1{},
	})
	if err != nil {
		t.Fatalf("decode through typed decoder interface: %v", err)
	}
	if len(merged) != 1 || merged[0].Kind != EventStateSyncVerified || merged[0].SourceJournal != source.String() {
		t.Fatalf("decoded events=%+v, want typed state-sync event", merged)
	}
}

func TestDecodeAndMergeCanonicalSafetyTracesV1RejectsDuplicateSourceDescriptors(t *testing.T) {
	leftPath, _ := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	rightPath, _ := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	source, err := NewTraceSourceV1("duplicate-source")
	if err != nil {
		t.Fatalf("construct source: %v", err)
	}
	if _, err := DecodeAndMergeCanonicalSafetyTracesV1(
		CanonicalSafetyJournalV1{Path: leftPath, Source: source},
		CanonicalSafetyJournalV1{Path: rightPath, Source: source},
	); err == nil {
		t.Fatal("duplicate logical source descriptors were accepted")
	}
}

func TestDecodeAndMergeCanonicalSafetyTracesV1RejectsDecoderSourceSubstitution(t *testing.T) {
	requested, err := NewTraceSourceV1("requested-source")
	if err != nil {
		t.Fatalf("construct requested source: %v", err)
	}
	substituted, err := NewTraceSourceV1("substituted-source")
	if err != nil {
		t.Fatalf("construct substituted source: %v", err)
	}
	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventStateSyncVerified,
		substituted,
		bytes.Repeat([]byte{0xd2}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"statement_digest":"substituted"}`),
	)
	if err != nil {
		t.Fatalf("construct substituted event: %v", err)
	}
	decoder := CanonicalSafetyTraceDecoderFuncV1(func(_ string, _ TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
		return []CanonicalSafetyEventV1{event}, nil
	})
	path := filepath.Join(t.TempDir(), "ignored-by-test-decoder.wal")
	if _, err := DecodeAndMergeCanonicalSafetyTracesV1(CanonicalSafetyJournalV1{
		Path:    path,
		Source:  requested,
		Decoder: decoder,
	}); err == nil {
		t.Fatal("decoder source substitution was accepted")
	}
}

func TestDecodeGlobalOrdererSafetyTraceBindsCompleteCanonicalFrameDigest(t *testing.T) {
	path, payload := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	line := bytes.TrimSuffix(payload, []byte{'\n'})
	want := sha256.Sum256(line)
	events, err := DecodeGlobalOrdererSafetyTrace(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].SourceFrameDigest != want {
		t.Fatalf("source frame digest=%x, want digest of complete canonical frame %x", events[0].SourceFrameDigest, want)
	}
}

func TestDecodeGlobalOrdererSafetyTraceEmitsTypedLifecycleEvents(t *testing.T) {
	path, _ := writeGlobalOrdererTraceWAL(t,
		hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2},
		hotstuff.GlobalOrdererWALRecord{Event: "submitted", Rank: 2, Hash: []byte{0x22}, Output: &hotstuff.InstanceOutput{Rank: 2, BlockHash: []byte{0x22}}},
		hotstuff.GlobalOrdererWALRecord{Event: "delivered", Rank: 2, Hash: []byte{0x22}},
		hotstuff.GlobalOrdererWALRecord{Event: "retry_transient", Rank: 2, Hash: []byte{0x22}, Cause: "temporary"},
		hotstuff.GlobalOrdererWALRecord{Event: "fence_recovery", Rank: 2, Hash: []byte{0x22}, Fence: true},
		hotstuff.GlobalOrdererWALRecord{Event: "fence_cut", Rank: 2, Hash: []byte{0x22}, CutRank: 2, Output: &hotstuff.InstanceOutput{Rank: 2, BlockHash: []byte{0x22}}, Fence: true, Cut: true},
		hotstuff.GlobalOrdererWALRecord{Event: "acked", Rank: 2, Hash: []byte{0x22}, Output: &hotstuff.InstanceOutput{Rank: 2, BlockHash: []byte{0x22}}},
	)
	events, err := DecodeGlobalOrdererSafetyTrace(path)
	if err != nil {
		t.Fatalf("decode typed lifecycle trace: %v", err)
	}
	want := []EventKind{
		EventKind("initialized"),
		EventKind("submitted"),
		EventKind("delivered"),
		EventKind("retried"),
		EventKind("fenced"),
		EventKind("cut"),
		EventKind("acked"),
	}
	if len(events) != len(want) {
		t.Fatalf("decoded %d events, want %d: %+v", len(events), len(want), events)
	}
	for i := range want {
		if events[i].Kind != want[i] {
			t.Fatalf("event %d kind=%q, want %q", i, events[i].Kind, want[i])
		}
	}
}

func TestDecodeGlobalOrdererSafetyTraceEmitsTypedConflictRejection(t *testing.T) {
	path, _ := writeGlobalOrdererTraceWAL(t,
		hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2},
		hotstuff.GlobalOrdererWALRecord{Event: "conflict", Rank: 2, Hash: []byte{0x22}, Cause: "same rank digest mismatch"},
	)
	events, err := DecodeGlobalOrdererSafetyTrace(path)
	if err != nil {
		t.Fatalf("decode conflict trace: %v", err)
	}
	if len(events) != 2 || events[1].Kind != EventConflictRejected {
		t.Fatalf("decoded events=%+v, want conflict rejection at sequence two", events)
	}
}

func TestDecodeGlobalOrdererSafetyTraceRejectsUnknownStateChangingEvent(t *testing.T) {
	path, _ := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "mystery_state_change"})
	if _, err := DecodeGlobalOrdererSafetyTrace(path); err == nil {
		t.Fatal("unknown state-changing orderer event was silently accepted")
	}
}

func TestDecodeGlobalOrdererSafetyTraceRejectsNonCanonicalSourceFrameBytes(t *testing.T) {
	path, payload := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	line := bytes.TrimSuffix(payload, []byte{'\n'})
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(line, &outer); err != nil {
		t.Fatal(err)
	}
	reordered := append([]byte(`{"checksum_hex":`), outer["checksum_hex"]...)
	reordered = append(reordered, []byte(`,"record":`)...)
	reordered = append(reordered, outer["record"]...)
	reordered = append(reordered, '}')
	reordered = append(reordered, '\n')
	if err := os.WriteFile(path, reordered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeGlobalOrdererSafetyTrace(path); err == nil {
		t.Fatal("non-canonical source frame bytes were accepted")
	}
}

func TestDecodeGlobalOrdererSafetyTraceRejectsChecksumTamper(t *testing.T) {
	path, payload := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	marker := []byte(`"checksum_hex":"`)
	index := bytes.Index(payload, marker)
	if index < 0 {
		t.Fatal("test WAL did not contain a checksum field")
	}
	digestIndex := index + len(marker)
	if payload[digestIndex] == 'f' {
		payload[digestIndex] = 'e'
	} else {
		payload[digestIndex] = 'f'
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeGlobalOrdererSafetyTrace(path); err == nil {
		t.Fatal("checksum-tampered frame was accepted")
	}
}

func TestDecodeGlobalOrdererSafetyTraceRejectsTruncatedTail(t *testing.T) {
	path, payload := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	if len(payload) == 0 || payload[len(payload)-1] != '\n' {
		t.Fatal("test WAL did not have a complete line terminator")
	}
	if err := os.WriteFile(path, payload[:len(payload)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeGlobalOrdererSafetyTrace(path); err == nil {
		t.Fatal("unterminated WAL tail was accepted")
	}
}

func TestDecodeGlobalOrdererSafetyTraceRejectsReorderedFrames(t *testing.T) {
	path, payload := writeGlobalOrdererTraceWAL(t,
		hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2},
		hotstuff.GlobalOrdererWALRecord{Event: "delivered", Rank: 2, Hash: []byte{0x22}},
	)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) != 3 || len(lines[0]) == 0 || len(lines[1]) == 0 || len(lines[2]) != 0 {
		t.Fatalf("unexpected test WAL framing: %q", payload)
	}
	reordered := append([]byte(nil), lines[1]...)
	reordered = append(reordered, '\n')
	reordered = append(reordered, lines[0]...)
	reordered = append(reordered, '\n')
	if err := os.WriteFile(path, reordered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeGlobalOrdererSafetyTrace(path); err == nil {
		t.Fatal("reordered WAL frames were accepted")
	}
}

func TestDecodeGlobalOrdererSafetyTraceRejectsUnknownAndDuplicateFields(t *testing.T) {
	_, payload := writeGlobalOrdererTraceWAL(t, hotstuff.GlobalOrdererWALRecord{Event: "init", NumInstances: 2, InitialRank: 2})
	line := bytes.TrimSuffix(payload, []byte{'\n'})
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "unknown outer field",
			mutate: func(line []byte) []byte {
				return appendJSONBeforeObjectEnd(line, `,"unknown":1`)
			},
		},
		{
			name: "duplicate outer field",
			mutate: func(line []byte) []byte {
				return appendJSONBeforeObjectEnd(line, `,"record":null`)
			},
		},
		{
			name: "unknown record field",
			mutate: func(line []byte) []byte {
				return mutateRecordObject(t, line, `,"unknown":1`)
			},
		},
		{
			name: "duplicate record field",
			mutate: func(line []byte) []byte {
				return mutateRecordObject(t, line, `,"event":"init"`)
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "orderer.wal")
			mutated := append(testCase.mutate(line), '\n')
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeGlobalOrdererSafetyTrace(path); err == nil {
				t.Fatalf("malformed %s was accepted", testCase.name)
			}
		})
	}
}

func writeGlobalOrdererTraceWAL(t *testing.T, records ...hotstuff.GlobalOrdererWALRecord) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "orderer.wal")
	store, err := hotstuff.NewFileGlobalOrdererStore(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if err := store.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, payload
}

func appendJSONBeforeObjectEnd(line []byte, field string) []byte {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || trimmed[len(trimmed)-1] != '}' {
		return append([]byte(nil), line...)
	}
	result := append([]byte(nil), trimmed[:len(trimmed)-1]...)
	result = append(result, field...)
	return append(result, '}')
}

func mutateRecordObject(t *testing.T, line []byte, field string) []byte {
	t.Helper()
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(line, &outer); err != nil {
		t.Fatal(err)
	}
	record := bytes.TrimSpace(outer["record"])
	if len(record) == 0 || record[len(record)-1] != '}' {
		t.Fatal("test WAL record is not an object")
	}
	mutatedRecord := append([]byte(nil), record[:len(record)-1]...)
	mutatedRecord = append(mutatedRecord, field...)
	mutatedRecord = append(mutatedRecord, '}')
	outer["record"] = mutatedRecord
	result, err := json.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
