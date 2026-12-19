package refinement

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestMergeCanonicalSafetyTraceDescriptorsV1RejectsDuplicateSourceIncludingEmptyTrace(t *testing.T) {
	source := TraceSourceV1("lane-0")
	trace := newMergeAuditTrace(t, source, mergeAuditDependencyKey(1, "proposal", 0, 1, "p1"))

	_, err := MergeCanonicalSafetyTraceDescriptorsV1(
		CanonicalSafetyTraceDescriptorV1{Source: source},
		CanonicalSafetyTraceDescriptorV1{Source: source, Events: trace},
	)
	if err == nil || !strings.Contains(err.Error(), "appears in more than one") {
		t.Fatalf("duplicate source descriptor with an empty trace was accepted: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV1RejectsSourceSubstitution(t *testing.T) {
	wanted := TraceSourceV1("requested")
	substituted := TraceSourceV1("substituted")
	events := newMergeAuditTrace(t, substituted, mergeAuditDependencyKey(1, "proposal", 0, 1, "p1"))

	_, err := MergeCanonicalSafetyTraceDescriptorsV1(CanonicalSafetyTraceDescriptorV1{
		Source: wanted,
		Events: events,
	})
	if err == nil || !strings.Contains(err.Error(), "source") {
		t.Fatalf("decoder/source substitution was accepted: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV1RejectsDuplicateAndConflictingDependencyKeys(t *testing.T) {
	leftSource := TraceSourceV1("left")
	rightSource := TraceSourceV1("right")
	left := newMergeAuditTrace(t, leftSource, mergeAuditDependencyKey(1, "proposal", 0, 1, "same"))
	right := newMergeAuditTrace(t, rightSource, mergeAuditDependencyKey(1, "proposal", 0, 1, "same"))

	if _, err := MergeCanonicalSafetyTraceDescriptorsV1(
		CanonicalSafetyTraceDescriptorV1{Source: leftSource, Events: left},
		CanonicalSafetyTraceDescriptorV1{Source: rightSource, Events: right},
	); err == nil || !strings.Contains(err.Error(), "dependency key") {
		t.Fatalf("duplicate dependency key was accepted: %v", err)
	}

	// Keep the source-local cursor valid while changing the topology fields:
	// source_sequence is required to match the event sequence, so the
	// conflicting key remains at sequence one and differs by rank/stage.
	conflicting := newMergeAuditTrace(t, rightSource, mergeAuditDependencyKey(2, "commit", 0, 1, "same"))
	if _, err := MergeCanonicalSafetyTraceDescriptorsV1(
		CanonicalSafetyTraceDescriptorV1{Source: leftSource, Events: left},
		CanonicalSafetyTraceDescriptorV1{Source: rightSource, Events: conflicting},
	); err == nil || !strings.Contains(err.Error(), "conflicting dependency key") {
		t.Fatalf("conflicting dependency key was accepted: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV1RejectsNonUniqueTopologicalKey(t *testing.T) {
	// source_sequence is bound to each source-local event sequence.  Use two
	// source descriptors at sequence one to exercise a collision in the
	// cross-source (rank, stage, lane, source_sequence) key.
	leftSource := TraceSourceV1("lane-0")
	rightSource := TraceSourceV1("lane-1")
	first := newMergeAuditTrace(t, leftSource, mergeAuditDependencyKey(7, "commit", 0, 1, "first"))
	second := newMergeAuditTrace(t, rightSource, mergeAuditDependencyKey(7, "commit", 0, 1, "second"))

	_, err := MergeCanonicalSafetyTraceDescriptorsV1(
		CanonicalSafetyTraceDescriptorV1{Source: leftSource, Events: first},
		CanonicalSafetyTraceDescriptorV1{Source: rightSource, Events: second},
	)
	if err == nil || !strings.Contains(err.Error(), "topological key") {
		t.Fatalf("non-unique rank/stage/lane/source-sequence key was accepted: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV1RejectsNoOpMasqueradingAsUnknownStateChange(t *testing.T) {
	source := TraceSourceV1("orderer")
	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventNoOp,
		source,
		bytes.Repeat([]byte{0x91}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"event_fields":{},"original_kind":"mystery_state_change","post_state":{"counter":0},"pre_state":{"counter":0}}`),
	)
	if err != nil {
		t.Fatalf("construct no-op masquerade: %v", err)
	}
	_, err = MergeCanonicalSafetyTraceDescriptorsV1(CanonicalSafetyTraceDescriptorV1{
		Source: source,
		Events: []CanonicalSafetyEventV1{event},
	})
	if err == nil || !errors.Is(err, ErrCanonicalSafetyTraceMerge) || !strings.Contains(err.Error(), "unknown EventNoOp payload field") {
		t.Fatalf("unknown state-changing event mapped to no-op was accepted: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV1AcceptsExplicitNoOpStutteringProof(t *testing.T) {
	source := TraceSourceV1("orderer")
	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventNoOp,
		source,
		bytes.Repeat([]byte{0x93}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"event_fields":{},"post_state":{"counter":0},"pre_state":{"counter":0}}`),
	)
	if err != nil {
		t.Fatalf("construct explicit no-op: %v", err)
	}
	merged, err := MergeCanonicalSafetyTraceDescriptorsV1(CanonicalSafetyTraceDescriptorV1{Source: source, Events: []CanonicalSafetyEventV1{event}})
	if err != nil {
		t.Fatalf("valid explicit no-op was rejected: %v", err)
	}
	if len(merged) != 1 || merged[0].Kind != EventNoOp {
		t.Fatalf("merged events=%+v, want one explicit no-op", merged)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV1RejectsEventDigestChainSubstitution(t *testing.T) {
	source := TraceSourceV1("executor")
	events := newMergeAuditTrace(t, source, mergeAuditDependencyKey(1, "execute", 0, 1, "e1"))
	mutated := events[0]
	mutated.SourceFrameDigest[0] ^= 0xff
	if _, err := MergeCanonicalSafetyTraceDescriptorsV1(CanonicalSafetyTraceDescriptorV1{
		Source: source,
		Events: []CanonicalSafetyEventV1{mutated},
	}); err == nil {
		t.Fatal("source frame digest substitution was accepted")
	}

	mutated = events[0]
	mutated.PreviousEventDigest[0] ^= 0xff
	if _, err := MergeCanonicalSafetyTraceDescriptorsV1(CanonicalSafetyTraceDescriptorV1{
		Source: source,
		Events: []CanonicalSafetyEventV1{mutated},
	}); err == nil {
		t.Fatal("previous event digest substitution was accepted")
	}
}

func mergeAuditDependencyKey(rank uint64, stage string, lane uint64, sourceSequence uint64, id string) json.RawMessage {
	payload, _ := json.Marshal(map[string]any{
		"dependency_key": map[string]any{
			"id":              id,
			"lane":            lane,
			"rank":            rank,
			"source_sequence": sourceSequence,
			"stage":           stage,
		},
	})
	return payload
}

func newMergeAuditTrace(t *testing.T, source TraceSourceV1, payload json.RawMessage) []CanonicalSafetyEventV1 {
	t.Helper()
	return []CanonicalSafetyEventV1{newMergeAuditEvent(t, 1, EventProposalAccepted, source, zeroDigest(), payload)}
}

func newMergeAuditEvent(t *testing.T, sequence uint64, kind EventKind, source TraceSourceV1, previous [digestSize]byte, payload json.RawMessage) CanonicalSafetyEventV1 {
	t.Helper()
	event, err := NewCanonicalSafetyEventFromSourceV1(
		sequence,
		kind,
		source,
		bytes.Repeat([]byte{0x92}, digestSize),
		previous,
		payload,
	)
	if err != nil {
		t.Fatalf("construct merge-audit event: %v", err)
	}
	return event
}
