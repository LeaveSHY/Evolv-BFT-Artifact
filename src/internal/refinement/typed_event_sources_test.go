package refinement

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestCanonicalBlockProposalPayloadV2RejectsHashSubstitution(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 2}
	block := types.NewBlockForDomain(1, nil, []byte("original"), 1, domain, 7, 1, nil, []byte("seed"))
	raw, err := NewCanonicalBlockProposalPayloadV2(block)
	if err != nil {
		t.Fatalf("construct canonical block payload: %v", err)
	}
	var candidate CanonicalBlockProposalPayloadV2
	if err := json.Unmarshal(raw, &candidate); err != nil {
		t.Fatalf("decode canonical block payload: %v", err)
	}
	candidate.Block.Data = []byte("substituted")
	mutated, err := marshalCanonicalTypedPayloadV2(candidate, "mutated block proposal payload")
	if err != nil {
		t.Fatalf("marshal substituted block payload: %v", err)
	}
	if err := ValidateCanonicalBlockProposalPayloadV2(mutated); err == nil || !strings.Contains(err.Error(), "block hash") {
		t.Fatalf("block-data substitution was accepted: %v", err)
	}

	// The strict event constructor uses the same closed payload dispatch.
	if _, err := NewCanonicalSafetyEventV2(
		1,
		EventProposalAccepted,
		TraceSourceV1("lane-2"),
		bytes.Repeat([]byte{0x11}, digestSize),
		zeroDigest(),
		raw,
	); err != nil {
		t.Fatalf("valid typed block proposal event was rejected: %v", err)
	}
}

func TestCanonicalQCPayloadV2RejectsSignerCountSubstitution(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 2}
	qc := types.NewQuorumCertificateForDomain(bytes.Repeat([]byte{0x21}, digestSize), 1, domain, types.PhasePrepare)
	qc.Signatures = map[uint64][]byte{7: []byte("signature")}
	qc.NumSignatures = 1
	raw, err := NewCanonicalQCPayloadV2(qc)
	if err != nil {
		t.Fatalf("construct canonical QC payload: %v", err)
	}
	var candidate CanonicalQCPayloadV2
	if err := json.Unmarshal(raw, &candidate); err != nil {
		t.Fatalf("decode canonical QC payload: %v", err)
	}
	candidate.QC.NumSignatures = 2
	mutated, err := marshalCanonicalTypedPayloadV2(candidate, "mutated QC payload")
	if err != nil {
		t.Fatalf("marshal substituted QC payload: %v", err)
	}
	if err := ValidateCanonicalQCPayloadV2(mutated); err == nil || !strings.Contains(err.Error(), "signer count") {
		t.Fatalf("QC signer-count substitution was accepted: %v", err)
	}
}

func TestCanonicalStateSyncPayloadV2RejectsStatementAndReceiptSubstitution(t *testing.T) {
	certificate := stateSyncCertificateV2ForTypedEventTest(t)
	raw, err := NewCanonicalStateSyncPayloadV2(certificate)
	if err != nil {
		t.Fatalf("construct canonical state-sync payload: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*CanonicalStateSyncPayloadV2)
		want   string
	}{
		{
			name: "explicit statement digest",
			mutate: func(payload *CanonicalStateSyncPayloadV2) {
				payload.StatementDigest[0] ^= 0xff
			},
			want: "statement_digest",
		},
		{
			name: "statement field",
			mutate: func(payload *CanonicalStateSyncPayloadV2) {
				payload.Certificate.Statement.TransitionDigest[0] ^= 0xff
			},
			want: "receipt",
		},
		{
			name: "receipt digest",
			mutate: func(payload *CanonicalStateSyncPayloadV2) {
				payload.Certificate.Receipt.ReceiptDigest[0] ^= 0xff
			},
			want: "receipt",
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var candidate CanonicalStateSyncPayloadV2
			if err := json.Unmarshal(raw, &candidate); err != nil {
				t.Fatalf("decode canonical state-sync payload: %v", err)
			}
			testCase.mutate(&candidate)
			mutated, err := marshalCanonicalTypedPayloadV2(candidate, "mutated state-sync payload")
			if err != nil {
				t.Fatalf("marshal substituted state-sync payload: %v", err)
			}
			if err := ValidateCanonicalStateSyncPayloadV2(mutated); err == nil || !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("state-sync substitution was accepted: %v", err)
			}
		})
	}
}

func TestCrashTraceRecordV2RequiresEqualDurableAndReplayedPrefixes(t *testing.T) {
	durable := json.RawMessage(`[{"digest":"a","sequence":1}]`)
	torn := json.RawMessage(`[]`)
	record, err := NewCrashTraceRecordV2("executor-cut", durable, torn, durable)
	if err != nil {
		t.Fatalf("construct valid crash record: %v", err)
	}
	payload, err := NewCanonicalCrashTracePayloadV2(record)
	if err != nil {
		t.Fatalf("serialize valid crash record: %v", err)
	}
	if _, err := DecodeCanonicalCrashTracePayloadV2(payload); err != nil {
		t.Fatalf("decode valid crash record: %v", err)
	}

	wrongPrefix := json.RawMessage(`[{"digest":"b","sequence":2}]`)
	if _, err := NewCrashTraceRecordV2("executor-cut", durable, torn, wrongPrefix); err == nil || !errors.Is(err, ErrCanonicalCrashTracePayload) {
		t.Fatalf("durable/replayed prefix mismatch was accepted: %v", err)
	}
	record.ReplayedPrefix = wrongPrefix
	if err := ValidateCrashTraceRecordV2(record); err == nil || !strings.Contains(err.Error(), "replayed_prefix") {
		t.Fatalf("mutated replayed prefix was accepted: %v", err)
	}
	record, err = NewCrashTraceRecordV2("executor-cut", durable, torn, durable)
	if err != nil {
		t.Fatal(err)
	}
	record.ReleasePermit.DurablePrefixDigest[0] ^= 0xff
	if err := ValidateCrashTraceRecordV2(record); err == nil || !strings.Contains(err.Error(), "release_permit") {
		t.Fatalf("release permit prefix substitution was accepted: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV2RejectsMissingTopology(t *testing.T) {
	source := TraceSourceV1("lane-0")
	event := newMergeAuditEvent(t, 1, EventProposalAccepted, source, zeroDigest(), json.RawMessage(`{"event":"proposal"}`))
	_, err := MergeCanonicalSafetyTraceDescriptorsV2(CanonicalSafetyTraceDescriptorV2{Source: source, Events: []CanonicalSafetyEventV1{event}})
	if err == nil || !errors.Is(err, ErrCanonicalSafetyTraceTopologyV2) || !strings.Contains(err.Error(), "missing a complete dependency_key") {
		t.Fatalf("V2 merge accepted an event without topology: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV2RejectsDuplicateTopologyAndReverseDependency(t *testing.T) {
	leftSource := TraceSourceV1("lane-0")
	rightSource := TraceSourceV1("lane-1")
	left := newMergeAuditEvent(t, 1, EventProposalAccepted, leftSource, zeroDigest(), mergeAuditDependencyKey(1, "proposal", 0, 1, "same"))
	right := newMergeAuditEvent(t, 1, EventProposalAccepted, rightSource, zeroDigest(), mergeAuditDependencyKey(1, "proposal", 0, 1, "same"))
	if _, err := MergeCanonicalSafetyTraceDescriptorsV2(
		CanonicalSafetyTraceDescriptorV2{Source: leftSource, Events: []CanonicalSafetyEventV1{left}},
		CanonicalSafetyTraceDescriptorV2{Source: rightSource, Events: []CanonicalSafetyEventV1{right}},
	); err == nil || !strings.Contains(err.Error(), "duplicate dependency key") {
		t.Fatalf("V2 merge accepted a duplicate dependency key: %v", err)
	}

	topologyCollision := newMergeAuditEvent(t, 1, EventProposalAccepted, rightSource, zeroDigest(), mergeAuditDependencyKey(1, "proposal", 0, 1, "different"))
	if _, err := MergeCanonicalSafetyTraceDescriptorsV2(
		CanonicalSafetyTraceDescriptorV2{Source: leftSource, Events: []CanonicalSafetyEventV1{left}},
		CanonicalSafetyTraceDescriptorV2{Source: rightSource, Events: []CanonicalSafetyEventV1{topologyCollision}},
	); err == nil || !strings.Contains(err.Error(), "topological key") {
		t.Fatalf("V2 merge accepted a non-unique topological key: %v", err)
	}

	first := newMergeAuditEvent(t, 1, EventProposalAccepted, leftSource, zeroDigest(), mergeAuditDependencyKeyWithDependencies(1, "proposal", 0, 1, "first", "later"))
	later := newMergeAuditEvent(t, 1, EventProposalAccepted, rightSource, zeroDigest(), mergeAuditDependencyKeyWithDependencies(2, "commit", 0, 1, "later"))
	_, err := MergeCanonicalSafetyTraceDescriptorsV2(
		CanonicalSafetyTraceDescriptorV2{Source: leftSource, Events: []CanonicalSafetyEventV1{first}},
		CanonicalSafetyTraceDescriptorV2{Source: rightSource, Events: []CanonicalSafetyEventV1{later}},
	)
	if err == nil || !errors.Is(err, ErrCanonicalSafetyTraceTopologyV2) || !strings.Contains(err.Error(), "not strictly before") {
		t.Fatalf("V2 merge accepted a reverse dependency: %v", err)
	}
}

func TestMergeCanonicalSafetyTraceDescriptorsV2RevalidatesTypedPayload(t *testing.T) {
	source := TraceSourceV1("lane-0")
	// V1 can construct a hash-valid envelope around an arbitrary payload.  The
	// complete dependency_key makes this a topology-valid event, so the strict
	// merge must independently reject its missing proposal schema.
	event := newMergeAuditEvent(t, 1, EventProposalAccepted, source, zeroDigest(), mergeAuditDependencyKey(1, "proposal", 0, 1, "proposal-1"))
	_, err := MergeCanonicalSafetyTraceDescriptorsV2(CanonicalSafetyTraceDescriptorV2{
		Source: source,
		Events: []CanonicalSafetyEventV1{event},
	})
	if err == nil || !errors.Is(err, ErrStrictCanonicalSafetyEvent) {
		t.Fatalf("V2 merge accepted a V1-constructed malformed typed event: %v", err)
	}
}

func TestNewCanonicalSafetyEventV2RejectsUnknownStateChangingNoOp(t *testing.T) {
	_, err := NewCanonicalSafetyEventV2(
		1,
		EventNoOp,
		TraceSourceV1("orderer"),
		bytes.Repeat([]byte{0x51}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"event_fields":{},"original_kind":"state_change","post_state":{"counter":0},"pre_state":{"counter":0}}`),
	)
	if err == nil || !errors.Is(err, ErrStrictCanonicalSafetyEvent) || !strings.Contains(err.Error(), "unknown EventNoOp payload field") {
		t.Fatalf("unknown state-changing event was mapped to a strict no-op: %v", err)
	}
}

func TestNewCanonicalSafetyEventV2RejectsUnmodeledStateChangingKinds(t *testing.T) {
	stateChangingKinds := []EventKind{
		EventInitialized,
		EventSubmitted,
		EventDelivered,
		EventRetried,
		EventFenced,
		EventAcked,
		EventCut,
		EventConflictRejected,
		EventLockAdvanced,
		EventDecisionCommitted,
		EventGBCEntryCommitted,
		EventActivationInstalled,
		EventApplicationReceipt,
		EventExecutorReceipt,
		EventOrdererACK,
		EventStartupReconciled,
		EventVotingEnabled,
	}
	for _, kind := range stateChangingKinds {
		t.Run(string(kind), func(t *testing.T) {
			_, err := NewCanonicalSafetyEventV2(
				1,
				kind,
				TraceSourceV1("strict-source"),
				bytes.Repeat([]byte{0x52}, digestSize),
				zeroDigest(),
				json.RawMessage(`{"dependency_key":{"id":"state-change-1","lane":0,"rank":1,"source_sequence":1,"stage":"state-change"}}`),
			)
			if err == nil || !errors.Is(err, ErrStrictCanonicalSafetyEvent) {
				t.Fatalf("unmodeled state-changing kind %q was accepted: %v", kind, err)
			}
		})
	}
}

func mergeAuditDependencyKeyWithDependencies(rank uint64, stage string, lane uint64, sourceSequence uint64, id string, dependsOn ...string) json.RawMessage {
	key := map[string]any{
		"id":              id,
		"lane":            lane,
		"rank":            rank,
		"source_sequence": sourceSequence,
		"stage":           stage,
	}
	if len(dependsOn) != 0 {
		key["depends_on"] = dependsOn
	}
	payload, err := json.Marshal(map[string]any{"dependency_key": key})
	if err != nil {
		panic(err)
	}
	return payload
}

func stateSyncCertificateV2ForTypedEventTest(t *testing.T) types.StateSyncCertificateV2 {
	t.Helper()
	digest := func(value byte) []byte { return bytes.Repeat([]byte{value}, digestSize) }
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 10, Epoch: 10, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: 0}
	statement := types.StateSyncStatementV2{
		Version:                 types.StateSyncStatementV2Version,
		TransitionVersion:       1,
		OldDomain:               oldDomain,
		NewDomain:               newDomain,
		TransitionDigest:        digest(0x11),
		CommittedHeight:         1,
		CommittedBlockHash:      digest(0x12),
		StateRoot:               digest(0x13),
		SnapshotDigest:          digest(0x14),
		SnapshotStart:           0,
		SnapshotEnd:             1,
		PredecessorPrefixDigest: digest(0x15),
		TargetIdentity:          7,
		RequestID:               digest(0x16),
	}
	acknowledgement := types.DomainSignature{
		SignerID: 7, Domain: newDomain, Purpose: types.SigningPurposeStateSyncAck, Signature: []byte("ack"),
	}
	receipt, err := types.NewStateSyncReceiptV2(statement, acknowledgement, statement.StateRoot, statement.SnapshotDigest, true)
	if err != nil {
		t.Fatalf("construct state-sync receipt: %v", err)
	}
	certificate := types.StateSyncCertificateV2{
		Statement:             statement,
		Quorum:                1,
		TargetAcknowledgement: acknowledgement,
		Signatures:            []types.DomainSignature{{SignerID: 1, Domain: oldDomain, Purpose: types.SigningPurposeStateSync, Signature: []byte("witness")}},
		Receipt:               receipt,
	}
	if err := types.ValidateStateSyncCertificateV2Shape(certificate); err != nil {
		t.Fatalf("construct valid state-sync certificate: %v", err)
	}
	return certificate
}

func TestDecodeAndMergeCanonicalSafetyTracesV2BindsRequestedSource(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "trace.jsonl")
	event, err := NewCanonicalSafetyEventV2(
		1,
		EventNoOp,
		TraceSourceV1("actual-source"),
		bytes.Repeat([]byte{0x61}, digestSize),
		zeroDigest(),
		json.RawMessage(`{"dependency_key":{"id":"no-op-1","lane":0,"rank":1,"source_sequence":1,"stage":"no-op"},"event_fields":{},"post_state":{"counter":0},"pre_state":{"counter":0}}`),
	)
	if err != nil {
		t.Fatalf("construct strict source-binding event: %v", err)
	}
	encoded := append(marshalCanonicalSafetyEventFrameForTest(t, event), '\n')
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = DecodeAndMergeCanonicalSafetyTracesV2(CanonicalSafetyJournalV2{
		Path: path, Source: TraceSourceV1("requested-source"), Decoder: StrictCanonicalSafetyTraceDecoderV2{},
	})
	if err == nil || !strings.Contains(err.Error(), "source") {
		t.Fatalf("strict source substitution was accepted: %v", err)
	}

	if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = DecodeAndMergeCanonicalSafetyTracesV2(CanonicalSafetyJournalV2{
		Path: path, Source: TraceSourceV1("empty-source"), Decoder: StrictCanonicalSafetyTraceDecoderV2{},
	})
	if err != nil {
		t.Fatalf("empty strict source journal should be a valid empty descriptor: %v", err)
	}
	_, err = DecodeAndMergeCanonicalSafetyTracesV2(
		CanonicalSafetyJournalV2{Path: path, Source: TraceSourceV1("same-source")},
		CanonicalSafetyJournalV2{Path: path, Source: TraceSourceV1("same-source")},
	)
	if err == nil || !strings.Contains(err.Error(), "more than one journal descriptor") {
		t.Fatalf("duplicate empty strict source descriptors were accepted: %v", err)
	}
}
