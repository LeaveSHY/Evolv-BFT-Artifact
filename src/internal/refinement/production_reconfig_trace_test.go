package refinement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

func TestDecodeProductionExecutorReceiptSafetyTraceReadsDurableWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor.wal")
	store, err := hotstuff.NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	receipt := hotstuff.ExecutorReceipt{
		FormatVersion: hotstuff.ExecutorReceiptFormatVersion,
		Rank:          1,
		BlockHeight:   1,
		BlockHash:     bytes.Repeat([]byte{0x41}, sha256.Size),
		Status:        hotstuff.ReceiptCommitted,
		Disposition:   hotstuff.ReceiptDispositionCommitted,
	}
	if err := store.AppendReceipt(receipt); err != nil {
		t.Fatalf("append executor receipt: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	events, err := DecodeProductionExecutorReceiptSafetyTraceV1(path, TraceSourceV1("executor"))
	if err != nil {
		t.Fatalf("decode executor receipt WAL: %v", err)
	}
	if len(events) != 1 || events[0].Kind != EventExecutorReceipt {
		t.Fatalf("decoded events=%+v, want one executor receipt event", events)
	}
	if err := events[0].Validate(); err != nil {
		t.Fatalf("decoded event is not canonical: %v", err)
	}
}

func TestDecodeProductionApplicationReceiptSafetyTraceReadsDurableWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application.wal")
	application, err := hotstuff.NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	block := types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x52}, sha256.Size)}
	prepared, err := application.PrepareOrdered(1, &block, bytes.Repeat([]byte{0x61}, sha256.Size))
	if err != nil {
		t.Fatalf("prepare application receipt: %v", err)
	}
	if _, err := application.CompareAndApply(1, &block, prepared); err != nil {
		t.Fatalf("commit application receipt: %v", err)
	}

	events, err := DecodeProductionApplicationReceiptSafetyTraceV1(path, TraceSourceV1("application"))
	if err != nil {
		t.Fatalf("decode application receipt WAL: %v", err)
	}
	if len(events) != 2 || events[0].Kind != EventApplicationReceipt || events[1].Kind != EventApplicationReceipt {
		t.Fatalf("decoded events=%+v, want two application receipt events", events)
	}
	for index, event := range events {
		if event.SourceJournal != "application" {
			t.Fatalf("event %d source=%q, want application", index, event.SourceJournal)
		}
		if err := event.Validate(); err != nil {
			t.Fatalf("event %d is not canonical: %v", index, err)
		}
	}
}

func TestDecodeProductionStartupDecisionSafetyTraceReadsDurableWAL(t *testing.T) {
	path, _ := writeProductionStartupDecisionWAL(t, 0x31, hotstuff.StartupDecisionFenced)
	events, err := DecodeProductionStartupDecisionSafetyTraceV1(path, TraceSourceStartupDecisionV1)
	if err != nil {
		t.Fatalf("decode startup decision WAL: %v", err)
	}
	if len(events) != 1 || events[0].Kind != EventStartupReconciled {
		t.Fatalf("decoded events=%+v, want one startup decision event", events)
	}
	if events[0].SourceJournal != string(TraceSourceStartupDecisionV1) {
		t.Fatalf("event source=%q, want %q", events[0].SourceJournal, TraceSourceStartupDecisionV1)
	}
	if err := events[0].Validate(); err != nil {
		t.Fatalf("decoded event is not canonical: %v", err)
	}
	var record hotstuff.StartupDecisionRecordV1
	if err := json.Unmarshal(events[0].Payload, &record); err != nil {
		t.Fatalf("decode startup decision event payload: %v", err)
	}
	if record.Disposition != hotstuff.StartupDecisionFenced || record.FenceCode == "" {
		t.Fatalf("decoded startup decision payload=%+v, want fenced record", record)
	}
	if _, err := (ProductionStartupDecisionSafetyTraceDecoderV1{}).DecodeCanonicalSafetyTrace(path, TraceSourceStartupDecisionV1); err != nil {
		t.Fatalf("typed startup decision decoder: %v", err)
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceReadsCheckpointAndDelta(t *testing.T) {
	path, _ := writeProductionGBCNodeStateWAL(t)

	events, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1)
	if err != nil {
		t.Fatalf("decode GBC node-state WAL: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("decoded events=%d, want checkpoint plus delta", len(events))
	}
	for index, event := range events {
		if event.Kind != EventGBCEntryCommitted {
			t.Fatalf("event %d kind=%q, want %q", index, event.Kind, EventGBCEntryCommitted)
		}
		if event.Sequence != uint64(index+1) {
			t.Fatalf("event %d sequence=%d, want %d", index, event.Sequence, index+1)
		}
		if event.SourceJournal != string(TraceSourceGBCNodeStateV1) {
			t.Fatalf("event %d source=%q, want %q", index, event.SourceJournal, TraceSourceGBCNodeStateV1)
		}
		if err := event.Validate(); err != nil {
			t.Fatalf("event %d is not canonical: %v", index, err)
		}
	}
	decodedAgain, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1)
	if err != nil {
		t.Fatalf("decode GBC node-state WAL a second time: %v", err)
	}
	if !reflect.DeepEqual(events, decodedAgain) {
		t.Fatalf("repeated GBC node-state decode changed events: first=%+v second=%+v", events, decodedAgain)
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceRejectsSemanticDeltaRewrites(t *testing.T) {
	_, payload := writeProductionGBCNodeStateWAL(t)
	cases := []struct {
		name      string
		wantError string
		mutate    func(*productionGBCNodeStateDeltaV1)
	}{
		{
			name:      "immutable identity",
			wantError: "identity/domain",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.NodeID++
			},
		},
		{
			name:      "current committee version regression",
			wantError: "current committee",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.CurrentCommitteeVersion = 0
			},
		},
		{
			name:      "non-contiguous committed height",
			wantError: "non-contiguous",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendCommittedEntries = []gbc.Entry{{
					Height: 2, View: 0, DeploymentVersion: 1, Epoch: 1,
					Type: gbc.EntryCheckpoint, Payload: []byte("entry"),
					CommitteeVersion: 1, Lane: gbc.GBCLane,
				}}
			},
		},
		{
			name:      "committed entry deployment version",
			wantError: "deployment version",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendCommittedEntries = []gbc.Entry{{
					Height: 1, View: 0, DeploymentVersion: 2, Epoch: 1,
					Type: gbc.EntryCheckpoint, Payload: []byte("entry"),
					CommitteeVersion: 1, Lane: gbc.GBCLane,
				}}
			},
		},
		{
			name:      "committed entry epoch",
			wantError: "epoch",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendCommittedEntries = []gbc.Entry{{
					Height: 1, View: 0, DeploymentVersion: 1, Epoch: 2,
					Type: gbc.EntryCheckpoint, Payload: []byte("entry"),
					CommitteeVersion: 1, Lane: gbc.GBCLane,
				}}
			},
		},
		{
			name:      "committed entry lane",
			wantError: "lane",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendCommittedEntries = []gbc.Entry{{
					Height: 1, View: 0, DeploymentVersion: 1, Epoch: 1,
					Type: gbc.EntryCheckpoint, Payload: []byte("entry"),
					CommitteeVersion: 1, Lane: gbc.GBCLane - 1,
				}}
			},
		},
		{
			name:      "committee member IDs",
			wantError: "member IDs",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				committee := persistedGBCCommitteeForTraceTest(t, 2, []uint64{5, 6, 7, 8})
				committee.MemberIDs[1] = committee.MemberIDs[0]
				delta.AppendCommittees = []gbc.PersistedCommittee{committee}
			},
		},
		{
			name:      "committee public key",
			wantError: "public key",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				committee := persistedGBCCommitteeForTraceTest(t, 2, []uint64{5, 6, 7, 8})
				committee.PublicKeys = []gbc.CommitteePublicKeyRecord{{NodeID: 5, PublicKeyHex: "00"}}
				delta.AppendCommittees = []gbc.PersistedCommittee{committee}
			},
		},
		{
			name:      "committee genesis digest",
			wantError: "genesis digest",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				committee := persistedGBCCommitteeForTraceTest(t, 2, []uint64{5, 6, 7, 8})
				committee.GenesisDigestHex = hex.EncodeToString(bytes.Repeat([]byte{0}, sha256.Size))
				delta.AppendCommittees = []gbc.PersistedCommittee{committee}
			},
		},
		{
			name:      "committee version jump",
			wantError: "committee history is not contiguous",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendCommittees = []gbc.PersistedCommittee{
					persistedGBCCommitteeForTraceTest(t, 3, []uint64{5, 6, 7, 8}),
				}
			},
		},
		{
			name:      "unconsumed successor",
			wantError: "unconsumed successor",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendCommittees = []gbc.PersistedCommittee{
					persistedGBCCommitteeForTraceTest(t, 2, []uint64{5, 6, 7, 8}),
				}
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gbc-state.wal")
			mutated := mutateProductionGBCDeltaFrameForTest(t, payload, testCase.mutate)
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1)
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("checksum-valid semantic delta rewrite %q returned %v, want error containing %q", testCase.name, err, testCase.wantError)
			}
		})
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceRejectsCurrentViewRegression(t *testing.T) {
	path, payload := writeProductionGBCNodeStateWAL(t)
	mutated := mutateProductionGBCDeltaFrameForTest(t, payload, func(delta *productionGBCNodeStateDeltaV1) {
		delta.CurrentView = 0
	})
	if err := os.WriteFile(path, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1); err == nil {
		t.Fatal("decoder accepted a delta that regressed CurrentView")
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceRejectsSubstitutedCheckpointSidecar(t *testing.T) {
	path, payload := writeProductionGBCNodeStateWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) < 3 || len(lines[0]) == 0 || len(lines[1]) == 0 {
		t.Fatalf("GBC WAL has %d lines, want checkpoint and delta", len(lines))
	}

	var checkpoint productionGBCNodeStateFrameV1
	if err := json.Unmarshal(lines[0], &checkpoint); err != nil {
		t.Fatalf("decode checkpoint fixture: %v", err)
	}
	if checkpoint.State == nil {
		t.Fatal("checkpoint fixture has no state")
	}
	checkpoint.State.CurrentView = 9
	checkpointBytes := marshalProductionGBCFrameForTest(t, checkpoint)
	checkpointPath := path + ".checkpoint.1"
	if err := os.WriteFile(checkpointPath, append(checkpointBytes, '\n'), 0o600); err != nil {
		t.Fatalf("write substituted checkpoint sidecar: %v", err)
	}
	// Leave only the post-checkpoint suffix in the main WAL, as a real
	// compaction would. The suffix has no independent predecessor digest, so
	// replay must still reject a sidecar whose state cannot extend it.
	if err := os.WriteFile(path, append(append([]byte(nil), lines[1]...), '\n'), 0o600); err != nil {
		t.Fatalf("write compacted WAL suffix: %v", err)
	}
	if _, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1); err == nil {
		t.Fatal("decoder accepted a substituted checkpoint sidecar")
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceAcceptsContiguousCheckpointCompaction(t *testing.T) {
	path, payload := writeProductionGBCNodeStateWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) < 3 || len(lines[0]) == 0 || len(lines[1]) == 0 {
		t.Fatalf("GBC WAL has %d lines, want checkpoint and delta", len(lines))
	}

	var first, second productionGBCNodeStateFrameV1
	if err := json.Unmarshal(lines[0], &first); err != nil {
		t.Fatalf("decode checkpoint fixture: %v", err)
	}
	if err := json.Unmarshal(lines[1], &second); err != nil {
		t.Fatalf("decode delta fixture: %v", err)
	}
	state, err := applyProductionGBCNodeStateFrameV1(nil, first)
	if err != nil {
		t.Fatalf("apply checkpoint fixture: %v", err)
	}
	state, err = applyProductionGBCNodeStateFrameV1(state, second)
	if err != nil {
		t.Fatalf("apply delta fixture: %v", err)
	}
	second.Sequence = 3
	second.Delta.CurrentView = 2
	checkpoint := productionGBCNodeStateFrameV1{Sequence: 2, Kind: productionGBCStateFrameCheckpointV1, State: state}
	if err := os.WriteFile(path+".checkpoint.2", append(marshalProductionGBCFrameForTest(t, checkpoint), '\n'), 0o600); err != nil {
		t.Fatalf("write compacted checkpoint sidecar: %v", err)
	}
	if err := os.WriteFile(path, append(marshalProductionGBCFrameForTest(t, second), '\n'), 0o600); err != nil {
		t.Fatalf("write contiguous compacted WAL suffix: %v", err)
	}
	events, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1)
	if err != nil {
		t.Fatalf("decode contiguous compacted WAL: %v", err)
	}
	if len(events) != 2 || events[0].Sequence != 2 || events[1].Sequence != 3 {
		t.Fatalf("decoded compacted events=%+v, want checkpoint sequence 2 and delta sequence 3", events)
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceRejectsInvalidSafetyHistories(t *testing.T) {
	_, payload := writeProductionGBCNodeStateWAL(t)
	cases := []struct {
		name      string
		wantError string
		mutate    func(*productionGBCNodeStateDeltaV1)
	}{
		{
			name:      "invalid signed-entry digest",
			wantError: "signed-entry",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendSignedEntries = []gbc.SignedEntryRecord{{Height: 1, Phase: gbc.AttestationPrepare, DigestHex: "00"}}
			},
		},
		{
			name:      "duplicate signed-entry record",
			wantError: "duplicate signed-entry",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				record := gbc.SignedEntryRecord{Height: 1, Phase: gbc.AttestationPrepare, DigestHex: strings.Repeat("11", sha256.Size)}
				delta.AppendSignedEntries = []gbc.SignedEntryRecord{record, record}
			},
		},
		{
			name:      "timeout lane",
			wantError: "timeout-vote",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.AppendTimeoutVotes = []gbc.DurableTimeoutVote{{Height: 1, DeploymentVersion: 1, Epoch: 1, ConfigID: 1, Lane: 0}}
			},
		},
		{
			name:      "pending historical prefix",
			wantError: "pending historical prefix",
			mutate: func(delta *productionGBCNodeStateDeltaV1) {
				delta.PendingHistoricalPrefix = &gbc.PendingHistoricalPrefixV1{}
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gbc-state.wal")
			mutated := mutateProductionGBCDeltaFrameForTest(t, payload, testCase.mutate)
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1)
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("invalid safety history %q returned %v, want error containing %q", testCase.name, err, testCase.wantError)
			}
		})
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceRejectsMalformedFrames(t *testing.T) {
	path, payload := writeProductionGBCNodeStateWAL(t)
	cases := []struct {
		name      string
		wantError string
		mutate    func([]byte) []byte
	}{
		{
			name:      "unterminated tail",
			wantError: "unterminated tail",
			mutate: func(raw []byte) []byte {
				return append(append([]byte(nil), raw...), []byte(`{"sequence":3`)...)
			},
		},
		{
			name:      "checksum tamper",
			wantError: "checksum",
			mutate: func(raw []byte) []byte {
				return bytes.Replace(raw, []byte(`"current_view":1`), []byte(`"current_view":9`), 1)
			},
		},
		{
			name:      "unknown frame field",
			wantError: "unknown GBC node-state frame field",
			mutate: func(raw []byte) []byte {
				return mutateProductionGBCFrameLine(raw, 1, func(line []byte) []byte {
					return append(line[:len(line)-1], []byte(`,"unknown":1}`)...)
				})
			},
		},
		{
			name:      "duplicate frame field",
			wantError: "duplicate object key",
			mutate: func(raw []byte) []byte {
				return mutateProductionGBCFrameLine(raw, 1, func(line []byte) []byte {
					return append(line[:len(line)-1], []byte(`,"sequence":2}`)...)
				})
			},
		},
		{
			name:      "null frame state",
			wantError: "must not be null",
			mutate: func(raw []byte) []byte {
				return mutateProductionGBCFrameFieldToNullForTest(t, raw, 0, "state")
			},
		},
		{
			name:      "trailing JSON",
			wantError: "more than one JSON value",
			mutate: func(raw []byte) []byte {
				return mutateProductionGBCFrameLine(raw, 1, func(line []byte) []byte {
					return append(append([]byte(nil), line...), []byte(` {}`)...)
				})
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := os.WriteFile(path, testCase.mutate(payload), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1)
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("malformed GBC frame %s returned %v, want error containing %q", testCase.name, err, testCase.wantError)
			}
		})
	}
}

func TestDecodeProductionGBCNodeStateSafetyTraceRejectsMissingCheckpointAndSequenceGap(t *testing.T) {
	path, payload := writeProductionGBCNodeStateWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) < 3 {
		t.Fatalf("GBC WAL has %d lines, want two frames", len(lines))
	}
	if err := os.WriteFile(path, append(append([]byte(nil), lines[1]...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1); err == nil || !strings.Contains(err.Error(), "expected 1") {
		t.Fatalf("delta without a checkpoint returned %v, want sequence error containing %q", err, "expected 1")
	}

	gap := mutateProductionGBCFrameForTest(t, payload, 1, func(frame *productionGBCNodeStateFrameV1) {
		frame.Sequence = 3
	})
	if err := os.WriteFile(path, gap, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionGBCNodeStateSafetyTraceV1(path, TraceSourceGBCNodeStateV1); err == nil || !strings.Contains(err.Error(), "expected 2") {
		t.Fatalf("sequence gap returned %v, want sequence error containing %q", err, "expected 2")
	}
}

func TestDecodeProductionStateSnapshotSafetyTraceReadsAtomicSnapshot(t *testing.T) {
	directory := t.TempDir()
	payload := []byte("exact committed state snapshot")
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 10, Epoch: 10, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: 0}
	stateRoot := reconfig.StateSnapshotRoot(payload)
	snapshot := reconfig.StateSnapshot{
		TransitionVersion: 2,
		OldConfigID:       10,
		NewConfigID:       11,
		CommittedHeight:   40,
		StateRoot:         stateRoot[:],
		TransitionDigest:  bytes.Repeat([]byte{0x31}, sha256.Size),
		OldDomain:         oldDomain,
		NewDomain:         newDomain,
		Payload:           payload,
	}
	digest := reconfig.StateSnapshotDigest(snapshot)
	name, err := reconfig.StateSnapshotFilename(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, name)
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}

	events, err := DecodeProductionStateSnapshotSafetyTraceV1(path, TraceSourceStateSnapshotV1)
	if err != nil {
		t.Fatalf("decode state snapshot: %v", err)
	}
	if len(events) != 1 || events[0].Kind != EventStateSyncVerified {
		t.Fatalf("decoded events=%+v, want one state-sync event", events)
	}
	if events[0].SourceJournal != string(TraceSourceStateSnapshotV1) {
		t.Fatalf("event source=%q, want %q", events[0].SourceJournal, TraceSourceStateSnapshotV1)
	}
	if want := sha256.Sum256(encoded); events[0].SourceFrameDigest != want {
		t.Fatalf("source frame digest=%x, want %x", events[0].SourceFrameDigest, want)
	}
	if err := events[0].Validate(); err != nil {
		t.Fatalf("decoded event is not canonical: %v", err)
	}
	var decoded reconfig.StateSnapshot
	if err := json.Unmarshal(events[0].Payload, &decoded); err != nil {
		t.Fatalf("decode state snapshot event payload: %v", err)
	}
	if !bytes.Equal(decoded.Payload, payload) || decoded.NewConfigID != 11 {
		t.Fatalf("decoded snapshot=%+v, want committed config 11 and payload", decoded)
	}
	if _, err := (ProductionStateSnapshotSafetyTraceDecoderV1{}).DecodeCanonicalSafetyTrace(path, TraceSourceStateSnapshotV1); err != nil {
		t.Fatalf("typed state snapshot decoder: %v", err)
	}
}

func TestDecodeProductionStateSnapshotSafetyTraceReadsV2Snapshot(t *testing.T) {
	snapshot := stateSnapshotForTraceTest()
	snapshot.CommittedBlockHash = bytes.Repeat([]byte{0x41}, sha256.Size)
	snapshot.SnapshotStart = 32
	snapshot.SnapshotEnd = snapshot.CommittedHeight
	snapshot.PredecessorPrefixDigest = bytes.Repeat([]byte{0x42}, sha256.Size)
	snapshot.RequestID = bytes.Repeat([]byte{0x43}, sha256.Size)
	digest := reconfig.StateSnapshotDigest(snapshot)
	name, err := reconfig.StateSnapshotFilename(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}

	events, err := DecodeStateSnapshotSafetyTraceV1(path, TraceSourceStateSnapshotV1)
	if err != nil {
		t.Fatalf("decode V2 state snapshot: %v", err)
	}
	if len(events) != 1 || events[0].Kind != EventStateSyncVerified {
		t.Fatalf("decoded events=%+v, want one V2 state-sync event", events)
	}
	var decoded reconfig.StateSnapshot
	if err := json.Unmarshal(events[0].Payload, &decoded); err != nil {
		t.Fatalf("decode V2 state snapshot event payload: %v", err)
	}
	if len(decoded.CommittedBlockHash) != sha256.Size || decoded.SnapshotStart != 32 || decoded.SnapshotEnd != 40 || len(decoded.RequestID) != sha256.Size {
		t.Fatalf("decoded V2 snapshot=%+v, want complete V2 binding", decoded)
	}
}

func TestDecodeProductionStateSnapshotSafetyTraceRejectsMalformedAndSubstitutedSnapshots(t *testing.T) {
	snapshot := stateSnapshotForTraceTest()
	digest := reconfig.StateSnapshotDigest(snapshot)
	name, err := reconfig.StateSnapshotFilename(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func([]byte) []byte
		path   func(string) string
	}{
		{name: "empty", mutate: func([]byte) []byte { return nil }},
		{name: "trailing JSON", mutate: func(raw []byte) []byte { return append(append([]byte(nil), raw...), []byte(`{}`)...) }},
		{name: "noncanonical whitespace", mutate: func(raw []byte) []byte { return append([]byte{' '}, raw...) }},
		{name: "unknown field", mutate: func(raw []byte) []byte { return appendJSONBeforeObjectEnd(raw, `,"unknown":true`) }},
		{name: "duplicate field", mutate: func(raw []byte) []byte { return appendJSONBeforeObjectEnd(raw, `,"transition_version":2`) }},
		{name: "null field", mutate: func(raw []byte) []byte { return mutateProductionSnapshotFieldToNull(raw, "state_root") }},
		{name: "invalid root", mutate: func(raw []byte) []byte {
			var candidate reconfig.StateSnapshot
			if err := json.Unmarshal(raw, &candidate); err != nil {
				t.Fatalf("decode test snapshot: %v", err)
			}
			candidate.StateRoot = bytes.Repeat([]byte{0xff}, sha256.Size)
			mutated, marshalErr := json.Marshal(candidate)
			if marshalErr != nil {
				t.Fatalf("marshal invalid test snapshot: %v", marshalErr)
			}
			return mutated
		}},
		{name: "digest filename substitution", mutate: func(raw []byte) []byte { return append([]byte(nil), raw...) }, path: func(path string) string { return filepath.Join(filepath.Dir(path), "state-snapshot-substituted.json") }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			if testCase.path != nil {
				path = testCase.path(path)
			}
			if err := os.WriteFile(path, testCase.mutate(encoded), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeProductionStateSnapshotSafetyTraceV1(path, TraceSourceStateSnapshotV1); err == nil {
				t.Fatalf("malformed or substituted state snapshot %s was accepted", testCase.name)
			}
		})
	}
}

func TestDecodeProductionConsensusSafetyTraceReadsDurableLockQCsAndDecisions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-0-safety.jsonl")
	domain := types.SigningDomain{DeploymentVersion: 7, ConfigID: 1, Epoch: 1, Lane: 0}
	store, err := hotstuff.NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(9, domain); err != nil {
		t.Fatalf("initialize safety genesis: %v", err)
	}
	proposalDigest := sha256.Sum256([]byte("proposal"))
	if err := store.ReserveStatement(domain, types.SigningPurposeProposal, 2, proposalDigest[:]); err != nil {
		t.Fatalf("reserve proposal: %v", err)
	}
	high := consensusSafetyQCForTraceTest(domain, 5, "high")
	locked := consensusSafetyQCForTraceTest(domain, 4, "locked")
	commit := consensusSafetyQCForTraceTest(domain, 3, "commit")
	if err := store.AdvanceQCs(domain, high, locked, commit, 10); err != nil {
		t.Fatalf("advance durable QCs: %v", err)
	}

	events, err := DecodeProductionConsensusSafetyTraceV1(path, TraceSourceConsensusSafetyV1)
	if err != nil {
		t.Fatalf("decode consensus safety journal: %v", err)
	}
	wantKinds := []EventKind{EventInitialized, EventProposalAccepted, EventDecisionCommitted}
	if len(events) != len(wantKinds) {
		t.Fatalf("decoded %d events=%+v, want %d", len(events), events, len(wantKinds))
	}
	for index, event := range events {
		if event.Kind != wantKinds[index] || event.Sequence != uint64(index+1) {
			t.Fatalf("event %d=%+v, want sequence=%d kind=%q", index, event, index+1, wantKinds[index])
		}
		if event.SourceJournal != string(TraceSourceConsensusSafetyV1) {
			t.Fatalf("event %d source=%q, want %q", index, event.SourceJournal, TraceSourceConsensusSafetyV1)
		}
		if err := event.Validate(); err != nil {
			t.Fatalf("event %d is not canonical: %v", index, err)
		}
	}
	var state hotstuff.ConsensusSafetyState
	if err := json.Unmarshal(events[2].Payload, &state); err != nil {
		t.Fatalf("decode safety event payload: %v", err)
	}
	if state.HighQC == nil || state.LockedQC == nil || state.CommitQC == nil || state.LockedQC.View != 4 || state.LastCommittedHeight != 10 {
		t.Fatalf("decoded safety state=%+v, want durable lock/QC/commit state", state)
	}
	if _, err := (ProductionConsensusSafetyTraceDecoderV1{}).DecodeCanonicalSafetyTrace(path, TraceSourceConsensusSafetyV1); err != nil {
		t.Fatalf("typed consensus safety decoder: %v", err)
	}
}

func TestDecodeProductionStartupDecisionSafetyTraceRejectsMalformedFrames(t *testing.T) {
	path, payload := writeProductionStartupDecisionWAL(t, 0x41, hotstuff.StartupDecisionFenced)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) != 2 || len(lines[0]) == 0 || len(lines[1]) != 0 {
		t.Fatalf("unexpected startup decision WAL framing: %q", payload)
	}
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "checksum tamper",
			mutate: func(raw []byte) []byte {
				mutated := append([]byte(nil), raw...)
				marker := []byte(`"checksum_hex":"`)
				index := bytes.Index(mutated, marker)
				if index < 0 {
					t.Fatalf("startup decision frame has no checksum field")
				}
				position := index + len(marker)
				if mutated[position] == 'f' {
					mutated[position] = 'e'
				} else {
					mutated[position] = 'f'
				}
				return mutated
			},
		},
		{
			name: "unterminated tail",
			mutate: func(raw []byte) []byte {
				return raw[:len(raw)-1]
			},
		},
		{
			name: "noncanonical whitespace",
			mutate: func(raw []byte) []byte {
				return append([]byte{' '}, raw...)
			},
		},
		{
			name: "unknown frame field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"unknown":true`)
			},
		},
		{
			name: "duplicate frame field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"sequence":1`)
			},
		},
		{
			name: "unknown record field",
			mutate: func(raw []byte) []byte {
				return appendJSONIntoNestedObject(raw, "record", `,"unknown":true`)
			},
		},
		{
			name: "null required record field",
			mutate: func(raw []byte) []byte {
				mutated := bytes.Replace(raw, []byte(`"vector_digest":`), []byte(`"vector_digest":null,"_removed":`), 1)
				if bytes.Equal(mutated, raw) {
					t.Fatalf("startup decision frame has no vector_digest field")
				}
				marker := []byte(`,"_removed":`)
				index := bytes.Index(mutated, marker)
				if index < 0 {
					t.Fatalf("temporary startup decision mutation marker missing")
				}
				valueStart := index + len(marker)
				valueEnd := valueStart
				for valueEnd < len(mutated) && mutated[valueEnd] != ',' && mutated[valueEnd] != '}' {
					valueEnd++
				}
				return append(mutated[:index], mutated[valueEnd:]...)
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			mutated := testCase.mutate(append([]byte(nil), lines[0]...))
			if testCase.name == "unterminated tail" {
				mutated = testCase.mutate(append([]byte(nil), payload...))
			}
			if err := os.WriteFile(path, append(mutated, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			if testCase.name == "unterminated tail" {
				if err := os.WriteFile(path, mutated, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := DecodeProductionStartupDecisionSafetyTraceV1(path, TraceSourceStartupDecisionV1); err == nil {
				t.Fatalf("malformed startup decision frame %s was accepted", testCase.name)
			}
		})
	}
}

func TestDecodeProductionStartupDecisionSafetyTraceRejectsDuplicateAndConflictingHistory(t *testing.T) {
	path, payload := writeProductionStartupDecisionWAL(t, 0x51, hotstuff.StartupDecisionFenced)
	lines := bytes.Split(payload, []byte{'\n'})
	var duplicate productionStartupDecisionFrameV1
	if err := json.Unmarshal(lines[0], &duplicate); err != nil {
		t.Fatal(err)
	}
	duplicate.Sequence = 2
	duplicateBytes := marshalProductionStartupDecisionFrameForTest(t, duplicate)
	duplicateWAL := append(append([]byte(nil), payload[:len(payload)-1]...), duplicateBytes...)
	duplicateWAL = append(duplicateWAL, '\n')
	if err := os.WriteFile(path, duplicateWAL, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionStartupDecisionSafetyTraceV1(path, TraceSourceStartupDecisionV1); err == nil {
		t.Fatal("duplicate startup decision record was accepted")
	}

	path, payload = writeProductionStartupDecisionWAL(t, 0x61, hotstuff.StartupDecisionFenced)
	lines = bytes.Split(payload, []byte{'\n'})
	var conflict productionStartupDecisionFrameV1
	if err := json.Unmarshal(lines[0], &conflict); err != nil {
		t.Fatal(err)
	}
	conflict.Sequence = 2
	conflict.Record.InstalledRank++
	conflict.Record.RecordDigest = hotstuff.ComputeStartupDecisionRecordDigest(conflict.Record)
	conflictBytes := marshalProductionStartupDecisionFrameForTest(t, conflict)
	conflictWAL := append(append([]byte(nil), payload[:len(payload)-1]...), conflictBytes...)
	conflictWAL = append(conflictWAL, '\n')
	if err := os.WriteFile(path, conflictWAL, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionStartupDecisionSafetyTraceV1(path, TraceSourceStartupDecisionV1); err == nil {
		t.Fatal("conflicting startup decision record was accepted")
	}
}

func TestDecodeProductionActivationSafetyTraceReadsDurableWAL(t *testing.T) {
	path, _ := writeProductionActivationWAL(t, 1)
	events, err := DecodeProductionActivationSafetyTraceV1(path, TraceSourceActivationV1)
	if err != nil {
		t.Fatalf("decode activation WAL: %v", err)
	}
	if len(events) != 1 || events[0].Kind != EventActivationInstalled {
		t.Fatalf("decoded events=%+v, want one activation event", events)
	}
	if events[0].SourceJournal != string(TraceSourceActivationV1) {
		t.Fatalf("event source=%q, want %q", events[0].SourceJournal, TraceSourceActivationV1)
	}
	if err := events[0].Validate(); err != nil {
		t.Fatalf("decoded event is not canonical: %v", err)
	}
	var record reconfig.ActivationRecord
	if err := json.Unmarshal(events[0].Payload, &record); err != nil {
		t.Fatalf("decode activation event payload: %v", err)
	}
	if record.TransitionVersion != 1 || record.NewConfigID != 2 {
		t.Fatalf("decoded activation record=%+v, want transition 1 to config 2", record)
	}
	if _, err := (ProductionActivationSafetyTraceDecoderV1{}).DecodeCanonicalSafetyTrace(path, TraceSourceActivationV1); err != nil {
		t.Fatalf("typed activation decoder: %v", err)
	}
}

func TestDecodeProductionActivationSafetyTraceRejectsMalformedFrames(t *testing.T) {
	path, payload := writeProductionActivationWAL(t, 1)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) != 2 || len(lines[0]) == 0 || len(lines[1]) != 0 {
		t.Fatalf("unexpected activation WAL framing: %q", payload)
	}
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "checksum tamper",
			mutate: func(raw []byte) []byte {
				mutated := append([]byte(nil), raw...)
				marker := []byte(`"checksum_hex":"`)
				index := bytes.Index(mutated, marker)
				if index < 0 {
					t.Fatalf("activation frame has no checksum field")
				}
				position := index + len(marker)
				if mutated[position] == 'f' {
					mutated[position] = 'e'
				} else {
					mutated[position] = 'f'
				}
				return mutated
			},
		},
		{
			name: "unterminated tail",
			mutate: func(raw []byte) []byte {
				return raw[:len(raw)-1]
			},
		},
		{
			name: "noncanonical whitespace",
			mutate: func(raw []byte) []byte {
				return append([]byte{' '}, raw...)
			},
		},
		{
			name: "unknown frame field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"unknown":true`)
			},
		},
		{
			name: "duplicate frame field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"sequence":1`)
			},
		},
		{
			name: "unknown record field",
			mutate: func(raw []byte) []byte {
				return appendJSONIntoNestedObject(raw, "record", `,"unknown":true`)
			},
		},
		{
			name: "null required record field",
			mutate: func(raw []byte) []byte {
				mutated := bytes.Replace(raw, []byte(`"activation_digest":`), []byte(`"activation_digest":null,"_removed":`), 1)
				if bytes.Equal(mutated, raw) {
					t.Fatalf("activation frame has no activation_digest field")
				}
				marker := []byte(`,"_removed":`)
				index := bytes.Index(mutated, marker)
				if index < 0 {
					t.Fatalf("temporary activation mutation marker missing")
				}
				valueStart := index + len(marker)
				valueEnd := valueStart
				for valueEnd < len(mutated) && mutated[valueEnd] != ',' && mutated[valueEnd] != '}' {
					valueEnd++
				}
				return append(mutated[:index], mutated[valueEnd:]...)
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			mutated := testCase.mutate(append([]byte(nil), lines[0]...))
			if testCase.name == "unterminated tail" {
				mutated = testCase.mutate(append([]byte(nil), payload...))
			}
			if err := os.WriteFile(path, append(mutated, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
			if testCase.name == "unterminated tail" {
				if err := os.WriteFile(path, mutated, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := DecodeProductionActivationSafetyTraceV1(path, TraceSourceActivationV1); err == nil {
				t.Fatalf("malformed activation frame %s was accepted", testCase.name)
			}
		})
	}
}

func TestDecodeProductionActivationSafetyTraceRejectsNonMonotoneHistory(t *testing.T) {
	path, payload := writeProductionActivationWAL(t, 2)
	lines := bytes.Split(payload, []byte{'\n'})
	var second productionActivationFrameV1
	if err := json.Unmarshal(lines[1], &second); err != nil {
		t.Fatal(err)
	}
	second.Sequence = 2
	second.Record.OldConfigID++
	second.Record.NewConfigID++
	second.Record.KeyDomain.ConfigID++
	second.Record.KeyDomain.Epoch++
	second.Record.Installed.ID = second.Record.NewConfigID
	second.Record.Installed.Domain = second.Record.KeyDomain
	secondBytes := marshalProductionActivationFrameForTest(t, second)
	bad := append(append([]byte(nil), payload[:len(payload)-1]...), secondBytes...)
	bad = append(bad, '\n')
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionActivationSafetyTraceV1(path, TraceSourceActivationV1); err == nil {
		t.Fatal("non-monotone activation history was accepted")
	}
}

func TestDecodeProductionApplicationReceiptSafetyTraceRejectsMalformedFrames(t *testing.T) {
	path, payload := writeProductionApplicationReceiptWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) != 3 || len(lines[0]) == 0 || len(lines[1]) == 0 || len(lines[2]) != 0 {
		t.Fatalf("unexpected application WAL framing: %q", payload)
	}
	cases := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{
			name: "checksum tamper",
			mutate: func(raw []byte) []byte {
				mutated := append([]byte(nil), raw...)
				marker := []byte(`"checksum_hex":"`)
				index := bytes.Index(mutated, marker)
				if index < 0 {
					t.Fatalf("application frame has no checksum field")
				}
				position := index + len(marker)
				if mutated[position] == 'f' {
					mutated[position] = 'e'
				} else {
					mutated[position] = 'f'
				}
				return mutated
			},
		},
		{
			name: "unterminated tail",
			mutate: func(raw []byte) []byte {
				return raw[:len(raw)-1]
			},
		},
		{
			name: "noncanonical whitespace",
			mutate: func(raw []byte) []byte {
				return append([]byte{' '}, raw...)
			},
		},
		{
			name: "unknown frame field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"unknown":true`)
			},
		},
		{
			name: "duplicate frame field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"sequence":1`)
			},
		},
		{
			name: "unknown receipt field",
			mutate: func(raw []byte) []byte {
				return appendJSONIntoNestedObject(raw, "receipt", `,"unknown":true`)
			},
		},
		{
			name: "null required receipt field",
			mutate: func(raw []byte) []byte {
				mutated := bytes.Replace(raw, []byte(`"pre_state_root":`), []byte(`"pre_state_root":null,"_removed":`), 1)
				if bytes.Equal(mutated, raw) {
					t.Fatalf("application frame has no pre_state_root field")
				}
				// Replace the temporary field with the original value, leaving the
				// required field explicitly null and the frame otherwise parseable.
				colon := bytes.Index(mutated, []byte(`,"_removed":`))
				if colon < 0 {
					t.Fatalf("temporary mutation marker missing")
				}
				valueStart := colon + len(`,"_removed":`)
				valueEnd := valueStart
				for valueEnd < len(mutated) && mutated[valueEnd] != ',' && mutated[valueEnd] != '}' {
					valueEnd++
				}
				return append(mutated[:colon], mutated[valueEnd:]...)
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			mutated := append(testCase.mutate(lines[0]), '\n')
			if testCase.name == "unterminated tail" {
				mutated = testCase.mutate(append([]byte(nil), payload...))
			}
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeProductionApplicationReceiptSafetyTraceV1(path, TraceSourceV1("application")); err == nil {
				t.Fatalf("malformed application frame %s was accepted", testCase.name)
			}
		})
	}
}

func TestDecodeProductionApplicationReceiptSafetyTraceRejectsReorderedAndInvalidTransitions(t *testing.T) {
	path, payload := writeProductionApplicationReceiptWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	reordered := append(append(append([]byte(nil), lines[1]...), '\n'), lines[0]...)
	reordered = append(reordered, '\n')
	if err := os.WriteFile(path, reordered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionApplicationReceiptSafetyTraceV1(path, TraceSourceV1("application")); err == nil {
		t.Fatal("reordered application receipt frames were accepted")
	}

	// A second terminal receipt at the same rank is a conflicting replay, even
	// when its frame checksum and receipt digest are internally valid.
	path, payload = writeProductionApplicationReceiptWAL(t)
	lines = bytes.Split(payload, []byte{'\n'})
	var committed productionApplicationReceiptFrameV1
	if err := json.Unmarshal(lines[1], &committed); err != nil {
		t.Fatal(err)
	}
	committed.Sequence = 3
	second := marshalProductionApplicationReceiptFrameForTest(t, committed)
	duplicateTerminal := append(append(append([]byte(nil), payload[:len(payload)-1]...), second...), '\n')
	if err := os.WriteFile(path, duplicateTerminal, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionApplicationReceiptSafetyTraceV1(path, TraceSourceV1("application")); err == nil {
		t.Fatal("duplicate terminal application receipt was accepted")
	}

	// Once rank one is terminal, a validly checksummed rank three receipt must
	// not skip the missing rank-two application boundary.
	path = filepath.Join(t.TempDir(), "application-gap.wal")
	firstBlock := types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x70}, sha256.Size)}
	secondBlock := types.Block{Height: 3, Hash: bytes.Repeat([]byte{0x71}, sha256.Size)}
	first := hotstuff.ApplicationReceipt{
		FormatVersion: hotstuff.ApplicationReceiptFormatVersion,
		Rank:          1,
		BlockHeight:   firstBlock.Height,
		BlockHash:     firstBlock.Hash,
		Status:        hotstuff.ApplicationReceiptCommitted,
		PreStateRoot:  bytes.Repeat([]byte{0x62}, sha256.Size),
		PostStateRoot: bytes.Repeat([]byte{0x63}, sha256.Size),
	}.WithDigest()
	third := hotstuff.ApplicationReceipt{
		FormatVersion: hotstuff.ApplicationReceiptFormatVersion,
		Rank:          3,
		BlockHeight:   secondBlock.Height,
		BlockHash:     secondBlock.Hash,
		Status:        hotstuff.ApplicationReceiptCommitted,
		PreStateRoot:  bytes.Repeat([]byte{0x64}, sha256.Size),
		PostStateRoot: bytes.Repeat([]byte{0x65}, sha256.Size),
	}.WithDigest()
	gap := append(marshalProductionApplicationReceiptFrameForTest(t, productionApplicationReceiptFrameV1{Sequence: 1, Receipt: first}), '\n')
	gap = append(gap, marshalProductionApplicationReceiptFrameForTest(t, productionApplicationReceiptFrameV1{Sequence: 2, Receipt: third})...)
	gap = append(gap, '\n')
	if err := os.WriteFile(path, gap, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProductionApplicationReceiptSafetyTraceV1(path, TraceSourceV1("application")); err == nil {
		t.Fatal("application receipt rank gap was accepted")
	}
}

func writeProductionApplicationReceiptWAL(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "application.wal")
	application, err := hotstuff.NewFileDurableApplication(path)
	if err != nil {
		t.Fatal(err)
	}
	block := types.Block{Height: 1, Hash: bytes.Repeat([]byte{0x52}, sha256.Size)}
	preStateRoot := bytes.Repeat([]byte{0x61}, sha256.Size)
	prepared, err := application.PrepareOrdered(1, &block, preStateRoot)
	if err != nil {
		t.Fatalf("prepare application receipt: %v", err)
	}
	if _, err := application.CompareAndApply(1, &block, prepared); err != nil {
		t.Fatalf("commit application receipt: %v", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, payload
}

func writeProductionGBCNodeStateWAL(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gbc-state.wal")
	store, err := gbc.NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	committee, err := gbc.NewCommitteeConfig(1, []uint64{1, 2, 3, 4}, 1, nil)
	if err != nil {
		t.Fatalf("construct GBC test committee: %v", err)
	}
	state := gbc.NodeState{
		FormatVersion:           5,
		NodeID:                  1,
		DeploymentVersion:       1,
		Epoch:                   1,
		CurrentCommitteeVersion: committee.Version,
		Committees: []gbc.PersistedCommittee{{
			Version:          committee.Version,
			MemberIDs:        append([]uint64(nil), committee.MemberIDs...),
			Faults:           committee.Faults,
			Quorum:           committee.Quorum,
			GenesisDigestHex: hex.EncodeToString(committee.GenesisDigest),
		}},
	}
	checkpoint := productionGBCNodeStateFrameV1{Sequence: 1, Kind: productionGBCStateFrameCheckpointV1, State: &state}
	canonicalPayload, err := productionGBCNodeStateChecksumPayloadV1(checkpoint)
	if err != nil {
		t.Fatalf("marshal GBC checkpoint checksum payload: %v", err)
	}
	digest := sha256.Sum256(canonicalPayload)
	checkpoint.ChecksumHex = hex.EncodeToString(digest[:])
	encodedCheckpoint, err := json.Marshal(checkpoint)
	if err != nil {
		t.Fatalf("marshal GBC checkpoint: %v", err)
	}
	if err := os.WriteFile(path, append(encodedCheckpoint, '\n'), 0o600); err != nil {
		t.Fatalf("write GBC checkpoint: %v", err)
	}
	state.CurrentView = 1
	if err := store.Save(state); err != nil {
		t.Fatalf("save GBC delta: %v", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, payload
}

func mutateProductionGBCFrameLine(payload []byte, lineIndex int, mutate func([]byte) []byte) []byte {
	lines := bytes.Split(payload, []byte{'\n'})
	if lineIndex < 0 || lineIndex >= len(lines) {
		return append([]byte(nil), payload...)
	}
	lines[lineIndex] = mutate(lines[lineIndex])
	return bytes.Join(lines, []byte{'\n'})
}

func mutateProductionGBCFrameFieldToNullForTest(t *testing.T, payload []byte, lineIndex int, field string) []byte {
	t.Helper()
	lines := bytes.Split(payload, []byte{'\n'})
	if lineIndex < 0 || lineIndex >= len(lines)-1 || len(lines[lineIndex]) == 0 {
		t.Fatalf("GBC WAL has no complete frame at line %d", lineIndex+1)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(lines[lineIndex], &fields); err != nil {
		t.Fatalf("decode GBC frame for null-field mutation: %v", err)
	}
	if _, ok := fields[field]; !ok {
		t.Fatalf("GBC frame has no field %q", field)
	}
	fields[field] = json.RawMessage("null")
	encoded, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal GBC frame with null field: %v", err)
	}
	lines[lineIndex] = encoded
	return bytes.Join(lines, []byte{'\n'})
}

func persistedGBCCommitteeForTraceTest(t *testing.T, version uint64, memberIDs []uint64) gbc.PersistedCommittee {
	t.Helper()
	committee, err := gbc.NewCommitteeConfig(version, memberIDs, 1, nil)
	if err != nil {
		t.Fatalf("construct GBC successor committee: %v", err)
	}
	return gbc.PersistedCommittee{
		Version:          committee.Version,
		MemberIDs:        append([]uint64(nil), committee.MemberIDs...),
		Faults:           committee.Faults,
		Quorum:           committee.Quorum,
		GenesisDigestHex: hex.EncodeToString(committee.GenesisDigest),
	}
}

func mutateProductionGBCFrameForTest(t *testing.T, payload []byte, lineIndex int, mutate func(*productionGBCNodeStateFrameV1)) []byte {
	t.Helper()
	lines := bytes.Split(payload, []byte{'\n'})
	if lineIndex < 0 || lineIndex >= len(lines)-1 || len(lines[lineIndex]) == 0 {
		t.Fatalf("GBC WAL has no complete frame at line %d", lineIndex+1)
	}
	var frame productionGBCNodeStateFrameV1
	if err := json.Unmarshal(lines[lineIndex], &frame); err != nil {
		t.Fatalf("decode GBC test frame: %v", err)
	}
	mutate(&frame)
	canonicalPayload, err := productionGBCNodeStateChecksumPayloadV1(frame)
	if err != nil {
		t.Fatalf("marshal GBC frame checksum payload: %v", err)
	}
	digest := sha256.Sum256(canonicalPayload)
	frame.ChecksumHex = hex.EncodeToString(digest[:])
	encoded, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal GBC test frame: %v", err)
	}
	lines[lineIndex] = encoded
	return bytes.Join(lines, []byte{'\n'})
}

func marshalProductionGBCFrameForTest(t *testing.T, frame productionGBCNodeStateFrameV1) []byte {
	t.Helper()
	canonicalPayload, err := productionGBCNodeStateChecksumPayloadV1(frame)
	if err != nil {
		t.Fatalf("marshal GBC test frame checksum payload: %v", err)
	}
	digest := sha256.Sum256(canonicalPayload)
	frame.ChecksumHex = hex.EncodeToString(digest[:])
	encoded, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal GBC test frame: %v", err)
	}
	return encoded
}

func mutateProductionGBCDeltaFrameForTest(t *testing.T, payload []byte, mutate func(*productionGBCNodeStateDeltaV1)) []byte {
	t.Helper()
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) < 3 || len(lines[1]) == 0 {
		t.Fatalf("GBC WAL has no complete seq2 delta frame")
	}
	var frame productionGBCNodeStateFrameV1
	if err := json.Unmarshal(lines[1], &frame); err != nil {
		t.Fatalf("decode GBC delta test frame: %v", err)
	}
	if frame.Kind != productionGBCStateFrameDeltaV1 || frame.Delta == nil {
		t.Fatalf("GBC test frame kind=%q delta=%v, want delta", frame.Kind, frame.Delta != nil)
	}
	mutate(frame.Delta)
	canonicalPayload, err := productionGBCNodeStateChecksumPayloadV1(frame)
	if err != nil {
		t.Fatalf("marshal GBC delta checksum payload: %v", err)
	}
	digest := sha256.Sum256(canonicalPayload)
	frame.ChecksumHex = hex.EncodeToString(digest[:])
	lines[1], err = json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal GBC delta test frame: %v", err)
	}
	return bytes.Join(lines, []byte{'\n'})
}

func marshalProductionApplicationReceiptFrameForTest(t *testing.T, frame productionApplicationReceiptFrameV1) []byte {
	t.Helper()
	payload, err := json.Marshal(productionApplicationReceiptFramePayloadV1{Sequence: frame.Sequence, Receipt: frame.Receipt})
	if err != nil {
		t.Fatalf("marshal application receipt payload: %v", err)
	}
	digest := sha256.Sum256(payload)
	frame.ChecksumHex = hex.EncodeToString(digest[:])
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal application receipt frame: %v", err)
	}
	return raw
}

func writeProductionStartupDecisionWAL(t *testing.T, vectorByte byte, disposition hotstuff.StartupDecisionDisposition) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "startup-decision.wal")
	store, err := hotstuff.NewFileStartupDecisionStore(path)
	if err != nil {
		t.Fatal(err)
	}
	record := startupDecisionRecordForTest(vectorByte, disposition)
	if err := store.Append(record); err != nil {
		t.Fatalf("append startup decision: %v", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, payload
}

func startupDecisionRecordForTest(vectorByte byte, disposition hotstuff.StartupDecisionDisposition) hotstuff.StartupDecisionRecordV1 {
	record := hotstuff.StartupDecisionRecordV1{
		FormatVersion:           hotstuff.StartupDecisionRecordFormatVersion,
		VectorDigest:            bytes.Repeat([]byte{vectorByte}, sha256.Size),
		Disposition:             disposition,
		FenceCode:               "test-fence",
		OrdererNextRank:         0,
		InstalledRank:           2,
		GBCPrefixDigest:         bytes.Repeat([]byte{vectorByte + 1}, sha256.Size),
		LanePrefixDigest:        bytes.Repeat([]byte{vectorByte + 2}, sha256.Size),
		SafetyStateDigest:       bytes.Repeat([]byte{vectorByte + 3}, sha256.Size),
		ActivationHistoryDigest: bytes.Repeat([]byte{vectorByte + 4}, sha256.Size),
		RecoveredAckDigest:      bytes.Repeat([]byte{vectorByte + 5}, sha256.Size),
	}
	if disposition == hotstuff.StartupDecisionReady {
		record.FenceCode = ""
		record.OrdererNextRank = 3
	}
	record.RecordDigest = hotstuff.ComputeStartupDecisionRecordDigest(record)
	return record
}

func marshalProductionStartupDecisionFrameForTest(t *testing.T, frame productionStartupDecisionFrameV1) []byte {
	t.Helper()
	payload, err := json.Marshal(productionStartupDecisionFramePayloadV1{Sequence: frame.Sequence, Record: frame.Record})
	if err != nil {
		t.Fatalf("marshal startup decision payload: %v", err)
	}
	digest := sha256.Sum256(payload)
	frame.ChecksumHex = hex.EncodeToString(digest[:])
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal startup decision frame: %v", err)
	}
	return raw
}

func writeProductionActivationWAL(t *testing.T, records int) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "activation.wal")
	store, err := reconfig.NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	first := activationRecordForTest(1)
	if err := store.CompareAndInstall(0, first); err != nil {
		t.Fatalf("append first activation record: %v", err)
	}
	if records > 1 {
		second := activationRecordForTest(2)
		if err := store.CompareAndInstall(1, second); err != nil {
			t.Fatalf("append second activation record: %v", err)
		}
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, payload
}

func activationRecordForTest(transitionVersion uint64) reconfig.ActivationRecord {
	newConfigID := transitionVersion + 1
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: newConfigID, Epoch: newConfigID, Lane: 0}
	installed := reconfig.InstalledConfiguration{
		Version: transitionVersion,
		ID:      newConfigID,
		Domain:  domain,
		Members: []uint64{1},
		Budget:  reconfig.CertifiedFaultBudget{Value: 0, Version: transitionVersion},
	}
	record := reconfig.ActivationRecord{
		FormatVersion:     2,
		TransitionVersion: transitionVersion,
		OldConfigID:       newConfigID - 1,
		NewConfigID:       newConfigID,
		ActivationDigest:  bytes.Repeat([]byte{byte(0x71 + transitionVersion)}, sha256.Size),
		GBCHeight:         transitionVersion,
		StateRoot:         bytes.Repeat([]byte{byte(0x81 + transitionVersion)}, sha256.Size),
		SnapshotDigest:    bytes.Repeat([]byte{byte(0x91 + transitionVersion)}, sha256.Size),
		KeyDomain:         domain,
		BudgetDigest:      bytes.Repeat([]byte{byte(0xa1 + transitionVersion)}, sha256.Size),
		Installed:         installed,
	}
	return record
}

func marshalProductionActivationFrameForTest(t *testing.T, frame productionActivationFrameV1) []byte {
	t.Helper()
	payload, err := json.Marshal(productionActivationFramePayloadV1{Sequence: frame.Sequence, Record: frame.Record})
	if err != nil {
		t.Fatalf("marshal activation payload: %v", err)
	}
	digest := sha256.Sum256(payload)
	frame.ChecksumHex = hex.EncodeToString(digest[:])
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal activation frame: %v", err)
	}
	return raw
}

func stateSnapshotForTraceTest() reconfig.StateSnapshot {
	payload := []byte("exact committed state snapshot")
	stateRoot := reconfig.StateSnapshotRoot(payload)
	return reconfig.StateSnapshot{
		TransitionVersion: 2,
		OldConfigID:       10,
		NewConfigID:       11,
		CommittedHeight:   40,
		StateRoot:         stateRoot[:],
		TransitionDigest:  bytes.Repeat([]byte{0x31}, sha256.Size),
		OldDomain:         types.SigningDomain{DeploymentVersion: 1, ConfigID: 10, Epoch: 10, Lane: 0},
		NewDomain:         types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: 0},
		Payload:           payload,
	}
}

func consensusSafetyQCForTraceTest(domain types.SigningDomain, view uint64, label string) *types.QuorumCertificate {
	digest := sha256.Sum256([]byte(label))
	qc := types.NewQuorumCertificateForDomain(digest[:], view, domain, types.PhasePrepare)
	qc.Signatures = map[uint64][]byte{1: []byte("signature")}
	qc.NumSignatures = 1
	return qc
}

func mutateProductionSnapshotFieldToNull(raw []byte, field string) []byte {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return append([]byte(nil), raw...)
	}
	object[field] = json.RawMessage("null")
	mutated, err := json.Marshal(object)
	if err != nil {
		return append([]byte(nil), raw...)
	}
	return mutated
}

func appendJSONIntoNestedObject(line []byte, fieldName string, suffix string) []byte {
	marker := []byte(`"` + fieldName + `":{`)
	start := bytes.Index(line, marker)
	if start < 0 {
		return append([]byte(nil), line...)
	}
	objectStart := start + len(marker)
	objectEnd := bytes.IndexByte(line[objectStart:], '}')
	if objectEnd < 0 {
		return append([]byte(nil), line...)
	}
	objectEnd += objectStart
	mutated := append([]byte(nil), line[:objectEnd]...)
	mutated = append(mutated, suffix...)
	mutated = append(mutated, line[objectEnd:]...)
	return mutated
}
