package refinement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestDecodeLaneBlockSafetyTraceReadsProductionStorageWAL(t *testing.T) {
	path, _, _, _ := writeProductionLaneWAL(t)

	source := TraceSourceV1("lane-2")
	events, err := DecodeLaneBlockSafetyTraceWithSource(path, source)
	if err != nil {
		t.Fatalf("decode production lane WAL: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("decoded %d events, want put and commit", len(events))
	}
	if events[0].Kind != EventProposalAccepted || events[1].Kind != EventDecisionCommitted {
		t.Fatalf("decoded kinds=%q,%q, want proposal_accepted,decision_committed", events[0].Kind, events[1].Kind)
	}
	for index, event := range events {
		if event.SourceJournal != source.String() {
			t.Fatalf("event %d source=%q, want %q", index, event.SourceJournal, source)
		}
		if err := event.Validate(); err != nil {
			t.Fatalf("event %d is not canonical: %v", index, err)
		}
	}
}

func TestDecodeLaneBlockSafetyTraceUsesTypedJournalAdapter(t *testing.T) {
	path, _, _, _ := writeProductionLaneWAL(t)
	source := TraceSourceV1("lane-2")
	merged, err := DecodeAndMergeCanonicalSafetyTracesV1(CanonicalSafetyJournalV1{
		Path:    path,
		Source:  source,
		Decoder: LaneBlockSafetyTraceDecoderV1{},
	})
	if err != nil {
		t.Fatalf("decode lane/block journal through typed adapter: %v", err)
	}
	if len(merged) != 2 || merged[0].SourceJournal != source.String() || merged[1].SourceJournal != source.String() {
		t.Fatalf("decoded events=%+v, want two source-bound lane/block events", merged)
	}
}

func TestDecodeLaneBlockSafetyTraceBindsCompleteFrameDigest(t *testing.T) {
	path, payload, _, _ := writeProductionLaneWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) < 2 || len(lines[0]) == 0 {
		t.Fatalf("unexpected production WAL framing: %q", payload)
	}
	want := sha256.Sum256(lines[0])
	events, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2"))
	if err != nil {
		t.Fatalf("decode production lane WAL: %v", err)
	}
	if len(events) != 2 || events[0].SourceFrameDigest != want {
		t.Fatalf("source frame digest=%x, want complete frame digest %x", events[0].SourceFrameDigest, want)
	}
}

func TestDecodeLaneBlockSafetyTraceEmitsCertifiedAnchorEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane-2-anchor.wal")
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 2}
	store, err := storage.NewDurableStorageManager(7, path, domain)
	if err != nil {
		t.Fatalf("open production storage WAL: %v", err)
	}
	defer func() { _ = store.Close() }()
	anchorHash := bytes.Repeat([]byte{0xa7}, sha256.Size)
	if err := store.SetCertifiedAnchor(domain, anchorHash, 9); err != nil {
		t.Fatalf("append production anchor frame: %v", err)
	}

	events, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2"))
	if err != nil {
		t.Fatalf("decode production anchor WAL: %v", err)
	}
	if len(events) != 1 || events[0].Kind != EventActivationInstalled {
		t.Fatalf("decoded events=%+v, want one activation event", events)
	}
	var frame productionStorageFrameV1
	if err := json.Unmarshal(events[0].Payload, &frame); err != nil {
		t.Fatalf("decode typed anchor payload: %v", err)
	}
	if frame.Kind != productionStorageFrameAnchorV1 || frame.CertifiedAnchorHeight != 9 || !bytes.Equal(frame.CertifiedAnchorHash, anchorHash) {
		t.Fatalf("decoded anchor frame=%+v, want height 9 and exact hash", frame)
	}
}

func TestDecodeLaneBlockSafetyTraceRejectsMalformedProductionFrames(t *testing.T) {
	_, payload, _, _ := writeProductionLaneWAL(t)
	line := bytes.TrimSuffix(payload, []byte{'\n'})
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
					t.Fatalf("production frame has no checksum field")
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
			name: "unknown field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"unknown":true`)
			},
		},
		{
			name: "duplicate field",
			mutate: func(raw []byte) []byte {
				return appendJSONBeforeObjectEnd(raw, `,"kind":"put"`)
			},
		},
		{
			name: "null block",
			mutate: func(raw []byte) []byte {
				mutated := bytes.Replace(raw, []byte(`"block":{`), []byte(`"block":null`), 1)
				if bytes.Equal(mutated, raw) {
					t.Fatalf("production put frame has no block object")
				}
				return mutated
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lane.wal")
			mutated := append(testCase.mutate(line), '\n')
			if err := os.WriteFile(path, mutated, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2")); err == nil {
				t.Fatalf("malformed production frame %s was accepted", testCase.name)
			}
		})
	}
}

func TestDecodeLaneBlockSafetyTraceRejectsReorderedOrDuplicatedFrames(t *testing.T) {
	path, payload, _, _ := writeProductionLaneWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) != 3 || len(lines[0]) == 0 || len(lines[1]) == 0 || len(lines[2]) != 0 {
		t.Fatalf("unexpected production WAL framing: %q", payload)
	}
	reordered := append(append(append([]byte(nil), lines[1]...), '\n'), lines[0]...)
	reordered = append(reordered, '\n')
	if err := os.WriteFile(path, reordered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2")); err == nil {
		t.Fatal("reordered production frames were accepted")
	}

	var first productionStorageFrameV1
	if err := json.Unmarshal(lines[0], &first); err != nil {
		t.Fatal(err)
	}
	first.Sequence = 2
	second := marshalProductionStorageFrameForTest(t, first)
	duplicated := append(append(append([]byte(nil), lines[0]...), '\n'), second...)
	duplicated = append(duplicated, '\n')
	if err := os.WriteFile(path, duplicated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2")); err == nil {
		t.Fatal("duplicated put frame was accepted")
	}
}

func TestDecodeLaneBlockSafetyTraceRejectsUnknownKindAndBlockHashSubstitution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane.wal")
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 2}
	unknown := marshalProductionStorageFrameForTest(t, productionStorageFrameV1{
		Sequence: 1,
		Kind:     "mystery_state_change",
		Domain:   domain,
	})
	if err := os.WriteFile(path, append(unknown, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2")); err == nil {
		t.Fatal("unknown state-changing production frame was accepted")
	}

	_, payload, _, _ := writeProductionLaneWAL(t)
	var put productionStorageFrameV1
	lines := bytes.Split(payload, []byte{'\n'})
	if err := json.Unmarshal(lines[0], &put); err != nil {
		t.Fatal(err)
	}
	put.Block.Data = []byte("tampered")
	if err := os.WriteFile(path, append(marshalProductionStorageFrameForTest(t, put), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2")); err == nil {
		t.Fatal("block hash substitution was accepted")
	}
}

func TestDecodeLaneBlockSafetyTraceRejectsCanonicalButInvalidBlockPhase(t *testing.T) {
	path, payload, _, _ := writeProductionLaneWAL(t)
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) < 2 || len(lines[0]) == 0 {
		t.Fatalf("unexpected production WAL framing: %q", payload)
	}
	var put productionStorageFrameV1
	if err := json.Unmarshal(lines[0], &put); err != nil {
		t.Fatalf("decode production put frame: %v", err)
	}
	put.Block.Phase = types.Phase(99)
	// Keep the block self-consistent so this test exercises the semantic phase
	// validator rather than the existing hash-integrity check.
	put.Block.Hash = put.Block.ComputeHash()
	if err := os.WriteFile(path, append(marshalProductionStorageFrameForTest(t, put), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeLaneBlockSafetyTraceWithSource(path, TraceSourceV1("lane-2")); err == nil || !strings.Contains(err.Error(), "phase") {
		t.Fatalf("canonical block with an invalid phase was accepted: %v", err)
	}
}

func writeProductionLaneWAL(t *testing.T) (string, []byte, types.SigningDomain, *types.Block) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lane-2.wal")
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 2}
	store, err := storage.NewDurableStorageManager(7, path, domain)
	if err != nil {
		t.Fatalf("open production storage WAL: %v", err)
	}
	defer func() { _ = store.Close() }()
	block := types.NewBlockForDomain(1, nil, []byte("payload"), 4, domain, 7, 1, nil, []byte("random"))
	if err := store.PutBlock(block); err != nil {
		t.Fatalf("append production put frame: %v", err)
	}
	if err := store.MarkCommitted(block); err != nil {
		t.Fatalf("append production commit frame: %v", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read production storage WAL: %v", err)
	}
	return path, payload, domain, block
}

func marshalProductionStorageFrameForTest(t *testing.T, frame productionStorageFrameV1) []byte {
	t.Helper()
	payload, err := json.Marshal(productionStorageFramePayloadV1{
		Sequence:              frame.Sequence,
		Kind:                  frame.Kind,
		Domain:                frame.Domain,
		Block:                 frame.Block,
		CommittedHeight:       frame.CommittedHeight,
		CommittedHash:         frame.CommittedHash,
		CertifiedAnchorHeight: frame.CertifiedAnchorHeight,
		CertifiedAnchorHash:   frame.CertifiedAnchorHash,
	})
	if err != nil {
		t.Fatalf("marshal production frame payload: %v", err)
	}
	digest := sha256.Sum256(payload)
	frame.ChecksumHex = hex.EncodeToString(digest[:])
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal production frame: %v", err)
	}
	return raw
}
