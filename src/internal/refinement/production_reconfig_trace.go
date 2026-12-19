package refinement

// This file contains read-only adapters for the durable reconfiguration
// boundaries.  The adapters deliberately mirror the production JSONL wire
// envelopes instead of calling the production Load methods: those methods are
// allowed to discard a torn final frame, while a refinement trace must account
// for every supplied byte and fail closed on an incomplete source.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

const TraceSourceExecutorReceiptV1 TraceSourceV1 = "executor_receipt"

// TraceSourceApplicationReceiptV1 is the stable logical source for the
// application-owned receipt journal. It is deliberately independent from the
// filesystem path so copying a journal does not silently change its source
// identity.
const TraceSourceApplicationReceiptV1 TraceSourceV1 = "application_receipt"

// productionExecutorReceiptFrameV1 mirrors hotstuff.executorReceiptFrame.
// Keeping this type private prevents the refinement package from becoming a
// second persistence API.
type productionExecutorReceiptFrameV1 struct {
	Sequence    uint64                   `json:"sequence"`
	Receipt     hotstuff.ExecutorReceipt `json:"receipt"`
	ChecksumHex string                   `json:"checksum_hex"`
}

type productionExecutorReceiptFramePayloadV1 struct {
	Sequence uint64                   `json:"sequence"`
	Receipt  hotstuff.ExecutorReceipt `json:"receipt"`
}

// productionApplicationReceiptFrameV1 mirrors the private durable-application
// frame. The refinement reader owns no persistence state; it only validates
// the durable bytes and emits canonical events.
type productionApplicationReceiptFrameV1 struct {
	Sequence    uint64                      `json:"sequence"`
	Receipt     hotstuff.ApplicationReceipt `json:"receipt"`
	ChecksumHex string                      `json:"checksum_hex"`
}

type productionApplicationReceiptFramePayloadV1 struct {
	Sequence uint64                      `json:"sequence"`
	Receipt  hotstuff.ApplicationReceipt `json:"receipt"`
}

// ErrUnknownProductionExecutorReceipt identifies a state-changing receipt
// which cannot be classified by the closed executor vocabulary.  At present
// all accepted executor receipts represent one executor receipt event; the
// error is retained for symmetry with the other source readers and future
// format extensions.
var ErrUnknownProductionExecutorReceipt = errors.New("refinement: unknown production executor receipt")

// ErrUnknownProductionApplicationReceipt identifies an application receipt
// that cannot be classified by the closed durable application vocabulary.
var ErrUnknownProductionApplicationReceipt = errors.New("refinement: unknown production application receipt")

// DecodeProductionExecutorReceiptSafetyTraceV1 reads the complete durable
// executor receipt WAL and emits a source-local, hash-chained canonical trace.
// Source identity is logical rather than path-derived, so copying a WAL does
// not silently change its journal identity.
func DecodeProductionExecutorReceiptSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: executor receipt trace source: %w", err)
	}
	return decodeProductionExecutorReceiptSafetyTraceV1(path, source)
}

// DecodeExecutorReceiptSafetyTraceV1 is a concise alias for the explicit
// production spelling.
func DecodeExecutorReceiptSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionExecutorReceiptSafetyTraceV1(path, source)
}

// DecodeProductionExecutorReceiptSafetyTrace keeps the source explicit while
// providing a non-versioned compatibility spelling for callers that do not
// expose decoder versions in their API.
func DecodeProductionExecutorReceiptSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionExecutorReceiptSafetyTraceV1(path, source)
}

// ProductionExecutorReceiptSafetyTraceDecoderV1 adapts the executor reader
// to the generic typed journal merger.
type ProductionExecutorReceiptSafetyTraceDecoderV1 struct{}

func (ProductionExecutorReceiptSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionExecutorReceiptSafetyTraceV1(path, source)
}

// ExecutorReceiptSafetyTraceDecoderV1 is retained as a shorter adapter name.
type ExecutorReceiptSafetyTraceDecoderV1 struct{}

func (ExecutorReceiptSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionExecutorReceiptSafetyTraceV1(path, source)
}

// DecodeProductionApplicationReceiptSafetyTraceV1 reads the complete durable
// application receipt WAL and emits a source-local, hash-chained canonical
// trace. It intentionally does not call the production application's recovery
// loader because that loader may truncate a torn tail as part of normal
// restart recovery; a refinement source must account for every supplied byte.
func DecodeProductionApplicationReceiptSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: application receipt trace source: %w", err)
	}
	return decodeProductionApplicationReceiptSafetyTraceV1(path, source)
}

// DecodeApplicationReceiptSafetyTraceV1 is the concise typed alias used by
// callers that do not expose the production prefix in their API.
func DecodeApplicationReceiptSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionApplicationReceiptSafetyTraceV1(path, source)
}

// DecodeProductionApplicationReceiptSafetyTrace is the non-versioned
// compatibility spelling for the explicit production decoder above.
func DecodeProductionApplicationReceiptSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionApplicationReceiptSafetyTraceV1(path, source)
}

// ProductionApplicationReceiptSafetyTraceDecoderV1 adapts the application
// receipt reader to the generic typed journal merger.
type ProductionApplicationReceiptSafetyTraceDecoderV1 struct{}

func (ProductionApplicationReceiptSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionApplicationReceiptSafetyTraceV1(path, source)
}

// ApplicationReceiptSafetyTraceDecoderV1 is retained as a shorter adapter
// name for manifests and tests.
type ApplicationReceiptSafetyTraceDecoderV1 struct{}

func (ApplicationReceiptSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionApplicationReceiptSafetyTraceV1(path, source)
}

// TraceSourceStateSnapshotV1 is the stable logical source for one atomic
// production state snapshot. The snapshot is intentionally a single-event
// source: callers can decode multiple digest-named snapshots independently
// and merge their source-local traces without deriving identity from paths.
const TraceSourceStateSnapshotV1 TraceSourceV1 = "state_snapshot"

const productionStateSnapshotMaxFileBytesV1 int64 = 64 << 20

// DecodeProductionStateSnapshotSafetyTraceV1 reads one complete, atomic
// production StateSnapshot JSON file and emits its source-local canonical
// StateSync event. It does not call the production recovery loader, whose
// certificate-aware path has different authority inputs and may accept a
// source selected by a caller. The digest-derived basename is checked here so
// a valid snapshot cannot be substituted through an unrelated path.
func DecodeProductionStateSnapshotSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: state snapshot trace source: %w", err)
	}
	return decodeProductionStateSnapshotSafetyTraceV1(path, source)
}

// DecodeStateSnapshotSafetyTraceV1 is the concise typed alias for the
// explicit production spelling.
func DecodeStateSnapshotSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStateSnapshotSafetyTraceV1(path, source)
}

// DecodeProductionStateSnapshotSafetyTrace is the non-versioned compatibility
// spelling for callers that do not expose decoder versions in their API.
func DecodeProductionStateSnapshotSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStateSnapshotSafetyTraceV1(path, source)
}

// ProductionStateSnapshotSafetyTraceDecoderV1 adapts the atomic snapshot
// reader to the generic typed journal merger.
type ProductionStateSnapshotSafetyTraceDecoderV1 struct{}

func (ProductionStateSnapshotSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStateSnapshotSafetyTraceV1(path, source)
}

// StateSnapshotSafetyTraceDecoderV1 is retained as a shorter adapter name.
type StateSnapshotSafetyTraceDecoderV1 struct{}

func (StateSnapshotSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStateSnapshotSafetyTraceV1(path, source)
}

func decodeProductionStateSnapshotSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: state snapshot path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: state snapshot source unavailable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > productionStateSnapshotMaxFileBytesV1 {
		return nil, errors.New("refinement: state snapshot source is not a bounded regular file")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read state snapshot: %w", err)
	}
	if len(payload) == 0 {
		return nil, errors.New("refinement: state snapshot is empty")
	}
	if int64(len(payload)) > productionStateSnapshotMaxFileBytesV1 {
		return nil, errors.New("refinement: state snapshot exceeds bounded file size")
	}

	snapshot, frameDigest, canonicalSnapshot, err := decodeProductionStateSnapshotV1(payload)
	if err != nil {
		return nil, fmt.Errorf("refinement: decode state snapshot: %w", err)
	}
	digest := reconfig.StateSnapshotDigest(snapshot)
	if digest == ([digestSize]byte{}) {
		return nil, errors.New("refinement: state snapshot digest is empty")
	}
	wantName, err := reconfig.StateSnapshotFilename(digest[:])
	if err != nil {
		return nil, fmt.Errorf("refinement: state snapshot filename: %w", err)
	}
	if filepath.Base(path) != wantName {
		return nil, fmt.Errorf("refinement: state snapshot basename %q does not match digest filename %q", filepath.Base(path), wantName)
	}

	event, err := NewCanonicalSafetyEventFromSourceV1(
		1,
		EventStateSyncVerified,
		source,
		frameDigest[:],
		[digestSize]byte{},
		canonicalSnapshot,
	)
	if err != nil {
		return nil, fmt.Errorf("refinement: construct state snapshot canonical event: %w", err)
	}
	trace := NewCanonicalSafetyTrace()
	if err := trace.Append(event); err != nil {
		return nil, fmt.Errorf("refinement: append state snapshot canonical event: %w", err)
	}
	return trace.Events(), nil
}

func decodeProductionStateSnapshotV1(raw []byte) (reconfig.StateSnapshot, [digestSize]byte, []byte, error) {
	if len(raw) == 0 || len(bytes.TrimSpace(raw)) == 0 {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, errors.New("source snapshot is empty")
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, fmt.Errorf("non-canonical snapshot JSON: %w", err)
	}
	fields, err := decodeTraceJSONObject(canonical, "state snapshot")
	if err != nil {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, err
	}
	if err := validateProductionStateSnapshotFieldsV1(fields); err != nil {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, err
	}
	if err := requireTraceFields(fields,
		"transition_version", "old_config_id", "new_config_id", "committed_height",
		"state_root", "transition_digest", "old_domain", "new_domain", "payload",
	); err != nil {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, err
	}
	for field := range fields {
		if isJSONNull(fields[field]) {
			return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, fmt.Errorf("state snapshot field %q must not be null", field)
		}
	}

	var snapshot reconfig.StateSnapshot
	if err := decodeTraceJSON(canonical, &snapshot, "state snapshot"); err != nil {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, err
	}
	canonicalSnapshot, err := json.Marshal(snapshot)
	if err != nil {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, fmt.Errorf("marshal canonical state snapshot: %w", err)
	}
	if !bytes.Equal(raw, canonicalSnapshot) {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, errors.New("source snapshot bytes are not canonical")
	}
	if err := snapshot.Validate(); err != nil {
		return reconfig.StateSnapshot{}, [digestSize]byte{}, nil, fmt.Errorf("invalid state snapshot: %w", err)
	}
	return snapshot, sha256.Sum256(canonicalSnapshot), canonicalSnapshot, nil
}

func validateProductionStateSnapshotFieldsV1(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "transition_version", "old_config_id", "new_config_id", "committed_height",
			"committed_block_hash", "state_root", "transition_digest", "snapshot_start", "snapshot_end",
			"predecessor_prefix_digest", "request_id", "old_domain", "new_domain", "payload":
		default:
			return fmt.Errorf("unknown state snapshot field %q", field)
		}
	}
	return nil
}

// TraceSourceConsensusSafetyV1 is the stable logical source for a lane's
// durable consensus-safety journal. The source contains the write-before-sign
// barriers and the persisted High/Locked/Commit QCs; its path is not part of
// source identity.
const TraceSourceConsensusSafetyV1 TraceSourceV1 = "consensus_safety"

type productionConsensusSafetyFrameV1 struct {
	Sequence    uint64                        `json:"sequence"`
	State       hotstuff.ConsensusSafetyState `json:"state"`
	ChecksumHex string                        `json:"checksum_hex"`
}

type productionConsensusSafetyFramePayloadV1 struct {
	Sequence uint64                        `json:"sequence"`
	State    hotstuff.ConsensusSafetyState `json:"state"`
}

// DecodeProductionConsensusSafetyTraceV1 reads every complete frame in the
// production consensus-safety WAL. It does not use FileConsensusSafetyStore's
// recovery loader because that loader deliberately truncates a torn suffix;
// refinement input must instead account for every supplied byte and fail
// closed. Each emitted event retains the complete verified safety state as its
// canonical payload and binds the complete source frame digest.
func DecodeProductionConsensusSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: consensus safety trace source: %w", err)
	}
	return decodeProductionConsensusSafetyTraceV1(path, source)
}

// DecodeConsensusSafetyTraceV1 is the concise typed alias for the explicit
// production spelling.
func DecodeConsensusSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionConsensusSafetyTraceV1(path, source)
}

// DecodeProductionConsensusSafetyTrace is the non-versioned compatibility
// spelling for callers that do not expose decoder versions in their API.
func DecodeProductionConsensusSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionConsensusSafetyTraceV1(path, source)
}

// ProductionConsensusSafetyTraceDecoderV1 adapts the consensus-safety reader
// to the generic typed journal merger.
type ProductionConsensusSafetyTraceDecoderV1 struct{}

func (ProductionConsensusSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionConsensusSafetyTraceV1(path, source)
}

// ConsensusSafetyTraceDecoderV1 is retained as a shorter adapter name.
type ConsensusSafetyTraceDecoderV1 struct{}

func (ConsensusSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionConsensusSafetyTraceV1(path, source)
}

func decodeProductionConsensusSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: consensus safety WAL path is empty")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read consensus safety WAL: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: consensus safety WAL has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	previousEventDigest := [digestSize]byte{}
	state := newProductionConsensusSafetyTraceStateV1()
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: consensus safety WAL frame %d is empty", lineNumber+1)
		}
		frame, frameDigest, err := decodeProductionConsensusSafetyFrameV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: consensus safety WAL frame %d: %w", lineNumber+1, err)
		}
		wantSequence := uint64(lineNumber + 1)
		if frame.Sequence != wantSequence {
			return nil, fmt.Errorf("refinement: consensus safety WAL frame %d has sequence %d, expected %d", lineNumber+1, frame.Sequence, wantSequence)
		}
		kind, err := state.apply(frame.State)
		if err != nil {
			return nil, fmt.Errorf("refinement: consensus safety WAL frame %d: %w", lineNumber+1, err)
		}
		tracePayload, err := json.Marshal(frame.State)
		if err != nil {
			return nil, fmt.Errorf("refinement: marshal consensus safety state payload: %w", err)
		}
		event, err := NewCanonicalSafetyEventFromSourceV1(
			frame.Sequence,
			kind,
			source,
			frameDigest[:],
			previousEventDigest,
			tracePayload,
		)
		if err != nil {
			return nil, fmt.Errorf("refinement: construct consensus safety canonical event: %w", err)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append consensus safety canonical event: %w", err)
		}
		previousEventDigest = event.EventDigest
	}
	return trace.Events(), nil
}

func decodeProductionConsensusSafetyFrameV1(line []byte) (productionConsensusSafetyFrameV1, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	outer, err := decodeTraceJSONObject(canonicalLine, "consensus safety frame")
	if err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, err
	}
	for field := range outer {
		switch field {
		case "sequence", "state", "checksum_hex":
		default:
			return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("unknown consensus safety frame field %q", field)
		}
	}
	if err := requireTraceFields(outer, "sequence", "state", "checksum_hex"); err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "state", "checksum_hex"} {
		if isJSONNull(outer[field]) {
			return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("frame field %q must not be null", field)
		}
	}
	stateFields, err := decodeTraceJSONObject(outer["state"], "consensus safety state")
	if err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, err
	}
	if err := validateProductionConsensusSafetyStateFieldsV1(stateFields); err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, err
	}
	if err := requireTraceFields(stateFields,
		"format_version", "node_id", "domain", "high_qc", "locked_qc", "commit_qc", "last_committed_height",
	); err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"format_version", "node_id", "domain", "high_qc", "locked_qc", "commit_qc", "last_committed_height"} {
		if isJSONNull(stateFields[field]) {
			return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("consensus safety state field %q must not be null", field)
		}
	}

	var frame productionConsensusSafetyFrameV1
	if err := decodeTraceJSON(canonicalLine, &frame, "consensus safety frame"); err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal canonical consensus safety frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	if frame.Sequence == 0 {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, errors.New("frame sequence is zero")
	}
	if err := validateProductionConsensusSafetyStateV1(frame.State); err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, err
	}
	if len(frame.ChecksumHex) != digestSize*2 {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), digestSize*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalPayload, err := json.Marshal(productionConsensusSafetyFramePayloadV1{Sequence: frame.Sequence, State: frame.State})
	if err != nil {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal consensus safety payload for checksum: %w", err)
	}
	wantChecksum := sha256.Sum256(canonicalPayload)
	if !bytes.Equal(provided, wantChecksum[:]) {
		return productionConsensusSafetyFrameV1{}, [digestSize]byte{}, errors.New("consensus safety frame checksum does not match canonical payload")
	}
	return frame, sha256.Sum256(canonicalFrame), nil
}

func validateProductionConsensusSafetyStateFieldsV1(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "format_version", "node_id", "domain", "highest_signed_vote", "highest_signed_proposal",
			"highest_signed_timeout", "highest_signed_new_view", "high_qc", "locked_qc", "commit_qc",
			"certified_anchor_digest", "certified_anchor_height", "last_committed_height":
		default:
			return fmt.Errorf("unknown consensus safety state field %q", field)
		}
	}
	return nil
}

func validateProductionConsensusSafetyStateV1(state hotstuff.ConsensusSafetyState) error {
	if state.FormatVersion != 1 {
		return fmt.Errorf("unsupported consensus safety format %d", state.FormatVersion)
	}
	if err := state.Domain.Validate(); err != nil {
		return fmt.Errorf("invalid consensus safety domain: %w", err)
	}
	if len(state.CertifiedAnchorDigest) != 0 && len(state.CertifiedAnchorDigest) != sha256.Size {
		return errors.New("certified anchor digest has invalid length")
	}
	if (len(state.CertifiedAnchorDigest) == 0) != (state.CertifiedAnchorHeight == 0) {
		return errors.New("certified anchor digest and height are incomplete")
	}
	if state.LastCommittedHeight < state.CertifiedAnchorHeight {
		return errors.New("committed height precedes the certified anchor")
	}
	for name, qc := range map[string]*types.QuorumCertificate{
		"high": state.HighQC, "locked": state.LockedQC, "commit": state.CommitQC,
	} {
		if err := validateProductionConsensusSafetyQCV1(name, qc, state.Domain, state.CertifiedAnchorDigest); err != nil {
			return err
		}
	}
	if state.HighQC.View < state.LockedQC.View || state.LockedQC.View < state.CommitQC.View {
		return errors.New("persisted QC views regress high/lock/commit order")
	}
	for name, statement := range map[string]struct {
		record  *hotstuff.DurableSignedStatement
		purpose types.SigningPurpose
	}{
		"highest_signed_vote":     {state.HighestSignedVote, types.SigningPurposeVote},
		"highest_signed_proposal": {state.HighestSignedProposal, types.SigningPurposeProposal},
		"highest_signed_timeout":  {state.HighestSignedTimeout, types.SigningPurposeTimeout},
		"highest_signed_new_view": {state.HighestSignedNewView, types.SigningPurposeNewView},
	} {
		if statement.record == nil {
			continue
		}
		if statement.record.Purpose != statement.purpose || statement.record.View == 0 || len(statement.record.PayloadDigest) != sha256.Size {
			return fmt.Errorf("invalid durable %s statement", name)
		}
	}
	return nil
}

func validateProductionConsensusSafetyQCV1(name string, qc *types.QuorumCertificate, domain types.SigningDomain, anchorDigest []byte) error {
	if qc == nil {
		return fmt.Errorf("consensus safety state is missing the %s QC", name)
	}
	if qc.DeploymentVersion != domain.DeploymentVersion || qc.ConfigID != domain.ConfigID || qc.Epoch != domain.Epoch || qc.Lane != domain.Lane {
		return fmt.Errorf("persisted %s QC is outside the safety-state domain", name)
	}
	if qc.NumSignatures != len(qc.Signatures) {
		return fmt.Errorf("persisted %s QC signature count is inconsistent", name)
	}
	if qc.View == 0 {
		if qc.Phase != types.PhaseDecide || qc.NumSignatures != 0 || len(qc.AggregatedSig) != 0 || !bytes.Equal(qc.BlockHash, anchorDigest) {
			return fmt.Errorf("persisted view-zero %s QC is not the certified anchor", name)
		}
		return nil
	}
	if len(qc.BlockHash) != sha256.Size || qc.NumSignatures == 0 {
		return fmt.Errorf("persisted non-genesis %s QC is incomplete", name)
	}
	return nil
}

type productionConsensusSafetyTraceStateV1 struct {
	previous *hotstuff.ConsensusSafetyState
}

func newProductionConsensusSafetyTraceStateV1() *productionConsensusSafetyTraceStateV1 {
	return &productionConsensusSafetyTraceStateV1{}
}

func (state *productionConsensusSafetyTraceStateV1) apply(next hotstuff.ConsensusSafetyState) (EventKind, error) {
	if state == nil {
		return EventUnknownRejected, errors.New("nil consensus safety trace state")
	}
	if err := validateProductionConsensusSafetyStateV1(next); err != nil {
		return EventUnknownRejected, err
	}
	if state.previous == nil {
		if len(next.CertifiedAnchorDigest) != 0 || next.HighQC.View != 0 || next.LockedQC.View != 0 || next.CommitQC.View != 0 || next.HighestSignedVote != nil || next.HighestSignedProposal != nil || next.HighestSignedTimeout != nil || next.HighestSignedNewView != nil {
			return EventUnknownRejected, errors.New("first consensus safety frame is not genesis")
		}
		copyState := next
		state.previous = &copyState
		return EventInitialized, nil
	}
	previous := state.previous
	if previous.NodeID != next.NodeID {
		return EventUnknownRejected, errors.New("consensus safety journal changed node identity")
	}
	kind := EventQCVerified
	if previous.Domain.Equal(next.Domain) {
		if !bytes.Equal(previous.CertifiedAnchorDigest, next.CertifiedAnchorDigest) || previous.CertifiedAnchorHeight != next.CertifiedAnchorHeight {
			return EventUnknownRejected, errors.New("consensus safety journal changed the domain anchor")
		}
		if next.HighQC.View < previous.HighQC.View || next.LockedQC.View < previous.LockedQC.View || next.CommitQC.View < previous.CommitQC.View || next.LastCommittedHeight < previous.LastCommittedHeight {
			return EventUnknownRejected, errors.New("consensus safety journal regressed")
		}
		for name, pair := range map[string]struct {
			previous *hotstuff.DurableSignedStatement
			next     *hotstuff.DurableSignedStatement
		}{
			"vote":     {previous.HighestSignedVote, next.HighestSignedVote},
			"proposal": {previous.HighestSignedProposal, next.HighestSignedProposal},
			"timeout":  {previous.HighestSignedTimeout, next.HighestSignedTimeout},
			"new-view": {previous.HighestSignedNewView, next.HighestSignedNewView},
		} {
			if !productionConsensusSafetyStatementsMonotoneV1(pair.previous, pair.next) {
				return EventUnknownRejected, fmt.Errorf("consensus safety journal regressed %s statement", name)
			}
		}
		if productionConsensusSafetyQCChangedV1(previous.CommitQC, next.CommitQC) || next.LastCommittedHeight > previous.LastCommittedHeight {
			kind = EventDecisionCommitted
		} else if productionConsensusSafetyQCChangedV1(previous.LockedQC, next.LockedQC) {
			kind = EventLockAdvanced
		} else if productionConsensusSafetyQCChangedV1(previous.HighQC, next.HighQC) {
			kind = EventQCVerified
		} else if productionConsensusSafetyStatementChangedV1(previous.HighestSignedProposal, next.HighestSignedProposal) {
			kind = EventProposalAccepted
		} else if productionConsensusSafetyStatementChangedV1(previous.HighestSignedVote, next.HighestSignedVote) || productionConsensusSafetyStatementChangedV1(previous.HighestSignedTimeout, next.HighestSignedTimeout) || productionConsensusSafetyStatementChangedV1(previous.HighestSignedNewView, next.HighestSignedNewView) {
			kind = EventVotingEnabled
		}
	} else {
		if !next.Domain.IsSuccessorOf(previous.Domain) {
			return EventUnknownRejected, errors.New("consensus safety journal skipped or forked a signing domain")
		}
		if next.CertifiedAnchorHeight < previous.LastCommittedHeight {
			return EventUnknownRejected, errors.New("successor certified anchor regresses the committed prefix")
		}
		if len(next.CertifiedAnchorDigest) != sha256.Size || next.CertifiedAnchorHeight == 0 || next.HighQC.View != 0 || next.LockedQC.View != 0 || next.CommitQC.View != 0 || next.HighestSignedVote != nil || next.HighestSignedProposal != nil || next.HighestSignedTimeout != nil || next.HighestSignedNewView != nil {
			return EventUnknownRejected, errors.New("successor safety frame is not an empty certified-domain anchor")
		}
		kind = EventStateSyncVerified
	}
	copyState := next
	state.previous = &copyState
	return kind, nil
}

func productionConsensusSafetyStatementsMonotoneV1(previous, next *hotstuff.DurableSignedStatement) bool {
	if previous == nil {
		return true
	}
	if next == nil || next.Purpose != previous.Purpose || next.View < previous.View {
		return false
	}
	if next.View == previous.View {
		return bytes.Equal(next.PayloadDigest, previous.PayloadDigest)
	}
	return true
}

func productionConsensusSafetyStatementChangedV1(previous, next *hotstuff.DurableSignedStatement) bool {
	previousBytes, previousErr := json.Marshal(previous)
	nextBytes, nextErr := json.Marshal(next)
	return previousErr == nil && nextErr == nil && !bytes.Equal(previousBytes, nextBytes)
}

func productionConsensusSafetyQCChangedV1(previous, next *types.QuorumCertificate) bool {
	previousBytes, previousErr := json.Marshal(previous)
	nextBytes, nextErr := json.Marshal(next)
	return previousErr == nil && nextErr == nil && !bytes.Equal(previousBytes, nextBytes)
}

// TraceSourceStartupDecisionV1 is the stable logical source for the durable
// startup-decision journal. It is deliberately independent from the journal
// path so copying evidence does not silently change the source identity.
const TraceSourceStartupDecisionV1 TraceSourceV1 = "startup_decision"

// productionStartupDecisionFrameV1 mirrors the private hotstuff startup
// decision frame. The refinement reader owns no persistence state; it only
// authenticates the supplied bytes and emits canonical events.
type productionStartupDecisionFrameV1 struct {
	Sequence    uint64                           `json:"sequence"`
	Record      hotstuff.StartupDecisionRecordV1 `json:"record"`
	ChecksumHex string                           `json:"checksum_hex"`
}

type productionStartupDecisionFramePayloadV1 struct {
	Sequence uint64                           `json:"sequence"`
	Record   hotstuff.StartupDecisionRecordV1 `json:"record"`
}

// DecodeProductionStartupDecisionSafetyTraceV1 reads the complete durable
// startup-decision WAL and emits a source-local, hash-chained canonical trace.
// It intentionally does not call FileStartupDecisionStore.Load: production
// recovery may discard a torn tail, while a refinement source must account for
// every supplied byte and fail closed on incomplete evidence.
func DecodeProductionStartupDecisionSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: startup decision trace source: %w", err)
	}
	return decodeProductionStartupDecisionSafetyTraceV1(path, source)
}

// DecodeStartupDecisionSafetyTraceV1 is the concise typed alias for the
// explicit production spelling.
func DecodeStartupDecisionSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStartupDecisionSafetyTraceV1(path, source)
}

// DecodeProductionStartupDecisionSafetyTrace keeps the source explicit while
// providing a non-versioned compatibility spelling.
func DecodeProductionStartupDecisionSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStartupDecisionSafetyTraceV1(path, source)
}

// ProductionStartupDecisionSafetyTraceDecoderV1 adapts the startup-decision
// reader to the generic typed journal merger.
type ProductionStartupDecisionSafetyTraceDecoderV1 struct{}

func (ProductionStartupDecisionSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStartupDecisionSafetyTraceV1(path, source)
}

// StartupDecisionSafetyTraceDecoderV1 is retained as a shorter adapter name.
type StartupDecisionSafetyTraceDecoderV1 struct{}

func (StartupDecisionSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionStartupDecisionSafetyTraceV1(path, source)
}

func decodeProductionStartupDecisionSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: startup decision WAL path is empty")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read startup decision WAL: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: startup decision WAL has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	previousEventDigest := [digestSize]byte{}
	state := newProductionStartupDecisionTraceStateV1()
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: startup decision WAL frame %d is empty", lineNumber+1)
		}
		frame, frameDigest, err := decodeProductionStartupDecisionFrameV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: startup decision WAL frame %d: %w", lineNumber+1, err)
		}
		wantSequence := uint64(lineNumber + 1)
		if frame.Sequence != wantSequence {
			return nil, fmt.Errorf("refinement: startup decision WAL frame %d has sequence %d, expected %d", lineNumber+1, frame.Sequence, wantSequence)
		}
		if err := state.apply(frame.Record); err != nil {
			return nil, fmt.Errorf("refinement: startup decision WAL frame %d: %w", lineNumber+1, err)
		}
		tracePayload, err := json.Marshal(frame.Record)
		if err != nil {
			return nil, fmt.Errorf("refinement: marshal startup decision record payload: %w", err)
		}
		event, err := NewCanonicalSafetyEventFromSourceV1(
			frame.Sequence,
			EventStartupReconciled,
			source,
			frameDigest[:],
			previousEventDigest,
			tracePayload,
		)
		if err != nil {
			return nil, fmt.Errorf("refinement: construct startup decision canonical event: %w", err)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append startup decision canonical event: %w", err)
		}
		previousEventDigest = event.EventDigest
	}
	return trace.Events(), nil
}

func decodeProductionStartupDecisionFrameV1(line []byte) (productionStartupDecisionFrameV1, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	outer, err := decodeTraceJSONObject(canonicalLine, "startup decision frame")
	if err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, err
	}
	for field := range outer {
		switch field {
		case "sequence", "record", "checksum_hex":
		default:
			return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("unknown startup decision frame field %q", field)
		}
	}
	if err := requireTraceFields(outer, "sequence", "record", "checksum_hex"); err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "record", "checksum_hex"} {
		if isJSONNull(outer[field]) {
			return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("frame field %q must not be null", field)
		}
	}
	recordFields, err := decodeTraceJSONObject(outer["record"], "startup decision record")
	if err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, err
	}
	if err := validateProductionStartupDecisionRecordFieldsV1(recordFields); err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, err
	}
	if err := requireTraceFields(recordFields,
		"format_version", "vector_digest", "disposition", "orderer_next_rank", "installed_rank",
		"gbc_prefix_digest", "lane_prefix_digest", "safety_state_digest", "activation_history_digest",
		"recovered_ack_digest", "record_digest",
	); err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{
		"format_version", "vector_digest", "disposition", "orderer_next_rank", "installed_rank",
		"gbc_prefix_digest", "lane_prefix_digest", "safety_state_digest", "activation_history_digest",
		"recovered_ack_digest", "record_digest",
	} {
		if isJSONNull(recordFields[field]) {
			return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("startup decision record field %q must not be null", field)
		}
	}
	if fenceCode, present := recordFields["fence_code"]; present && isJSONNull(fenceCode) {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, errors.New("startup decision record field \"fence_code\" must not be null")
	}

	var frame productionStartupDecisionFrameV1
	if err := decodeTraceJSON(canonicalLine, &frame, "startup decision frame"); err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal canonical startup decision frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	if frame.Sequence == 0 {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, errors.New("frame sequence is zero")
	}
	if err := frame.Record.Validate(); err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("invalid startup decision record: %w", err)
	}
	if len(frame.ChecksumHex) != digestSize*2 {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), digestSize*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalPayload, err := json.Marshal(productionStartupDecisionFramePayloadV1{Sequence: frame.Sequence, Record: frame.Record})
	if err != nil {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal startup decision payload for checksum: %w", err)
	}
	wantChecksum := sha256.Sum256(canonicalPayload)
	if !bytes.Equal(provided, wantChecksum[:]) {
		return productionStartupDecisionFrameV1{}, [digestSize]byte{}, errors.New("startup decision frame checksum does not match canonical payload")
	}
	return frame, sha256.Sum256(canonicalFrame), nil
}

func validateProductionStartupDecisionRecordFieldsV1(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "format_version", "vector_digest", "disposition", "fence_code", "orderer_next_rank", "installed_rank", "gbc_prefix_digest", "lane_prefix_digest", "safety_state_digest", "activation_history_digest", "recovered_ack_digest", "record_digest":
		default:
			return fmt.Errorf("unknown startup decision record field %q", field)
		}
	}
	return nil
}

type productionStartupDecisionTraceStateV1 struct {
	recordsByVector map[string]hotstuff.StartupDecisionRecordV1
}

func newProductionStartupDecisionTraceStateV1() *productionStartupDecisionTraceStateV1 {
	return &productionStartupDecisionTraceStateV1{recordsByVector: make(map[string]hotstuff.StartupDecisionRecordV1)}
}

func (state *productionStartupDecisionTraceStateV1) apply(record hotstuff.StartupDecisionRecordV1) error {
	if state == nil {
		return errors.New("nil startup decision trace state")
	}
	key := string(record.VectorDigest)
	if previous, exists := state.recordsByVector[key]; exists {
		if startupDecisionRecordJSONEqualV1(previous, record) {
			return fmt.Errorf("duplicate startup decision record for vector digest %x", record.VectorDigest)
		}
		return fmt.Errorf("conflicting startup decision record for vector digest %x", record.VectorDigest)
	}
	state.recordsByVector[key] = record
	return nil
}

func startupDecisionRecordJSONEqualV1(left, right hotstuff.StartupDecisionRecordV1) bool {
	leftBytes, leftErr := json.Marshal(left)
	rightBytes, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}

// TraceSourceActivationV1 is the stable logical source for the per-lane
// activation journal. It is deliberately independent from the journal path
// so copying evidence does not silently change the source identity.
const TraceSourceActivationV1 TraceSourceV1 = "activation"

// productionActivationFrameV1 mirrors the private reconfig.activationFrame
// wire shape. The refinement reader owns no persistence state; it only
// authenticates the supplied bytes and emits canonical events.
type productionActivationFrameV1 struct {
	Sequence    uint64                    `json:"sequence"`
	Record      reconfig.ActivationRecord `json:"record"`
	ChecksumHex string                    `json:"checksum_hex"`
}

type productionActivationFramePayloadV1 struct {
	Sequence uint64                    `json:"sequence"`
	Record   reconfig.ActivationRecord `json:"record"`
}

// DecodeProductionActivationSafetyTraceV1 reads the complete durable
// activation WAL and emits a source-local, hash-chained canonical trace. It
// intentionally does not call FileActivationStore.Load: production recovery
// may discard a torn tail, while a refinement source must account for every
// supplied byte and fail closed on incomplete evidence.
func DecodeProductionActivationSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: activation trace source: %w", err)
	}
	return decodeProductionActivationSafetyTraceV1(path, source)
}

// DecodeActivationSafetyTraceV1 is the concise typed alias for the explicit
// production spelling.
func DecodeActivationSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionActivationSafetyTraceV1(path, source)
}

// DecodeProductionActivationSafetyTrace keeps the source explicit while
// providing a non-versioned compatibility spelling.
func DecodeProductionActivationSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionActivationSafetyTraceV1(path, source)
}

// ProductionActivationSafetyTraceDecoderV1 adapts the activation reader to
// the generic typed journal merger.
type ProductionActivationSafetyTraceDecoderV1 struct{}

func (ProductionActivationSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionActivationSafetyTraceV1(path, source)
}

// ActivationSafetyTraceDecoderV1 is retained as a shorter adapter name.
type ActivationSafetyTraceDecoderV1 struct{}

func (ActivationSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionActivationSafetyTraceV1(path, source)
}

func decodeProductionActivationSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: activation WAL path is empty")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read activation WAL: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: activation WAL has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	previousEventDigest := [digestSize]byte{}
	state := newProductionActivationTraceStateV1()
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: activation WAL frame %d is empty", lineNumber+1)
		}
		frame, frameDigest, err := decodeProductionActivationFrameV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: activation WAL frame %d: %w", lineNumber+1, err)
		}
		wantSequence := uint64(lineNumber + 1)
		if frame.Sequence != wantSequence {
			return nil, fmt.Errorf("refinement: activation WAL frame %d has sequence %d, expected %d", lineNumber+1, frame.Sequence, wantSequence)
		}
		if err := state.apply(frame.Record); err != nil {
			return nil, fmt.Errorf("refinement: activation WAL frame %d: %w", lineNumber+1, err)
		}
		tracePayload, err := json.Marshal(frame.Record)
		if err != nil {
			return nil, fmt.Errorf("refinement: marshal activation record payload: %w", err)
		}
		event, err := NewCanonicalSafetyEventFromSourceV1(
			frame.Sequence,
			EventActivationInstalled,
			source,
			frameDigest[:],
			previousEventDigest,
			tracePayload,
		)
		if err != nil {
			return nil, fmt.Errorf("refinement: construct activation canonical event: %w", err)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append activation canonical event: %w", err)
		}
		previousEventDigest = event.EventDigest
	}
	return trace.Events(), nil
}

func decodeProductionActivationFrameV1(line []byte) (productionActivationFrameV1, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return productionActivationFrameV1{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	outer, err := decodeTraceJSONObject(canonicalLine, "activation frame")
	if err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, err
	}
	for field := range outer {
		switch field {
		case "sequence", "record", "checksum_hex":
		default:
			return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("unknown activation frame field %q", field)
		}
	}
	if err := requireTraceFields(outer, "sequence", "record", "checksum_hex"); err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "record", "checksum_hex"} {
		if isJSONNull(outer[field]) {
			return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("frame field %q must not be null", field)
		}
	}
	recordFields, err := decodeTraceJSONObject(outer["record"], "activation record")
	if err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, err
	}
	if err := validateProductionActivationRecordFieldsV1(recordFields); err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, err
	}
	if err := requireTraceFields(recordFields,
		"format_version", "transition_version", "old_config_id", "new_config_id", "activation_digest",
		"gbc_height", "state_root", "snapshot_digest", "key_domain", "budget_digest", "installed",
	); err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{
		"format_version", "transition_version", "old_config_id", "new_config_id", "activation_digest",
		"gbc_height", "state_root", "snapshot_digest", "key_domain", "budget_digest", "installed",
	} {
		if isJSONNull(recordFields[field]) {
			return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("activation record field %q must not be null", field)
		}
	}

	var frame productionActivationFrameV1
	if err := decodeTraceJSON(canonicalLine, &frame, "activation frame"); err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal canonical activation frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return productionActivationFrameV1{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	if frame.Sequence == 0 {
		return productionActivationFrameV1{}, [digestSize]byte{}, errors.New("frame sequence is zero")
	}
	if err := frame.Record.Validate(); err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("invalid activation record: %w", err)
	}
	if len(frame.ChecksumHex) != digestSize*2 {
		return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), digestSize*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return productionActivationFrameV1{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalPayload, err := json.Marshal(productionActivationFramePayloadV1{Sequence: frame.Sequence, Record: frame.Record})
	if err != nil {
		return productionActivationFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal activation payload for checksum: %w", err)
	}
	wantChecksum := sha256.Sum256(canonicalPayload)
	if !bytes.Equal(provided, wantChecksum[:]) {
		return productionActivationFrameV1{}, [digestSize]byte{}, errors.New("activation frame checksum does not match canonical payload")
	}
	return frame, sha256.Sum256(canonicalFrame), nil
}

func validateProductionActivationRecordFieldsV1(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "format_version", "transition_version", "old_config_id", "new_config_id", "activation_digest", "gbc_height", "state_root", "snapshot_digest", "key_domain", "budget_digest", "installed":
		default:
			return fmt.Errorf("unknown activation record field %q", field)
		}
	}
	return nil
}

type productionActivationTraceStateV1 struct {
	previous *reconfig.ActivationRecord
}

func newProductionActivationTraceStateV1() *productionActivationTraceStateV1 {
	return &productionActivationTraceStateV1{}
}

func (state *productionActivationTraceStateV1) apply(record reconfig.ActivationRecord) error {
	if state == nil {
		return errors.New("nil activation trace state")
	}
	if state.previous != nil {
		if state.previous.TransitionVersion == ^uint64(0) || record.TransitionVersion != state.previous.TransitionVersion+1 {
			return fmt.Errorf("activation transition version %d does not follow %d", record.TransitionVersion, state.previous.TransitionVersion)
		}
		if record.OldConfigID != state.previous.NewConfigID {
			return fmt.Errorf("activation old configuration %d does not follow prior new configuration %d", record.OldConfigID, state.previous.NewConfigID)
		}
	}
	copyRecord := record
	state.previous = &copyRecord
	return nil
}

func decodeProductionApplicationReceiptSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: application receipt WAL path is empty")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read application receipt WAL: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: application receipt WAL has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	previousEventDigest := [digestSize]byte{}
	state := newProductionApplicationReceiptTraceStateV1()
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: application receipt WAL frame %d is empty", lineNumber+1)
		}
		frame, frameDigest, err := decodeProductionApplicationReceiptFrameV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: application receipt WAL frame %d: %w", lineNumber+1, err)
		}
		wantSequence := uint64(lineNumber + 1)
		if frame.Sequence != wantSequence {
			return nil, fmt.Errorf("refinement: application receipt WAL frame %d has sequence %d, expected %d", lineNumber+1, frame.Sequence, wantSequence)
		}
		if err := state.apply(frame.Receipt); err != nil {
			return nil, fmt.Errorf("refinement: application receipt WAL frame %d: %w", lineNumber+1, err)
		}
		tracePayload, err := json.Marshal(frame.Receipt)
		if err != nil {
			return nil, fmt.Errorf("refinement: marshal application receipt payload: %w", err)
		}
		event, err := NewCanonicalSafetyEventFromSourceV1(
			frame.Sequence,
			EventApplicationReceipt,
			source,
			frameDigest[:],
			previousEventDigest,
			tracePayload,
		)
		if err != nil {
			return nil, fmt.Errorf("refinement: construct application receipt canonical event: %w", err)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append application receipt canonical event: %w", err)
		}
		previousEventDigest = event.EventDigest
	}
	return trace.Events(), nil
}

func decodeProductionApplicationReceiptFrameV1(line []byte) (productionApplicationReceiptFrameV1, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	outer, err := decodeTraceJSONObject(canonicalLine, "application receipt frame")
	if err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, err
	}
	for field := range outer {
		switch field {
		case "sequence", "receipt", "checksum_hex":
		default:
			return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("unknown application receipt frame field %q", field)
		}
	}
	if err := requireTraceFields(outer, "sequence", "receipt", "checksum_hex"); err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "receipt", "checksum_hex"} {
		if isJSONNull(outer[field]) {
			return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("frame field %q must not be null", field)
		}
	}
	receiptFields, err := decodeTraceJSONObject(outer["receipt"], "application receipt")
	if err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, err
	}
	if err := validateProductionApplicationReceiptFieldsV1(receiptFields); err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, err
	}
	if err := requireTraceFields(receiptFields, "format_version", "rank", "block_hash", "status", "pre_state_root", "receipt_digest"); err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"format_version", "rank", "block_hash", "status", "pre_state_root", "receipt_digest"} {
		if isJSONNull(receiptFields[field]) {
			return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("receipt field %q must not be null", field)
		}
	}

	var frame productionApplicationReceiptFrameV1
	if err := decodeTraceJSON(canonicalLine, &frame, "application receipt frame"); err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal canonical application receipt frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	if frame.Sequence == 0 {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("frame sequence is zero")
	}
	if frame.Receipt.FormatVersion != hotstuff.ApplicationReceiptFormatVersion {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("unsupported application receipt format version %d", frame.Receipt.FormatVersion)
	}
	if frame.Receipt.Rank == 0 {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("application receipt rank is zero")
	}
	if len(frame.Receipt.BlockHash) == 0 {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("application receipt has no block hash")
	}
	switch frame.Receipt.Status {
	case hotstuff.ApplicationReceiptPrepared, hotstuff.ApplicationReceiptApplied, hotstuff.ApplicationReceiptCommitted, hotstuff.ApplicationReceiptRejected:
	default:
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("%w: status %q", ErrUnknownProductionApplicationReceipt, frame.Receipt.Status)
	}
	if len(frame.Receipt.ReceiptDigest) != digestSize || !bytes.Equal(frame.Receipt.ReceiptDigest, hotstuff.ComputeApplicationReceiptDigest(frame.Receipt)) {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("application receipt digest does not match canonical receipt")
	}
	if len(frame.ChecksumHex) != digestSize*2 {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), digestSize*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalPayload, err := json.Marshal(productionApplicationReceiptFramePayloadV1{Sequence: frame.Sequence, Receipt: frame.Receipt})
	if err != nil {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal application receipt payload for checksum: %w", err)
	}
	wantChecksum := sha256.Sum256(canonicalPayload)
	if !bytes.Equal(provided, wantChecksum[:]) {
		return productionApplicationReceiptFrameV1{}, [digestSize]byte{}, errors.New("application receipt frame checksum does not match canonical payload")
	}
	return frame, sha256.Sum256(canonicalFrame), nil
}

func validateProductionApplicationReceiptFieldsV1(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "format_version", "rank", "block_height", "block_hash", "status", "pre_state_root", "post_state_root", "failure_class", "failure_code", "receipt_digest":
		default:
			return fmt.Errorf("unknown application receipt field %q", field)
		}
	}
	return nil
}

type productionApplicationReceiptTraceStateV1 struct {
	receipts     map[uint64]hotstuff.ApplicationReceipt
	expectedRank uint64
	expectedSet  bool
}

func newProductionApplicationReceiptTraceStateV1() *productionApplicationReceiptTraceStateV1 {
	return &productionApplicationReceiptTraceStateV1{receipts: make(map[uint64]hotstuff.ApplicationReceipt)}
}

func (state *productionApplicationReceiptTraceStateV1) apply(receipt hotstuff.ApplicationReceipt) error {
	if state == nil {
		return errors.New("nil application receipt trace state")
	}
	if previous, exists := state.receipts[receipt.Rank]; exists {
		if !applicationReceiptIdentityEqualV1(previous, receipt) {
			return fmt.Errorf("application receipt rank %d conflicts with its prepared identity", receipt.Rank)
		}
		if applicationReceiptJSONEqualV1(previous, receipt) {
			return fmt.Errorf("duplicate application receipt at rank %d", receipt.Rank)
		}
		if applicationReceiptTerminalV1(previous.Status) {
			return fmt.Errorf("terminal application receipt at rank %d was replayed with a different receipt", receipt.Rank)
		}
		switch previous.Status {
		case hotstuff.ApplicationReceiptPrepared:
			if receipt.Status != hotstuff.ApplicationReceiptApplied && receipt.Status != hotstuff.ApplicationReceiptCommitted && receipt.Status != hotstuff.ApplicationReceiptRejected {
				return fmt.Errorf("application receipt rank %d has an invalid transition from %q to %q", receipt.Rank, previous.Status, receipt.Status)
			}
		case hotstuff.ApplicationReceiptApplied:
			if receipt.Status != hotstuff.ApplicationReceiptCommitted && receipt.Status != hotstuff.ApplicationReceiptRejected {
				return fmt.Errorf("application receipt rank %d has an invalid transition from %q to %q", receipt.Rank, previous.Status, receipt.Status)
			}
		default:
			return fmt.Errorf("application receipt rank %d has an invalid prior status %q", receipt.Rank, previous.Status)
		}
		state.receipts[receipt.Rank] = receipt
		if applicationReceiptTerminalV1(receipt.Status) {
			if receipt.Rank == ^uint64(0) {
				return errors.New("application receipt rank overflow")
			}
			state.expectedRank = receipt.Rank + 1
			state.expectedSet = true
		}
		return nil
	}
	if state.expectedSet && receipt.Rank != state.expectedRank {
		return fmt.Errorf("application receipt rank %d is not the expected next rank %d", receipt.Rank, state.expectedRank)
	}
	state.receipts[receipt.Rank] = receipt
	state.expectedRank = receipt.Rank
	state.expectedSet = true
	if applicationReceiptTerminalV1(receipt.Status) {
		if receipt.Rank == ^uint64(0) {
			return errors.New("application receipt rank overflow")
		}
		state.expectedRank = receipt.Rank + 1
	}
	return nil
}

func applicationReceiptIdentityEqualV1(left, right hotstuff.ApplicationReceipt) bool {
	return left.Rank == right.Rank && left.BlockHeight == right.BlockHeight && bytes.Equal(left.BlockHash, right.BlockHash) && bytes.Equal(left.PreStateRoot, right.PreStateRoot)
}

func applicationReceiptJSONEqualV1(left, right hotstuff.ApplicationReceipt) bool {
	leftBytes, leftErr := json.Marshal(left)
	rightBytes, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}

func applicationReceiptTerminalV1(status hotstuff.ApplicationReceiptStatus) bool {
	return status == hotstuff.ApplicationReceiptCommitted || status == hotstuff.ApplicationReceiptRejected
}

func decodeProductionExecutorReceiptSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: executor receipt WAL path is empty")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read executor receipt WAL: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	// FileReceiptStore truncates an incomplete tail for its own recovery.  A
	// refinement reader cannot do that because truncation would hide source
	// evidence, so a non-newline-terminated input is rejected.
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: executor receipt WAL has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	previousEventDigest := [digestSize]byte{}
	state := newProductionExecutorReceiptTraceStateV1()
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: executor receipt WAL frame %d is empty", lineNumber+1)
		}
		frame, frameDigest, err := decodeProductionExecutorReceiptFrameV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: executor receipt WAL frame %d: %w", lineNumber+1, err)
		}
		wantSequence := uint64(lineNumber + 1)
		if frame.Sequence != wantSequence {
			return nil, fmt.Errorf("refinement: executor receipt WAL frame %d has sequence %d, expected %d", lineNumber+1, frame.Sequence, wantSequence)
		}
		if err := state.apply(frame.Receipt); err != nil {
			return nil, fmt.Errorf("refinement: executor receipt WAL frame %d: %w", lineNumber+1, err)
		}
		tracePayload, err := json.Marshal(frame.Receipt)
		if err != nil {
			return nil, fmt.Errorf("refinement: marshal executor receipt payload: %w", err)
		}
		event, err := NewCanonicalSafetyEventFromSourceV1(
			frame.Sequence,
			EventExecutorReceipt,
			source,
			frameDigest[:],
			previousEventDigest,
			tracePayload,
		)
		if err != nil {
			return nil, fmt.Errorf("refinement: construct executor receipt canonical event: %w", err)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append executor receipt canonical event: %w", err)
		}
		previousEventDigest = event.EventDigest
	}
	return trace.Events(), nil
}

func decodeProductionExecutorReceiptFrameV1(line []byte) (productionExecutorReceiptFrameV1, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	outer, err := decodeTraceJSONObject(canonicalLine, "executor receipt frame")
	if err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, err
	}
	for field := range outer {
		switch field {
		case "sequence", "receipt", "checksum_hex":
		default:
			return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("unknown executor receipt frame field %q", field)
		}
	}
	if err := requireTraceFields(outer, "sequence", "receipt", "checksum_hex"); err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "receipt", "checksum_hex"} {
		if isJSONNull(outer[field]) {
			return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("frame field %q must not be null", field)
		}
	}
	receiptFields, err := decodeTraceJSONObject(outer["receipt"], "executor receipt")
	if err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, err
	}
	if err := validateProductionExecutorReceiptFieldsV1(receiptFields); err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, err
	}
	// These are the fields that the production writer always supplies and that
	// are semantically required by ExecutorReceipt.Validate.  The root fields
	// intentionally have no omitempty tags in production and may therefore be
	// JSON null for a receipt that has not executed yet.
	for _, field := range []string{"format_version", "rank", "block_hash", "status", "disposition", "receipt_digest"} {
		if isJSONNull(receiptFields[field]) {
			return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("receipt field %q must not be null", field)
		}
	}
	var frame productionExecutorReceiptFrameV1
	if err := decodeTraceJSON(canonicalLine, &frame, "executor receipt frame"); err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal canonical executor receipt frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	if frame.Sequence == 0 {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, errors.New("frame sequence is zero")
	}
	if frame.Receipt.FormatVersion != hotstuff.ExecutorReceiptFormatVersion && frame.Receipt.FormatVersion != hotstuff.ExecutorReceiptLegacyFormatVersion {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("unsupported executor receipt format version %d", frame.Receipt.FormatVersion)
	}
	if frame.Receipt.Rank == 0 {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, errors.New("executor receipt rank is zero")
	}
	if err := frame.Receipt.Validate(); err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("invalid executor receipt: %w", err)
	}
	if len(frame.Receipt.ReceiptDigest) != digestSize || !bytes.Equal(frame.Receipt.ReceiptDigest, hotstuff.ComputeExecutorReceiptDigest(frame.Receipt)) {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, errors.New("executor receipt digest does not match canonical receipt")
	}
	if len(frame.ChecksumHex) != digestSize*2 {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), digestSize*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalPayload, err := json.Marshal(productionExecutorReceiptFramePayloadV1{Sequence: frame.Sequence, Receipt: frame.Receipt})
	if err != nil {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal executor receipt payload for checksum: %w", err)
	}
	wantChecksum := sha256.Sum256(canonicalPayload)
	if !bytes.Equal(provided, wantChecksum[:]) {
		return productionExecutorReceiptFrameV1{}, [digestSize]byte{}, errors.New("executor receipt frame checksum does not match canonical payload")
	}
	return frame, sha256.Sum256(canonicalFrame), nil
}

func validateProductionExecutorReceiptFieldsV1(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "format_version", "rank", "block_height", "block_hash", "status", "disposition", "pre_state_root", "post_state_root", "validator_digest", "installed_domain_digest", "activation_digest", "execution_applied", "application_receipt_digest", "pending_reconfigs", "failure_class", "failure_code", "receipt_digest":
		default:
			return fmt.Errorf("unknown executor receipt field %q", field)
		}
	}
	return nil
}

type productionExecutorReceiptTraceStateV1 struct {
	receipts     map[uint64]hotstuff.ExecutorReceipt
	expectedRank uint64
	expectedSet  bool
}

func newProductionExecutorReceiptTraceStateV1() *productionExecutorReceiptTraceStateV1 {
	return &productionExecutorReceiptTraceStateV1{receipts: make(map[uint64]hotstuff.ExecutorReceipt)}
}

func (state *productionExecutorReceiptTraceStateV1) apply(receipt hotstuff.ExecutorReceipt) error {
	if state == nil {
		return errors.New("nil executor receipt trace state")
	}
	if previous, exists := state.receipts[receipt.Rank]; exists {
		if !bytes.Equal(previous.BlockHash, receipt.BlockHash) {
			return fmt.Errorf("receipt rank %d conflicts on block hash", receipt.Rank)
		}
		previousBytes, previousErr := json.Marshal(previous)
		receiptBytes, receiptErr := json.Marshal(receipt)
		if previousErr != nil || receiptErr != nil {
			return errors.New("cannot compare executor receipt replay")
		}
		if bytes.Equal(previousBytes, receiptBytes) {
			return fmt.Errorf("duplicate executor receipt at rank %d", receipt.Rank)
		}
		if previous.Status != hotstuff.ReceiptPrepared {
			return fmt.Errorf("terminal executor receipt at rank %d was replayed with a different receipt", receipt.Rank)
		}
		if !executorReceiptIdentityEqualV1(previous, receipt) {
			return fmt.Errorf("executor receipt rank %d conflicts with its prepared identity", receipt.Rank)
		}
		if receipt.Status != hotstuff.ReceiptPrepared && receipt.Status != hotstuff.ReceiptCommitted && receipt.Status != hotstuff.ReceiptRejected {
			return fmt.Errorf("executor receipt rank %d has an invalid transition", receipt.Rank)
		}
		state.receipts[receipt.Rank] = receipt
		if receipt.Status == hotstuff.ReceiptCommitted || receipt.Status == hotstuff.ReceiptRejected {
			state.expectedRank = receipt.Rank + 1
			state.expectedSet = true
		}
		return nil
	}
	if state.expectedSet {
		if receipt.Rank != state.expectedRank {
			return fmt.Errorf("executor receipt rank %d is not the expected next rank %d", receipt.Rank, state.expectedRank)
		}
	} else {
		state.expectedRank = receipt.Rank
		state.expectedSet = true
	}
	state.receipts[receipt.Rank] = receipt
	if receipt.Status == hotstuff.ReceiptCommitted || receipt.Status == hotstuff.ReceiptRejected {
		state.expectedRank = receipt.Rank + 1
	}
	return nil
}

func executorReceiptIdentityEqualV1(left, right hotstuff.ExecutorReceipt) bool {
	return left.Rank == right.Rank && left.BlockHeight == right.BlockHeight && bytes.Equal(left.BlockHash, right.BlockHash) && bytes.Equal(left.PreStateRoot, right.PreStateRoot) && bytes.Equal(left.ValidatorDigest, right.ValidatorDigest) && bytes.Equal(left.InstalledDomainDigest, right.InstalledDomainDigest) && bytes.Equal(left.ActivationDigest, right.ActivationDigest) && bytes.Equal(left.ApplicationReceiptDigest, right.ApplicationReceiptDigest) && bytes.Equal(left.PostStateRoot, right.PostStateRoot) && receiptReconfigsJSONEqualV1(left.PendingReconfigs, right.PendingReconfigs)
}

func receiptReconfigsJSONEqualV1(left, right any) bool {
	leftBytes, leftErr := json.Marshal(left)
	rightBytes, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}

// TraceSourceGBCNodeStateV1 is the stable logical source for the GBC
// node-state journal.  It intentionally names the journal family rather than
// the filesystem path, so copying a durable store does not change the source
// identity carried by its refinement events.
const TraceSourceGBCNodeStateV1 TraceSourceV1 = "gbc_node_state"

// TraceSourceGBCNodeState is the concise compatibility spelling used by
// callers that do not expose the version suffix in their manifests.
const TraceSourceGBCNodeState TraceSourceV1 = TraceSourceGBCNodeStateV1

const (
	productionGBCNodeStateFormatVersionV1  uint64 = 5
	productionGBCStateCheckpointProtocolV1        = "evolvbft/gbc-state-checkpoint/v1"
	productionGBCStateDeltaProtocolV1             = "evolvbft/gbc-state-delta/v1"
	productionGBCStateFrameCheckpointV1           = "checkpoint"
	productionGBCStateFrameDeltaV1                = "delta"
)

// productionGBCNodeStateDeltaV1 mirrors the private nodeStateDelta wire type
// in consensus/gbc.  The refinement package deliberately owns this mirror so
// it cannot become a second production persistence API or depend on private
// implementation details across package boundaries.
type productionGBCNodeStateDeltaV1 struct {
	FormatVersion             uint64                                          `json:"format_version"`
	NodeID                    uint64                                          `json:"node_id"`
	DeploymentVersion         uint64                                          `json:"deployment_version"`
	Epoch                     uint64                                          `json:"epoch"`
	CurrentView               uint64                                          `json:"current_view"`
	HighestTimeoutCertificate *types.TimeoutCertificate                       `json:"highest_timeout_certificate"`
	HighestPrepared           *gbc.Entry                                      `json:"highest_prepared"`
	CurrentCommitteeVersion   uint64                                          `json:"current_committee_version"`
	PendingHistoricalPrefix   *gbc.PendingHistoricalPrefixV1                  `json:"pending_historical_prefix,omitempty"`
	AppendCommittees          []gbc.PersistedCommittee                        `json:"append_committees,omitempty"`
	AppendCommittedEntries    []gbc.Entry                                     `json:"append_committed_entries,omitempty"`
	AppendRotationSeeds       []gbc.RotationAuthoritySeedV1                   `json:"append_rotation_seeds,omitempty"`
	AppendRotationAuthorities []gbc.RotationAuthorityRecordV1                 `json:"append_rotation_authorities,omitempty"`
	AppendSignedEntries       []gbc.SignedEntryRecord                         `json:"append_signed_entries,omitempty"`
	AppendTimeoutVotes        []gbc.DurableTimeoutVote                        `json:"append_timeout_votes,omitempty"`
	CompleteTimeoutVotes      []productionGBCNodeStateTimeoutVoteCompletionV1 `json:"complete_timeout_votes,omitempty"`
}

type productionGBCNodeStateTimeoutVoteCompletionV1 struct {
	Index  int                    `json:"index"`
	Record gbc.DurableTimeoutVote `json:"record"`
}

type productionGBCNodeStateFrameV1 struct {
	Sequence    uint64                         `json:"sequence"`
	Kind        string                         `json:"kind,omitempty"`
	State       *gbc.NodeState                 `json:"state,omitempty"`
	Delta       *productionGBCNodeStateDeltaV1 `json:"delta,omitempty"`
	ChecksumHex string                         `json:"checksum_hex"`
}

type productionGBCNodeStateFramePayloadV1 struct {
	Sequence uint64        `json:"sequence"`
	State    gbc.NodeState `json:"state"`
}

type productionGBCNodeStateCheckpointPayloadV1 struct {
	Protocol string        `json:"protocol"`
	Sequence uint64        `json:"sequence"`
	State    gbc.NodeState `json:"state"`
}

type productionGBCNodeStateDeltaPayloadV1 struct {
	Protocol string                        `json:"protocol"`
	Sequence uint64                        `json:"sequence"`
	Delta    productionGBCNodeStateDeltaV1 `json:"delta"`
}

type productionGBCNodeStateParsedFrameV1 struct {
	frame  productionGBCNodeStateFrameV1
	digest [digestSize]byte
}

type productionGBCNodeStateCheckpointV1 struct {
	frame productionGBCNodeStateParsedFrameV1
	state gbc.NodeState
}

// DecodeProductionGBCNodeStateSafetyTraceV1 reads the complete durable GBC
// node-state source and emits one typed event for every represented checkpoint
// or delta frame.  The production recovery loader is intentionally not used:
// it truncates a torn WAL suffix during normal restart recovery, whereas a
// refinement decoder must account for every supplied byte and fail closed.
func DecodeProductionGBCNodeStateSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: GBC node-state trace source: %w", err)
	}
	return decodeProductionGBCNodeStateSafetyTraceV1(path, source)
}

// DecodeGBCNodeStateSafetyTraceV1 is the concise typed alias for the explicit
// production spelling.
func DecodeGBCNodeStateSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionGBCNodeStateSafetyTraceV1(path, source)
}

// DecodeProductionGBCNodeStateSafetyTrace is the non-versioned compatibility
// spelling for callers that do not expose decoder versions in their API.
func DecodeProductionGBCNodeStateSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionGBCNodeStateSafetyTraceV1(path, source)
}

// GBCNodeStateSafetyTraceDecoderV1 adapts the GBC node-state reader to the
// generic source-journal merger.
type ProductionGBCNodeStateSafetyTraceDecoderV1 struct{}

func (ProductionGBCNodeStateSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionGBCNodeStateSafetyTraceV1(path, source)
}

// GBCNodeStateSafetyTraceDecoderV1 is retained as the shorter adapter name.
type GBCNodeStateSafetyTraceDecoderV1 struct{}

func (GBCNodeStateSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeProductionGBCNodeStateSafetyTraceV1(path, source)
}

func decodeProductionGBCNodeStateSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: GBC node-state WAL path is empty")
	}

	payload, readErr := os.ReadFile(path)
	mainExists := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, fmt.Errorf("refinement: read GBC node-state WAL: %w", readErr)
	}
	checkpoint, checkpointErr := loadProductionGBCNodeStateCheckpointV1(path)
	if checkpointErr != nil {
		return nil, checkpointErr
	}
	if !mainExists && checkpoint == nil {
		return nil, fmt.Errorf("refinement: read GBC node-state WAL: %w", readErr)
	}
	if mainExists && len(payload) == 0 && checkpoint == nil {
		return nil, errors.New("refinement: GBC node-state WAL is empty")
	}
	if len(payload) > 0 && payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: GBC node-state WAL has an unterminated tail")
	}

	frames, err := parseProductionGBCNodeStateWALV1(payload)
	if err != nil {
		return nil, err
	}
	return replayProductionGBCNodeStateTraceV1(frames, checkpoint, source)
}

func parseProductionGBCNodeStateWALV1(payload []byte) ([]productionGBCNodeStateParsedFrameV1, error) {
	if len(payload) == 0 {
		return nil, nil
	}
	lines := bytes.Split(payload, []byte{'\n'})
	frames := make([]productionGBCNodeStateParsedFrameV1, 0, len(lines)-1)
	var previousSequence uint64
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: GBC node-state WAL frame %d is empty", lineNumber+1)
		}
		frame, digest, err := decodeProductionGBCNodeStateFrameV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: GBC node-state WAL frame %d: %w", lineNumber+1, err)
		}
		if len(frames) > 0 && frame.Sequence <= previousSequence {
			return nil, fmt.Errorf("refinement: GBC node-state WAL frame %d has non-increasing sequence %d after %d", lineNumber+1, frame.Sequence, previousSequence)
		}
		previousSequence = frame.Sequence
		frames = append(frames, productionGBCNodeStateParsedFrameV1{frame: frame, digest: digest})
	}
	return frames, nil
}

func decodeProductionGBCNodeStateFrameV1(line []byte) (productionGBCNodeStateFrameV1, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	outer, err := decodeTraceJSONObject(canonicalLine, "GBC node-state frame")
	if err != nil {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, err
	}
	for field := range outer {
		switch field {
		case "sequence", "kind", "state", "delta", "checksum_hex":
		default:
			return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("unknown GBC node-state frame field %q", field)
		}
	}
	if err := requireTraceFields(outer, "sequence", "checksum_hex"); err != nil {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "checksum_hex"} {
		if isJSONNull(outer[field]) {
			return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("GBC node-state frame field %q must not be null", field)
		}
	}
	if kind, ok := outer["kind"]; ok && isJSONNull(kind) {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("GBC node-state frame field \"kind\" must not be null")
	}
	for _, field := range []string{"state", "delta"} {
		if value, ok := outer[field]; ok && isJSONNull(value) {
			return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("GBC node-state frame field %q must not be null", field)
		}
	}

	var frame productionGBCNodeStateFrameV1
	if err := decodeTraceJSON(canonicalLine, &frame, "GBC node-state frame"); err != nil {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal canonical GBC node-state frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	if frame.Sequence == 0 {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("frame sequence is zero")
	}
	switch frame.Kind {
	case "":
		if frame.State == nil || frame.Delta != nil {
			return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("legacy GBC node-state frame has invalid payload fields")
		}
	case productionGBCStateFrameCheckpointV1:
		if frame.State == nil || frame.Delta != nil {
			return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("GBC checkpoint frame has invalid payload fields")
		}
	case productionGBCStateFrameDeltaV1:
		if frame.State != nil || frame.Delta == nil {
			return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("GBC delta frame has invalid payload fields")
		}
	default:
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("unknown GBC node-state frame kind %q", frame.Kind)
	}
	if len(frame.ChecksumHex) != digestSize*2 {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), digestSize*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalPayload, err := productionGBCNodeStateChecksumPayloadV1(frame)
	if err != nil {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, err
	}
	wantChecksum := sha256.Sum256(canonicalPayload)
	if !bytes.Equal(provided, wantChecksum[:]) {
		return productionGBCNodeStateFrameV1{}, [digestSize]byte{}, errors.New("GBC node-state frame checksum does not match canonical payload")
	}
	return frame, sha256.Sum256(canonicalFrame), nil
}

func productionGBCNodeStateChecksumPayloadV1(frame productionGBCNodeStateFrameV1) ([]byte, error) {
	switch frame.Kind {
	case "":
		if frame.State == nil {
			return nil, errors.New("legacy GBC node-state frame has no state")
		}
		payload, err := json.Marshal(productionGBCNodeStateFramePayloadV1{Sequence: frame.Sequence, State: *frame.State})
		if err != nil {
			return nil, fmt.Errorf("marshal legacy GBC state payload for checksum: %w", err)
		}
		return payload, nil
	case productionGBCStateFrameCheckpointV1:
		if frame.State == nil {
			return nil, errors.New("GBC checkpoint frame has no state")
		}
		payload, err := json.Marshal(productionGBCNodeStateCheckpointPayloadV1{Protocol: productionGBCStateCheckpointProtocolV1, Sequence: frame.Sequence, State: *frame.State})
		if err != nil {
			return nil, fmt.Errorf("marshal GBC checkpoint payload for checksum: %w", err)
		}
		return payload, nil
	case productionGBCStateFrameDeltaV1:
		if frame.Delta == nil {
			return nil, errors.New("GBC delta frame has no delta")
		}
		payload, err := json.Marshal(productionGBCNodeStateDeltaPayloadV1{Protocol: productionGBCStateDeltaProtocolV1, Sequence: frame.Sequence, Delta: *frame.Delta})
		if err != nil {
			return nil, fmt.Errorf("marshal GBC delta payload for checksum: %w", err)
		}
		return payload, nil
	default:
		return nil, fmt.Errorf("unknown GBC node-state frame kind %q", frame.Kind)
	}
}

func loadProductionGBCNodeStateCheckpointV1(path string) (*productionGBCNodeStateCheckpointV1, error) {
	matches, err := filepath.Glob(path + ".checkpoint.*")
	if err != nil {
		return nil, fmt.Errorf("refinement: enumerate GBC node-state checkpoints: %w", err)
	}
	type candidate struct {
		path     string
		sequence uint64
	}
	candidates := make([]candidate, 0, len(matches))
	prefix := path + ".checkpoint."
	for _, match := range matches {
		suffix := strings.TrimPrefix(match, prefix)
		sequence, parseErr := strconv.ParseUint(suffix, 10, 64)
		if parseErr == nil && sequence > 0 {
			candidates = append(candidates, candidate{path: match, sequence: sequence})
		}
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	sort.Slice(candidates, func(left, right int) bool {
		return candidates[left].sequence > candidates[right].sequence
	})
	selected := candidates[0]
	payload, err := os.ReadFile(selected.path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read GBC node-state checkpoint %d: %w", selected.sequence, err)
	}
	if len(payload) == 0 || payload[len(payload)-1] != '\n' {
		return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d has an unterminated tail", selected.sequence)
	}
	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) != 2 || len(lines[0]) == 0 {
		return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d is not one complete frame", selected.sequence)
	}
	frame, digest, err := decodeProductionGBCNodeStateFrameV1(lines[0])
	if err != nil {
		return nil, fmt.Errorf("refinement: decode GBC node-state checkpoint %d: %w", selected.sequence, err)
	}
	if frame.Kind != productionGBCStateFrameCheckpointV1 || frame.Sequence != selected.sequence || frame.State == nil {
		return nil, fmt.Errorf("refinement: GBC node-state checkpoint filename/frame mismatch at %d", selected.sequence)
	}
	state, err := applyProductionGBCNodeStateFrameV1(nil, frame)
	if err != nil {
		return nil, fmt.Errorf("refinement: verify GBC node-state checkpoint %d: %w", selected.sequence, err)
	}
	return &productionGBCNodeStateCheckpointV1{
		frame: productionGBCNodeStateParsedFrameV1{frame: frame, digest: digest},
		state: *state,
	}, nil
}

func replayProductionGBCNodeStateTraceV1(
	frames []productionGBCNodeStateParsedFrameV1,
	checkpoint *productionGBCNodeStateCheckpointV1,
	source TraceSourceV1,
) ([]CanonicalSafetyEventV1, error) {
	trace := NewCanonicalSafetyTrace()
	if checkpoint == nil {
		if len(frames) == 0 {
			return nil, errors.New("refinement: GBC node-state source has no complete frame")
		}
		_, err := replayProductionGBCNodeStateFramesIntoTraceV1(trace, frames, nil, 1, source)
		if err != nil {
			return nil, err
		}
		return trace.Events(), nil
	}

	checkpointSequence := checkpoint.frame.frame.Sequence
	checkpointAfter, checkpointHasAfter := nextProductionGBCSequenceV1(checkpointSequence)
	if len(frames) == 0 {
		if checkpointSequence != 1 {
			return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d has no recoverable prefix", checkpointSequence)
		}
		if _, err := appendProductionGBCNodeStateEventV1(trace, nil, checkpoint.frame, source); err != nil {
			return nil, fmt.Errorf("refinement: append GBC node-state checkpoint: %w", err)
		}
		return trace.Events(), nil
	}

	// A checkpoint is a compressed replacement for the prefix ending at its
	// sequence, not evidence that the missing events happened.  When the main
	// WAL is compacted it must therefore resume at exactly checkpoint+1.  The
	// old implementation special-cased sequence one/sequence two; that made a
	// real checkpoint at any later sequence look like an unrecoverable gap.
	if frames[0].frame.Sequence != 1 {
		if !checkpointHasAfter || frames[0].frame.Sequence != checkpointAfter {
			return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d has no recoverable prefix before WAL sequence %d", checkpointSequence, frames[0].frame.Sequence)
		}
		current, err := appendProductionGBCNodeStateEventV1(trace, nil, checkpoint.frame, source)
		if err != nil {
			return nil, fmt.Errorf("refinement: append GBC node-state checkpoint: %w", err)
		}
		if _, err := replayProductionGBCNodeStateFramesIntoTraceV1(trace, frames, current, checkpointAfter, source); err != nil {
			return nil, err
		}
		return trace.Events(), nil
	}

	var current *gbc.NodeState
	expected := uint64(1)
	checkpointInserted := false
	checkpointCompared := false
	for index, parsed := range frames {
		frame := parsed.frame
		if frame.Sequence <= checkpointSequence {
			if frame.Sequence != expected {
				return nil, fmt.Errorf("refinement: GBC node-state WAL frame %d has sequence %d, expected %d", index+1, frame.Sequence, expected)
			}
			var err error
			current, err = appendProductionGBCNodeStateEventV1(trace, current, parsed, source)
			if err != nil {
				return nil, fmt.Errorf("refinement: replay GBC node-state WAL frame %d: %w", index+1, err)
			}
			if frame.Sequence == checkpointSequence {
				if current == nil || !productionGBCNodeStateEqualV1(*current, checkpoint.state) {
					return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d disagrees with the recoverable WAL prefix", checkpointSequence)
				}
				checkpointCompared = true
			}
			var ok bool
			expected, ok = nextProductionGBCSequenceV1(expected)
			if !ok {
				if index+1 < len(frames) {
					return nil, errors.New("refinement: GBC node-state sequence overflow")
				}
				expected = 0
			}
			continue
		}

		if !checkpointCompared && !checkpointInserted {
			switch {
			case expected == checkpointSequence:
				var err error
				current, err = appendProductionGBCNodeStateEventV1(trace, nil, checkpoint.frame, source)
				if err != nil {
					return nil, fmt.Errorf("refinement: insert GBC node-state checkpoint: %w", err)
				}
				checkpointInserted = true
				if !checkpointHasAfter {
					return nil, errors.New("refinement: GBC node-state sequence overflow after checkpoint")
				}
				expected = checkpointAfter
			case checkpointHasAfter && expected == checkpointAfter:
				if current == nil || !productionGBCNodeStateEqualV1(*current, checkpoint.state) {
					return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d disagrees with the recoverable WAL prefix", checkpointSequence)
				}
				checkpointCompared = true
			default:
				return nil, fmt.Errorf("refinement: GBC node-state WAL is missing a prefix before sequence %d", frame.Sequence)
			}
		}
		if frame.Sequence != expected {
			return nil, fmt.Errorf("refinement: GBC node-state WAL frame %d has sequence %d, expected %d", index+1, frame.Sequence, expected)
		}
		var err error
		current, err = appendProductionGBCNodeStateEventV1(trace, current, parsed, source)
		if err != nil {
			return nil, fmt.Errorf("refinement: replay GBC node-state WAL frame %d: %w", index+1, err)
		}
		var ok bool
		expected, ok = nextProductionGBCSequenceV1(expected)
		if !ok {
			if index+1 < len(frames) {
				return nil, errors.New("refinement: GBC node-state sequence overflow")
			}
			expected = 0
		}
	}

	if !checkpointCompared && !checkpointInserted {
		switch {
		case expected == checkpointSequence:
			if _, err := appendProductionGBCNodeStateEventV1(trace, nil, checkpoint.frame, source); err != nil {
				return nil, fmt.Errorf("refinement: append GBC node-state checkpoint: %w", err)
			}
		case checkpointHasAfter && expected == checkpointAfter:
			if current == nil || !productionGBCNodeStateEqualV1(*current, checkpoint.state) {
				return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d disagrees with the recoverable WAL prefix", checkpointSequence)
			}
		default:
			return nil, fmt.Errorf("refinement: GBC node-state checkpoint %d has no recoverable prefix", checkpointSequence)
		}
	}
	return trace.Events(), nil
}

func replayProductionGBCNodeStateFramesIntoTraceV1(
	trace *CanonicalSafetyTrace,
	frames []productionGBCNodeStateParsedFrameV1,
	initial *gbc.NodeState,
	firstSequence uint64,
	source TraceSourceV1,
) (*gbc.NodeState, error) {
	current := initial
	expected := firstSequence
	for index, parsed := range frames {
		if parsed.frame.Sequence != expected {
			return nil, fmt.Errorf("refinement: GBC node-state WAL frame %d has sequence %d, expected %d", index+1, parsed.frame.Sequence, expected)
		}
		var err error
		current, err = appendProductionGBCNodeStateEventV1(trace, current, parsed, source)
		if err != nil {
			return nil, fmt.Errorf("refinement: replay GBC node-state WAL frame %d: %w", index+1, err)
		}
		if index+1 < len(frames) {
			var ok bool
			expected, ok = nextProductionGBCSequenceV1(expected)
			if !ok {
				return nil, errors.New("refinement: GBC node-state sequence overflow")
			}
		}
	}
	return current, nil
}

func appendProductionGBCNodeStateEventV1(
	trace *CanonicalSafetyTrace,
	previous *gbc.NodeState,
	parsed productionGBCNodeStateParsedFrameV1,
	source TraceSourceV1,
) (*gbc.NodeState, error) {
	next, err := applyProductionGBCNodeStateFrameV1(previous, parsed.frame)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(*next)
	if err != nil {
		return nil, fmt.Errorf("marshal GBC node-state event payload: %w", err)
	}
	previousEventDigest := [digestSize]byte{}
	if events := trace.Events(); len(events) > 0 {
		previousEventDigest = events[len(events)-1].EventDigest
	}
	event, err := NewCanonicalSafetyEventFromSourceV1(
		parsed.frame.Sequence,
		EventGBCEntryCommitted,
		source,
		parsed.digest[:],
		previousEventDigest,
		payload,
	)
	if err != nil {
		return nil, fmt.Errorf("construct GBC node-state canonical event: %w", err)
	}
	if err := trace.Append(event); err != nil {
		return nil, fmt.Errorf("append GBC node-state canonical event: %w", err)
	}
	return next, nil
}

func nextProductionGBCSequenceV1(sequence uint64) (uint64, bool) {
	if sequence == ^uint64(0) {
		return 0, false
	}
	return sequence + 1, true
}

func applyProductionGBCNodeStateFrameV1(
	previous *gbc.NodeState,
	frame productionGBCNodeStateFrameV1,
) (*gbc.NodeState, error) {
	switch frame.Kind {
	case "", productionGBCStateFrameCheckpointV1:
		if frame.State == nil || frame.Delta != nil {
			return nil, errors.New("GBC checkpoint frame has invalid payload fields")
		}
		state, err := cloneProductionGBCNodeStateV1(*frame.State)
		if err != nil {
			return nil, err
		}
		if err := validateProductionGBCNodeStateV1(state, frame.Kind == ""); err != nil {
			return nil, err
		}
		return &state, nil
	case productionGBCStateFrameDeltaV1:
		if previous == nil || frame.Delta == nil || frame.State != nil {
			if previous == nil {
				return nil, errors.New("GBC state delta has no preceding checkpoint")
			}
			return nil, errors.New("GBC delta frame has invalid payload fields")
		}
		next, err := applyProductionGBCNodeStateDeltaV1(*previous, *frame.Delta)
		if err != nil {
			return nil, err
		}
		if err := validateProductionGBCNodeStateV1(next, false); err != nil {
			return nil, err
		}
		return &next, nil
	default:
		return nil, fmt.Errorf("unknown GBC node-state frame kind %q", frame.Kind)
	}
}

func applyProductionGBCNodeStateDeltaV1(
	previous gbc.NodeState,
	delta productionGBCNodeStateDeltaV1,
) (gbc.NodeState, error) {
	if previous.FormatVersion != delta.FormatVersion ||
		previous.NodeID != delta.NodeID ||
		previous.DeploymentVersion != delta.DeploymentVersion ||
		previous.Epoch != delta.Epoch {
		return gbc.NodeState{}, errors.New("GBC state delta does not extend its checkpoint identity/domain")
	}
	next, err := cloneProductionGBCNodeStateV1(previous)
	if err != nil {
		return gbc.NodeState{}, err
	}
	next.CurrentView = delta.CurrentView
	next.HighestTimeoutCertificate = cloneProductionGBCNodeStateTimeoutCertificateV1(delta.HighestTimeoutCertificate)
	next.HighestPrepared = cloneProductionGBCNodeStateEntryPointerV1(delta.HighestPrepared)
	next.CurrentCommitteeVersion = delta.CurrentCommitteeVersion
	next.PendingHistoricalPrefix = cloneProductionGBCPendingHistoricalPrefixV1(delta.PendingHistoricalPrefix)
	for _, completion := range delta.CompleteTimeoutVotes {
		if completion.Index < 0 || completion.Index >= len(next.TimeoutVotes) ||
			!productionGBCValidTimeoutVoteCompletionV1(next.TimeoutVotes[completion.Index], completion.Record) {
			return gbc.NodeState{}, errors.New("GBC state delta contains an invalid timeout-vote completion")
		}
		next.TimeoutVotes[completion.Index] = completion.Record
	}
	next.Committees = append(next.Committees, cloneProductionGBCPersistedCommitteesV1(delta.AppendCommittees)...)
	next.CommittedEntries = append(next.CommittedEntries, cloneProductionGBCEntriesV1(delta.AppendCommittedEntries)...)
	next.RotationAuthoritySeeds = append(next.RotationAuthoritySeeds, cloneProductionGBCRotationSeedsV1(delta.AppendRotationSeeds)...)
	next.RotationAuthorityRecords = append(next.RotationAuthorityRecords, cloneProductionGBCRotationRecordsV1(delta.AppendRotationAuthorities)...)
	next.SignedEntries = append(next.SignedEntries, append([]gbc.SignedEntryRecord(nil), delta.AppendSignedEntries...)...)
	next.TimeoutVotes = append(next.TimeoutVotes, append([]gbc.DurableTimeoutVote(nil), delta.AppendTimeoutVotes...)...)
	if err := validateProductionGBCNodeStateExtensionV1(previous, next); err != nil {
		return gbc.NodeState{}, err
	}
	return next, nil
}

func productionGBCValidTimeoutVoteCompletionV1(previous, next gbc.DurableTimeoutVote) bool {
	withoutSignaturePrevious := previous
	withoutSignatureNext := next
	withoutSignaturePrevious.SignatureHex = ""
	withoutSignatureNext.SignatureHex = ""
	return previous.SignatureHex == "" && next.SignatureHex != "" && reflect.DeepEqual(withoutSignaturePrevious, withoutSignatureNext)
}

func productionGBCPersistedCommitteePrefixExtendsV1(previous, next []gbc.PersistedCommittee) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if !reflect.DeepEqual(previous[index], next[index]) {
			return false
		}
	}
	return true
}

func productionGBCEntryPrefixExtendsV1(previous, next []gbc.Entry) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if reflect.DeepEqual(previous[index], next[index]) {
			continue
		}
		return false
	}
	return true
}

func productionGBCRotationSeedPrefixExtendsV1(previous, next []gbc.RotationAuthoritySeedV1) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if !productionGBCSameRotationAuthoritySeedV1(previous[index], next[index]) {
			return false
		}
	}
	return true
}

func productionGBCRotationRecordPrefixExtendsV1(previous, next []gbc.RotationAuthorityRecordV1) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if !reflect.DeepEqual(previous[index], next[index]) {
			return false
		}
	}
	return true
}

func productionGBCSignedEntryHistoryExtendsAsSetV1(previous, next []gbc.SignedEntryRecord) bool {
	counts := make(map[gbc.SignedEntryRecord]int, len(next))
	for _, entry := range next {
		counts[entry]++
	}
	for _, entry := range previous {
		if counts[entry] == 0 {
			return false
		}
		counts[entry]--
	}
	return true
}

func productionGBCSameRotationAuthoritySeedV1(left, right gbc.RotationAuthoritySeedV1) bool {
	return productionGBCSeedSelectorKeyV1(left) == productionGBCSeedSelectorKeyV1(right) &&
		left.ContextDigestHex == right.ContextDigestHex &&
		left.SeedDigestHex == right.SeedDigestHex &&
		left.ChecksumHex == right.ChecksumHex
}

func productionGBCSeedSelectorKeyV1(seed gbc.RotationAuthoritySeedV1) string {
	return fmt.Sprintf("%s/%d/%d/%s/%d/%d/%s/%d", seed.EntryDigestHex, seed.EntryHeight,
		seed.PredecessorHeight, seed.PredecessorPrefixDigestHex, seed.OldCommitteeVersion,
		seed.NewCommitteeVersion, seed.NewCommitteeDigestHex, seed.TargetIdentity)
}

// validateProductionGBCNodeStateExtensionV1 checks the state relation represented
// by one durable delta.  The delta carries only append-only suffixes, but the
// relation is checked against the materialized states as well so a future wire
// shape cannot accidentally turn a suffix into a history rewrite.
func validateProductionGBCNodeStateExtensionV1(previous, next gbc.NodeState) error {
	if previous.FormatVersion != next.FormatVersion ||
		previous.NodeID != next.NodeID ||
		previous.DeploymentVersion != next.DeploymentVersion ||
		previous.Epoch != next.Epoch {
		return errors.New("GBC state extension changes immutable identity/domain fields")
	}
	if err := validateProductionGBCCommitteesV1(previous.Committees); err != nil {
		return fmt.Errorf("invalid preceding GBC committee history: %w", err)
	}
	if err := validateProductionGBCCommittedPrefixForStateV1(previous); err != nil {
		return fmt.Errorf("invalid preceding GBC committed prefix: %w", err)
	}
	if err := validateProductionGBCSignedEntryHistoryV1(next); err != nil {
		return err
	}
	if err := validateProductionGBCTimeoutVoteHistoryV1(next); err != nil {
		return err
	}
	if !productionGBCPersistedCommitteePrefixExtendsV1(previous.Committees, next.Committees) {
		return errors.New("GBC state extension rewrites the committee history prefix")
	}
	if !productionGBCEntryPrefixExtendsV1(previous.CommittedEntries, next.CommittedEntries) {
		return errors.New("GBC state extension rewrites the committed-entry prefix")
	}
	if !productionGBCRotationSeedPrefixExtendsV1(previous.RotationAuthoritySeeds, next.RotationAuthoritySeeds) {
		return errors.New("GBC state extension rewrites the rotation-authority seed prefix")
	}
	if !productionGBCRotationRecordPrefixExtendsV1(previous.RotationAuthorityRecords, next.RotationAuthorityRecords) {
		return errors.New("GBC state extension rewrites the rotation-authority record prefix")
	}
	if len(next.SignedEntries) < len(previous.SignedEntries) ||
		!reflect.DeepEqual(previous.SignedEntries, next.SignedEntries[:len(previous.SignedEntries)]) {
		return errors.New("GBC state extension rewrites the signed-entry prefix")
	}
	if len(next.TimeoutVotes) < len(previous.TimeoutVotes) {
		return errors.New("GBC state extension rewrites the timeout-vote prefix")
	}
	for index := range previous.TimeoutVotes {
		if reflect.DeepEqual(previous.TimeoutVotes[index], next.TimeoutVotes[index]) {
			continue
		}
		if !productionGBCValidTimeoutVoteCompletionV1(previous.TimeoutVotes[index], next.TimeoutVotes[index]) {
			return errors.New("GBC state extension rewrites a timeout-vote barrier")
		}
	}
	if err := validateProductionGBCCommitteesV1(next.Committees); err != nil {
		return err
	}
	if err := validateProductionGBCCommittedPrefixForStateV1(next); err != nil {
		return err
	}
	if err := validateProductionGBCPendingHistoricalPrefixTransitionV1(previous.PendingHistoricalPrefix, next.PendingHistoricalPrefix, next.CommittedEntries); err != nil {
		return err
	}
	if err := validateProductionGBCStateProgressionV1(previous, next); err != nil {
		return err
	}
	return nil
}

func validateProductionGBCPendingHistoricalPrefixTransitionV1(previous, next *gbc.PendingHistoricalPrefixV1, nextEntries []gbc.Entry) error {
	switch {
	case previous == nil && next == nil:
		return nil
	case previous == nil && next != nil:
		return nil
	case previous != nil && next != nil:
		if !productionGBCPendingHistoricalPrefixEqualV1(previous, next) {
			return errors.New("GBC state delta replaces pending historical prefix identity")
		}
		return nil
	case previous != nil && next == nil:
		if previous.EntryHeight == 0 || previous.EntryHeight > uint64(len(nextEntries)) || uint64(len(nextEntries)) != previous.EntryHeight {
			return errors.New("GBC state delta clears pending historical prefix before its exact rotation is committed")
		}
		if !productionGBCEntryValueEqualV1(nextEntries[previous.EntryHeight-1], previous.RotationEntry) {
			return errors.New("GBC state delta clears pending historical prefix with a different rotation entry")
		}
		return nil
	default:
		return errors.New("invalid pending historical prefix transition")
	}
}

func productionGBCPendingHistoricalPrefixEqualV1(left, right *gbc.PendingHistoricalPrefixV1) bool {
	if left == nil || right == nil {
		return left == right
	}
	return reflect.DeepEqual(*left, *right)
}

// validateProductionGBCStateProgressionV1 constrains the scalar and pointer
// fields which a node-state delta replaces in place.  A delta may advance a
// view or certificate, but it cannot erase a safety fence.  The only reset
// point is the durable publication of a valid committed entry at the current
// metadata height; that event starts the next height at view zero.
func validateProductionGBCStateProgressionV1(previous, next gbc.NodeState) error {
	committedExtended := len(next.CommittedEntries) > len(previous.CommittedEntries)
	if len(next.CommittedEntries) < len(previous.CommittedEntries) {
		return errors.New("GBC state extension rewrites the committed-entry prefix")
	}
	if next.CurrentView < previous.CurrentView && !committedExtended {
		return fmt.Errorf("GBC state delta regresses current view from %d to %d", previous.CurrentView, next.CurrentView)
	}
	if productionGBCNodeStateEqualV1(previous, next) {
		return errors.New("GBC state delta does not advance durable state")
	}
	if previous.HighestPrepared != nil && next.HighestPrepared == nil && !committedExtended {
		return errors.New("GBC state delta clears highest prepared evidence without a committed entry")
	}
	if err := validateProductionGBCPreparedProgressionV1(previous.HighestPrepared, next.HighestPrepared); err != nil {
		return err
	}
	if previous.HighestTimeoutCertificate != nil && next.HighestTimeoutCertificate == nil && !committedExtended {
		return errors.New("GBC state delta clears the highest timeout certificate without a committed entry")
	}
	if err := validateProductionGBCTimeoutCertificateProgressionV1(previous.HighestTimeoutCertificate, next.HighestTimeoutCertificate); err != nil {
		return err
	}
	if !committedExtended {
		return nil
	}
	// A commit may reset only the certificate/prepared state belonging to the
	// entry that was just materialized.  Reject a fabricated append used solely
	// to erase evidence for another height.
	last := next.CommittedEntries[len(next.CommittedEntries)-1]
	if previous.HighestPrepared != nil && previous.HighestPrepared.Height != last.Height {
		return fmt.Errorf("GBC state delta resets highest prepared height %d while committing height %d", previous.HighestPrepared.Height, last.Height)
	}
	if previous.HighestTimeoutCertificate != nil && previous.HighestTimeoutCertificate.MetadataHeight != 0 && previous.HighestTimeoutCertificate.MetadataHeight != last.Height {
		return fmt.Errorf("GBC state delta resets timeout certificate height %d while committing height %d", previous.HighestTimeoutCertificate.MetadataHeight, last.Height)
	}
	return nil
}

func validateProductionGBCPreparedProgressionV1(previous, next *gbc.Entry) error {
	if previous == nil || next == nil {
		return nil
	}
	if next.Height < previous.Height {
		return fmt.Errorf("GBC state delta regresses highest prepared height from %d to %d", previous.Height, next.Height)
	}
	if next.Height == previous.Height {
		if next.View < previous.View {
			return fmt.Errorf("GBC state delta regresses highest prepared view from %d to %d", previous.View, next.View)
		}
		if next.View == previous.View && !productionGBCEntryValueEqualV1(*previous, *next) {
			return errors.New("GBC state delta replaces highest prepared value at the same height and view")
		}
	}
	return nil
}

func validateProductionGBCTimeoutCertificateProgressionV1(previous, next *types.TimeoutCertificate) error {
	if previous == nil || next == nil {
		return nil
	}
	if next.View < previous.View {
		return fmt.Errorf("GBC state delta regresses highest timeout certificate view from %d to %d", previous.View, next.View)
	}
	if next.DeploymentVersion != previous.DeploymentVersion || next.Epoch != previous.Epoch ||
		next.ConfigID != previous.ConfigID || next.Lane != previous.Lane || next.MetadataHeight != previous.MetadataHeight {
		return errors.New("GBC state delta replaces the timeout certificate signing domain")
	}
	if next.View == previous.View && !productionGBCTimeoutCertificateValueEqualV1(*previous, *next) {
		return errors.New("GBC state delta replaces the timeout certificate at the same view")
	}
	return nil
}

func productionGBCEntryValueEqualV1(left, right gbc.Entry) bool {
	return left.Height == right.Height && left.View == right.View &&
		left.DeploymentVersion == right.DeploymentVersion && left.Epoch == right.Epoch &&
		left.Type == right.Type && bytes.Equal(left.Payload, right.Payload) &&
		left.CommitteeVersion == right.CommitteeVersion && left.Lane == right.Lane
}

func productionGBCTimeoutCertificateValueEqualV1(left, right types.TimeoutCertificate) bool {
	if left.View != right.View || left.DeploymentVersion != right.DeploymentVersion ||
		left.Epoch != right.Epoch || left.ConfigID != right.ConfigID || left.Lane != right.Lane ||
		left.MetadataHeight != right.MetadataHeight || left.NumVoters != right.NumVoters ||
		!reflect.DeepEqual(left.Signatures, right.Signatures) || !reflect.DeepEqual(left.TimeoutVotes, right.TimeoutVotes) {
		return false
	}
	return productionGBCQuorumCertificateValueEqualV1(left.HighestQC, right.HighestQC)
}

func productionGBCQuorumCertificateValueEqualV1(left, right *types.QuorumCertificate) bool {
	if left == nil || right == nil {
		return left == right
	}
	return bytes.Equal(left.BlockHash, right.BlockHash) && left.View == right.View &&
		left.DeploymentVersion == right.DeploymentVersion && left.Epoch == right.Epoch &&
		left.ConfigID == right.ConfigID && left.Lane == right.Lane && left.Phase == right.Phase &&
		reflect.DeepEqual(left.Signatures, right.Signatures) && bytes.Equal(left.AggregatedSig, right.AggregatedSig) &&
		left.NumSignatures == right.NumSignatures
}

func validateProductionGBCNodeStateV1(state gbc.NodeState, allowLegacy bool) error {
	if state.FormatVersion != productionGBCNodeStateFormatVersionV1 && !(allowLegacy && state.FormatVersion == 0) {
		return fmt.Errorf("unsupported GBC node-state format version %d", state.FormatVersion)
	}
	if err := validateProductionGBCCommitteesV1(state.Committees); err != nil {
		return err
	}
	if err := validateProductionGBCCommittedPrefixForStateV1(state); err != nil {
		return err
	}
	if err := validateProductionGBCCommittedEntriesV1(state); err != nil {
		return err
	}
	if err := validateProductionGBCPendingHistoricalPrefixV1(state); err != nil {
		return err
	}
	if err := validateProductionGBCRotationSeedsV1(state.RotationAuthoritySeeds); err != nil {
		return err
	}
	if err := validateProductionGBCRotationRecordsV1(state.RotationAuthorityRecords); err != nil {
		return err
	}
	if err := validateProductionGBCRotationRecordHistoryV1(state.CommittedEntries, state.RotationAuthorityRecords); err != nil {
		return err
	}
	if err := validateProductionGBCSignedEntryHistoryV1(state); err != nil {
		return err
	}
	if err := validateProductionGBCTimeoutVoteHistoryV1(state); err != nil {
		return err
	}
	if err := validateProductionGBCHighestPreparedV1(state); err != nil {
		return err
	}
	if err := validateProductionGBCHighestTimeoutCertificateV1(state); err != nil {
		return err
	}
	if state.CurrentView == 0 && state.HighestTimeoutCertificate != nil {
		return errors.New("GBC state at view zero carries a timeout certificate")
	}
	return nil
}

func validateProductionGBCCommittedPrefixForStateV1(state gbc.NodeState) error {
	currentCommitteeVersion := state.CurrentCommitteeVersion
	if pending := state.PendingHistoricalPrefix; pending != nil && currentCommitteeVersion == pending.NewCommitteeVersion {
		// A pending historical hand-off installs the successor before the
		// predecessor prefix is recovered.  The committed prefix therefore ends
		// in the predecessor committee until the pending rotation entry is
		// materialized.
		currentCommitteeVersion = pending.OldCommitteeVersion
	}
	return validateProductionGBCCommittedPrefixV1(state.Committees, state.CommittedEntries, currentCommitteeVersion, state.DeploymentVersion, state.Epoch)
}

func validateProductionGBCCommittedEntriesV1(state gbc.NodeState) error {
	for _, entry := range state.CommittedEntries {
		committee, err := productionGBCCommitteeForVersionV1(state.Committees, entry.CommitteeVersion)
		if err != nil {
			return fmt.Errorf("committed entry at height %d: %w", entry.Height, err)
		}
		prepareDigest, err := productionGBCEntryDigestV1(entry)
		if err != nil {
			return fmt.Errorf("committed entry at height %d digest: %w", entry.Height, err)
		}
		if err := validateProductionGBCAttestationSetV1(entry, entry.Attestations, gbc.AttestationPrepare, committee, prepareDigest); err != nil {
			return fmt.Errorf("committed entry at height %d prepare certificate: %w", entry.Height, err)
		}
		commitDigest := productionGBCCommitDigestV1(prepareDigest)
		if err := validateProductionGBCAttestationSetV1(entry, entry.CommitAttestations, gbc.AttestationCommit, committee, commitDigest); err != nil {
			return fmt.Errorf("committed entry at height %d commit certificate: %w", entry.Height, err)
		}
	}
	return nil
}

func productionGBCCommitteeForVersionV1(committees []gbc.PersistedCommittee, version uint64) (gbc.GBCCommitteeConfig, error) {
	for _, persisted := range committees {
		if persisted.Version != version {
			continue
		}
		digest, err := hex.DecodeString(persisted.GenesisDigestHex)
		if err != nil {
			return gbc.GBCCommitteeConfig{}, fmt.Errorf("decode committee %d digest: %w", version, err)
		}
		committee, err := gbc.NewCommitteeConfig(persisted.Version, persisted.MemberIDs, persisted.Faults, digest)
		if err != nil {
			return gbc.GBCCommitteeConfig{}, err
		}
		if committee.Quorum != persisted.Quorum {
			return gbc.GBCCommitteeConfig{}, fmt.Errorf("committee %d quorum does not match its membership", version)
		}
		if len(persisted.PublicKeys) > 0 {
			keys := make(map[uint64][]byte, len(persisted.PublicKeys))
			for _, record := range persisted.PublicKeys {
				publicKey, err := hex.DecodeString(record.PublicKeyHex)
				if err != nil {
					return gbc.GBCCommitteeConfig{}, fmt.Errorf("committee %d public key for member %d: %w", version, record.NodeID, err)
				}
				keys[record.NodeID] = publicKey
			}
			if err := committee.SetPublicKeys(keys); err != nil {
				return gbc.GBCCommitteeConfig{}, err
			}
		}
		return committee, nil
	}
	return gbc.GBCCommitteeConfig{}, fmt.Errorf("unknown committee version %d", version)
}

func decodeCanonicalDigestV1(name, encoded string) ([]byte, error) {
	if len(encoded) != sha256.Size*2 {
		return nil, fmt.Errorf("%s digest has length %d, want %d", name, len(encoded), sha256.Size*2)
	}
	digest, err := hex.DecodeString(encoded)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != encoded {
		return nil, fmt.Errorf("%s digest is not canonical", name)
	}
	return digest, nil
}

func decodeCanonicalNonEmptyHexV1(name, encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, fmt.Errorf("%s is empty", name)
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil || len(decoded) == 0 || hex.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("%s is not canonical hex", name)
	}
	return decoded, nil
}

func mustDecodeDigestV1(encoded string) []byte {
	digest, _ := hex.DecodeString(encoded)
	return digest
}

func productionGBCEntryAtV1(state gbc.NodeState, height, view uint64) (gbc.Entry, bool) {
	for _, entry := range state.CommittedEntries {
		if entry.Height == height && entry.View == view {
			return entry, true
		}
	}
	if state.HighestPrepared != nil && state.HighestPrepared.Height == height && state.HighestPrepared.View == view {
		return *state.HighestPrepared, true
	}
	return gbc.Entry{}, false
}

func validateProductionGBCAttestationSetV1(
	entry gbc.Entry,
	attestations []gbc.Attestation,
	expectedPhase gbc.AttestationPhase,
	committee gbc.GBCCommitteeConfig,
	digest [digestSize]byte,
) error {
	if committee.Quorum <= 0 {
		return errors.New("committee has no valid quorum")
	}
	if len(attestations) < committee.Quorum {
		return fmt.Errorf("has %d attestations, quorum requires %d", len(attestations), committee.Quorum)
	}
	members := make(map[uint64]struct{}, len(committee.MemberIDs))
	for _, identityID := range committee.MemberIDs {
		members[identityID] = struct{}{}
	}
	seen := make(map[uint64]struct{}, len(attestations))
	for _, attestation := range attestations {
		if _, duplicate := seen[attestation.SignerID]; duplicate {
			return fmt.Errorf("duplicate %s attestation from signer %d", productionGBCAttestationPhaseNameV1(expectedPhase), attestation.SignerID)
		}
		if _, member := members[attestation.SignerID]; !member {
			return fmt.Errorf("signer %d is not a committee member", attestation.SignerID)
		}
		if len(attestation.Signature) == 0 {
			return fmt.Errorf("empty %s signature from signer %d", productionGBCAttestationPhaseNameV1(expectedPhase), attestation.SignerID)
		}
		if attestation.Phase != expectedPhase && !(expectedPhase == gbc.AttestationPrepare && attestation.Phase == gbc.AttestationLegacy) {
			return fmt.Errorf("signer %d supplied phase %d where %s was required", attestation.SignerID, attestation.Phase, productionGBCAttestationPhaseNameV1(expectedPhase))
		}
		seen[attestation.SignerID] = struct{}{}
		if len(committee.PublicKeys) > 0 {
			publicKey, ok := committee.PublicKeys[attestation.SignerID]
			if !ok || len(publicKey) != ed25519.PublicKeySize {
				return fmt.Errorf("committee public-key authority is incomplete for signer %d", attestation.SignerID)
			}
			if !verifyProductionGBCSignatureV1(publicKey, entry, expectedPhase, digest, attestation.Signature) {
				return fmt.Errorf("invalid %s signature from signer %d", productionGBCAttestationPhaseNameV1(expectedPhase), attestation.SignerID)
			}
		}
	}
	return nil
}

func productionGBCAttestationPhaseNameV1(phase gbc.AttestationPhase) string {
	if phase == gbc.AttestationCommit {
		return "commit"
	}
	return "prepare"
}

func verifyProductionGBCSignatureV1(publicKey []byte, entry gbc.Entry, phase gbc.AttestationPhase, digest [digestSize]byte, signature []byte) bool {
	if ed25519.Verify(ed25519.PublicKey(publicKey), digest[:], signature) {
		return true
	}
	if entry.DeploymentVersion == 0 {
		return false
	}
	domain := types.SigningDomain{DeploymentVersion: entry.DeploymentVersion, ConfigID: entry.CommitteeVersion, Epoch: entry.Epoch, Lane: entry.Lane}
	purpose := types.SigningPurposeGBCPrepare
	if phase == gbc.AttestationCommit {
		purpose = types.SigningPurposeGBCCommit
	}
	bytesToVerify, err := types.DomainSigningBytes(domain, purpose, digest[:])
	return err == nil && ed25519.Verify(ed25519.PublicKey(publicKey), bytesToVerify, signature)
}

func productionGBCCommitDigestV1(prepare [digestSize]byte) [digestSize]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("evolvbft-gbc-commit-v2"))
	_, _ = h.Write(prepare[:])
	var digest [digestSize]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func validateProductionGBCTimeoutVoteSignatureV1(state gbc.NodeState, timeout gbc.DurableTimeoutVote, committee gbc.PersistedCommittee) error {
	if timeout.SignatureHex == "" {
		return nil
	}
	signature, err := decodeCanonicalNonEmptyHexV1("timeout-vote signature", timeout.SignatureHex)
	if err != nil {
		return err
	}
	return verifyProductionGBCTimeoutSignatureBytesV1(state.NodeID, signature, timeout, committee)
}

func verifyProductionGBCTimeoutSignatureBytesV1(identityID uint64, signature []byte, timeout gbc.DurableTimeoutVote, committee gbc.PersistedCommittee) error {
	var publicKey []byte
	for _, record := range committee.PublicKeys {
		if record.NodeID == identityID {
			decoded, err := hex.DecodeString(record.PublicKeyHex)
			if err != nil {
				return fmt.Errorf("timeout-vote public key for signer %d is invalid", identityID)
			}
			publicKey = decoded
			break
		}
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("timeout-vote signer %d is not covered by committee public-key authority", identityID)
	}
	preparedDigest := []byte(nil)
	if timeout.PreparedDigestHex != "" {
		var err error
		preparedDigest, err = decodeCanonicalDigestV1("timeout-vote prepared", timeout.PreparedDigestHex)
		if err != nil {
			return err
		}
	}
	domain := types.SigningDomain{DeploymentVersion: timeout.DeploymentVersion, ConfigID: timeout.ConfigID, Epoch: timeout.Epoch, Lane: timeout.Lane}
	bytesToVerify, err := types.GBCTimeoutSigningBytesForDomain(timeout.Height, timeout.View, domain, timeout.PreparedHeight, timeout.PreparedView, preparedDigest)
	if err != nil {
		return fmt.Errorf("timeout-vote signing bytes: %w", err)
	}
	if ed25519.Verify(ed25519.PublicKey(publicKey), bytesToVerify, signature) {
		return nil
	}
	domainBytes, err := types.DomainSigningBytes(domain, types.SigningPurposeTimeout, bytesToVerify)
	if err == nil && ed25519.Verify(ed25519.PublicKey(publicKey), domainBytes, signature) {
		return nil
	}
	return fmt.Errorf("invalid timeout-vote signature from signer %d", identityID)
}

func verifyProductionGBCTimeoutVoteBytesV1(identityID uint64, signature []byte, vote types.TimeoutVote, committee gbc.GBCCommitteeConfig) error {
	publicKey, ok := committee.PublicKeys[identityID]
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("timeout-vote signer %d is not covered by committee public-key authority", identityID)
	}
	domain := types.SigningDomain{DeploymentVersion: vote.DeploymentVersion, ConfigID: vote.ConfigID, Epoch: vote.Epoch, Lane: vote.Lane}
	bytesToVerify, err := types.GBCTimeoutSigningBytesForDomain(vote.MetadataHeight, vote.View, domain, vote.PreparedHeight, vote.PreparedView, vote.PreparedDigest)
	if err != nil {
		return fmt.Errorf("timeout-vote signing bytes: %w", err)
	}
	if ed25519.Verify(ed25519.PublicKey(publicKey), bytesToVerify, signature) {
		return nil
	}
	domainBytes, err := types.DomainSigningBytes(domain, types.SigningPurposeTimeout, bytesToVerify)
	if err == nil && ed25519.Verify(ed25519.PublicKey(publicKey), domainBytes, signature) {
		return nil
	}
	return fmt.Errorf("invalid timeout-vote signature from signer %d", identityID)
}

func validateProductionGBCPendingHistoricalPrefixV1(state gbc.NodeState) error {
	pending := state.PendingHistoricalPrefix
	if pending == nil {
		return nil
	}
	if err := pending.Validate(); err != nil {
		return err
	}
	if len(state.Committees) < 2 {
		return errors.New("pending historical prefix requires predecessor and successor committees")
	}
	if state.CurrentCommitteeVersion != pending.NewCommitteeVersion {
		return errors.New("pending historical prefix does not match the installed successor version")
	}
	oldPersisted := state.Committees[len(state.Committees)-2]
	newPersisted := state.Committees[len(state.Committees)-1]
	if oldPersisted.Version != pending.OldCommitteeVersion || newPersisted.Version != pending.NewCommitteeVersion {
		return errors.New("pending historical prefix is not the final committee transition")
	}
	oldCommittee, err := productionGBCCommitteeForVersionV1([]gbc.PersistedCommittee{oldPersisted}, oldPersisted.Version)
	if err != nil {
		return fmt.Errorf("decode pending predecessor committee: %w", err)
	}
	newCommittee, err := productionGBCCommitteeForVersionV1([]gbc.PersistedCommittee{newPersisted}, newPersisted.Version)
	if err != nil {
		return fmt.Errorf("decode pending successor committee: %w", err)
	}
	if pending.PredecessorDomain.ConfigID != oldCommittee.Version || pending.SuccessorDomain.ConfigID != newCommittee.Version ||
		hex.EncodeToString(newCommittee.GenesisDigest) != pending.NewCommitteeDigestHex {
		return errors.New("pending historical prefix committee binding does not match persisted committees")
	}
	rotation, target, err := gbc.DecodeCommitteeRotationRecord(pending.RotationEntry.Payload, len(oldCommittee.PublicKeys) > 0)
	if err != nil {
		return fmt.Errorf("decode pending historical rotation: %w", err)
	}
	if rotation.TargetVersion != newCommittee.Version || rotation.TargetDigestHex != pending.NewCommitteeDigestHex ||
		target.Version != newCommittee.Version || !bytes.Equal(target.GenesisDigest, newCommittee.GenesisDigest) {
		return errors.New("pending historical rotation does not match persisted successor committee")
	}
	prepareDigest, err := productionGBCEntryDigestV1(pending.RotationEntry)
	if err != nil {
		return fmt.Errorf("pending historical rotation digest: %w", err)
	}
	if err := validateProductionGBCAttestationSetV1(pending.RotationEntry, pending.RotationEntry.Attestations, gbc.AttestationPrepare, oldCommittee, prepareDigest); err != nil {
		return fmt.Errorf("verify pending historical rotation prepare certificate: %w", err)
	}
	commitDigest := productionGBCCommitDigestV1(prepareDigest)
	if err := validateProductionGBCAttestationSetV1(pending.RotationEntry, pending.RotationEntry.CommitAttestations, gbc.AttestationCommit, oldCommittee, commitDigest); err != nil {
		return fmt.Errorf("verify pending historical rotation commit certificate: %w", err)
	}
	if uint64(len(state.CommittedEntries)) > pending.PredecessorHeight {
		return errors.New("pending historical prefix has entries beyond its predecessor boundary")
	}
	for index, entry := range state.CommittedEntries {
		if entry.Height != uint64(index+1) || entry.Height >= pending.EntryHeight {
			return fmt.Errorf("pending historical committed prefix is not a strict prefix before height %d", pending.EntryHeight)
		}
	}
	if uint64(len(state.CommittedEntries)) == pending.PredecessorHeight {
		prefixHeight, prefixDigest, err := gbc.CommittedPrefixDigest(state.CommittedEntries)
		if err != nil {
			return fmt.Errorf("validate pending committed prefix: %w", err)
		}
		if prefixHeight != pending.PredecessorHeight || !bytes.Equal(prefixDigest[:], mustDecodeDigestV1(pending.PredecessorPrefixDigestHex)) {
			return errors.New("pending historical prefix digest does not match committed entries")
		}
	}
	return nil
}

func validateProductionGBCSignedEntryHistoryV1(state gbc.NodeState) error {
	type signedKey struct {
		height uint64
		view   uint64
		phase  gbc.AttestationPhase
	}
	seen := make(map[signedKey]struct{}, len(state.SignedEntries))
	var previous signedKey
	for index, signed := range state.SignedEntries {
		if signed.Height == 0 {
			return errors.New("signed-entry history contains height zero")
		}
		if signed.Height > uint64(len(state.CommittedEntries))+1 {
			return fmt.Errorf("signed-entry history names future height %d", signed.Height)
		}
		if signed.Phase != gbc.AttestationPrepare && signed.Phase != gbc.AttestationCommit {
			return fmt.Errorf("signed-entry history contains invalid phase %d", signed.Phase)
		}
		digest, err := decodeCanonicalDigestV1("signed-entry", signed.DigestHex)
		if err != nil {
			return err
		}
		key := signedKey{height: signed.Height, view: signed.View, phase: signed.Phase}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("duplicate signed-entry record at height %d view %d phase %d", signed.Height, signed.View, signed.Phase)
		}
		if index > 0 && !productionGBCSignedEntryKeyAfterV1(key, previous) {
			return errors.New("signed-entry history is not strictly ordered")
		}
		seen[key] = struct{}{}
		previous = key
		if entry, ok := productionGBCEntryAtV1(state, signed.Height, signed.View); ok {
			want, digestErr := productionGBCEntryDigestV1(entry)
			if digestErr != nil {
				return fmt.Errorf("signed-entry record at height %d: %w", signed.Height, digestErr)
			}
			if signed.Phase == gbc.AttestationCommit {
				want = productionGBCCommitDigestV1(want)
			}
			if !bytes.Equal(digest, want[:]) {
				return fmt.Errorf("signed-entry record at height %d view %d has a digest inconsistent with the entry", signed.Height, signed.View)
			}
		}
	}
	return nil
}

func productionGBCSignedEntryKeyAfterV1(left, right struct {
	height uint64
	view   uint64
	phase  gbc.AttestationPhase
}) bool {
	if left.height != right.height {
		return left.height > right.height
	}
	if left.view != right.view {
		return left.view > right.view
	}
	return left.phase > right.phase
}

func validateProductionGBCTimeoutVoteHistoryV1(state gbc.NodeState) error {
	type timeoutKey struct {
		height            uint64
		view              uint64
		deploymentVersion uint64
		epoch             uint64
		configID          uint64
		lane              uint64
	}
	seen := make(map[timeoutKey]struct{}, len(state.TimeoutVotes))
	committees := make(map[uint64]gbc.PersistedCommittee, len(state.Committees))
	for _, committee := range state.Committees {
		committees[committee.Version] = committee
	}
	for _, timeout := range state.TimeoutVotes {
		if timeout.Height == 0 {
			return errors.New("timeout-vote history contains height zero")
		}
		if timeout.Height > uint64(len(state.CommittedEntries))+1 {
			return fmt.Errorf("timeout-vote history names future height %d", timeout.Height)
		}
		if timeout.DeploymentVersion != state.DeploymentVersion || timeout.Epoch != state.Epoch {
			return fmt.Errorf("timeout-vote history domain %d/%d does not match state %d/%d", timeout.DeploymentVersion, timeout.Epoch, state.DeploymentVersion, state.Epoch)
		}
		if timeout.Lane != gbc.GBCLane {
			return fmt.Errorf("timeout-vote history at height %d uses lane %d, want %d", timeout.Height, timeout.Lane, gbc.GBCLane)
		}
		committee, ok := committees[timeout.ConfigID]
		if !ok {
			return fmt.Errorf("timeout-vote history names unknown committee version %d", timeout.ConfigID)
		}
		key := timeoutKey{height: timeout.Height, view: timeout.View, deploymentVersion: timeout.DeploymentVersion, epoch: timeout.Epoch, configID: timeout.ConfigID, lane: timeout.Lane}
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("duplicate timeout-vote record at height %d view %d", timeout.Height, timeout.View)
		}
		seen[key] = struct{}{}
		if timeout.PreparedDigestHex == "" {
			if timeout.PreparedHeight != 0 || timeout.PreparedView != 0 {
				return fmt.Errorf("timeout-vote history has an incomplete prepared claim at height %d view %d", timeout.Height, timeout.View)
			}
		} else {
			if _, err := decodeCanonicalDigestV1("timeout-vote prepared", timeout.PreparedDigestHex); err != nil {
				return err
			}
			if timeout.PreparedHeight != timeout.Height || timeout.PreparedView > timeout.View {
				return fmt.Errorf("timeout-vote history has an invalid prepared claim at height %d view %d", timeout.Height, timeout.View)
			}
		}
		if timeout.SignatureHex != "" {
			if _, err := decodeCanonicalNonEmptyHexV1("timeout-vote signature", timeout.SignatureHex); err != nil {
				return err
			}
		}
		if len(committee.PublicKeys) > 0 {
			if err := validateProductionGBCTimeoutVoteSignatureV1(state, timeout, committee); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateProductionGBCHighestPreparedV1(state gbc.NodeState) error {
	if state.HighestPrepared == nil {
		return nil
	}
	entry := *state.HighestPrepared
	if entry.Height != uint64(len(state.CommittedEntries))+1 {
		return fmt.Errorf("highest prepared entry height %d is not the current height %d", entry.Height, uint64(len(state.CommittedEntries))+1)
	}
	committee, err := productionGBCCommitteeForVersionV1(state.Committees, entry.CommitteeVersion)
	if err != nil {
		return fmt.Errorf("highest prepared entry: %w", err)
	}
	prepareDigest, err := productionGBCEntryDigestV1(entry)
	if err != nil {
		return fmt.Errorf("highest prepared entry digest: %w", err)
	}
	if err := validateProductionGBCAttestationSetV1(entry, entry.Attestations, gbc.AttestationPrepare, committee, prepareDigest); err != nil {
		return fmt.Errorf("highest prepared entry prepare certificate: %w", err)
	}
	if len(entry.CommitAttestations) > 0 {
		if err := validateProductionGBCAttestationSetV1(entry, entry.CommitAttestations, gbc.AttestationCommit, committee, productionGBCCommitDigestV1(prepareDigest)); err != nil {
			return fmt.Errorf("highest prepared entry commit certificate: %w", err)
		}
	}
	return nil
}

func validateProductionGBCHighestTimeoutCertificateV1(state gbc.NodeState) error {
	tc := state.HighestTimeoutCertificate
	if tc == nil {
		return nil
	}
	if tc.MetadataHeight != uint64(len(state.CommittedEntries))+1 {
		return fmt.Errorf("highest timeout certificate metadata height %d is not current height %d", tc.MetadataHeight, uint64(len(state.CommittedEntries))+1)
	}
	if tc.DeploymentVersion != state.DeploymentVersion || tc.Epoch != state.Epoch || tc.Lane != gbc.GBCLane {
		return errors.New("highest timeout certificate has an invalid signing domain")
	}
	committee, err := productionGBCCommitteeForVersionV1(state.Committees, tc.ConfigID)
	if err != nil {
		return fmt.Errorf("highest timeout certificate: %w", err)
	}
	if tc.NumVoters != len(tc.Signatures) || len(tc.Signatures) != len(tc.TimeoutVotes) || len(tc.Signatures) < committee.Quorum {
		return errors.New("highest timeout certificate does not carry a complete quorum")
	}
	for identityID, signature := range tc.Signatures {
		vote, ok := tc.TimeoutVotes[identityID]
		if !ok || vote.MetadataHeight != tc.MetadataHeight || vote.View != tc.View || vote.DeploymentVersion != tc.DeploymentVersion || vote.Epoch != tc.Epoch || vote.ConfigID != tc.ConfigID || vote.Lane != tc.Lane || len(vote.Signature) == 0 {
			return fmt.Errorf("highest timeout certificate has an inconsistent voter %d", identityID)
		}
		if vote.VoterID != identityID {
			return fmt.Errorf("highest timeout certificate voter %d has mismatched identity", identityID)
		}
		if !bytes.Equal(signature, vote.Signature) {
			return fmt.Errorf("highest timeout certificate voter %d has a signature mismatch", identityID)
		}
		if len(committee.PublicKeys) > 0 {
			if err := verifyProductionGBCTimeoutVoteBytesV1(identityID, signature, vote, committee); err != nil {
				return err
			}
		}
	}
	if tc.HighestQC != nil && tc.HighestQC.View > tc.View {
		return errors.New("highest timeout certificate carries a QC above its timeout view")
	}
	return nil
}

func validateProductionGBCCommitteesV1(committees []gbc.PersistedCommittee) error {
	var previousVersion uint64
	for index, persisted := range committees {
		if index > 0 {
			if previousVersion == ^uint64(0) || persisted.Version != previousVersion+1 {
				return fmt.Errorf("GBC committee history is not contiguous at index %d (version %d after %d)", index, persisted.Version, previousVersion)
			}
		}
		for memberIndex := 1; memberIndex < len(persisted.MemberIDs); memberIndex++ {
			if persisted.MemberIDs[memberIndex] <= persisted.MemberIDs[memberIndex-1] {
				return fmt.Errorf("GBC committee %d member IDs are not strictly sorted", persisted.Version)
			}
		}
		digest, err := hex.DecodeString(persisted.GenesisDigestHex)
		if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != persisted.GenesisDigestHex {
			return fmt.Errorf("GBC committee %d has non-canonical genesis digest", persisted.Version)
		}
		committee, err := gbc.NewCommitteeConfig(persisted.Version, persisted.MemberIDs, persisted.Faults, digest)
		if err != nil {
			return fmt.Errorf("invalid GBC committee %d: %w", persisted.Version, err)
		}
		if committee.Quorum != persisted.Quorum {
			return fmt.Errorf("GBC committee %d quorum %d does not match canonical quorum %d", persisted.Version, persisted.Quorum, committee.Quorum)
		}
		if len(persisted.PublicKeys) > 0 {
			keys := make(map[uint64][]byte, len(persisted.PublicKeys))
			for keyIndex, record := range persisted.PublicKeys {
				if keyIndex > 0 && record.NodeID <= persisted.PublicKeys[keyIndex-1].NodeID {
					return fmt.Errorf("GBC committee %d public-key records are not strictly sorted", persisted.Version)
				}
				publicKey, err := hex.DecodeString(record.PublicKeyHex)
				if err != nil || len(publicKey) != ed25519.PublicKeySize || hex.EncodeToString(publicKey) != record.PublicKeyHex {
					return fmt.Errorf("GBC committee %d has non-canonical public key for member %d", persisted.Version, record.NodeID)
				}
				keys[record.NodeID] = publicKey
			}
			if err := committee.SetPublicKeys(keys); err != nil {
				return fmt.Errorf("invalid GBC committee %d public-key set: %w", persisted.Version, err)
			}
		}
		previousVersion = persisted.Version
	}
	return nil
}

func validateProductionGBCCommittedPrefixV1(
	committees []gbc.PersistedCommittee,
	entries []gbc.Entry,
	currentCommitteeVersion uint64,
	deploymentVersion uint64,
	epoch uint64,
) error {
	if len(committees) == 0 {
		if len(entries) != 0 || currentCommitteeVersion != 0 {
			return errors.New("GBC committed prefix has entries or a current committee without committee history")
		}
		return nil
	}
	committeeIndex := 0
	current := committees[committeeIndex]
	for index, entry := range entries {
		expectedHeight := uint64(index) + 1
		if entry.Height != expectedHeight {
			return fmt.Errorf("GBC committed prefix is non-contiguous at index %d (height %d, want %d)", index, entry.Height, expectedHeight)
		}
		if entry.DeploymentVersion != deploymentVersion {
			return fmt.Errorf("GBC committed entry at height %d has deployment version %d, want %d", entry.Height, entry.DeploymentVersion, deploymentVersion)
		}
		if entry.Epoch != epoch {
			return fmt.Errorf("GBC committed entry at height %d has epoch %d, want %d", entry.Height, entry.Epoch, epoch)
		}
		if entry.Lane != gbc.GBCLane {
			return fmt.Errorf("GBC committed entry at height %d has lane %d, want %d", entry.Height, entry.Lane, gbc.GBCLane)
		}
		if entry.CommitteeVersion != current.Version {
			return fmt.Errorf("GBC committed entry at height %d names committee %d while committee %d is active", entry.Height, entry.CommitteeVersion, current.Version)
		}
		if entry.Type != gbc.EntryCommitteeRotation {
			continue
		}
		committeeIndex++
		if committeeIndex >= len(committees) {
			return fmt.Errorf("GBC rotation at height %d has no persisted successor committee", entry.Height)
		}
		if current.Version == ^uint64(0) || committees[committeeIndex].Version != current.Version+1 {
			return fmt.Errorf("GBC rotation at height %d does not advance to the next committee version", entry.Height)
		}
		current = committees[committeeIndex]
	}
	if committeeIndex != len(committees)-1 {
		return fmt.Errorf("GBC committee history has %d unconsumed successor records", len(committees)-committeeIndex-1)
	}
	if currentCommitteeVersion != current.Version {
		return fmt.Errorf("GBC current committee %d does not match reconstructed committee %d", currentCommitteeVersion, current.Version)
	}
	return nil
}

func validateProductionGBCRotationSeedsV1(seeds []gbc.RotationAuthoritySeedV1) error {
	seen := make(map[string]gbc.RotationAuthoritySeedV1, len(seeds))
	for _, seed := range seeds {
		if err := seed.Validate(); err != nil {
			return fmt.Errorf("invalid GBC rotation authority seed: %w", err)
		}
		key := productionGBCSeedSelectorKeyV1(seed)
		if previous, exists := seen[key]; exists {
			if productionGBCSameRotationAuthoritySeedV1(previous, seed) {
				return fmt.Errorf("duplicate GBC rotation authority seed %s", key)
			}
			return fmt.Errorf("conflicting GBC rotation authority seed %s", key)
		}
		seen[key] = cloneProductionGBCRotationSeedV1(seed)
	}
	return nil
}

func validateProductionGBCRotationRecordsV1(records []gbc.RotationAuthorityRecordV1) error {
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		if err := record.Validate(); err != nil {
			return fmt.Errorf("invalid GBC rotation authority record: %w", err)
		}
		key := fmt.Sprintf("%d/%d", record.EntryHeight, record.TargetIdentity)
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("duplicate GBC rotation authority record %s", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateProductionGBCRotationRecordHistoryV1(entries []gbc.Entry, records []gbc.RotationAuthorityRecordV1) error {
	if len(records) == 0 {
		return nil
	}
	entriesByHeight := make(map[uint64]gbc.Entry, len(entries))
	for _, entry := range entries {
		entriesByHeight[entry.Height] = entry
	}
	for _, record := range records {
		entry, ok := entriesByHeight[record.EntryHeight]
		if !ok || entry.Type != gbc.EntryCommitteeRotation {
			return fmt.Errorf("GBC rotation authority record at height %d has no committed rotation entry", record.EntryHeight)
		}
		entryDigest, err := productionGBCEntryDigestV1(entry)
		if err != nil {
			return fmt.Errorf("GBC rotation authority record at height %d entry digest: %w", record.EntryHeight, err)
		}
		if record.EntryDigestHex != hex.EncodeToString(entryDigest[:]) {
			return fmt.Errorf("GBC rotation authority record at height %d is bound to another entry", record.EntryHeight)
		}
		if record.PredecessorHeight+1 != entry.Height || record.OldCommitteeVersion != entry.CommitteeVersion || record.NewCommitteeVersion != entry.CommitteeVersion+1 {
			return fmt.Errorf("GBC rotation authority record at height %d has an invalid predecessor/committee boundary", record.EntryHeight)
		}
		rotation, _, err := gbc.DecodeCommitteeRotationRecord(entry.Payload, false)
		if err != nil {
			return fmt.Errorf("decode committed rotation at height %d for GBC authority record: %w", record.EntryHeight, err)
		}
		if rotation.TargetVersion != record.NewCommitteeVersion || rotation.TargetDigestHex != record.NewCommitteeDigestHex {
			return fmt.Errorf("GBC rotation authority record at height %d names another successor committee", record.EntryHeight)
		}
		targetFound := false
		for _, certificate := range rotation.StateSyncCertificates {
			v2, err := certificate.V2Certificate()
			if err != nil {
				return fmt.Errorf("GBC rotation authority record at height %d has an invalid state-sync certificate: %w", record.EntryHeight, err)
			}
			if err := types.ValidateStateSyncCertificateV2Shape(v2); err != nil {
				return fmt.Errorf("GBC rotation authority record at height %d has an invalid state-sync certificate shape: %w", record.EntryHeight, err)
			}
			if v2.Statement.TargetIdentity == record.TargetIdentity {
				if targetFound {
					return fmt.Errorf("GBC rotation authority record at height %d has duplicate target %d certificates", record.EntryHeight, record.TargetIdentity)
				}
				if err := record.ValidateFor(entry, v2); err != nil {
					return fmt.Errorf("GBC rotation authority record at height %d does not validate its target certificate: %w", record.EntryHeight, err)
				}
				targetFound = true
			}
		}
		if !targetFound {
			return fmt.Errorf("GBC rotation authority record at height %d has no target %d certificate", record.EntryHeight, record.TargetIdentity)
		}
	}
	return nil
}

func productionGBCEntryDigestV1(entry gbc.Entry) ([digestSize]byte, error) {
	if entry.DeploymentVersion != 0 {
		return gbc.EntryDigestForDomain(entry.Height, entry.View, entry.Type, entry.Payload, types.SigningDomain{
			DeploymentVersion: entry.DeploymentVersion,
			ConfigID:          entry.CommitteeVersion,
			Epoch:             entry.Epoch,
			Lane:              entry.Lane,
		})
	}
	return gbc.EntryDigestBoundView(entry.Height, entry.View, entry.Type, entry.Payload, entry.CommitteeVersion, entry.Lane), nil
}

func cloneProductionGBCNodeStateV1(state gbc.NodeState) (gbc.NodeState, error) {
	clone := state
	clone.HighestTimeoutCertificate = cloneProductionGBCNodeStateTimeoutCertificateV1(state.HighestTimeoutCertificate)
	clone.HighestPrepared = cloneProductionGBCNodeStateEntryPointerV1(state.HighestPrepared)
	clone.PendingHistoricalPrefix = cloneProductionGBCPendingHistoricalPrefixV1(state.PendingHistoricalPrefix)
	clone.Committees = cloneProductionGBCPersistedCommitteesV1(state.Committees)
	clone.CommittedEntries = cloneProductionGBCEntriesV1(state.CommittedEntries)
	clone.RotationAuthoritySeeds = cloneProductionGBCRotationSeedsV1(state.RotationAuthoritySeeds)
	clone.RotationAuthorityRecords = cloneProductionGBCRotationRecordsV1(state.RotationAuthorityRecords)
	clone.SignedEntries = append([]gbc.SignedEntryRecord(nil), state.SignedEntries...)
	clone.TimeoutVotes = append([]gbc.DurableTimeoutVote(nil), state.TimeoutVotes...)
	return clone, nil
}

func cloneProductionGBCPendingHistoricalPrefixV1(pending *gbc.PendingHistoricalPrefixV1) *gbc.PendingHistoricalPrefixV1 {
	if pending == nil {
		return nil
	}
	clone := *pending
	clone.RotationEntry = cloneProductionGBCEntryV1(pending.RotationEntry)
	return &clone
}

func cloneProductionGBCNodeStateTimeoutCertificateV1(certificate *types.TimeoutCertificate) *types.TimeoutCertificate {
	if certificate == nil {
		return nil
	}
	clone := *certificate
	clone.HighestQC = certificate.HighestQC.Clone()
	clone.Signatures = make(map[uint64][]byte, len(certificate.Signatures))
	for identityID, signature := range certificate.Signatures {
		clone.Signatures[identityID] = append([]byte(nil), signature...)
	}
	clone.TimeoutVotes = make(map[uint64]types.TimeoutVote, len(certificate.TimeoutVotes))
	for identityID, vote := range certificate.TimeoutVotes {
		vote.PreparedDigest = append([]byte(nil), vote.PreparedDigest...)
		vote.Signature = append([]byte(nil), vote.Signature...)
		clone.TimeoutVotes[identityID] = vote
	}
	return &clone
}

func cloneProductionGBCNodeStateEntryPointerV1(entry *gbc.Entry) *gbc.Entry {
	if entry == nil {
		return nil
	}
	clone := cloneProductionGBCEntryV1(*entry)
	return &clone
}

func cloneProductionGBCEntryV1(entry gbc.Entry) gbc.Entry {
	clone := entry
	clone.Payload = append([]byte(nil), entry.Payload...)
	clone.Attestations = cloneProductionGBCNodeStateAttestationsV1(entry.Attestations)
	clone.CommitAttestations = cloneProductionGBCNodeStateAttestationsV1(entry.CommitAttestations)
	return clone
}

func cloneProductionGBCNodeStateAttestationsV1(attestations []gbc.Attestation) []gbc.Attestation {
	if len(attestations) == 0 {
		return nil
	}
	clone := make([]gbc.Attestation, len(attestations))
	for index, attestation := range attestations {
		clone[index] = attestation
		clone[index].Signature = append([]byte(nil), attestation.Signature...)
	}
	return clone
}

func cloneProductionGBCEntriesV1(entries []gbc.Entry) []gbc.Entry {
	if len(entries) == 0 {
		return nil
	}
	clone := make([]gbc.Entry, len(entries))
	for index, entry := range entries {
		clone[index] = cloneProductionGBCEntryV1(entry)
	}
	return clone
}

func cloneProductionGBCPersistedCommitteesV1(committees []gbc.PersistedCommittee) []gbc.PersistedCommittee {
	if len(committees) == 0 {
		return nil
	}
	clone := make([]gbc.PersistedCommittee, len(committees))
	for index, committee := range committees {
		clone[index] = committee
		clone[index].MemberIDs = append([]uint64(nil), committee.MemberIDs...)
		clone[index].PublicKeys = append([]gbc.CommitteePublicKeyRecord(nil), committee.PublicKeys...)
	}
	return clone
}

func cloneProductionGBCRotationSeedV1(seed gbc.RotationAuthoritySeedV1) gbc.RotationAuthoritySeedV1 {
	clone := seed
	clone.Context.TransitionDigest = append([]byte(nil), seed.Context.TransitionDigest...)
	clone.Context.CommittedBlockHash = append([]byte(nil), seed.Context.CommittedBlockHash...)
	clone.Context.StateRoot = append([]byte(nil), seed.Context.StateRoot...)
	clone.Context.SnapshotDigest = append([]byte(nil), seed.Context.SnapshotDigest...)
	clone.Context.PredecessorPrefixDigest = append([]byte(nil), seed.Context.PredecessorPrefixDigest...)
	clone.Context.RequestID = append([]byte(nil), seed.Context.RequestID...)
	clone.Context.OldMembers = append([]uint64(nil), seed.Context.OldMembers...)
	return clone
}

func cloneProductionGBCRotationSeedsV1(seeds []gbc.RotationAuthoritySeedV1) []gbc.RotationAuthoritySeedV1 {
	if len(seeds) == 0 {
		return nil
	}
	clone := make([]gbc.RotationAuthoritySeedV1, len(seeds))
	for index, seed := range seeds {
		clone[index] = cloneProductionGBCRotationSeedV1(seed)
	}
	return clone
}

func cloneProductionGBCRotationRecordV1(record gbc.RotationAuthorityRecordV1) gbc.RotationAuthorityRecordV1 {
	clone := record
	clone.Context.TransitionDigest = append([]byte(nil), record.Context.TransitionDigest...)
	clone.Context.CommittedBlockHash = append([]byte(nil), record.Context.CommittedBlockHash...)
	clone.Context.StateRoot = append([]byte(nil), record.Context.StateRoot...)
	clone.Context.SnapshotDigest = append([]byte(nil), record.Context.SnapshotDigest...)
	clone.Context.PredecessorPrefixDigest = append([]byte(nil), record.Context.PredecessorPrefixDigest...)
	clone.Context.RequestID = append([]byte(nil), record.Context.RequestID...)
	clone.Context.OldMembers = append([]uint64(nil), record.Context.OldMembers...)
	return clone
}

func cloneProductionGBCRotationRecordsV1(records []gbc.RotationAuthorityRecordV1) []gbc.RotationAuthorityRecordV1 {
	if len(records) == 0 {
		return nil
	}
	clone := make([]gbc.RotationAuthorityRecordV1, len(records))
	for index, record := range records {
		clone[index] = cloneProductionGBCRotationRecordV1(record)
	}
	return clone
}

func productionGBCNodeStateEqualV1(left, right gbc.NodeState) bool {
	leftClone, leftErr := cloneProductionGBCNodeStateV1(left)
	rightClone, rightErr := cloneProductionGBCNodeStateV1(right)
	if leftErr != nil || rightErr != nil {
		return false
	}
	leftBytes, leftErr := json.Marshal(leftClone)
	rightBytes, rightErr := json.Marshal(rightClone)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}
