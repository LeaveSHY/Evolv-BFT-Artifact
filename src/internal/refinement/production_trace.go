package refinement

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"evolvbft/evolvbft/types"
)

// TraceSourceLaneBlockV1 is the default stable logical source for a lane/block
// WAL.  A deployment with more than one lane should provide a lane-specific
// source (for example, "lane-2") through DecodeLaneBlockSafetyTraceWithSource;
// filesystem paths are deliberately never used as source identities.
const TraceSourceLaneBlockV1 TraceSourceV1 = "lane_block"

// TraceSourceStorageV1 is a compatibility spelling for callers that describe
// the same production storage journal as a storage source.
const TraceSourceStorageV1 TraceSourceV1 = TraceSourceLaneBlockV1

const (
	productionStorageFramePutV1    = "put"
	productionStorageFrameCommitV1 = "commit"
	productionStorageFrameAnchorV1 = "anchor"
)

// productionStorageFramePayloadV1 mirrors the private production
// storage.storageFramePayload wire shape.  It is intentionally a separate
// type: the refinement package reads the durable bytes but does not become a
// second production storage API or mutate StorageManager state.
type productionStorageFramePayloadV1 struct {
	Sequence              uint64              `json:"sequence"`
	Kind                  string              `json:"kind"`
	Domain                types.SigningDomain `json:"domain"`
	Block                 *types.Block        `json:"block,omitempty"`
	CommittedHeight       uint64              `json:"committed_height,omitempty"`
	CommittedHash         []byte              `json:"committed_hash,omitempty"`
	CertifiedAnchorHeight uint64              `json:"certified_anchor_height,omitempty"`
	CertifiedAnchorHash   []byte              `json:"certified_anchor_hash,omitempty"`
}

// productionStorageFrameV1 mirrors the private production storageFrame wire
// shape.  The checksum authenticates the payload fields; the event's source
// frame digest additionally authenticates this complete envelope, including
// checksum_hex and every optional field.
type productionStorageFrameV1 struct {
	Sequence              uint64              `json:"sequence"`
	Kind                  string              `json:"kind"`
	Domain                types.SigningDomain `json:"domain"`
	Block                 *types.Block        `json:"block,omitempty"`
	CommittedHeight       uint64              `json:"committed_height,omitempty"`
	CommittedHash         []byte              `json:"committed_hash,omitempty"`
	CertifiedAnchorHeight uint64              `json:"certified_anchor_height,omitempty"`
	CertifiedAnchorHash   []byte              `json:"certified_anchor_hash,omitempty"`
	ChecksumHex           string              `json:"checksum_hex"`
}

// DecodeLaneBlockSafetyTrace reads a complete production lane/block WAL and
// emits a source-local canonical event trace.  The optional source exists for
// backward-compatible callers; new code should use the typed WithSource
// entry point so source identity is explicit and stable.
func DecodeLaneBlockSafetyTrace(path string, explicitSources ...any) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: lane/block WAL path is empty")
	}
	if len(explicitSources) > 1 {
		return nil, errors.New("refinement: lane/block trace accepts at most one logical source ID")
	}
	source := TraceSourceLaneBlockV1
	if len(explicitSources) == 1 {
		logicalID, err := logicalSourceID(explicitSources[0])
		if err != nil {
			return nil, fmt.Errorf("refinement: lane/block trace source: %w", err)
		}
		source = TraceSourceV1(logicalID)
	}
	return decodeLaneBlockSafetyTrace(path, source)
}

// DecodeLaneBlockSafetyTraceWithSource is the typed entry point for the
// production lane/block source family.
func DecodeLaneBlockSafetyTraceWithSource(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, fmt.Errorf("refinement: lane/block trace source: %w", err)
	}
	return decodeLaneBlockSafetyTrace(path, source)
}

// DecodeProductionLaneBlockSafetyTraceV1 is the explicit versioned spelling
// used by refinement manifests and external callers.
func DecodeProductionLaneBlockSafetyTraceV1(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeLaneBlockSafetyTraceWithSource(path, source)
}

// LaneBlockSafetyTraceDecoderV1 adapts the production lane/block reader to
// CanonicalSafetyJournalV1 and therefore participates in the existing typed
// multi-journal merge without allowing source substitution.
type LaneBlockSafetyTraceDecoderV1 struct{}

func (LaneBlockSafetyTraceDecoderV1) DecodeCanonicalSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	return DecodeLaneBlockSafetyTraceWithSource(path, source)
}

func decodeLaneBlockSafetyTrace(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read lane/block WAL: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	// Production StorageManager may recover a torn tail for its own replay.
	// Refinement cannot silently shorten an input trace, so every supplied
	// frame must be newline terminated.
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: lane/block WAL has an unterminated tail")
	}

	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	state := newProductionStorageTraceStateV1()
	previousEventDigest := [digestSize]byte{}
	for lineNumber, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: lane/block WAL frame %d is empty", lineNumber+1)
		}
		frame, frameDigest, err := decodeProductionStorageFrameV1(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: lane/block WAL frame %d: %w", lineNumber+1, err)
		}
		wantSequence := uint64(lineNumber + 1)
		if frame.Sequence != wantSequence {
			return nil, fmt.Errorf("refinement: lane/block WAL frame %d has sequence %d, expected %d", lineNumber+1, frame.Sequence, wantSequence)
		}
		if err := state.apply(frame); err != nil {
			return nil, fmt.Errorf("refinement: lane/block WAL frame %d: %w", lineNumber+1, err)
		}

		kind, err := productionStorageEventKindV1(frame.Kind)
		if err != nil {
			return nil, fmt.Errorf("refinement: lane/block WAL frame %d: %w", lineNumber+1, err)
		}
		tracePayload, err := json.Marshal(frame)
		if err != nil {
			return nil, fmt.Errorf("refinement: marshal lane/block frame payload: %w", err)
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
			return nil, fmt.Errorf("refinement: construct lane/block canonical event: %w", err)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append lane/block canonical event: %w", err)
		}
		previousEventDigest = event.EventDigest
	}
	return trace.Events(), nil
}

func productionStorageEventKindV1(kind string) (EventKind, error) {
	switch kind {
	case productionStorageFramePutV1:
		return EventProposalAccepted, nil
	case productionStorageFrameCommitV1:
		return EventDecisionCommitted, nil
	case productionStorageFrameAnchorV1:
		return EventActivationInstalled, nil
	default:
		return EventUnknownRejected, fmt.Errorf("unknown lane/block WAL frame kind %q", kind)
	}
}

func decodeProductionStorageFrameV1(line []byte) (productionStorageFrameV1, [digestSize]byte, error) {
	if len(line) == 0 || len(bytes.TrimSpace(line)) == 0 {
		return productionStorageFrameV1{}, [digestSize]byte{}, errors.New("source frame is empty")
	}
	canonicalLine, err := canonicalJSON(line)
	if err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("non-canonical frame JSON: %w", err)
	}
	fields, err := decodeTraceJSONObject(canonicalLine, "lane/block frame")
	if err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, err
	}
	if err := validateProductionStorageFrameFieldsV1(fields); err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, err
	}
	if err := requireTraceFields(fields, "sequence", "kind", "domain", "checksum_hex"); err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, err
	}
	for _, field := range []string{"sequence", "kind", "domain", "checksum_hex"} {
		if isJSONNull(fields[field]) {
			return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("frame field %q must not be null", field)
		}
	}
	for _, field := range []string{"block", "committed_height", "committed_hash", "certified_anchor_height", "certified_anchor_hash"} {
		if raw, present := fields[field]; present && isJSONNull(raw) {
			return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("frame field %q must not be null", field)
		}
	}

	var frame productionStorageFrameV1
	if err := decodeTraceJSON(canonicalLine, &frame, "lane/block frame"); err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, err
	}
	canonicalFrame, err := json.Marshal(frame)
	if err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal canonical lane/block frame: %w", err)
	}
	if !bytes.Equal(line, canonicalFrame) {
		return productionStorageFrameV1{}, [digestSize]byte{}, errors.New("source frame bytes are not canonical")
	}
	if frame.Sequence == 0 {
		return productionStorageFrameV1{}, [digestSize]byte{}, errors.New("frame sequence is zero")
	}
	if err := frame.Domain.Validate(); err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("invalid frame domain: %w", err)
	}
	if len(frame.ChecksumHex) != sha256.Size*2 {
		return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("checksum_hex has length %d, want %d", len(frame.ChecksumHex), sha256.Size*2)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("decode checksum_hex: %w", err)
	}
	if hex.EncodeToString(provided) != frame.ChecksumHex {
		return productionStorageFrameV1{}, [digestSize]byte{}, errors.New("checksum_hex must use lowercase canonical hex")
	}
	canonicalPayload, err := json.Marshal(productionStorageFramePayloadV1{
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
		return productionStorageFrameV1{}, [digestSize]byte{}, fmt.Errorf("marshal lane/block payload for checksum: %w", err)
	}
	payloadDigest := sha256.Sum256(canonicalPayload)
	if !bytes.Equal(provided, payloadDigest[:]) {
		return productionStorageFrameV1{}, [digestSize]byte{}, errors.New("lane/block frame checksum does not match canonical payload")
	}
	if err := validateProductionStorageFrameShapeV1(frame, fields); err != nil {
		return productionStorageFrameV1{}, [digestSize]byte{}, err
	}
	return frame, sha256.Sum256(canonicalFrame), nil
}

func validateProductionStorageFrameFieldsV1(fields map[string]json.RawMessage) error {
	for field := range fields {
		switch field {
		case "sequence", "kind", "domain", "block", "committed_height", "committed_hash", "certified_anchor_height", "certified_anchor_hash", "checksum_hex":
		default:
			return fmt.Errorf("unknown lane/block frame field %q", field)
		}
	}
	return nil
}

func validateProductionStorageFrameShapeV1(frame productionStorageFrameV1, fields map[string]json.RawMessage) error {
	switch frame.Kind {
	case productionStorageFramePutV1:
		if frame.Block == nil {
			return errors.New("put frame has no block")
		}
		if _, present := fields["committed_height"]; present {
			return errors.New("put frame contains committed fields")
		}
		if _, present := fields["committed_hash"]; present {
			return errors.New("put frame contains committed fields")
		}
		if _, present := fields["certified_anchor_height"]; present {
			return errors.New("put frame contains certified-anchor fields")
		}
		if _, present := fields["certified_anchor_hash"]; present {
			return errors.New("put frame contains certified-anchor fields")
		}
		domain, err := productionBlockDomainV1(frame.Block)
		if err != nil {
			return err
		}
		if !domain.Equal(frame.Domain) {
			return fmt.Errorf("put frame domain %+v does not match block domain %+v", frame.Domain, domain)
		}
	case productionStorageFrameCommitV1:
		if frame.Block != nil {
			return errors.New("commit frame contains a block")
		}
		if frame.CommittedHeight == 0 || len(frame.CommittedHash) != sha256.Size {
			return errors.New("commit frame is incomplete")
		}
		if _, present := fields["certified_anchor_height"]; present {
			return errors.New("commit frame contains certified-anchor fields")
		}
		if _, present := fields["certified_anchor_hash"]; present {
			return errors.New("commit frame contains certified-anchor fields")
		}
	case productionStorageFrameAnchorV1:
		if frame.Block != nil {
			return errors.New("anchor frame contains a block")
		}
		if frame.CertifiedAnchorHeight == 0 || len(frame.CertifiedAnchorHash) != sha256.Size {
			return errors.New("anchor frame is incomplete")
		}
		if _, present := fields["committed_height"]; present {
			return errors.New("anchor frame contains committed fields")
		}
		if _, present := fields["committed_hash"]; present {
			return errors.New("anchor frame contains committed fields")
		}
	default:
		return fmt.Errorf("unknown lane/block WAL frame kind %q", frame.Kind)
	}
	return nil
}

func productionBlockDomainV1(block *types.Block) (types.SigningDomain, error) {
	if err := validateCanonicalBlockV2(block); err != nil {
		return types.SigningDomain{}, fmt.Errorf("put frame contains an invalid canonical block: %w", err)
	}
	domain := types.SigningDomain{
		DeploymentVersion: block.DeploymentVersion,
		ConfigID:          block.ConfigID,
		Epoch:             block.Epoch,
		Lane:              block.LaneID,
	}
	if err := domain.Validate(); err != nil {
		return types.SigningDomain{}, fmt.Errorf("block domain is invalid: %w", err)
	}
	return domain, nil
}

type productionStorageTraceStateV1 struct {
	blocks  map[string]productionStoredBlockV1
	commits map[types.SigningDomain]productionCommittedStateV1
	anchors map[types.SigningDomain]productionCommittedStateV1
}

type productionStoredBlockV1 struct {
	block  *types.Block
	domain types.SigningDomain
}

type productionCommittedStateV1 struct {
	height uint64
	hash   []byte
}

func newProductionStorageTraceStateV1() *productionStorageTraceStateV1 {
	return &productionStorageTraceStateV1{
		blocks:  make(map[string]productionStoredBlockV1),
		commits: make(map[types.SigningDomain]productionCommittedStateV1),
		anchors: make(map[types.SigningDomain]productionCommittedStateV1),
	}
}

func (state *productionStorageTraceStateV1) apply(frame productionStorageFrameV1) error {
	switch frame.Kind {
	case productionStorageFramePutV1:
		domain, err := productionBlockDomainV1(frame.Block)
		if err != nil {
			return err
		}
		if !domain.Equal(frame.Domain) {
			return errors.New("put frame domain does not match block domain")
		}
		key := string(frame.Block.Hash)
		if previous, exists := state.blocks[key]; exists {
			if previous.domain != domain || previous.block == nil || !bytes.Equal(previous.block.ComputeHash(), frame.Block.ComputeHash()) {
				return errors.New("duplicate block hash names conflicting block data")
			}
			return errors.New("duplicate put frame for block hash")
		}
		state.blocks[key] = productionStoredBlockV1{block: frame.Block, domain: domain}
		return nil
	case productionStorageFrameCommitV1:
		key := string(frame.CommittedHash)
		stored, exists := state.blocks[key]
		if !exists || stored.block == nil || stored.block.Height != frame.CommittedHeight {
			return errors.New("commit frame names an unknown block")
		}
		if !stored.domain.Equal(frame.Domain) {
			return errors.New("commit frame domain does not match block domain")
		}
		previous := state.commits[frame.Domain]
		if previous.height > frame.CommittedHeight {
			return errors.New("commit frame regresses committed height")
		}
		if previous.height == frame.CommittedHeight {
			if bytes.Equal(previous.hash, frame.CommittedHash) {
				return errors.New("duplicate commit frame for committed block")
			}
			return errors.New("commit frame conflicts at committed height")
		}
		if err := validateProductionCommittedParentV1(state, stored.block, frame.Domain); err != nil {
			return err
		}
		state.commits[frame.Domain] = productionCommittedStateV1{height: frame.CommittedHeight, hash: append([]byte(nil), frame.CommittedHash...)}
		return nil
	case productionStorageFrameAnchorV1:
		if previous, exists := state.anchors[frame.Domain]; exists {
			if previous.height == frame.CertifiedAnchorHeight && bytes.Equal(previous.hash, frame.CertifiedAnchorHash) {
				return errors.New("duplicate certified-anchor frame")
			}
			return errors.New("certified-anchor frame conflicts with prior anchor")
		}
		state.anchors[frame.Domain] = productionCommittedStateV1{height: frame.CertifiedAnchorHeight, hash: append([]byte(nil), frame.CertifiedAnchorHash...)}
		return nil
	default:
		return fmt.Errorf("unknown lane/block WAL frame kind %q", frame.Kind)
	}
}

func validateProductionCommittedParentV1(state *productionStorageTraceStateV1, block *types.Block, domain types.SigningDomain) error {
	if block == nil || block.Height == 0 {
		return errors.New("committed block is incomplete")
	}
	parentHash := block.Parent
	if len(parentHash) == 0 || (len(parentHash) == sha256.Size && bytes.Equal(parentHash, make([]byte, sha256.Size))) {
		if previous := state.commits[domain]; previous.height != 0 {
			return errors.New("zero parent follows an existing committed prefix")
		}
		return nil
	}
	if len(parentHash) != sha256.Size {
		return errors.New("committed block parent hash has invalid size")
	}
	if previous := state.commits[domain]; previous.height != 0 {
		if previous.height == ^uint64(0) || block.Height != previous.height+1 || !bytes.Equal(previous.hash, parentHash) {
			return errors.New("committed block does not extend the prior committed prefix")
		}
	}
	parent, exists := state.blocks[string(parentHash)]
	if exists && parent.block != nil {
		if !parent.domain.Equal(domain) {
			return errors.New("committed parent domain differs from child domain")
		}
		if parent.block.Height == ^uint64(0) || parent.block.Height+1 != block.Height {
			return errors.New("committed parent height does not precede child height")
		}
		return nil
	}
	if anchor, anchored := state.anchors[domain]; anchored && anchor.height != ^uint64(0) && anchor.height+1 == block.Height && bytes.Equal(anchor.hash, parentHash) {
		return nil
	}
	return errors.New("committed parent is neither stored nor a certified anchor")
}
