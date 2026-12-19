package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"evolvbft/internal/durable"
)

// CrossJournalCommitRecordFormatVersion identifies the versioned schema for
// the cross-journal coordination record.  The record is an additional
// recovery journal; it does not make the application, activation, executor,
// or orderer files one physical transaction.
const CrossJournalCommitRecordFormatVersion uint64 = 1

// CrossJournalCommitRecordFormatVersionV1 is a descriptive alias used by
// callers that include the schema version in a name.
const CrossJournalCommitRecordFormatVersionV1 = CrossJournalCommitRecordFormatVersion

// CrossJournalPhase is the durable, monotone phase of one logical commit.
// Values are deliberately human-readable on disk because recovery audits
// need to distinguish a prepared prefix from a terminal orderer ACK.
type CrossJournalPhase string

const (
	CrossJournalPhasePrepared             CrossJournalPhase = "Prepared"
	CrossJournalPhaseApplicationCommitted CrossJournalPhase = "ApplicationCommitted"
	CrossJournalPhaseActivationCommitted  CrossJournalPhase = "ActivationCommitted"
	CrossJournalPhaseExecutorCommitted    CrossJournalPhase = "ExecutorCommitted"
	CrossJournalPhaseOrdererAcked         CrossJournalPhase = "OrdererAcked"

	// Short names are useful for callers that already qualify the package.
	CrossJournalPrepared             = CrossJournalPhasePrepared
	CrossJournalApplicationCommitted = CrossJournalPhaseApplicationCommitted
	CrossJournalActivationCommitted  = CrossJournalPhaseActivationCommitted
	CrossJournalExecutorCommitted    = CrossJournalPhaseExecutorCommitted
	CrossJournalOrdererAcked         = CrossJournalPhaseOrdererAcked
)

// CrossJournalCommitPhase is retained as a descriptive type alias.  It does
// not introduce a second wire-level phase vocabulary.
type CrossJournalCommitPhase = CrossJournalPhase

func (p CrossJournalPhase) String() string { return string(p) }

func (p CrossJournalPhase) ordinal() int {
	switch p {
	case CrossJournalPhasePrepared:
		return 0
	case CrossJournalPhaseApplicationCommitted:
		return 1
	case CrossJournalPhaseActivationCommitted:
		return 2
	case CrossJournalPhaseExecutorCommitted:
		return 3
	case CrossJournalPhaseOrdererAcked:
		return 4
	default:
		return -1
	}
}

func (p CrossJournalPhase) Valid() bool { return p.ordinal() >= 0 }

var (
	ErrCrossJournalRecoveryFence   = errors.New("hotstuff: cross-journal recovery fence")
	ErrCrossJournalInvalid         = errors.New("hotstuff: invalid cross-journal commit record")
	ErrCrossJournalCorrupt         = errors.New("hotstuff: corrupt cross-journal journal")
	ErrCrossJournalConflict        = errors.New("hotstuff: conflicting cross-journal commit record")
	ErrCrossJournalDuplicate       = errors.New("hotstuff: duplicate cross-journal commit record")
	ErrCrossJournalSequence        = errors.New("hotstuff: invalid cross-journal sequence")
	ErrCrossJournalPreviousDigest  = errors.New("hotstuff: invalid cross-journal predecessor digest")
	ErrCrossJournalDigest          = errors.New("hotstuff: invalid cross-journal record digest")
	ErrCrossJournalChecksum        = errors.New("hotstuff: invalid cross-journal checksum")
	ErrCrossJournalCanonicalJSON   = errors.New("hotstuff: non-canonical cross-journal JSON")
	ErrCrossJournalUninitialized   = errors.New("hotstuff: cross-journal journal is uninitialized")
	ErrCrossJournalNoCompleteFrame = errors.New("hotstuff: cross-journal journal has no complete frame")

	ErrCrossJournalPhaseRegression   = errors.New("hotstuff: cross-journal phase regression")
	ErrCrossJournalPhaseBypass       = errors.New("hotstuff: cross-journal phase bypass")
	ErrCrossJournalComponentConflict = errors.New("hotstuff: cross-journal component digest conflict")
	ErrCrossJournalActivationLeading = errors.New("hotstuff: cross-journal activation-leading state")
	ErrCrossJournalOrdererLeading    = errors.New("hotstuff: cross-journal orderer-leading state")
	ErrCrossJournalAmbiguousPrepared = errors.New("hotstuff: cross-journal ambiguous prepared state")
)

// Compatibility names for code that calls a backward phase transition a
// rollback or calls a component replacement a digest conflict.
var (
	ErrCrossJournalPhaseRollback     = ErrCrossJournalPhaseRegression
	ErrCrossJournalDigestConflict    = ErrCrossJournalComponentConflict
	ErrCrossJournalActivationAhead   = ErrCrossJournalActivationLeading
	ErrCrossJournalOrdererAhead      = ErrCrossJournalOrdererLeading
	ErrCrossJournalPreparedAmbiguous = ErrCrossJournalAmbiguousPrepared
)

// CrossJournalFenceCode identifies the recovery reason without requiring
// callers to parse an error string.
type CrossJournalFenceCode string

const (
	CrossJournalFenceJournalCorrupt    CrossJournalFenceCode = "journal-corrupt"
	CrossJournalFencePhaseRegression   CrossJournalFenceCode = "phase-regression"
	CrossJournalFencePhaseBypass       CrossJournalFenceCode = "phase-bypass"
	CrossJournalFenceComponentConflict CrossJournalFenceCode = "component-digest-conflict"
	CrossJournalFenceActivationLeading CrossJournalFenceCode = "activation-leading"
	CrossJournalFenceOrdererLeading    CrossJournalFenceCode = "orderer-leading"
	CrossJournalFenceAmbiguousPrepared CrossJournalFenceCode = "ambiguous-prepared"
)

var crossJournalFenceSentinels = map[CrossJournalFenceCode]error{
	CrossJournalFenceJournalCorrupt:    ErrCrossJournalCorrupt,
	CrossJournalFencePhaseRegression:   ErrCrossJournalPhaseRegression,
	CrossJournalFencePhaseBypass:       ErrCrossJournalPhaseBypass,
	CrossJournalFenceComponentConflict: ErrCrossJournalComponentConflict,
	CrossJournalFenceActivationLeading: ErrCrossJournalActivationLeading,
	CrossJournalFenceOrdererLeading:    ErrCrossJournalOrdererLeading,
	CrossJournalFenceAmbiguousPrepared: ErrCrossJournalAmbiguousPrepared,
}

// CrossJournalFenceError is returned for states that cannot be safely
// interpreted after a restart.  It unwraps both the common recovery-fence
// sentinel and a reason-specific sentinel, so errors.Is remains useful while
// the typed Code remains available to a startup report.
type CrossJournalFenceError struct {
	Code  CrossJournalFenceCode
	Cause error
}

func (e *CrossJournalFenceError) Error() string {
	if e == nil {
		return ErrCrossJournalRecoveryFence.Error()
	}
	if e.Cause == nil {
		return fmt.Sprintf("%s: %s", ErrCrossJournalRecoveryFence, e.Code)
	}
	return fmt.Sprintf("%s: %s: %v", ErrCrossJournalRecoveryFence, e.Code, e.Cause)
}

func (e *CrossJournalFenceError) Unwrap() []error {
	if e == nil {
		return nil
	}
	causes := []error{ErrCrossJournalRecoveryFence}
	if sentinel := crossJournalFenceSentinels[e.Code]; sentinel != nil && sentinel != e.Cause {
		causes = append(causes, sentinel)
	}
	if e.Cause != nil && e.Cause != ErrCrossJournalRecoveryFence {
		causes = append(causes, e.Cause)
	}
	return causes
}

// CrossJournalFenceCodeOf extracts a reason from an error returned by a
// store, including errors wrapped by a caller.
func CrossJournalFenceCodeOf(err error) CrossJournalFenceCode {
	var fence *CrossJournalFenceError
	if errors.As(err, &fence) && fence != nil {
		return fence.Code
	}
	return ""
}

// CrossJournalRecoveryFenceCode is a descriptive alias for
// CrossJournalFenceCodeOf.
func CrossJournalRecoveryFenceCode(err error) CrossJournalFenceCode {
	return CrossJournalFenceCodeOf(err)
}

func newCrossJournalFence(code CrossJournalFenceCode, cause error) error {
	if cause == nil {
		cause = crossJournalFenceSentinels[code]
	}
	return &CrossJournalFenceError{Code: code, Cause: cause}
}

// CrossJournalCommitRecordV1 binds all independently durable component
// evidence for one rank and block to one phase.  The component fields are
// intentionally digest-shaped rather than embedding mutable records from the
// component journals.  This keeps the coordination journal auditable and
// avoids implying physical multi-file atomicity.
//
// Sequence, PreviousRecordDigest, RecordDigest, and RecordChecksum are
// assigned or checked by FileCrossJournalStore.  A caller may provide zero
// values for those fields when submitting a candidate.
type CrossJournalCommitRecordV1 struct {
	FormatVersion uint64 `json:"format_version"`
	Rank          uint64 `json:"rank"`
	BlockHash     []byte `json:"block_hash"`
	PreStateRoot  []byte `json:"pre_state_root,omitempty"`
	PostStateRoot []byte `json:"post_state_root,omitempty"`
	StateRoot     []byte `json:"state_root,omitempty"`

	ApplicationDigest []byte `json:"application_digest,omitempty"`
	ActivationDigest  []byte `json:"activation_digest,omitempty"`
	ExecutorDigest    []byte `json:"executor_digest,omitempty"`
	OrdererDigest     []byte `json:"orderer_digest,omitempty"`
	LaneVectorDigest  []byte `json:"lane_vector_digest,omitempty"`
	GBCDigest         []byte `json:"gbc_digest,omitempty"`
	TransitionDigest  []byte `json:"transition_digest,omitempty"`

	Phase                CrossJournalPhase `json:"phase"`
	Sequence             uint64            `json:"sequence"`
	PreviousRecordDigest []byte            `json:"previous_record_digest,omitempty"`
	RecordDigest         []byte            `json:"record_digest"`
	RecordChecksum       []byte            `json:"record_checksum"`

	// Process-local compatibility aliases.  They are normalized into the
	// canonical fields above and are never serialized, so they cannot create a
	// second wire schema or weaken unknown-field rejection.
	Hash                   []byte `json:"-"`
	ExecutorReceiptDigest  []byte `json:"-"`
	OrdererAckDigest       []byte `json:"-"`
	OrdererACKDigest       []byte `json:"-"`
	GBCCommitDigest        []byte `json:"-"`
	GBCPrefixDigest        []byte `json:"-"`
	LaneDigest             []byte `json:"-"`
	LanePrefixDigest       []byte `json:"-"`
	TransitionRecordDigest []byte `json:"-"`
	PrevDigest             []byte `json:"-"`
	PreviousDigest         []byte `json:"-"`
	Digest                 []byte `json:"-"`
	Checksum               []byte `json:"-"`
}

func cloneCrossJournalCommitRecord(record CrossJournalCommitRecordV1) CrossJournalCommitRecordV1 {
	record.BlockHash = append([]byte(nil), record.BlockHash...)
	record.PreStateRoot = append([]byte(nil), record.PreStateRoot...)
	record.PostStateRoot = append([]byte(nil), record.PostStateRoot...)
	record.StateRoot = append([]byte(nil), record.StateRoot...)
	record.ApplicationDigest = append([]byte(nil), record.ApplicationDigest...)
	record.ActivationDigest = append([]byte(nil), record.ActivationDigest...)
	record.ExecutorDigest = append([]byte(nil), record.ExecutorDigest...)
	record.OrdererDigest = append([]byte(nil), record.OrdererDigest...)
	record.LaneVectorDigest = append([]byte(nil), record.LaneVectorDigest...)
	record.GBCDigest = append([]byte(nil), record.GBCDigest...)
	record.TransitionDigest = append([]byte(nil), record.TransitionDigest...)
	record.PreviousRecordDigest = append([]byte(nil), record.PreviousRecordDigest...)
	record.RecordDigest = append([]byte(nil), record.RecordDigest...)
	record.RecordChecksum = append([]byte(nil), record.RecordChecksum...)
	record.Hash = append([]byte(nil), record.Hash...)
	record.ExecutorReceiptDigest = append([]byte(nil), record.ExecutorReceiptDigest...)
	record.OrdererAckDigest = append([]byte(nil), record.OrdererAckDigest...)
	record.OrdererACKDigest = append([]byte(nil), record.OrdererACKDigest...)
	record.GBCCommitDigest = append([]byte(nil), record.GBCCommitDigest...)
	record.GBCPrefixDigest = append([]byte(nil), record.GBCPrefixDigest...)
	record.LaneDigest = append([]byte(nil), record.LaneDigest...)
	record.LanePrefixDigest = append([]byte(nil), record.LanePrefixDigest...)
	record.TransitionRecordDigest = append([]byte(nil), record.TransitionRecordDigest...)
	record.PrevDigest = append([]byte(nil), record.PrevDigest...)
	record.PreviousDigest = append([]byte(nil), record.PreviousDigest...)
	record.Digest = append([]byte(nil), record.Digest...)
	record.Checksum = append([]byte(nil), record.Checksum...)
	return record
}

// Clone returns an owned copy suitable for retaining after a store call.
func (record CrossJournalCommitRecordV1) Clone() CrossJournalCommitRecordV1 {
	return cloneCrossJournalCommitRecord(record)
}

func mergeCrossJournalBytes(name string, canonical *[]byte, aliases ...[]byte) error {
	for _, alias := range aliases {
		if len(alias) == 0 {
			continue
		}
		if len(*canonical) == 0 {
			*canonical = append([]byte(nil), alias...)
			continue
		}
		if !bytes.Equal(*canonical, alias) {
			return fmt.Errorf("%w: %s compatibility alias disagrees", ErrCrossJournalInvalid, name)
		}
	}
	return nil
}

func normalizeCrossJournalRecord(input CrossJournalCommitRecordV1) (CrossJournalCommitRecordV1, error) {
	record := cloneCrossJournalCommitRecord(input)
	if record.FormatVersion == 0 {
		record.FormatVersion = CrossJournalCommitRecordFormatVersion
	}
	if err := mergeCrossJournalBytes("block hash", &record.BlockHash, record.Hash); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("executor digest", &record.ExecutorDigest, record.ExecutorReceiptDigest); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("orderer digest", &record.OrdererDigest, record.OrdererAckDigest, record.OrdererACKDigest); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("GBC digest", &record.GBCDigest, record.GBCCommitDigest, record.GBCPrefixDigest); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("lane-vector digest", &record.LaneVectorDigest, record.LaneDigest, record.LanePrefixDigest); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("transition digest", &record.TransitionDigest, record.TransitionRecordDigest); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("previous record digest", &record.PreviousRecordDigest, record.PrevDigest, record.PreviousDigest); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("record digest", &record.RecordDigest, record.Digest); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if err := mergeCrossJournalBytes("record checksum", &record.RecordChecksum, record.Checksum); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}

	// Keep aliases useful on values returned from Load without making them
	// part of the wire encoding or digest calculation.
	record.Hash = append([]byte(nil), record.BlockHash...)
	record.ExecutorReceiptDigest = append([]byte(nil), record.ExecutorDigest...)
	record.OrdererAckDigest = append([]byte(nil), record.OrdererDigest...)
	record.OrdererACKDigest = append([]byte(nil), record.OrdererDigest...)
	record.GBCCommitDigest = append([]byte(nil), record.GBCDigest...)
	record.GBCPrefixDigest = append([]byte(nil), record.GBCDigest...)
	record.LaneDigest = append([]byte(nil), record.LaneVectorDigest...)
	record.LanePrefixDigest = append([]byte(nil), record.LaneVectorDigest...)
	record.TransitionRecordDigest = append([]byte(nil), record.TransitionDigest...)
	record.PrevDigest = append([]byte(nil), record.PreviousRecordDigest...)
	record.PreviousDigest = append([]byte(nil), record.PreviousRecordDigest...)
	record.Digest = append([]byte(nil), record.RecordDigest...)
	record.Checksum = append([]byte(nil), record.RecordChecksum...)
	return record, nil
}

func validateCrossJournalRecord(record CrossJournalCommitRecordV1, persisted bool) error {
	if record.FormatVersion != CrossJournalCommitRecordFormatVersion {
		return fmt.Errorf("%w: unsupported format version %d", ErrCrossJournalInvalid, record.FormatVersion)
	}
	if record.Rank == 0 {
		return fmt.Errorf("%w: rank is zero", ErrCrossJournalInvalid)
	}
	if len(record.BlockHash) == 0 {
		return fmt.Errorf("%w: block hash is empty", ErrCrossJournalInvalid)
	}
	if len(record.PreStateRoot) == 0 && len(record.PostStateRoot) == 0 && len(record.StateRoot) == 0 {
		return fmt.Errorf("%w: all state roots are empty", ErrCrossJournalInvalid)
	}
	if !record.Phase.Valid() {
		return fmt.Errorf("%w: unsupported phase %q", ErrCrossJournalInvalid, record.Phase)
	}
	if record.Phase.ordinal() >= CrossJournalPhaseApplicationCommitted.ordinal() && len(record.ApplicationDigest) == 0 {
		return fmt.Errorf("%w: application digest is required at phase %s", ErrCrossJournalInvalid, record.Phase)
	}
	if record.Phase.ordinal() >= CrossJournalPhaseActivationCommitted.ordinal() && len(record.ActivationDigest) == 0 {
		return fmt.Errorf("%w: activation digest is required at phase %s", ErrCrossJournalInvalid, record.Phase)
	}
	if record.Phase.ordinal() >= CrossJournalPhaseExecutorCommitted.ordinal() && len(record.ExecutorDigest) == 0 {
		return fmt.Errorf("%w: executor digest is required at phase %s", ErrCrossJournalInvalid, record.Phase)
	}
	if record.Phase == CrossJournalPhaseOrdererAcked && len(record.OrdererDigest) == 0 {
		return fmt.Errorf("%w: orderer digest is required at phase %s", ErrCrossJournalInvalid, record.Phase)
	}
	activationComponents := [][]byte{record.LaneVectorDigest, record.GBCDigest, record.TransitionDigest}
	haveActivationComponent := false
	for _, digest := range activationComponents {
		if len(digest) != 0 {
			haveActivationComponent = true
			break
		}
	}
	if haveActivationComponent {
		for name, digest := range map[string][]byte{
			"lane-vector": record.LaneVectorDigest,
			"GBC":         record.GBCDigest,
			"transition":  record.TransitionDigest,
		} {
			if len(digest) == 0 {
				return fmt.Errorf("%w: activation component %s is partially bound", ErrCrossJournalInvalid, name)
			}
		}
	}
	if record.Phase.ordinal() >= CrossJournalPhaseActivationCommitted.ordinal() {
		for name, digest := range map[string][]byte{
			"lane-vector": record.LaneVectorDigest,
			"GBC":         record.GBCDigest,
			"transition":  record.TransitionDigest,
		} {
			if len(digest) == 0 {
				return fmt.Errorf("%w: activation component %s is required at phase %s", ErrCrossJournalInvalid, name, record.Phase)
			}
		}
	}

	if !persisted {
		if len(record.RecordDigest) != 0 && len(record.RecordDigest) != sha256.Size {
			return fmt.Errorf("%w: candidate record digest has size %d", ErrCrossJournalDigest, len(record.RecordDigest))
		}
		if len(record.RecordChecksum) != 0 && len(record.RecordChecksum) != sha256.Size {
			return fmt.Errorf("%w: candidate record checksum has size %d", ErrCrossJournalChecksum, len(record.RecordChecksum))
		}
		return nil
	}
	if record.Sequence == 0 {
		return fmt.Errorf("%w: persisted sequence is zero", ErrCrossJournalSequence)
	}
	if record.Sequence == 1 {
		if len(record.PreviousRecordDigest) != 0 {
			return fmt.Errorf("%w: first frame has a predecessor digest", ErrCrossJournalPreviousDigest)
		}
	} else if len(record.PreviousRecordDigest) != sha256.Size {
		return fmt.Errorf("%w: predecessor digest has size %d", ErrCrossJournalPreviousDigest, len(record.PreviousRecordDigest))
	}
	if len(record.RecordDigest) != sha256.Size {
		return fmt.Errorf("%w: record digest has size %d", ErrCrossJournalDigest, len(record.RecordDigest))
	}
	if len(record.RecordChecksum) != sha256.Size {
		return fmt.Errorf("%w: record checksum has size %d", ErrCrossJournalChecksum, len(record.RecordChecksum))
	}
	if expected := ComputeCrossJournalCommitRecordDigest(record); !bytes.Equal(expected, record.RecordDigest) {
		return fmt.Errorf("%w: record digest does not match canonical record", ErrCrossJournalDigest)
	}
	if expected := ComputeCrossJournalCommitRecordChecksum(record); !bytes.Equal(expected, record.RecordChecksum) {
		return fmt.Errorf("%w: record checksum does not match canonical record", ErrCrossJournalChecksum)
	}
	return nil
}

// Validate checks the semantic candidate schema.  FileCrossJournalStore adds
// the sequence, predecessor, digest, and checksum before persisting a frame.
func (record CrossJournalCommitRecordV1) Validate() error {
	normalized, err := normalizeCrossJournalRecord(record)
	if err != nil {
		return err
	}
	return validateCrossJournalRecord(normalized, false)
}

func crossJournalRecordWithoutChain(record CrossJournalCommitRecordV1) CrossJournalCommitRecordV1 {
	record = cloneCrossJournalCommitRecord(record)
	record.RecordDigest = nil
	record.RecordChecksum = nil
	record.Digest = nil
	record.Checksum = nil
	return record
}

// ComputeCrossJournalCommitRecordDigest computes the semantic digest of a
// record, including the journal sequence and predecessor link but excluding
// the digest and checksum fields themselves.
func ComputeCrossJournalCommitRecordDigest(record CrossJournalCommitRecordV1) []byte {
	record, err := normalizeCrossJournalRecord(record)
	if err != nil {
		return nil
	}
	record = crossJournalRecordWithoutChain(record)
	canonical, err := json.Marshal(record)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(canonical)
	return append([]byte(nil), digest[:]...)
}

// CrossJournalCommitRecordDigest is a concise alias for
// ComputeCrossJournalCommitRecordDigest.
func CrossJournalCommitRecordDigest(record CrossJournalCommitRecordV1) []byte {
	return ComputeCrossJournalCommitRecordDigest(record)
}

// ComputeCrossJournalCommitRecordChecksum computes the checksum of the
// canonical record including RecordDigest and excluding RecordChecksum.
func ComputeCrossJournalCommitRecordChecksum(record CrossJournalCommitRecordV1) []byte {
	record, err := normalizeCrossJournalRecord(record)
	if err != nil {
		return nil
	}
	record = cloneCrossJournalCommitRecord(record)
	record.RecordChecksum = nil
	record.Checksum = nil
	canonical, err := json.Marshal(record)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(canonical)
	return append([]byte(nil), digest[:]...)
}

// CrossJournalCommitRecordChecksum is a concise alias for
// ComputeCrossJournalCommitRecordChecksum.
func CrossJournalCommitRecordChecksum(record CrossJournalCommitRecordV1) []byte {
	return ComputeCrossJournalCommitRecordChecksum(record)
}

func crossJournalStableIdentityEqual(left, right CrossJournalCommitRecordV1) bool {
	return left.Rank == right.Rank &&
		bytes.Equal(left.BlockHash, right.BlockHash) &&
		bytes.Equal(left.PreStateRoot, right.PreStateRoot) &&
		bytes.Equal(left.PostStateRoot, right.PostStateRoot) &&
		bytes.Equal(left.StateRoot, right.StateRoot)
}

// crossJournalStableIdentityCompatible permits a later phase to fill a root
// that was legitimately unavailable in an earlier phase, but never permits a
// previously bound rank, block, or root to be removed or replaced.
func crossJournalStableIdentityCompatible(previous, next CrossJournalCommitRecordV1) bool {
	if previous.Rank != next.Rank || !bytes.Equal(previous.BlockHash, next.BlockHash) {
		return false
	}
	for _, pair := range [][2][]byte{
		{previous.PreStateRoot, next.PreStateRoot},
		{previous.PostStateRoot, next.PostStateRoot},
		{previous.StateRoot, next.StateRoot},
	} {
		if len(pair[0]) != 0 && (len(pair[1]) == 0 || !bytes.Equal(pair[0], pair[1])) {
			return false
		}
	}
	return true
}

func crossJournalComponentIdentityEqual(left, right CrossJournalCommitRecordV1) bool {
	return crossJournalStableIdentityEqual(left, right) &&
		bytes.Equal(left.ApplicationDigest, right.ApplicationDigest) &&
		bytes.Equal(left.ActivationDigest, right.ActivationDigest) &&
		bytes.Equal(left.ExecutorDigest, right.ExecutorDigest) &&
		bytes.Equal(left.OrdererDigest, right.OrdererDigest) &&
		bytes.Equal(left.LaneVectorDigest, right.LaneVectorDigest) &&
		bytes.Equal(left.GBCDigest, right.GBCDigest) &&
		bytes.Equal(left.TransitionDigest, right.TransitionDigest)
}

// crossJournalComponentIdentityCompatible is the monotone form used while a
// rank advances through phases.  A later frame may add a phase's digest, but
// it cannot erase or replace any component already bound by an earlier frame.
func crossJournalComponentIdentityCompatible(previous, next CrossJournalCommitRecordV1) bool {
	if !crossJournalStableIdentityCompatible(previous, next) {
		return false
	}
	for _, pair := range [][2][]byte{
		{previous.ApplicationDigest, next.ApplicationDigest},
		{previous.ActivationDigest, next.ActivationDigest},
		{previous.ExecutorDigest, next.ExecutorDigest},
		{previous.OrdererDigest, next.OrdererDigest},
		{previous.LaneVectorDigest, next.LaneVectorDigest},
		{previous.GBCDigest, next.GBCDigest},
		{previous.TransitionDigest, next.TransitionDigest},
	} {
		if len(pair[0]) != 0 && (len(pair[1]) == 0 || !bytes.Equal(pair[0], pair[1])) {
			return false
		}
	}
	return true
}

func crossJournalAttemptEqual(left, right CrossJournalCommitRecordV1) bool {
	return crossJournalComponentIdentityEqual(left, right) && left.Phase == right.Phase
}

func crossJournalPhaseError(previous, next CrossJournalPhase) (CrossJournalFenceCode, error) {
	if next == CrossJournalPhaseActivationCommitted {
		return CrossJournalFenceActivationLeading, ErrCrossJournalActivationLeading
	}
	if next == CrossJournalPhaseOrdererAcked {
		return CrossJournalFenceOrdererLeading, ErrCrossJournalOrdererLeading
	}
	if next.ordinal() < previous.ordinal() {
		return CrossJournalFencePhaseRegression, ErrCrossJournalPhaseRegression
	}
	return CrossJournalFencePhaseBypass, ErrCrossJournalPhaseBypass
}

func validateCrossJournalProgression(previous, next CrossJournalCommitRecordV1) error {
	if next.Rank == previous.Rank {
		if !crossJournalComponentIdentityCompatible(previous, next) {
			return newCrossJournalFence(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
		}
		if next.Phase.ordinal() != previous.Phase.ordinal()+1 {
			code, cause := crossJournalPhaseError(previous.Phase, next.Phase)
			return newCrossJournalFence(code, cause)
		}
		return nil
	}
	if next.Rank < previous.Rank {
		return newCrossJournalFence(CrossJournalFencePhaseRegression, ErrCrossJournalPhaseRegression)
	}
	if previous.Phase != CrossJournalPhaseOrdererAcked || next.Phase != CrossJournalPhasePrepared {
		if next.Phase == CrossJournalPhaseActivationCommitted {
			return newCrossJournalFence(CrossJournalFenceActivationLeading, ErrCrossJournalActivationLeading)
		}
		if next.Phase == CrossJournalPhaseOrdererAcked {
			return newCrossJournalFence(CrossJournalFenceOrdererLeading, ErrCrossJournalOrdererLeading)
		}
		if next.Phase == CrossJournalPhasePrepared {
			return newCrossJournalFence(CrossJournalFenceAmbiguousPrepared, ErrCrossJournalAmbiguousPrepared)
		}
		return newCrossJournalFence(CrossJournalFencePhaseBypass, ErrCrossJournalPhaseBypass)
	}
	return nil
}

// crossJournalFrame is the outer line envelope.  The nested record carries
// its own semantic digest/checksum chain; the outer checksum protects the
// exact canonical frame bytes and catches accidental record substitution.
type crossJournalFrame struct {
	Sequence    uint64          `json:"sequence"`
	Record      json.RawMessage `json:"record"`
	ChecksumHex string          `json:"checksum_hex"`
}

type crossJournalFramePayload struct {
	Sequence uint64          `json:"sequence"`
	Record   json.RawMessage `json:"record"`
}

func crossJournalFrameChecksum(sequence uint64, recordBytes []byte) []byte {
	payload, err := json.Marshal(crossJournalFramePayload{Sequence: sequence, Record: append([]byte(nil), recordBytes...)})
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(payload)
	return append([]byte(nil), digest[:]...)
}

func scanCrossJournalJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanCrossJournalJSONValue(decoder, "frame"); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%w: trailing JSON value", ErrCrossJournalCanonicalJSON)
		}
		return fmt.Errorf("%w: trailing data: %v", ErrCrossJournalCanonicalJSON, err)
	}
	return nil
}

func scanCrossJournalJSONValue(decoder *json.Decoder, path string) error {
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrCrossJournalCanonicalJSON, path, err)
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, keyErr := decoder.Token()
				if keyErr != nil {
					return fmt.Errorf("%w: %s key: %v", ErrCrossJournalCanonicalJSON, path, keyErr)
				}
				key, ok := keyToken.(string)
				if !ok {
					return fmt.Errorf("%w: %s has a non-string field name", ErrCrossJournalCanonicalJSON, path)
				}
				if _, duplicate := seen[key]; duplicate {
					return fmt.Errorf("%w: %s has duplicate field %q", ErrCrossJournalCanonicalJSON, path, key)
				}
				seen[key] = struct{}{}
				if err := scanCrossJournalJSONValue(decoder, path+"."+key); err != nil {
					return err
				}
			}
			end, endErr := decoder.Token()
			if endErr != nil || end != json.Delim('}') {
				if endErr == nil {
					endErr = errors.New("missing object terminator")
				}
				return fmt.Errorf("%w: %s: %v", ErrCrossJournalCanonicalJSON, path, endErr)
			}
		case '[':
			index := 0
			for decoder.More() {
				if err := scanCrossJournalJSONValue(decoder, fmt.Sprintf("%s[%d]", path, index)); err != nil {
					return err
				}
				index++
			}
			end, endErr := decoder.Token()
			if endErr != nil || end != json.Delim(']') {
				if endErr == nil {
					endErr = errors.New("missing array terminator")
				}
				return fmt.Errorf("%w: %s: %v", ErrCrossJournalCanonicalJSON, path, endErr)
			}
		}
	}
	return nil
}

func decodeCrossJournalRecordStrict(raw []byte) (CrossJournalCommitRecordV1, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return CrossJournalCommitRecordV1{}, fmt.Errorf("%w: null record", ErrCrossJournalCanonicalJSON)
	}
	if err := scanCrossJournalJSON(raw); err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record CrossJournalCommitRecordV1
	if err := decoder.Decode(&record); err != nil {
		return CrossJournalCommitRecordV1{}, fmt.Errorf("%w: decode record: %v", ErrCrossJournalCanonicalJSON, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return CrossJournalCommitRecordV1{}, fmt.Errorf("%w: record has trailing JSON", ErrCrossJournalCanonicalJSON)
		}
		return CrossJournalCommitRecordV1{}, fmt.Errorf("%w: record has trailing data: %v", ErrCrossJournalCanonicalJSON, err)
	}
	canonical, err := json.Marshal(record)
	if err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	if !bytes.Equal(raw, canonical) {
		return CrossJournalCommitRecordV1{}, ErrCrossJournalCanonicalJSON
	}
	normalized, err := normalizeCrossJournalRecord(record)
	if err != nil {
		return CrossJournalCommitRecordV1{}, err
	}
	return normalized, nil
}

func decodeCrossJournalFrameStrict(raw []byte) (crossJournalFrame, CrossJournalCommitRecordV1, error) {
	if len(raw) == 0 {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, fmt.Errorf("%w: empty frame", ErrCrossJournalCanonicalJSON)
	}
	if err := scanCrossJournalJSON(raw); err != nil {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var frame crossJournalFrame
	if err := decoder.Decode(&frame); err != nil {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, fmt.Errorf("%w: decode frame: %v", ErrCrossJournalCanonicalJSON, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return crossJournalFrame{}, CrossJournalCommitRecordV1{}, fmt.Errorf("%w: frame has trailing JSON", ErrCrossJournalCanonicalJSON)
		}
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, fmt.Errorf("%w: frame has trailing data: %v", ErrCrossJournalCanonicalJSON, err)
	}
	canonical, err := json.Marshal(frame)
	if err != nil {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, err
	}
	if !bytes.Equal(raw, canonical) {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, ErrCrossJournalCanonicalJSON
	}
	if frame.Sequence == 0 || len(frame.Record) == 0 || bytes.Equal(bytes.TrimSpace(frame.Record), []byte("null")) {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, fmt.Errorf("%w: frame has incomplete sequence or record", ErrCrossJournalInvalid)
	}
	if len(frame.ChecksumHex) != sha256.Size*2 || frame.ChecksumHex != strings.ToLower(frame.ChecksumHex) {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, fmt.Errorf("%w: frame checksum is not canonical lowercase hex", ErrCrossJournalChecksum)
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil || !bytes.Equal(provided, crossJournalFrameChecksum(frame.Sequence, frame.Record)) {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, ErrCrossJournalChecksum
	}
	record, err := decodeCrossJournalRecordStrict(frame.Record)
	if err != nil {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, err
	}
	if record.Sequence != frame.Sequence {
		return crossJournalFrame{}, CrossJournalCommitRecordV1{}, fmt.Errorf("%w: outer sequence %d differs from record sequence %d", ErrCrossJournalSequence, frame.Sequence, record.Sequence)
	}
	return frame, record, nil
}

// CrossJournalStore is the narrow coordination boundary used by startup
// recovery.  Implementations must reload their complete durable prefix while
// holding the journal lease before appending or returning a recovery result.
type CrossJournalStore interface {
	Load() (*CrossJournalCommitRecordV1, error)
	Append(CrossJournalCommitRecordV1) error
	LoadHistory() ([]CrossJournalCommitRecordV1, error)
	RecoveryFence() error
}

// FileCrossJournalStore is an append-only, fsync-complete coordination
// journal.  The per-handle synchronizer is intentionally kept on the store,
// matching the existing HotStuff durable stores and avoiding mutable package
// globals in tests or production.
type FileCrossJournalStore struct {
	mu       sync.Mutex
	path     string
	loaded   bool
	sequence uint64
	history  []CrossJournalCommitRecordV1

	recoveryFence bool
	recoveryErr   error
	fenceCode     CrossJournalFenceCode

	createdDirectories []string
	syncDirectory      func(string) error
}

func NewFileCrossJournalStore(path string) (*FileCrossJournalStore, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("hotstuff: cross-journal path is empty")
	}
	return &FileCrossJournalStore{path: clean, syncDirectory: durable.SyncDirectory}, nil
}

func NewDurableCrossJournalStore(path string) (*FileCrossJournalStore, error) {
	return NewFileCrossJournalStore(path)
}

func NewCrossJournalStore(path string) (*FileCrossJournalStore, error) {
	return NewFileCrossJournalStore(path)
}

func OpenCrossJournalStore(path string) (*FileCrossJournalStore, error) {
	return NewFileCrossJournalStore(path)
}

func (s *FileCrossJournalStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// SetDirectorySynchronizer is a test and embedding seam.  Passing nil
// restores the production durable synchronizer.
func (s *FileCrossJournalStore) SetDirectorySynchronizer(syncDirectory func(string) error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if syncDirectory == nil {
		s.syncDirectory = durable.SyncDirectory
	} else {
		s.syncDirectory = syncDirectory
	}
}

func (s *FileCrossJournalStore) markRecoveryFenceLocked(code CrossJournalFenceCode, cause error) error {
	if code == "" {
		code = CrossJournalFenceJournalCorrupt
	}
	fence := newCrossJournalFence(code, cause)
	s.recoveryFence = true
	s.recoveryErr = fence
	s.fenceCode = code
	return fence
}

func (s *FileCrossJournalStore) markLoadErrorLocked(err error) error {
	if errors.Is(err, ErrCrossJournalRecoveryFence) {
		var fence *CrossJournalFenceError
		if errors.As(err, &fence) && fence != nil {
			s.recoveryFence = true
			s.recoveryErr = err
			s.fenceCode = fence.Code
			return err
		}
	}
	return s.markRecoveryFenceLocked(CrossJournalFenceJournalCorrupt, errors.Join(ErrCrossJournalCorrupt, err))
}

func (s *FileCrossJournalStore) withLockedJournal(create bool, action func(created bool) error) (err error) {
	if s == nil {
		return errors.New("hotstuff: nil file cross-journal store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recoveryFence {
		if s.recoveryErr != nil {
			return s.recoveryErr
		}
		return ErrCrossJournalRecoveryFence
	}
	if !create {
		parent := filepath.Dir(s.path)
		if _, statErr := os.Stat(parent); errors.Is(statErr, os.ErrNotExist) {
			s.loaded = true
			s.sequence = 0
			s.history = nil
			if action == nil {
				return nil
			}
			return action(false)
		} else if statErr != nil {
			return fmt.Errorf("hotstuff: stat cross-journal directory: %w", statErr)
		}
	}
	lease, err := acquireConsensusJournalLeaseMode(s.path, create)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	s.loaded = false
	s.sequence = 0
	s.history = nil
	s.createdDirectories = nil
	if lease.missing {
		s.loaded = true
		if action == nil {
			return nil
		}
		return action(false)
	}
	if loadErr := s.loadLocked(); loadErr != nil {
		if lease.created && errors.Is(loadErr, ErrCrossJournalUninitialized) {
			s.loaded = true
			s.sequence = 0
			s.history = nil
		} else {
			return s.markLoadErrorLocked(loadErr)
		}
	}
	s.createdDirectories = lease.CreatedDirectories()
	if len(s.history) != 0 {
		if len(s.history) == 1 && len(s.createdDirectories) != 0 {
			if syncErr := syncCreatedJournalDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); syncErr != nil {
				return fmt.Errorf("hotstuff: sync first cross-journal directory chain: %w", syncErr)
			}
		} else if syncErr := s.syncExistingDirectoryLocked(); syncErr != nil {
			return syncErr
		}
	}
	if action == nil {
		return nil
	}
	return action(lease.created)
}

func (s *FileCrossJournalStore) loadLocked() error {
	if s == nil || s.path == "" {
		return errors.New("hotstuff: cross-journal path is empty")
	}
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: read journal: %v", ErrCrossJournalCorrupt, err)
	}
	if len(payload) == 0 {
		return ErrCrossJournalUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			complete = nil
		} else {
			complete = payload[:lastNewline+1]
		}
		tornTail = true
	}
	history := make([]CrossJournalCommitRecordV1, 0)
	lines := bytes.Split(complete, []byte{'\n'})
	var previous *CrossJournalCommitRecordV1
	var previousSequence uint64
	for lineNumber, line := range lines {
		if lineNumber == len(lines)-1 && len(line) == 0 {
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 {
			return fmt.Errorf("%w: blank frame %d", ErrCrossJournalCorrupt, lineNumber+1)
		}
		_, record, frameErr := decodeCrossJournalFrameStrict(line)
		if frameErr != nil {
			return fmt.Errorf("%w: frame %d: %w", ErrCrossJournalCorrupt, lineNumber+1, frameErr)
		}
		if record.Sequence == 0 || record.Sequence != previousSequence+1 {
			return fmt.Errorf("%w: frame %d sequence %d does not follow %d", ErrCrossJournalSequence, lineNumber+1, record.Sequence, previousSequence)
		}
		if err := validateCrossJournalRecord(record, true); err != nil {
			return fmt.Errorf("%w: frame %d: %w", ErrCrossJournalCorrupt, lineNumber+1, err)
		}
		if previous == nil {
			if record.Phase != CrossJournalPhasePrepared {
				if record.Phase == CrossJournalPhaseActivationCommitted {
					return newCrossJournalFence(CrossJournalFenceActivationLeading, ErrCrossJournalActivationLeading)
				}
				if record.Phase == CrossJournalPhaseOrdererAcked {
					return newCrossJournalFence(CrossJournalFenceOrdererLeading, ErrCrossJournalOrdererLeading)
				}
				return newCrossJournalFence(CrossJournalFencePhaseBypass, ErrCrossJournalPhaseBypass)
			}
		} else {
			if !bytes.Equal(record.PreviousRecordDigest, previous.RecordDigest) {
				return fmt.Errorf("%w: frame %d predecessor does not match prior record", ErrCrossJournalPreviousDigest, lineNumber+1)
			}
			if !crossJournalStableIdentityCompatible(*previous, record) && record.Rank == previous.Rank {
				return newCrossJournalFence(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
			}
			if err := validateCrossJournalProgression(*previous, record); err != nil {
				return err
			}
		}
		for _, prior := range history {
			if prior.Rank != record.Rank {
				continue
			}
			if prior.Phase == record.Phase {
				if !crossJournalComponentIdentityEqual(prior, record) {
					return newCrossJournalFence(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
				}
			} else if !crossJournalComponentIdentityCompatible(prior, record) {
				return newCrossJournalFence(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
			}
			if prior.Phase == record.Phase {
				return fmt.Errorf("%w: frame %d repeats rank %d phase %s", ErrCrossJournalDuplicate, lineNumber+1, record.Rank, record.Phase)
			}
		}
		copyRecord := cloneCrossJournalCommitRecord(record)
		history = append(history, copyRecord)
		previous = &history[len(history)-1]
		previousSequence = record.Sequence
	}
	if tornTail {
		if truncateErr := truncateCrossJournalJournal(s.path, int64(len(complete))); truncateErr != nil {
			return truncateErr
		}
	}
	if len(history) == 0 {
		return ErrCrossJournalNoCompleteFrame
	}
	s.history = history
	s.sequence = previousSequence
	s.loaded = true
	return nil
}

func truncateCrossJournalJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("%w: open torn suffix: %v", ErrCrossJournalCorrupt, err)
	}
	truncateErr := file.Truncate(size)
	if truncateErr == nil {
		truncateErr = file.Sync()
	}
	closeErr := file.Close()
	if truncateErr != nil || closeErr != nil {
		return fmt.Errorf("%w: truncate torn suffix: %v", ErrCrossJournalCorrupt, errors.Join(truncateErr, closeErr))
	}
	return nil
}

func (s *FileCrossJournalStore) syncParentDirectoryLocked() error {
	if s == nil || s.path == "" {
		return errors.New("hotstuff: cross-journal path is empty")
	}
	syncDirectory := s.syncDirectory
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	if syncDirectory == nil {
		return errors.New("hotstuff: cross-journal directory synchronizer is unavailable")
	}
	if err := syncDirectory(filepath.Dir(s.path)); err != nil {
		return fmt.Errorf("hotstuff: sync cross-journal directory: %w", err)
	}
	return nil
}

func (s *FileCrossJournalStore) syncExistingDirectoryLocked() error {
	return s.syncParentDirectoryLocked()
}

func (s *FileCrossJournalStore) appendFrameLocked(record CrossJournalCommitRecordV1, created bool) error {
	recordBytes, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("hotstuff: encode cross-journal record: %w", err)
	}
	frameDigest := crossJournalFrameChecksum(record.Sequence, recordBytes)
	if len(frameDigest) != sha256.Size {
		return errors.New("hotstuff: compute cross-journal frame checksum")
	}
	frame, err := json.Marshal(crossJournalFrame{
		Sequence:    record.Sequence,
		Record:      recordBytes,
		ChecksumHex: hex.EncodeToString(frameDigest),
	})
	if err != nil {
		return fmt.Errorf("hotstuff: encode cross-journal frame: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("hotstuff: create cross-journal directory: %w", err)
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("hotstuff: open cross-journal: %w", err)
	}
	writeErr := error(nil)
	if _, err := file.Write(append(frame, '\n')); err != nil {
		writeErr = err
	} else if err := file.Sync(); err != nil {
		writeErr = err
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		var errs []error
		if writeErr != nil {
			errs = append(errs, fmt.Errorf("hotstuff: persist cross-journal: %w", writeErr))
		}
		if closeErr != nil {
			errs = append(errs, fmt.Errorf("hotstuff: close cross-journal: %w", closeErr))
		}
		return errors.Join(errs...)
	}
	if created && len(s.createdDirectories) != 0 {
		if err := syncCreatedJournalDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); err != nil {
			return fmt.Errorf("hotstuff: sync created cross-journal directory chain: %w", err)
		}
	} else if err := s.syncParentDirectoryLocked(); err != nil {
		return err
	}
	return nil
}

func (s *FileCrossJournalStore) appendCandidateLocked(input CrossJournalCommitRecordV1, created bool) error {
	record, err := normalizeCrossJournalRecord(input)
	if err != nil {
		return err
	}
	if err := validateCrossJournalRecord(record, false); err != nil {
		for _, prior := range s.history {
			if prior.Rank != record.Rank {
				continue
			}
			if prior.Phase == record.Phase {
				if !crossJournalComponentIdentityEqual(prior, record) {
					return s.markRecoveryFenceLocked(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
				}
			} else if !crossJournalComponentIdentityCompatible(prior, record) {
				return s.markRecoveryFenceLocked(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
			}
		}
		if record.Phase == CrossJournalPhasePrepared && len(record.PreStateRoot) == 0 && len(record.PostStateRoot) == 0 && len(record.StateRoot) == 0 {
			return s.markRecoveryFenceLocked(CrossJournalFenceAmbiguousPrepared, errors.Join(ErrCrossJournalAmbiguousPrepared, err))
		}
		return err
	}
	for _, prior := range s.history {
		if prior.Rank != record.Rank {
			continue
		}
		if prior.Phase == record.Phase {
			if !crossJournalComponentIdentityEqual(prior, record) {
				return s.markRecoveryFenceLocked(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
			}
		} else if !crossJournalComponentIdentityCompatible(prior, record) {
			return s.markRecoveryFenceLocked(CrossJournalFenceComponentConflict, ErrCrossJournalComponentConflict)
		}
		if prior.Phase == record.Phase {
			// Same identity and same phase is a successful retry.  Do not append
			// another frame, even when the caller retained stale chain metadata.
			return nil
		}
	}
	if len(s.history) != 0 {
		current := s.history[len(s.history)-1]
		if err := validateCrossJournalProgression(current, record); err != nil {
			return s.markRecoveryFenceLocked(CrossJournalFenceCodeOf(err), err)
		}
	}
	expectedSequence := s.sequence + 1
	if record.Sequence != 0 && record.Sequence != expectedSequence {
		return fmt.Errorf("%w: candidate sequence %d, expected %d", ErrCrossJournalSequence, record.Sequence, expectedSequence)
	}
	var previousDigest []byte
	if len(s.history) != 0 {
		previousDigest = append([]byte(nil), s.history[len(s.history)-1].RecordDigest...)
	}
	if len(record.PreviousRecordDigest) != 0 && !bytes.Equal(record.PreviousRecordDigest, previousDigest) {
		return fmt.Errorf("%w: candidate predecessor does not match journal tail", ErrCrossJournalPreviousDigest)
	}
	providedRecordDigest := append([]byte(nil), record.RecordDigest...)
	providedRecordChecksum := append([]byte(nil), record.RecordChecksum...)
	record.Sequence = expectedSequence
	record.PreviousRecordDigest = previousDigest
	record.RecordDigest = nil
	record.RecordChecksum = nil
	record.Digest = nil
	record.Checksum = nil
	record = cloneCrossJournalCommitRecord(record)
	record.RecordDigest = ComputeCrossJournalCommitRecordDigest(record)
	record.RecordChecksum = ComputeCrossJournalCommitRecordChecksum(record)
	record, err = normalizeCrossJournalRecord(record)
	if err != nil {
		return err
	}
	if len(providedRecordDigest) != 0 && !bytes.Equal(providedRecordDigest, record.RecordDigest) {
		return fmt.Errorf("%w: candidate record digest disagrees with canonical chain", ErrCrossJournalDigest)
	}
	if len(providedRecordChecksum) != 0 && !bytes.Equal(providedRecordChecksum, record.RecordChecksum) {
		return fmt.Errorf("%w: candidate record checksum disagrees with canonical chain", ErrCrossJournalChecksum)
	}
	if err := validateCrossJournalRecord(record, true); err != nil {
		return err
	}
	if err := s.appendFrameLocked(record, created); err != nil {
		return err
	}
	// Reconstruct the complete durable prefix before publishing cache state.
	s.loaded = false
	s.sequence = 0
	s.history = nil
	if err := s.loadLocked(); err != nil {
		return s.markLoadErrorLocked(fmt.Errorf("%w: reload after append: %w", ErrCrossJournalCorrupt, err))
	}
	return nil
}

// Append validates and durably appends one phase.  The journal assigns all
// chain fields and reloads the complete prefix before reporting success.
func (s *FileCrossJournalStore) Append(record CrossJournalCommitRecordV1) error {
	if s == nil {
		return errors.New("hotstuff: nil file cross-journal store")
	}
	return s.withLockedJournal(true, func(created bool) error {
		return s.appendCandidateLocked(record, created)
	})
}

func (s *FileCrossJournalStore) Load() (*CrossJournalCommitRecordV1, error) {
	var record *CrossJournalCommitRecordV1
	err := s.withLockedJournal(false, func(bool) error {
		if len(s.history) == 0 {
			return nil
		}
		copyRecord := cloneCrossJournalCommitRecord(s.history[len(s.history)-1])
		record = &copyRecord
		return nil
	})
	return record, err
}

func (s *FileCrossJournalStore) LoadHistory() ([]CrossJournalCommitRecordV1, error) {
	var history []CrossJournalCommitRecordV1
	err := s.withLockedJournal(false, func(bool) error {
		history = make([]CrossJournalCommitRecordV1, len(s.history))
		for index, record := range s.history {
			history[index] = cloneCrossJournalCommitRecord(record)
		}
		return nil
	})
	return history, err
}

// RecoveryFence returns nil when the reloaded prefix is interpretable.  A
// non-nil result is both a typed recovery fence (when classification is
// possible) and an error-bearing API for startup callers that do not need a
// separate boolean.
func (s *FileCrossJournalStore) RecoveryFence() error {
	if s == nil {
		return ErrCrossJournalRecoveryFence
	}
	return s.withLockedJournal(false, func(bool) error {
		if s.recoveryFence {
			if s.recoveryErr != nil {
				return s.recoveryErr
			}
			return ErrCrossJournalRecoveryFence
		}
		return nil
	})
}

func (s *FileCrossJournalStore) RecoveryFenced() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoveryFence
}

func (s *FileCrossJournalStore) IsRecoveryFenced() bool { return s.RecoveryFenced() }

func (s *FileCrossJournalStore) RecoveryFenceError() error {
	if s == nil {
		return ErrCrossJournalRecoveryFence
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.recoveryFence {
		return nil
	}
	if s.recoveryErr != nil {
		return s.recoveryErr
	}
	return ErrCrossJournalRecoveryFence
}

func (s *FileCrossJournalStore) FenceCode() CrossJournalFenceCode {
	if s == nil {
		return CrossJournalFenceJournalCorrupt
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fenceCode
}

func (s *FileCrossJournalStore) RecoveryFenceCode() CrossJournalFenceCode {
	return s.FenceCode()
}
