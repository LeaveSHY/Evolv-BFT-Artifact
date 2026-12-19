package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// ExecutorReceiptFormatVersion identifies the current append-only receipt
// schema.  Version 2 carries an application-owned receipt digest; version 1
// remains readable for explicitly legacy executors.
const ExecutorReceiptFormatVersion uint64 = 2

const ExecutorReceiptLegacyFormatVersion uint64 = 1

// ApplicationReceiptFormatVersion identifies the application-owned receipt
// schema.  The executor never treats its own ExecutionApplied bit as a
// substitute for this independently durable record.
const ApplicationReceiptFormatVersion uint64 = 1

// OrderedNoOpReceiptFormatVersion identifies the typed terminal receipt used
// for an ordered output that intentionally has no application block.
const OrderedNoOpReceiptFormatVersion uint64 = 1

const orderedNoOpHashDomain = "evolvbft-ordered-noop-v1"

// ApplicationReceiptStatus describes the durable application boundary for an
// ordered rank.  Prepared is the intent written before application execution;
// Applied is the post-execution evidence; terminal states are retained for an
// application's deterministic no-op or final commit representation.
type ApplicationReceiptStatus string

const (
	ApplicationReceiptPrepared  ApplicationReceiptStatus = "prepared"
	ApplicationReceiptApplied   ApplicationReceiptStatus = "applied"
	ApplicationReceiptCommitted ApplicationReceiptStatus = "committed"
	ApplicationReceiptRejected  ApplicationReceiptStatus = "rejected"

	ApplicationStatusPrepared  = ApplicationReceiptPrepared
	ApplicationStatusApplied   = ApplicationReceiptApplied
	ApplicationStatusCommitted = ApplicationReceiptCommitted
	ApplicationStatusRejected  = ApplicationReceiptRejected
)

// ReceiptStatus is the durable application outcome for one global rank.
type ReceiptStatus string

const (
	ReceiptPrepared  ReceiptStatus = "prepared"
	ReceiptCommitted ReceiptStatus = "committed"
	ReceiptRejected  ReceiptStatus = "rejected"

	// Spelled-out aliases keep call sites readable without making the JSON
	// representation depend on a Go identifier.
	ReceiptStatusPrepared  = ReceiptPrepared
	ReceiptStatusCommitted = ReceiptCommitted
	ReceiptStatusRejected  = ReceiptRejected
)

// ReceiptDisposition records the side-effect decision associated with a
// receipt.  A prepared receipt may remain in-flight after a transient failure;
// a rejected receipt is the durable no-op for a deterministic failure.
type ReceiptDisposition string

const (
	ReceiptDispositionPrepared          ReceiptDisposition = "prepared"
	ReceiptDispositionCommitted         ReceiptDisposition = "committed"
	ReceiptDispositionRejected          ReceiptDisposition = "rejected"
	ReceiptDispositionDeterministicNoOp ReceiptDisposition = "durable-no-op"
	ReceiptDispositionKeepInFlight      ReceiptDisposition = "keep-in-flight"
	ReceiptDispositionRecoveryFence     ReceiptDisposition = "recovery-fence"
	ReceiptDispositionDurableNoOp                          = ReceiptDispositionDeterministicNoOp
	ReceiptDispositionTransient                            = ReceiptDispositionKeepInFlight
	ReceiptDispositionFence                                = ReceiptDispositionRecoveryFence
)

var (
	ErrReceiptRankGap        = errors.New("executor receipt rank gap")
	ErrReceiptRankConflict   = errors.New("executor receipt rank conflict")
	ErrReceiptConflict       = errors.New("executor receipt conflict")
	ErrReceiptDigestMismatch = errors.New("executor receipt digest mismatch")
	ErrReceiptTransition     = errors.New("executor receipt invalid status transition")
	ErrReceiptStoreClosed    = errors.New("executor receipt store is closed")
	ErrExecutorRecoveryFence = errors.New("executor is recovery-fenced")

	ErrApplicationReceiptMissing        = errors.New("durable application receipt is missing")
	ErrApplicationReceiptConflict       = errors.New("durable application receipt conflicts with ordered block")
	ErrApplicationReceiptDigestMismatch = errors.New("durable application receipt digest mismatch")
	ErrDurableApplicationRequired       = errors.New("durable application and executor receipt store are required")
	ErrUnsafeLegacyApplicationPath      = errors.New("unsafe legacy executor application path")
	ErrDurableNoOpApplicationRequired   = errors.New("durable no-op application capability is required")
	ErrOrderedNoOpReceiptMissing        = errors.New("ordered no-op terminal receipt is missing")
	ErrOrderedNoOpReceiptConflict       = errors.New("ordered no-op terminal receipt conflicts with output")
)

// ApplicationReceipt is the application-owned crash/restart evidence bound to
// one globally ordered block.  It is deliberately independent from
// ExecutorReceipt: the executor stores only ReceiptDigest in its own journal,
// while the DurableApplication owns the record and its persistence semantics.
type ApplicationReceipt struct {
	FormatVersion uint64                   `json:"format_version"`
	Rank          uint64                   `json:"rank"`
	BlockHeight   uint64                   `json:"block_height,omitempty"`
	BlockHash     []byte                   `json:"block_hash"`
	Status        ApplicationReceiptStatus `json:"status"`
	PreStateRoot  []byte                   `json:"pre_state_root"`
	PostStateRoot []byte                   `json:"post_state_root,omitempty"`
	FailureClass  reconfig.FailureClass    `json:"failure_class,omitempty"`
	FailureCode   string                   `json:"failure_code,omitempty"`
	ReceiptDigest []byte                   `json:"receipt_digest"`
}

// DurableApplication is the application-side persistence contract for an
// ordered rank. PrepareOrdered must durably record the intent before any
// application side effect. CompareAndApply must compare that intent with the
// exact ordered block and return a durable post-execution receipt. Recover must
// return the independently durable receipt matching the executor's expected
// identity; it is used during restart reconciliation and exact replay.
type DurableApplication interface {
	PrepareOrdered(rank uint64, block *types.Block, preStateRoot []byte) (ApplicationReceipt, error)
	CompareAndApply(rank uint64, block *types.Block, prepared ApplicationReceipt) (ApplicationReceipt, error)
	Recover(expected ApplicationReceipt) (ApplicationReceipt, error)
}

// DurableApplicationGenesis binds the executor's empty prefix to the
// application's configured genesis. It returns the initial root, never the
// current recovered root. A nil root means the compatibility adapter does not
// provide this capability; existing executor records remain authoritative.
type DurableApplicationGenesis interface {
	InitialApplicationStateRoot() []byte
}

// OrderedNoOpRequest is the complete identity of a deterministic no-op.  The
// application receives the canonical hash rather than choosing its own
// identity, so the Executor and Orderer bind the same rank/instance/height
// tuple after restart.
type OrderedNoOpRequest struct {
	Rank         uint64
	InstanceID   uint64
	LocalHeight  uint64
	NoOpHash     []byte
	PreStateRoot []byte
	ReasonCode   string
}

// DurableNoOpApplication extends DurableApplication with an application-owned
// terminal no-op journal.  Implementations must return the same terminal
// receipt for a repeated request at the same rank, including after an Executor
// restart; a nil/ordinary-only application cannot authorize an ordered ACK.
type DurableNoOpApplication interface {
	DurableApplication
	ApplyOrderedNoOp(request OrderedNoOpRequest) (ApplicationReceipt, error)
}

// ApplyOrderedNoOp gives the built-in file application the same terminal
// capability as an external production application. It intentionally lives in
// this contract file so the capability cannot be accidentally omitted when a
// caller supplies FileDurableApplication to NewProductionExecutor.
func (a *FileDurableApplication) ApplyOrderedNoOp(request OrderedNoOpRequest) (ApplicationReceipt, error) {
	if a != nil && a.reference != nil {
		return a.referenceOrderedNoOp(request)
	}
	if a == nil || request.Rank == 0 || request.ReasonCode == "" || len(request.NoOpHash) == 0 {
		return ApplicationReceipt{}, ErrOrderedNoOpReceiptMissing
	}
	if expected := ComputeOrderedNoOpHash(request.Rank, request.InstanceID, request.LocalHeight); !bytes.Equal(expected, request.NoOpHash) {
		return ApplicationReceipt{}, ErrOrderedNoOpReceiptConflict
	}
	block := &types.Block{Height: request.LocalHeight, Hash: append([]byte(nil), request.NoOpHash...)}
	var result ApplicationReceipt
	err := a.withLockedJournal(true, func(created bool) error {
		if existing, ok := a.receipts[request.Rank]; ok {
			if err := validateOrderedNoOpApplicationReceipt(existing, request.Rank, block, request.PreStateRoot, request.ReasonCode); err != nil {
				return err
			}
			result = cloneApplicationReceipt(existing)
			return nil
		}
		candidate := ApplicationReceipt{
			FormatVersion: ApplicationReceiptFormatVersion,
			Rank:          request.Rank,
			BlockHeight:   request.LocalHeight,
			BlockHash:     append([]byte(nil), request.NoOpHash...),
			Status:        ApplicationReceiptRejected,
			PreStateRoot:  append([]byte(nil), request.PreStateRoot...),
			PostStateRoot: append([]byte(nil), request.PreStateRoot...),
			FailureClass:  reconfig.DeterministicReject,
			FailureCode:   request.ReasonCode,
		}.WithDigest()
		if err := a.appendLocked(candidate, created); err != nil {
			return err
		}
		// A failed append must not supply a terminal no-op receipt to the
		// executor or orderer. A retained frame remains recoverable by retry.
		result = candidate
		return nil
	})
	return result, err
}

// ComputeOrderedNoOpHash returns the canonical identity for a nil ordered
// output. The domain, rank, instance and local height are length-delimited by
// their fixed-width big-endian encoding and are hashed with SHA-256.
func ComputeOrderedNoOpHash(rank, instanceID, localHeight uint64) []byte {
	return types.OrderedNoOpHash(rank, instanceID, localHeight)
}

func initialDurableStateRoot() []byte {
	digest := sha256.Sum256([]byte("evolvbft/empty-state-root/v1"))
	return append([]byte(nil), digest[:]...)
}

// OrderedNoOpHash is a descriptive alias for callers that do not need the
// implementation-oriented Compute prefix.
func OrderedNoOpHash(rank, instanceID, localHeight uint64) []byte {
	return ComputeOrderedNoOpHash(rank, instanceID, localHeight)
}

// OrderedNoOpReceipt is the typed terminal evidence returned by Executor for
// a nil ordered output. It carries both application-owned and executor-owned
// receipt digests; Orderer ACK construction must use AckReceipt rather than
// synthesizing metadata from the delivery itself.
type OrderedNoOpReceipt struct {
	FormatVersion uint64 `json:"format_version"`
	Rank          uint64 `json:"rank"`
	InstanceID    uint64 `json:"instance_id"`
	LocalHeight   uint64 `json:"local_height"`
	NoOpHash      []byte `json:"no_op_hash"`
	// DeliveredBlockHash records the identity of a non-nil ordered delivery
	// that was deterministically converted to this no-op (for example, a
	// predecessor-domain tail).  It is empty when the delivered output was
	// already a nil/no-op output.  Keeping this separate from NoOpHash prevents
	// the orderer from confusing the original committed block with the
	// application-owned canonical no-op identity.
	DeliveredBlockHash       []byte          `json:"delivered_block_hash,omitempty"`
	PreStateRoot             []byte          `json:"pre_state_root"`
	PostStateRoot            []byte          `json:"post_state_root"`
	ReasonCode               string          `json:"reason_code"`
	ApplicationReceiptDigest []byte          `json:"application_receipt_digest"`
	ExecutorReceipt          ExecutorReceipt `json:"executor_receipt"`
}

func (r OrderedNoOpReceipt) normalized() OrderedNoOpReceipt {
	if r.FormatVersion == 0 {
		r.FormatVersion = OrderedNoOpReceiptFormatVersion
	}
	r.NoOpHash = append([]byte(nil), r.NoOpHash...)
	r.DeliveredBlockHash = append([]byte(nil), r.DeliveredBlockHash...)
	r.PreStateRoot = append([]byte(nil), r.PreStateRoot...)
	r.PostStateRoot = append([]byte(nil), r.PostStateRoot...)
	r.ApplicationReceiptDigest = append([]byte(nil), r.ApplicationReceiptDigest...)
	r.ExecutorReceipt = cloneExecutorReceipt(r.ExecutorReceipt)
	return r
}

func (r OrderedNoOpReceipt) validate() (OrderedNoOpReceipt, error) {
	r = r.normalized()
	if r.FormatVersion != OrderedNoOpReceiptFormatVersion || r.Rank == 0 || len(r.NoOpHash) == 0 || r.ReasonCode == "" {
		return OrderedNoOpReceipt{}, ErrOrderedNoOpReceiptMissing
	}
	if !bytes.Equal(r.PreStateRoot, r.PostStateRoot) {
		return OrderedNoOpReceipt{}, ErrOrderedNoOpReceiptConflict
	}
	if expected := ComputeOrderedNoOpHash(r.Rank, r.InstanceID, r.LocalHeight); !bytes.Equal(expected, r.NoOpHash) {
		return OrderedNoOpReceipt{}, ErrOrderedNoOpReceiptConflict
	}
	executor, err := r.ExecutorReceipt.validate()
	if err != nil {
		return OrderedNoOpReceipt{}, err
	}
	if executor.Rank != r.Rank || !bytes.Equal(executor.BlockHash, r.NoOpHash) || executor.Status != ReceiptRejected || executor.Disposition != ReceiptDispositionDeterministicNoOp || !executor.ExecutionApplied || !bytes.Equal(executor.PreStateRoot, r.PreStateRoot) || !bytes.Equal(executor.PostStateRoot, r.PostStateRoot) || executor.FailureCode != r.ReasonCode || len(r.ApplicationReceiptDigest) == 0 || !bytes.Equal(executor.ApplicationReceiptDigest, r.ApplicationReceiptDigest) {
		return OrderedNoOpReceipt{}, ErrOrderedNoOpReceiptConflict
	}
	r.ExecutorReceipt = executor
	return r, nil
}

// Validate exposes the exact checks used before an ACK is constructed.
func (r OrderedNoOpReceipt) Validate() error {
	_, err := r.validate()
	return err
}

// AckReceipt converts typed no-op evidence into an orderer ACK. The embedded
// pointer lets the strict V3 orderer reject a hand-written digest that has no
// terminal receipt provenance.
func (r OrderedNoOpReceipt) AckReceipt() OrderedAckReceipt {
	r = r.normalized()
	output := InstanceOutput{InstanceID: r.InstanceID, LocalHeight: r.LocalHeight, Rank: r.Rank, BlockHash: append([]byte(nil), r.NoOpHash...), IsNil: true}
	return OrderedAckReceipt{
		Rank:                       r.Rank,
		Hash:                       append([]byte(nil), r.NoOpHash...),
		OutputHash:                 append([]byte(nil), r.NoOpHash...),
		Digest:                     append([]byte(nil), r.NoOpHash...),
		BlockHash:                  append([]byte(nil), r.NoOpHash...),
		ExecutorReceiptDigest:      append([]byte(nil), r.ExecutorReceipt.ReceiptDigest...),
		ReceiptDisposition:         string(ReceiptDispositionDeterministicNoOp),
		ExecutorReceiptDisposition: string(ReceiptDispositionDeterministicNoOp),
		Disposition:                string(ReceiptDispositionDeterministicNoOp),
		InstanceOutput:             cloneInstanceOutput(output),
		Output:                     cloneInstanceOutput(output),
		NoOpReceipt:                &r,
	}
}

func (r ApplicationReceipt) normalized() ApplicationReceipt {
	if r.FormatVersion == 0 {
		r.FormatVersion = ApplicationReceiptFormatVersion
	}
	r.BlockHash = append([]byte(nil), r.BlockHash...)
	r.PreStateRoot = append([]byte(nil), r.PreStateRoot...)
	r.PostStateRoot = append([]byte(nil), r.PostStateRoot...)
	r.ReceiptDigest = append([]byte(nil), r.ReceiptDigest...)
	return r
}

func (r ApplicationReceipt) withoutDigest() ApplicationReceipt {
	r = r.normalized()
	r.ReceiptDigest = nil
	return r
}

// ComputeApplicationReceiptDigest returns the canonical digest for an
// application receipt, excluding ReceiptDigest itself.
func ComputeApplicationReceiptDigest(r ApplicationReceipt) []byte {
	canonical, err := json.Marshal(r.withoutDigest())
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(canonical)
	return digest[:]
}

func ApplicationReceiptDigest(r ApplicationReceipt) []byte {
	return ComputeApplicationReceiptDigest(r)
}

func (r ApplicationReceipt) WithDigest() ApplicationReceipt {
	r = r.normalized()
	r.ReceiptDigest = ComputeApplicationReceiptDigest(r)
	return r
}

func (r ApplicationReceipt) validate() (ApplicationReceipt, error) {
	r = r.normalized()
	if len(r.BlockHash) == 0 {
		return ApplicationReceipt{}, fmt.Errorf("%w: application receipt has no block hash", ErrApplicationReceiptMissing)
	}
	switch r.Status {
	case ApplicationReceiptPrepared, ApplicationReceiptApplied, ApplicationReceiptCommitted, ApplicationReceiptRejected:
	default:
		return ApplicationReceipt{}, fmt.Errorf("%w: unknown status %q", ErrApplicationReceiptConflict, r.Status)
	}
	if len(r.ReceiptDigest) != sha256.Size || !bytes.Equal(r.ReceiptDigest, ComputeApplicationReceiptDigest(r)) {
		return ApplicationReceipt{}, ErrApplicationReceiptDigestMismatch
	}
	return r, nil
}

func cloneApplicationReceipt(r ApplicationReceipt) ApplicationReceipt {
	return r.normalized()
}

func applicationReceiptIdentityEqual(left, right ApplicationReceipt) bool {
	left, right = left.normalized(), right.normalized()
	return left.Rank == right.Rank &&
		(left.BlockHeight == right.BlockHeight || left.BlockHeight == 0 || right.BlockHeight == 0) &&
		bytes.Equal(left.BlockHash, right.BlockHash) &&
		bytes.Equal(left.PreStateRoot, right.PreStateRoot)
}

func applicationReceiptTerminal(status ApplicationReceiptStatus) bool {
	return status == ApplicationReceiptCommitted || status == ApplicationReceiptRejected
}

// ExecutorReceipt is the crash/restart evidence for one globally ordered
// application rank.  The digest covers every field except ReceiptDigest.
// Digests are intentionally byte strings so the same structure can be passed
// to an external state-root or activation authority without a Go-specific
// encoding convention.
type ExecutorReceipt struct {
	FormatVersion uint64             `json:"format_version"`
	Rank          uint64             `json:"rank"`
	BlockHeight   uint64             `json:"block_height,omitempty"`
	BlockHash     []byte             `json:"block_hash"`
	Status        ReceiptStatus      `json:"status"`
	Disposition   ReceiptDisposition `json:"disposition"`

	PreStateRoot          []byte `json:"pre_state_root"`
	PostStateRoot         []byte `json:"post_state_root"`
	ValidatorDigest       []byte `json:"validator_digest"`
	InstalledDomainDigest []byte `json:"installed_domain_digest"`
	ActivationDigest      []byte `json:"activation_digest"`
	// ExecutionApplied is the durable boundary after application execution
	// has returned but before coordinator/activation commit.  A prepared
	// receipt with this bit set is safe to resume without executing the block
	// again; a prepared receipt without it is ambiguous after a crash and must
	// be fenced during restart reconciliation.
	ExecutionApplied bool `json:"execution_applied,omitempty"`
	// ApplicationReceiptDigest binds this executor journal entry to the
	// independently durable application receipt.  It is empty only on the
	// explicit legacy path where no DurableApplication was installed.
	ApplicationReceiptDigest []byte `json:"application_receipt_digest,omitempty"`
	// PendingReconfigs carries the already-decoded intents needed to resume a
	// prepared/applied rank after restart without re-running application
	// execution.  It is empty for ordinary data blocks.
	PendingReconfigs []types.ReconfigData `json:"pending_reconfigs,omitempty"`
	// RecoveryMaterial is captured before application execution. Its original
	// carrier and admitted intents survive the independent application commit.
	RecoveryMaterial *ExecutorRecoveryMaterial `json:"recovery_material,omitempty"`

	FailureClass  reconfig.FailureClass `json:"failure_class,omitempty"`
	FailureCode   string                `json:"failure_code,omitempty"`
	ReceiptDigest []byte                `json:"receipt_digest"`
}

// ReceiptStore is the minimal persistence boundary used by Executor.  The
// append operation is linearizable for a rank and must be durable before it
// returns.  LoadReceipts is called during restart reconciliation.
type ReceiptStore interface {
	AppendReceipt(receipt ExecutorReceipt) error
	LoadReceipts() ([]ExecutorReceipt, error)
}

// ReceiptLookupStore is implemented by the supplied stores and is optional for
// custom ReceiptStore implementations.
type ReceiptLookupStore interface {
	ReceiptStore
	GetReceipt(rank uint64) (ExecutorReceipt, bool, error)
}

// OrderedReceiptApplier is the small consumer-side interface used by restart
// reconciliation and tests; Executor is its production implementation.
type OrderedReceiptApplier interface {
	ApplyOrderedReceipt(receipt ExecutorReceipt) error
}

func (r ExecutorReceipt) normalized() ExecutorReceipt {
	r.FormatVersion = normalizeReceiptVersion(r.FormatVersion)
	if r.Disposition == "" {
		r.Disposition = ReceiptDisposition(r.Status)
	}
	r.BlockHash = append([]byte(nil), r.BlockHash...)
	r.PreStateRoot = append([]byte(nil), r.PreStateRoot...)
	r.PostStateRoot = append([]byte(nil), r.PostStateRoot...)
	r.ValidatorDigest = append([]byte(nil), r.ValidatorDigest...)
	r.InstalledDomainDigest = append([]byte(nil), r.InstalledDomainDigest...)
	r.ActivationDigest = append([]byte(nil), r.ActivationDigest...)
	r.ApplicationReceiptDigest = append([]byte(nil), r.ApplicationReceiptDigest...)
	r.PendingReconfigs = cloneReceiptReconfigs(r.PendingReconfigs)
	r.RecoveryMaterial = cloneExecutorRecoveryMaterial(r.RecoveryMaterial)
	r.ReceiptDigest = append([]byte(nil), r.ReceiptDigest...)
	return r
}

func normalizeReceiptVersion(version uint64) uint64 {
	if version == 0 {
		return ExecutorReceiptFormatVersion
	}
	return version
}

func (r ExecutorReceipt) withoutDigest() ExecutorReceipt {
	r = r.normalized()
	r.ReceiptDigest = nil
	return r
}

// ComputeExecutorReceiptDigest returns the canonical SHA-256 digest for r.
func ComputeExecutorReceiptDigest(r ExecutorReceipt) []byte {
	canonical, err := json.Marshal(r.withoutDigest())
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(canonical)
	return digest[:]
}

// ExecutorReceiptDigest is a concise alias for ComputeExecutorReceiptDigest.
func ExecutorReceiptDigest(r ExecutorReceipt) []byte {
	return ComputeExecutorReceiptDigest(r)
}

// WithDigest returns a normalized copy with its canonical digest populated.
func (r ExecutorReceipt) WithDigest() ExecutorReceipt {
	r = r.normalized()
	r.ReceiptDigest = ComputeExecutorReceiptDigest(r)
	return r
}

func (r ExecutorReceipt) validate() (ExecutorReceipt, error) {
	r = r.normalized()
	if len(r.BlockHash) == 0 {
		return ExecutorReceipt{}, errors.New("executor receipt has no block hash")
	}
	switch r.Status {
	case ReceiptPrepared, ReceiptCommitted, ReceiptRejected:
	default:
		return ExecutorReceipt{}, fmt.Errorf("executor receipt has unknown status %q", r.Status)
	}
	if r.Disposition == "" {
		r.Disposition = ReceiptDisposition(r.Status)
	}
	if len(r.ReceiptDigest) == 0 {
		r.ReceiptDigest = ComputeExecutorReceiptDigest(r)
	}
	if len(r.ReceiptDigest) != sha256.Size || !bytes.Equal(r.ReceiptDigest, ComputeExecutorReceiptDigest(r)) {
		return ExecutorReceipt{}, ErrReceiptDigestMismatch
	}
	return r, nil
}

// Validate exposes the same canonical checks used by the receipt store to
// startup reconciliation and independent audit tooling.
func (r ExecutorReceipt) Validate() error {
	_, err := r.validate()
	return err
}

func cloneExecutorReceipt(r ExecutorReceipt) ExecutorReceipt {
	return r.normalized()
}

func cloneReceiptReconfigs(entries []types.ReconfigData) []types.ReconfigData {
	if len(entries) == 0 {
		return nil
	}
	clones := make([]types.ReconfigData, len(entries))
	for i, entry := range entries {
		clone := entry
		clone.PublicKey = append([]byte(nil), entry.PublicKey...)
		clone.VRFPublicKey = append([]byte(nil), entry.VRFPublicKey...)
		clone.Signature = append([]byte(nil), entry.Signature...)
		clone.IdentityRetirements = append([]types.IdentityRetirementCertificate(nil), entry.IdentityRetirements...)
		for j := range clone.IdentityRetirements {
			clone.IdentityRetirements[j].EvidenceDigest = append([]byte(nil), entry.IdentityRetirements[j].EvidenceDigest...)
			clone.IdentityRetirements[j].Signature = append([]byte(nil), entry.IdentityRetirements[j].Signature...)
		}
		if entry.AutoLeaveProof != nil {
			proof := *entry.AutoLeaveProof
			proof.Leaves = append([]uint64(nil), entry.AutoLeaveProof.Leaves...)
			proof.BlockHash = append([]byte(nil), entry.AutoLeaveProof.BlockHash...)
			if entry.AutoLeaveProof.AutoVotes != nil {
				proof.AutoVotes = make(map[uint64]*types.HydraAutoVote, len(entry.AutoLeaveProof.AutoVotes))
				for voter, vote := range entry.AutoLeaveProof.AutoVotes {
					if vote == nil {
						proof.AutoVotes[voter] = nil
						continue
					}
					voteClone := *vote
					voteClone.Signature = append([]byte(nil), vote.Signature...)
					voteClone.Digest = append([]byte(nil), vote.Digest...)
					proof.AutoVotes[voter] = &voteClone
				}
			}
			clone.AutoLeaveProof = &proof
		}
		clones[i] = clone
	}
	return clones
}

func receiptReconfigsEqual(left, right []types.ReconfigData) bool {
	left, right = cloneReceiptReconfigs(left), cloneReceiptReconfigs(right)
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func receiptsEqual(left, right ExecutorReceipt) bool {
	left, right = left.normalized(), right.normalized()
	return left.FormatVersion == right.FormatVersion && left.Rank == right.Rank && left.BlockHeight == right.BlockHeight && left.Status == right.Status && left.Disposition == right.Disposition && left.FailureClass == right.FailureClass && left.FailureCode == right.FailureCode &&
		left.ExecutionApplied == right.ExecutionApplied && bytes.Equal(left.ApplicationReceiptDigest, right.ApplicationReceiptDigest) && bytes.Equal(left.BlockHash, right.BlockHash) && bytes.Equal(left.PreStateRoot, right.PreStateRoot) && bytes.Equal(left.PostStateRoot, right.PostStateRoot) && bytes.Equal(left.ValidatorDigest, right.ValidatorDigest) && bytes.Equal(left.InstalledDomainDigest, right.InstalledDomainDigest) && bytes.Equal(left.ActivationDigest, right.ActivationDigest) && receiptReconfigsEqual(left.PendingReconfigs, right.PendingReconfigs) && bytes.Equal(left.ReceiptDigest, right.ReceiptDigest)
}

// receiptIdentityEqual checks fields that cannot change between prepared and
// terminal records.  A terminal record may add a post-state and activation
// digest after the prepared record was persisted.
func receiptIdentityEqual(left, right ExecutorReceipt) bool {
	left, right = left.normalized(), right.normalized()
	return executorRecoveryMaterialsEqual(left.RecoveryMaterial, right.RecoveryMaterial) && left.Rank == right.Rank && (left.BlockHeight == right.BlockHeight || left.BlockHeight == 0 || right.BlockHeight == 0) && bytes.Equal(left.BlockHash, right.BlockHash) && bytes.Equal(left.PreStateRoot, right.PreStateRoot) && bytes.Equal(left.ValidatorDigest, right.ValidatorDigest) && bytes.Equal(left.InstalledDomainDigest, right.InstalledDomainDigest) &&
		(bytes.Equal(left.ActivationDigest, right.ActivationDigest) || len(left.ActivationDigest) == 0 || len(right.ActivationDigest) == 0) &&
		(left.Status == ReceiptPrepared || right.Status == ReceiptPrepared || bytes.Equal(left.ApplicationReceiptDigest, right.ApplicationReceiptDigest) || len(left.ApplicationReceiptDigest) == 0 || len(right.ApplicationReceiptDigest) == 0) &&
		(bytes.Equal(left.PostStateRoot, right.PostStateRoot) || len(left.PostStateRoot) == 0 || len(right.PostStateRoot) == 0) &&
		(receiptReconfigsEqual(left.PendingReconfigs, right.PendingReconfigs) || len(left.PendingReconfigs) == 0 || len(right.PendingReconfigs) == 0)
}

func terminalReceipt(status ReceiptStatus) bool {
	return status == ReceiptCommitted || status == ReceiptRejected
}

// ReceiptDispositionForFailure maps the typed reconfiguration failure class
// to the durable executor side effect.
func ReceiptDispositionForFailure(class reconfig.FailureClass) ReceiptDisposition {
	switch class {
	case reconfig.DeterministicReject:
		return ReceiptDispositionDeterministicNoOp
	case reconfig.TransientUnavailable:
		return ReceiptDispositionKeepInFlight
	case reconfig.RecoveryRequired:
		return ReceiptDispositionRecoveryFence
	default:
		return ReceiptDispositionRecoveryFence
	}
}

// MemoryReceiptStore is a linearizable in-memory implementation useful for
// tests and for an embedding application that supplies its own durable layer.
// It still enforces all rank, transition, and digest rules.
type MemoryReceiptStore struct {
	mu sync.Mutex

	records      map[uint64]ExecutorReceipt
	expectedRank uint64
	expectedSet  bool
	closed       bool
	writeErr     error
	failNext     bool
}

func NewMemoryReceiptStore(initialRank ...uint64) *MemoryReceiptStore {
	store := &MemoryReceiptStore{records: make(map[uint64]ExecutorReceipt)}
	if len(initialRank) > 0 {
		store.expectedRank, store.expectedSet = initialRank[0], true
	}
	return store
}

func NewInMemoryReceiptStore(initialRank ...uint64) *MemoryReceiptStore {
	return NewMemoryReceiptStore(initialRank...)
}

func (s *MemoryReceiptStore) checkOpenLocked() error {
	if s == nil || s.closed {
		return ErrReceiptStoreClosed
	}
	return nil
}

func (s *MemoryReceiptStore) checkReceiptLocked(receipt ExecutorReceipt) (ExecutorReceipt, bool, error) {
	if err := s.checkOpenLocked(); err != nil {
		return ExecutorReceipt{}, false, err
	}
	normalized, err := receipt.validate()
	if err != nil {
		return ExecutorReceipt{}, false, err
	}
	existing, exists := s.records[normalized.Rank]
	if !exists {
		if s.expectedSet {
			if normalized.Rank > s.expectedRank {
				return ExecutorReceipt{}, false, fmt.Errorf("%w: got %d want %d", ErrReceiptRankGap, normalized.Rank, s.expectedRank)
			}
			if normalized.Rank < s.expectedRank {
				return ExecutorReceipt{}, false, fmt.Errorf("%w: got stale rank %d below %d", ErrReceiptRankConflict, normalized.Rank, s.expectedRank)
			}
		}
		return normalized, false, nil
	}
	if !bytes.Equal(existing.BlockHash, normalized.BlockHash) {
		return ExecutorReceipt{}, false, fmt.Errorf("%w at rank %d", ErrReceiptRankConflict, normalized.Rank)
	}
	if receiptsEqual(existing, normalized) {
		return existing, true, nil
	}
	if terminalReceipt(existing.Status) {
		return ExecutorReceipt{}, false, fmt.Errorf("%w: terminal rank %d was replayed with different receipt", ErrReceiptConflict, normalized.Rank)
	}
	if !receiptIdentityEqual(existing, normalized) {
		return ExecutorReceipt{}, false, fmt.Errorf("%w at rank %d", ErrReceiptConflict, normalized.Rank)
	}
	if normalized.Status == ReceiptPrepared {
		// Prepared records may be rewritten to record a typed transient or
		// recovery disposition while remaining in-flight.
		return normalized, false, nil
	}
	if normalized.Status != ReceiptCommitted && normalized.Status != ReceiptRejected {
		return ExecutorReceipt{}, false, ErrReceiptTransition
	}
	return normalized, false, nil
}

func (s *MemoryReceiptStore) applyReceiptLocked(receipt ExecutorReceipt) {
	wasEmpty := len(s.records) == 0
	s.records[receipt.Rank] = cloneExecutorReceipt(receipt)
	s.expectedSet = true
	if wasEmpty {
		s.expectedRank = receipt.Rank
	}
	if terminalReceipt(receipt.Status) {
		s.expectedRank = receipt.Rank + 1
	}
}

// AppendReceipt durably records one prepared, committed, or rejected state.
// Exact replay of the current record is idempotent.
func (s *MemoryReceiptStore) AppendReceipt(receipt ExecutorReceipt) error {
	if s == nil {
		return ErrReceiptStoreClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	if s.failNext || s.writeErr != nil {
		err := s.writeErr
		if err == nil {
			err = errors.New("injected executor receipt write failure")
		}
		if s.failNext {
			s.failNext = false
			s.writeErr = nil
		}
		return err
	}
	normalized, noop, err := s.checkReceiptLocked(receipt)
	if err != nil || noop {
		return err
	}
	s.applyReceiptLocked(normalized)
	return nil
}

func (s *MemoryReceiptStore) PrepareReceipt(receipt ExecutorReceipt) error {
	receipt.Status = ReceiptPrepared
	if receipt.Disposition == "" {
		receipt.Disposition = ReceiptDispositionPrepared
	}
	return s.AppendReceipt(receipt)
}

func (s *MemoryReceiptStore) CommitReceipt(receipt ExecutorReceipt) error {
	receipt.Status = ReceiptCommitted
	if receipt.Disposition == "" {
		receipt.Disposition = ReceiptDispositionCommitted
	}
	return s.AppendReceipt(receipt)
}

func (s *MemoryReceiptStore) RejectReceipt(receipt ExecutorReceipt) error {
	receipt.Status = ReceiptRejected
	if receipt.Disposition == "" {
		receipt.Disposition = ReceiptDispositionDeterministicNoOp
	}
	return s.AppendReceipt(receipt)
}

func (s *MemoryReceiptStore) AppendPreparedReceipt(receipt ExecutorReceipt) error {
	return s.PrepareReceipt(receipt)
}

func (s *MemoryReceiptStore) AppendCommittedReceipt(receipt ExecutorReceipt) error {
	return s.CommitReceipt(receipt)
}

func (s *MemoryReceiptStore) AppendRejectedReceipt(receipt ExecutorReceipt) error {
	return s.RejectReceipt(receipt)
}

func (s *MemoryReceiptStore) LoadReceipts() ([]ExecutorReceipt, error) {
	if s == nil {
		return nil, ErrReceiptStoreClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return nil, err
	}
	ranks := make([]uint64, 0, len(s.records))
	for rank := range s.records {
		ranks = append(ranks, rank)
	}
	sort.Slice(ranks, func(i, j int) bool { return ranks[i] < ranks[j] })
	result := make([]ExecutorReceipt, 0, len(ranks))
	for _, rank := range ranks {
		result = append(result, cloneExecutorReceipt(s.records[rank]))
	}
	return result, nil
}

func (s *MemoryReceiptStore) GetReceipt(rank uint64) (ExecutorReceipt, bool, error) {
	if s == nil {
		return ExecutorReceipt{}, false, ErrReceiptStoreClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return ExecutorReceipt{}, false, err
	}
	receipt, ok := s.records[rank]
	if !ok {
		return ExecutorReceipt{}, false, nil
	}
	return cloneExecutorReceipt(receipt), true, nil
}

func (s *MemoryReceiptStore) Receipts() ([]ExecutorReceipt, error) {
	return s.LoadReceipts()
}

func (s *MemoryReceiptStore) LatestRank() (uint64, bool) {
	if s == nil {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.records) == 0 {
		return 0, false
	}
	var latest uint64
	for rank := range s.records {
		if rank > latest {
			latest = rank
		}
	}
	return latest, true
}

// SetWriteError and FailNextWrite are deterministic fault-injection hooks for
// proving the coordinator-installed-then-executor-write-failure fence.
func (s *MemoryReceiptStore) SetWriteError(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr = err
	s.failNext = false
}

func (s *MemoryReceiptStore) SetAppendError(err error) { s.SetWriteError(err) }

func (s *MemoryReceiptStore) FailNextWrite(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr, s.failNext = err, true
}

func (s *MemoryReceiptStore) ClearWriteError() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr, s.failNext = nil, false
}

func (s *MemoryReceiptStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// FileReceiptStore is a checksummed append-only receipt journal.  A final
// incomplete line is treated as a torn crash tail and truncated; a complete
// checksum or rank conflict fails startup instead of being silently ignored.
type FileReceiptStore struct {
	mu sync.Mutex

	path           string
	memory         *MemoryReceiptStore
	initialRank    uint64
	initialRankSet bool
	sequence       uint64
	closed         bool
	writeErr       error
	failNext       bool
	// createdDirectories is valid only while the current write lease is held.
	// syncDirectory is a package-local seam used by durability tests;
	// production constructors install durable.SyncDirectory.
	createdDirectories []string
	syncDirectory      func(string) error
}

var errExecutorReceiptJournalUninitialized = errors.New("executor receipt journal is empty")

// This error intentionally wraps the historical sentinel so callers that
// classify an unusable receipt prefix retain compatibility, while the exact
// identity still distinguishes it from a lease-created zero-byte journal.
var errExecutorReceiptJournalNoCompleteFrame = fmt.Errorf("%w: journal has no complete frame", errExecutorReceiptJournalUninitialized)

func NewFileReceiptStore(path string, initialRank ...uint64) (*FileReceiptStore, error) {
	if path == "" {
		return nil, errors.New("executor receipt journal path is empty")
	}
	store := &FileReceiptStore{path: filepath.Clean(path), syncDirectory: durable.SyncDirectory}
	if len(initialRank) > 0 {
		store.initialRank, store.initialRankSet = initialRank[0], true
	}
	store.memory = store.newMemoryStore()
	if err := store.load(); err != nil {
		return nil, err
	}
	return store, nil
}

func NewDurableReceiptStore(path string, initialRank ...uint64) (*FileReceiptStore, error) {
	return NewFileReceiptStore(path, initialRank...)
}

func NewExecutorReceiptStore(path string, initialRank ...uint64) (*FileReceiptStore, error) {
	return NewFileReceiptStore(path, initialRank...)
}

func OpenExecutorReceiptStore(path string, initialRank ...uint64) (*FileReceiptStore, error) {
	return NewFileReceiptStore(path, initialRank...)
}

func OpenReceiptStore(path string, initialRank ...uint64) (*FileReceiptStore, error) {
	return NewFileReceiptStore(path, initialRank...)
}

func (s *FileReceiptStore) checkOpenLocked() error {
	if s == nil || s.closed || s.memory == nil {
		return ErrReceiptStoreClosed
	}
	return nil
}

// withLockedJournal is the receipt journal's cross-process linearization
// boundary. The process mutex prevents concurrent calls through one handle;
// the sidecar OS lock serializes independent handles. Every operation reloads
// the complete durable prefix while holding both locks, so a stale sequence or
// rank cache can never produce a second writer's conflicting frame.
func (s *FileReceiptStore) withLockedJournal(create bool, action func(created bool) error) (err error) {
	if s == nil {
		return ErrReceiptStoreClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	s.createdDirectories = nil
	lease, err := acquireConsensusJournalLeaseMode(s.path, create)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, lease.Close())
	}()
	if lease.missing {
		s.memory = s.newMemoryStore()
		s.sequence = 0
		if action == nil {
			return nil
		}
		return action(false)
	}
	if err := s.refreshLocked(); err != nil {
		if !lease.created || err != errExecutorReceiptJournalUninitialized {
			return err
		}
		s.memory = s.newMemoryStore()
		s.sequence = 0
	}
	s.createdDirectories = lease.CreatedDirectories()
	if s.sequence != 0 {
		if s.sequence == 1 && len(s.createdDirectories) != 0 {
			if err := syncCreatedJournalDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); err != nil {
				return fmt.Errorf("sync first executor receipt directory chain: %w", err)
			}
		} else if err := s.syncExistingDirectoryLocked(); err != nil {
			return err
		}
	}
	if action == nil {
		return nil
	}
	return action(lease.created)
}

func (s *FileReceiptStore) newMemoryStore() *MemoryReceiptStore {
	if s == nil || !s.initialRankSet {
		return NewMemoryReceiptStore()
	}
	return NewMemoryReceiptStore(s.initialRank)
}

// refreshLocked discards all cached state and reconstructs it from the
// complete durable prefix. It must only be called while s.mu and the OS
// journal lock are held.
func (s *FileReceiptStore) refreshLocked() error {
	if err := s.checkOpenLocked(); err != nil {
		return err
	}
	s.memory = s.newMemoryStore()
	s.sequence = 0
	return s.loadLocked()
}

func (s *FileReceiptStore) AppendReceipt(receipt ExecutorReceipt) error {
	if s == nil {
		return ErrReceiptStoreClosed
	}
	return s.withLockedJournal(true, func(created bool) error {
		s.memory.mu.Lock()
		normalized, noop, err := s.memory.checkReceiptLocked(receipt)
		s.memory.mu.Unlock()
		if err != nil || noop {
			return err
		}
		if s.failNext || s.writeErr != nil {
			writeErr := s.writeErr
			if writeErr == nil {
				writeErr = errors.New("injected executor receipt write failure")
			}
			if s.failNext {
				s.failNext = false
				s.writeErr = nil
			}
			return writeErr
		}
		if err := s.appendFrame(normalized, created); err != nil {
			return err
		}
		s.memory.mu.Lock()
		s.memory.applyReceiptLocked(normalized)
		s.memory.mu.Unlock()
		return nil
	})
}

func (s *FileReceiptStore) PrepareReceipt(receipt ExecutorReceipt) error {
	receipt.Status = ReceiptPrepared
	if receipt.Disposition == "" {
		receipt.Disposition = ReceiptDispositionPrepared
	}
	return s.AppendReceipt(receipt)
}

func (s *FileReceiptStore) CommitReceipt(receipt ExecutorReceipt) error {
	receipt.Status = ReceiptCommitted
	if receipt.Disposition == "" {
		receipt.Disposition = ReceiptDispositionCommitted
	}
	return s.AppendReceipt(receipt)
}

func (s *FileReceiptStore) RejectReceipt(receipt ExecutorReceipt) error {
	receipt.Status = ReceiptRejected
	if receipt.Disposition == "" {
		receipt.Disposition = ReceiptDispositionDeterministicNoOp
	}
	return s.AppendReceipt(receipt)
}

func (s *FileReceiptStore) AppendPreparedReceipt(receipt ExecutorReceipt) error {
	return s.PrepareReceipt(receipt)
}

func (s *FileReceiptStore) AppendCommittedReceipt(receipt ExecutorReceipt) error {
	return s.CommitReceipt(receipt)
}

func (s *FileReceiptStore) AppendRejectedReceipt(receipt ExecutorReceipt) error {
	return s.RejectReceipt(receipt)
}

func (s *FileReceiptStore) LoadReceipts() ([]ExecutorReceipt, error) {
	if s == nil {
		return nil, ErrReceiptStoreClosed
	}
	var receipts []ExecutorReceipt
	err := s.withLockedJournal(false, func(bool) error {
		var err error
		receipts, err = s.memory.LoadReceipts()
		return err
	})
	return receipts, err
}

func (s *FileReceiptStore) GetReceipt(rank uint64) (ExecutorReceipt, bool, error) {
	if s == nil {
		return ExecutorReceipt{}, false, ErrReceiptStoreClosed
	}
	var receipt ExecutorReceipt
	var ok bool
	err := s.withLockedJournal(false, func(bool) error {
		var err error
		receipt, ok, err = s.memory.GetReceipt(rank)
		return err
	})
	return receipt, ok, err
}

func (s *FileReceiptStore) Receipts() ([]ExecutorReceipt, error) { return s.LoadReceipts() }

func (s *FileReceiptStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *FileReceiptStore) SetWriteError(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr, s.failNext = err, false
}

func (s *FileReceiptStore) FailNextWrite(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr, s.failNext = err, true
}

func (s *FileReceiptStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.memory.Close()
}

type executorReceiptFramePayload struct {
	Sequence uint64          `json:"sequence"`
	Receipt  ExecutorReceipt `json:"receipt"`
}

type executorReceiptFrame struct {
	Sequence    uint64          `json:"sequence"`
	Receipt     ExecutorReceipt `json:"receipt"`
	ChecksumHex string          `json:"checksum_hex"`
}

func (s *FileReceiptStore) appendFrame(receipt ExecutorReceipt, created bool) error {
	sequence := s.sequence + 1
	payload := executorReceiptFramePayload{Sequence: sequence, Receipt: cloneExecutorReceipt(receipt)}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode executor receipt frame: %w", err)
	}
	digest := sha256.Sum256(canonical)
	frame := executorReceiptFrame{Sequence: sequence, Receipt: payload.Receipt, ChecksumHex: fmt.Sprintf("%x", digest[:])}
	encoded, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("encode executor receipt record: %w", err)
	}
	directory := filepath.Dir(s.path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create executor receipt directory: %w", err)
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open executor receipt journal: %w", err)
	}
	var writeErr error
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		writeErr = err
	} else if err := file.Sync(); err != nil {
		writeErr = err
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return errors.Join(
			wrapOptionalError("persist executor receipt", writeErr),
			wrapOptionalError("close executor receipt journal", closeErr),
		)
	}
	if created {
		if err := s.syncParentDirectoryLocked(); err != nil {
			return err
		}
		syncDirectory := s.syncDirectory
		if syncDirectory == nil {
			syncDirectory = durable.SyncDirectory
		}
		for _, createdDirectory := range s.createdDirectories {
			clean := filepath.Clean(createdDirectory)
			if createdDirectory == "" || clean == "." {
				return errors.New("executor receipt created directory path is empty")
			}
			parent := filepath.Dir(clean)
			if parent == clean {
				continue
			}
			if syncDirectory == nil {
				return errors.New("executor receipt directory sync is unavailable")
			}
			if err := syncDirectory(parent); err != nil {
				return fmt.Errorf("sync executor receipt parent directory: %w", err)
			}
		}
	}
	s.sequence = sequence
	return nil
}

func (s *FileReceiptStore) load() error {
	return s.withLockedJournal(false, func(bool) error { return nil })
}

func (s *FileReceiptStore) loadLocked() error {
	if s == nil || s.path == "" {
		return errors.New("executor receipt journal path is empty")
	}
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read executor receipt journal: %w", err)
	}
	if len(payload) == 0 {
		return errExecutorReceiptJournalUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			complete = nil
			tornTail = true
		} else {
			complete = payload[:lastNewline+1]
			tornTail = true
		}
	}
	var previousSequence uint64
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame executorReceiptFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("decode executor receipt frame %d: %w", lineNumber+1, err)
		}
		if frame.Sequence == 0 || frame.Sequence != previousSequence+1 {
			return fmt.Errorf("executor receipt sequence gap at frame %d", lineNumber+1)
		}
		canonical, err := json.Marshal(executorReceiptFramePayload{Sequence: frame.Sequence, Receipt: frame.Receipt})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := decodeReceiptDigest(frame.ChecksumHex)
		if err != nil || !bytes.Equal(provided, digest[:]) {
			return fmt.Errorf("executor receipt frame %d checksum mismatch", lineNumber+1)
		}
		s.memory.mu.Lock()
		normalized, noop, err := s.memory.checkReceiptLocked(frame.Receipt)
		if err == nil && !noop {
			s.memory.applyReceiptLocked(normalized)
		}
		s.memory.mu.Unlock()
		if err != nil {
			return fmt.Errorf("apply executor receipt frame %d: %w", lineNumber+1, err)
		}
		previousSequence = frame.Sequence
	}
	if tornTail {
		if err := truncateExecutorReceiptJournal(s.path, int64(len(complete))); err != nil {
			return err
		}
	}
	if previousSequence == 0 {
		// A torn first frame proves that a write was attempted but does not prove
		// any durable receipt prefix.  After truncating the unusable suffix, keep
		// startup fenced instead of reclassifying the journal as fresh storage.
		s.sequence = 0
		return errExecutorReceiptJournalNoCompleteFrame
	}
	s.sequence = previousSequence
	return nil
}

func decodeReceiptDigest(encoded string) ([]byte, error) {
	if len(encoded) != sha256.Size*2 {
		return nil, errors.New("invalid receipt checksum length")
	}
	decoded := make([]byte, sha256.Size)
	for i := 0; i < sha256.Size; i++ {
		var value byte
		for nibble := 0; nibble < 2; nibble++ {
			c := encoded[i*2+nibble]
			var digit byte
			switch {
			case c >= '0' && c <= '9':
				digit = c - '0'
			case c >= 'a' && c <= 'f':
				digit = c - 'a' + 10
			case c >= 'A' && c <= 'F':
				digit = c - 'A' + 10
			default:
				return nil, errors.New("invalid receipt checksum encoding")
			}
			if nibble == 0 {
				value = digit << 4
			} else {
				value |= digit
			}
		}
		decoded[i] = value
	}
	return decoded, nil
}

func truncateExecutorReceiptJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open torn executor receipt journal: %w", err)
	}
	operationErr := file.Truncate(size)
	if operationErr == nil {
		operationErr = file.Sync()
	}
	closeErr := file.Close()
	return errors.Join(
		wrapOptionalError("truncate torn executor receipt journal", operationErr),
		wrapOptionalError("close truncated executor receipt journal", closeErr),
	)
}

func syncExecutorReceiptDirectory(path string) error {
	if err := durable.SyncDirectory(path); err != nil {
		return fmt.Errorf("sync executor receipt directory: %w", err)
	}
	return nil
}

func (s *FileReceiptStore) syncParentDirectoryLocked() error {
	if s == nil || s.path == "" {
		return errors.New("executor receipt journal path is empty")
	}
	syncDirectory := s.syncDirectory
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	if syncDirectory == nil {
		return errors.New("executor receipt directory sync is unavailable")
	}
	return syncDirectory(filepath.Dir(s.path))
}

func (s *FileReceiptStore) syncExistingDirectoryLocked() error {
	if err := s.syncParentDirectoryLocked(); err != nil {
		return fmt.Errorf("sync existing executor receipt directory: %w", err)
	}
	return nil
}

func newExecutorPreparedReceipt(rank uint64, block *types.Block, preStateRoot, validatorDigest, domainDigest []byte) ExecutorReceipt {
	receipt := ExecutorReceipt{
		FormatVersion:         ExecutorReceiptFormatVersion,
		Rank:                  rank,
		BlockHeight:           block.Height,
		BlockHash:             append([]byte(nil), block.Hash...),
		Status:                ReceiptPrepared,
		Disposition:           ReceiptDispositionPrepared,
		PreStateRoot:          append([]byte(nil), preStateRoot...),
		ValidatorDigest:       append([]byte(nil), validatorDigest...),
		InstalledDomainDigest: append([]byte(nil), domainDigest...),
	}
	return receipt.WithDigest()
}

func (e *Executor) pendingReceiptReconfigs(blockHash []byte) []types.ReconfigData {
	if e == nil || len(blockHash) == 0 {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	entries := make([]types.ReconfigData, 0)
	for _, pending := range e.pendingReconfigs {
		if pending == nil || pending.data == nil || !bytes.Equal(pending.blockHash, blockHash) {
			continue
		}
		entries = append(entries, *pending.data)
	}
	return cloneReceiptReconfigs(entries)
}

func executorValidatorDigest(valSet *types.ValidatorSet) []byte {
	if valSet == nil {
		return nil
	}
	return append([]byte(nil), valSet.Hash()...)
}

func executorInstalledDomainDigest(block *types.Block, valSet *types.ValidatorSet) []byte {
	if block == nil {
		return nil
	}
	domain := types.SigningDomain{DeploymentVersion: block.DeploymentVersion, ConfigID: block.ConfigID, Epoch: block.Epoch, Lane: block.LaneID}
	if valSet != nil {
		// The installed epoch is authoritative after a certified transition;
		// retain deployment/lane from the ordered block when available.
		if domain.DeploymentVersion == 0 {
			domain.DeploymentVersion = 1
		}
		domain.ConfigID, domain.Epoch = valSet.Epoch, valSet.Epoch
	}
	payload, err := json.Marshal(domain)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(payload)
	return digest[:]
}

func executorActivationDigest(transitions []*types.EpochTransition) []byte {
	if len(transitions) == 0 {
		return nil
	}
	payload, err := json.Marshal(transitions)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(payload)
	return digest[:]
}

func executorPostStateRoot(preStateRoot, blockHash, activationDigest []byte) []byte {
	payload, err := json.Marshal(struct {
		Protocol         string `json:"protocol"`
		PreStateRoot     []byte `json:"pre_state_root"`
		BlockHash        []byte `json:"block_hash"`
		ActivationDigest []byte `json:"activation_digest,omitempty"`
	}{
		Protocol:         "evolvbft/executor-state/v1",
		PreStateRoot:     append([]byte(nil), preStateRoot...),
		BlockHash:        append([]byte(nil), blockHash...),
		ActivationDigest: append([]byte(nil), activationDigest...),
	})
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(payload)
	return digest[:]
}

func (e *Executor) persistExecutorReceipt(receipt ExecutorReceipt) error {
	if e == nil || e.receiptStore == nil {
		return nil
	}
	receipt = receipt.WithDigest()
	if err := e.receiptStore.AppendReceipt(receipt); err != nil {
		return err
	}
	e.mu.Lock()
	if e.receiptRecords == nil {
		e.receiptRecords = make(map[uint64]ExecutorReceipt)
	}
	e.receiptRecords[receipt.Rank] = cloneExecutorReceipt(receipt)
	e.mu.Unlock()
	return nil
}

func executorReceiptRankErrorLocked(records map[uint64]ExecutorReceipt, rank uint64) error {
	if len(records) == 0 {
		return nil
	}
	var latest uint64
	var latestStatus ReceiptStatus
	for candidateRank, receipt := range records {
		if latestStatus == "" || candidateRank > latest {
			latest, latestStatus = candidateRank, receipt.Status
		}
	}
	if rank > latest+1 {
		return fmt.Errorf("%w: got %d want %d", ErrReceiptRankGap, rank, latest+1)
	}
	if rank == latest+1 && latestStatus == ReceiptPrepared {
		return fmt.Errorf("%w: rank %d remains prepared", ErrReceiptRankGap, latest)
	}
	if rank < latest+1 && rank != latest {
		return fmt.Errorf("%w: stale rank %d below %d", ErrReceiptRankConflict, rank, latest+1)
	}
	return nil
}

func (e *Executor) recordExecutorFailure(prepared ExecutorReceipt, cause error) error {
	if e == nil || e.receiptStore == nil {
		return nil
	}
	class := reconfig.Classify(cause)
	protocolErr, hasProtocolErr := reconfig.AsProtocolError(cause)
	failureCode := "executor.failure"
	if hasProtocolErr {
		failureCode = protocolErr.StableCode()
	}
	if class == reconfig.DeterministicReject {
		rejected := prepared
		rejected.Status = ReceiptRejected
		rejected.Disposition = ReceiptDispositionDeterministicNoOp
		rejected.PostStateRoot = append([]byte(nil), prepared.PreStateRoot...)
		rejected.FailureClass = class
		rejected.FailureCode = failureCode
		if err := e.persistExecutorReceipt(rejected); err != nil {
			e.fenceExecutorRecovery(err)
			return err
		}
		e.mu.Lock()
		e.removePendingReconfigForBlockLocked(prepared.BlockHash)
		e.appliedOrderedBlocks[string(prepared.BlockHash)] = struct{}{}
		e.stateRoot = append([]byte(nil), prepared.PreStateRoot...)
		e.mu.Unlock()
		return nil
	}
	// A transient or recovery error keeps the rank prepared.  Recording the
	// typed disposition makes restart recovery distinguish retry from fencing.
	prepared.Status = ReceiptPrepared
	prepared.Disposition = ReceiptDispositionForFailure(class)
	prepared.FailureClass = class
	prepared.FailureCode = failureCode
	if err := e.persistExecutorReceipt(prepared); err != nil {
		e.fenceExecutorRecovery(err)
		return err
	}
	if class == reconfig.RecoveryRequired {
		e.fenceExecutorRecovery(cause)
	}
	return nil
}

func (e *Executor) recordExecutorCommit(prepared ExecutorReceipt, block *types.Block, transitions []*types.EpochTransition) error {
	if e == nil || e.receiptStore == nil {
		return nil
	}
	activationDigest := executorActivationDigest(transitions)
	committed := prepared
	committed.Status = ReceiptCommitted
	committed.Disposition = ReceiptDispositionCommitted
	// A DurableApplication owns the independently persisted state transition.
	// Preserve its post-state root when the strict path supplied one; the
	// deterministic executor root remains only a compatibility fallback for
	// the explicit in-memory path.  Recomputing here would make the executor
	// and application journals disagree after restart.
	if len(committed.PostStateRoot) == 0 {
		committed.PostStateRoot = executorPostStateRoot(prepared.PreStateRoot, block.Hash, activationDigest)
	}
	committed.ActivationDigest = activationDigest
	committed.FailureClass = 0
	committed.FailureCode = ""
	// These digests name the task's original configuration, not the successor.
	// The installed transition is separately bound by ActivationDigest and its
	// certified installation record. Replacing intent identity would make the
	// append conflict with the original prepared receipt after every migration.
	if err := e.persistExecutorReceipt(committed); err != nil {
		if len(transitions) > 0 {
			// Installation authority has already returned success at this point.
			// Preserve a durable recovery fence before returning the write failure;
			// an in-memory fence alone would be lost on restart and could allow the
			// installed side effect to be replayed against an ambiguous prefix.
			fenceReceipt := prepared
			fenceReceipt.Status = ReceiptPrepared
			fenceReceipt.Disposition = ReceiptDispositionRecoveryFence
			fenceReceipt.FailureClass = reconfig.RecoveryRequired
			fenceReceipt.FailureCode = "executor.receipt.commit"
			if fenceErr := e.persistExecutorReceipt(fenceReceipt); fenceErr != nil {
				return fmt.Errorf("%w (durable recovery fence failed: %v)", err, fenceErr)
			}
		}
		return err
	}
	e.mu.Lock()
	e.stateRoot = append([]byte(nil), committed.PostStateRoot...)
	e.mu.Unlock()
	return nil
}

func executorReceiptIntegrityError(err error) bool {
	return errors.Is(err, ErrReceiptRankGap) ||
		errors.Is(err, ErrReceiptRankConflict) ||
		errors.Is(err, ErrReceiptConflict) ||
		errors.Is(err, ErrReceiptDigestMismatch)
}

func normalizeExecutorReceiptChain(receipts []ExecutorReceipt) ([]ExecutorReceipt, error) {
	normalized := make([]ExecutorReceipt, len(receipts))
	for i, receipt := range receipts {
		validated, err := receipt.validate()
		if err != nil {
			return nil, err
		}
		normalized[i] = validated
	}
	sort.SliceStable(normalized, func(i, j int) bool { return normalized[i].Rank < normalized[j].Rank })
	var previousRank uint64
	var previousStatus ReceiptStatus
	var previousPostStateRoot []byte
	havePrevious := false
	for _, receipt := range normalized {
		if havePrevious {
			if receipt.Rank != previousRank+1 {
				return nil, fmt.Errorf("%w: recovered rank %d follows %d", ErrReceiptRankGap, receipt.Rank, previousRank)
			}
			if previousStatus == ReceiptPrepared {
				return nil, fmt.Errorf("%w: recovered rank %d follows prepared rank %d", ErrReceiptRankGap, receipt.Rank, previousRank)
			}
			if !bytes.Equal(receipt.PreStateRoot, previousPostStateRoot) {
				return nil, fmt.Errorf("%w: recovered pre-state-root mismatch at rank %d", ErrReceiptConflict, receipt.Rank)
			}
		}
		previousRank, previousStatus, havePrevious = receipt.Rank, receipt.Status, true
		if terminalReceipt(receipt.Status) {
			previousPostStateRoot = append([]byte(nil), receipt.PostStateRoot...)
		}
	}
	return normalized, nil
}

func (e *Executor) removePendingReconfigForBlockLocked(blockHash []byte) {
	if len(blockHash) == 0 {
		return
	}
	remaining := e.pendingReconfigs[:0]
	for _, entry := range e.pendingReconfigs {
		if entry == nil || !bytes.Equal(entry.blockHash, blockHash) {
			remaining = append(remaining, entry)
		}
	}
	e.pendingReconfigs = remaining
}

func (e *Executor) fenceExecutorRecovery(cause error) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.fenceExecutorRecoveryLocked(cause)
}

func (e *Executor) fenceExecutorRecoveryLocked(cause error) {
	e.ambiguousPreparedRecovery = false
	e.startupCommitRecoveryRank = 0
	e.recoveryFence = true
	if cause == nil {
		cause = ErrExecutorRecoveryFence
	}
	e.recoveryErr = fmt.Errorf("%w: %v", ErrExecutorRecoveryFence, cause)
}

func (e *Executor) recoveryFenceError() error {
	if e == nil {
		return ErrExecutorRecoveryFence
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.recoveryFence {
		return nil
	}
	if e.recoveryErr != nil {
		return e.recoveryErr
	}
	return ErrExecutorRecoveryFence
}

// ReceiptForRank returns the durable execution receipt for one ordered rank.
// It is intentionally read-only so the production orderer can bind its ACK to
// the exact executor journal entry without creating a second commit path.
func (e *Executor) ReceiptForRank(rank uint64) (ExecutorReceipt, bool) {
	if e == nil {
		return ExecutorReceipt{}, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	receipt, ok := e.receiptRecords[rank]
	if !ok {
		return ExecutorReceipt{}, false
	}
	return cloneExecutorReceipt(receipt), true
}

// NewExecutorWithReceiptStore creates an Executor whose ordered prefix is
// reconstructed from the supplied receipt journal.  Journal-load failures
// leave the executor fenced; callers can inspect RecoveryFenced and recover
// through the durable coordinator before clearing that fence.
func NewExecutorWithReceiptStore(initialValSet *types.ValidatorSet, store ReceiptStore) *Executor {
	executor := NewExecutor(initialValSet)
	if err := executor.SetReceiptStore(store); err != nil {
		executor.fenceExecutorRecovery(err)
	}
	return executor
}

func NewExecutorWithReceiptJournal(initialValSet *types.ValidatorSet, store ReceiptStore) *Executor {
	return NewExecutorWithReceiptStore(initialValSet, store)
}

// NewProductionExecutor constructs an executor with every production safety
// boundary installed before it can consume ordered output.  The executor
// journal, application-owned receipt boundary, and certified installation
// authority are all mandatory constructor inputs.  This prevents a process
// from briefly starting with a strict-looking executor whose membership path
// can later be wired through a legacy callback.
func NewProductionExecutor(initialValSet *types.ValidatorSet, store ReceiptStore, application DurableApplication, authorities ...CertifiedInstallationAuthority) (*Executor, error) {
	return newProductionExecutor(initialValSet, store, application, nil, authorities...)
}

// NewMultiPipelineExecutor installs every lane of the verified genesis
// manifest before replay. Later domain changes require certified activation.
func NewMultiPipelineExecutor(initial *types.ValidatorSet, store ReceiptStore, application DurableApplication, domains map[uint64]types.SigningDomain, authority CertifiedInstallationAuthority) (*Executor, error) {
	if initial == nil || len(domains) == 0 {
		return nil, errors.New("hotstuff: missing initial pipeline configuration")
	}
	for lane, domain := range domains {
		if lane >= uint64(len(domains)) || domain.Epoch != initial.Epoch {
			return nil, fmt.Errorf("hotstuff: invalid genesis domain for lane %d", lane)
		}
	}
	return newProductionExecutor(initial, store, application, domains, authority)
}

// initialDomains is constructor-only authenticated genesis input. It is fixed
// before application/receipt replay and is never a runtime mutation capability.
func newProductionExecutor(initialValSet *types.ValidatorSet, store ReceiptStore, application DurableApplication, initialDomains map[uint64]types.SigningDomain, authorities ...CertifiedInstallationAuthority) (*Executor, error) {
	if store == nil || application == nil {
		return nil, ErrDurableApplicationRequired
	}
	if len(authorities) != 1 || authorities[0] == nil {
		return nil, ErrCertifiedInstallationAuthorityRequired
	}
	if _, ok := application.(DurableNoOpApplication); !ok {
		return nil, ErrDurableNoOpApplicationRequired
	}
	executor := NewExecutor(initialValSet)
	if initialDomains != nil {
		executor.installedDomains = nil
		if err := executor.setInstalledDomainsLocked(initialDomains); err != nil {
			return nil, err
		}
	}
	executor.RequireDurableApplication()
	// Install the application authority before loading the executor journal.  A
	// crash can leave a typed no-op application receipt durable while its
	// executor terminal frame is still missing; SetReceiptStore must be able to
	// reconcile that narrow case before applying the ordinary Prepared fence.
	if err := executor.SetDurableApplication(application); err != nil {
		return executor, err
	}
	if err := executor.SetReceiptStore(store); err != nil {
		return executor, err
	}
	if err := executor.SetCertifiedInstallationAuthority(authorities[0]); err != nil {
		return executor, err
	}
	return executor, nil
}

// ApplyOrderedNoOp records the terminal application and executor evidence for
// an ordered nil output. The application-owned terminal receipt is consulted
// before a retry and is itself idempotent by rank; consequently a crash after
// application persistence but before the executor terminal frame cannot cause
// a second application-side no-op.
func (e *Executor) ApplyOrderedNoOp(output InstanceOutput, reasonCode string) (OrderedNoOpReceipt, error) {
	if e == nil {
		return OrderedNoOpReceipt{}, ErrExecutorRecoveryFence
	}
	if output.Rank == 0 || !isOrderedNoOpOutput(output) || reasonCode == "" {
		return OrderedNoOpReceipt{}, ErrOrderedNoOpReceiptMissing
	}
	noOpHash := ComputeOrderedNoOpHash(output.Rank, output.InstanceID, output.LocalHeight)
	if len(output.BlockHash) != 0 && !bytes.Equal(output.BlockHash, noOpHash) {
		return OrderedNoOpReceipt{}, ErrOrderedNoOpReceiptConflict
	}

	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	if err := e.recoveryFenceError(); err != nil {
		return OrderedNoOpReceipt{}, err
	}
	e.mu.RLock()
	store := e.receiptStore
	application := e.durableApplication
	preStateRoot := append([]byte(nil), e.stateRoot...)
	if len(preStateRoot) == 0 {
		preStateRoot = initialDurableStateRoot()
	}
	// Snapshot the validator set while holding e.mu. The no-op path persists
	// its prepared receipt after releasing that lock; reading currentValSet at
	// that later point would race with a certified installation/recovery update.
	var currentValSet *types.ValidatorSet
	if e.currentValSet != nil {
		currentValSet = e.currentValSet.Copy()
	}
	noOpDomain, hasNoOpDomain := e.installedDomainSnapshotLocked(output.InstanceID)
	existing, hasExisting := e.receiptRecords[output.Rank]
	e.mu.RUnlock()
	if store == nil || application == nil {
		err := ErrDurableApplicationRequired
		e.fenceExecutorRecovery(err)
		return OrderedNoOpReceipt{}, e.RecoveryFenceError()
	}
	noOpApplication, ok := application.(DurableNoOpApplication)
	if !ok {
		err := ErrDurableNoOpApplicationRequired
		e.fenceExecutorRecovery(err)
		return OrderedNoOpReceipt{}, e.RecoveryFenceError()
	}

	block := &types.Block{Height: output.LocalHeight, Hash: append([]byte(nil), noOpHash...)}
	var originalNoOp *ExecutorRecoveryMaterial
	if originalApplication, ok := application.(*FreshBatchApplication); ok {
		contract := originalApplication.ExecutionContract()
		if !hasNoOpDomain || noOpDomain.Validate() != nil || output.InstanceID >= uint64(len(contract.Domains)) ||
			noOpDomain != contract.Domains[output.InstanceID] || currentValSet == nil {
			return OrderedNoOpReceipt{}, ErrBatchContract
		}
		data, err := EncodeReferenceBatchInput(nil)
		if err != nil {
			return OrderedNoOpReceipt{}, err
		}
		block.DeploymentVersion, block.ConfigID, block.Epoch, block.LaneID = noOpDomain.DeploymentVersion, noOpDomain.ConfigID, noOpDomain.Epoch, noOpDomain.Lane
		block.Data = data
		encoded, err := json.Marshal(block)
		if err != nil {
			return OrderedNoOpReceipt{}, err
		}
		originalNoOp = &ExecutorRecoveryMaterial{BlockJSON: encoded, OriginalValidatorSet: currentValSet.Copy(), OriginalDomain: noOpDomain}
	}
	prepared := ExecutorReceipt{}
	if hasExisting {
		if !bytes.Equal(existing.BlockHash, noOpHash) {
			err := fmt.Errorf("%w at rank %d", ErrOrderedNoOpReceiptConflict, output.Rank)
			e.fenceExecutorRecovery(err)
			return OrderedNoOpReceipt{}, e.RecoveryFenceError()
		}
		if existing.Status == ReceiptCommitted || existing.Status == ReceiptRejected {
			if existing.Status != ReceiptRejected || existing.Disposition != ReceiptDispositionDeterministicNoOp || existing.FailureCode != reasonCode || !existing.ExecutionApplied || len(existing.ApplicationReceiptDigest) == 0 {
				err := fmt.Errorf("%w at rank %d", ErrOrderedNoOpReceiptConflict, output.Rank)
				e.fenceExecutorRecovery(err)
				return OrderedNoOpReceipt{}, e.RecoveryFenceError()
			}
			actual, recoverErr := application.Recover(applicationReceiptFromExecutorReceipt(existing))
			if recoverErr != nil {
				e.fenceExecutorRecovery(recoverErr)
				return OrderedNoOpReceipt{}, e.RecoveryFenceError()
			}
			if verifyErr := validateOrderedNoOpApplicationReceipt(actual, output.Rank, block, existing.PreStateRoot, reasonCode); verifyErr != nil || !bytes.Equal(actual.ReceiptDigest, existing.ApplicationReceiptDigest) {
				if verifyErr == nil {
					verifyErr = ErrApplicationReceiptDigestMismatch
				}
				e.fenceExecutorRecovery(verifyErr)
				return OrderedNoOpReceipt{}, e.RecoveryFenceError()
			}
			return orderedNoOpReceiptFromExecutor(existing, output.InstanceID, output.LocalHeight, reasonCode), nil
		}
		if existing.Status != ReceiptPrepared {
			err := fmt.Errorf("%w at rank %d", ErrOrderedNoOpReceiptConflict, output.Rank)
			e.fenceExecutorRecovery(err)
			return OrderedNoOpReceipt{}, e.RecoveryFenceError()
		}
		prepared = cloneExecutorReceipt(existing)
		preStateRoot = append([]byte(nil), prepared.PreStateRoot...)
	} else {
		prepared = newExecutorPreparedReceipt(output.Rank, block, preStateRoot, executorValidatorDigest(currentValSet), executorInstalledDomainDigest(block, currentValSet))
		prepared.RecoveryMaterial = originalNoOp
		// Persist the no-op intent as a typed disposition.  This is not terminal
		// evidence: the application-owned terminal receipt is still required.  It
		// only lets restart distinguish this deliberately idempotent path from an
		// ordinary Prepared receipt whose execution boundary is ambiguous.
		prepared.Disposition = ReceiptDispositionDeterministicNoOp
		prepared.FailureClass = reconfig.DeterministicReject
		prepared.FailureCode = reasonCode
		if err := e.persistExecutorReceipt(prepared); err != nil {
			e.fenceExecutorRecovery(err)
			return OrderedNoOpReceipt{}, err
		}
	}

	request := OrderedNoOpRequest{
		Rank:         output.Rank,
		InstanceID:   output.InstanceID,
		LocalHeight:  output.LocalHeight,
		NoOpHash:     append([]byte(nil), noOpHash...),
		PreStateRoot: append([]byte(nil), preStateRoot...),
		ReasonCode:   reasonCode,
	}
	applicationReceipt, applyErr := noOpApplication.ApplyOrderedNoOp(request)
	if applyErr != nil && len(applicationReceipt.ReceiptDigest) == 0 {
		err := fmt.Errorf("%w: no-op application returned no terminal receipt: %v", ErrOrderedNoOpReceiptMissing, applyErr)
		e.fenceExecutorRecovery(err)
		return OrderedNoOpReceipt{}, e.RecoveryFenceError()
	}
	if verifyErr := validateOrderedNoOpApplicationReceipt(applicationReceipt, output.Rank, block, preStateRoot, reasonCode); verifyErr != nil {
		e.fenceExecutorRecovery(verifyErr)
		return OrderedNoOpReceipt{}, e.RecoveryFenceError()
	}
	if applyErr != nil {
		// A terminal application receipt is authoritative even if the caller
		// returned a typed status error; the digest proves the no-op persisted.
		if reconfig.Classify(applyErr) != reconfig.DeterministicReject {
			e.fenceExecutorRecovery(applyErr)
			return OrderedNoOpReceipt{}, e.RecoveryFenceError()
		}
	}

	prepared.Status = ReceiptRejected
	prepared.Disposition = ReceiptDispositionDeterministicNoOp
	prepared.PostStateRoot = append([]byte(nil), applicationReceipt.PostStateRoot...)
	prepared.FailureClass = reconfig.DeterministicReject
	prepared.FailureCode = reasonCode
	prepared.ExecutionApplied = true
	prepared.ApplicationReceiptDigest = append([]byte(nil), applicationReceipt.ReceiptDigest...)
	if err := e.persistExecutorReceipt(prepared); err != nil {
		e.fenceExecutorRecovery(err)
		return OrderedNoOpReceipt{}, err
	}
	prepared = prepared.WithDigest()
	e.mu.Lock()
	e.executedOrderedBlocks[string(noOpHash)] = struct{}{}
	e.appliedOrderedBlocks[string(noOpHash)] = struct{}{}
	e.stateRoot = append([]byte(nil), prepared.PostStateRoot...)
	e.mu.Unlock()
	return orderedNoOpReceiptFromExecutor(prepared, output.InstanceID, output.LocalHeight, reasonCode), nil
}

func validateOrderedNoOpApplicationReceipt(receipt ApplicationReceipt, rank uint64, block *types.Block, preStateRoot []byte, reasonCode string) error {
	receipt, err := receipt.validate()
	if err != nil {
		return err
	}
	if block == nil || receipt.Rank != rank || receipt.BlockHeight != 0 && receipt.BlockHeight != block.Height || !bytes.Equal(receipt.BlockHash, block.Hash) || receipt.Status != ApplicationReceiptRejected || receipt.FailureCode != reasonCode || !bytes.Equal(receipt.PreStateRoot, preStateRoot) || !bytes.Equal(receipt.PostStateRoot, preStateRoot) {
		return ErrOrderedNoOpReceiptConflict
	}
	return nil
}

func orderedNoOpReceiptFromExecutor(executor ExecutorReceipt, instanceID, localHeight uint64, reasonCode string) OrderedNoOpReceipt {
	return OrderedNoOpReceipt{
		FormatVersion:            OrderedNoOpReceiptFormatVersion,
		Rank:                     executor.Rank,
		InstanceID:               instanceID,
		LocalHeight:              localHeight,
		NoOpHash:                 append([]byte(nil), executor.BlockHash...),
		PreStateRoot:             append([]byte(nil), executor.PreStateRoot...),
		PostStateRoot:            append([]byte(nil), executor.PostStateRoot...),
		ReasonCode:               reasonCode,
		ApplicationReceiptDigest: append([]byte(nil), executor.ApplicationReceiptDigest...),
		ExecutorReceipt:          cloneExecutorReceipt(executor),
	}
}

// SetDurableApplication installs the independent application receipt
// authority. Installing it disables the unsafe legacy path and reconciles any
// already-loaded applied/terminal executor receipts before publication.
func (e *Executor) SetDurableApplication(application DurableApplication) error {
	if e == nil {
		return ErrDurableApplicationRequired
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.RLock()
	sealed := e.startupConfigurationSealed
	e.mu.RUnlock()
	if sealed {
		return ErrExecutorStartupConfigurationSealed
	}
	if application == nil {
		e.mu.Lock()
		strict := !e.allowUnsafeLegacyApplication
		if strict {
			e.mu.Unlock()
			err := ErrDurableApplicationRequired
			e.fenceExecutorRecovery(err)
			return err
		}
		e.durableApplication = nil
		e.mu.Unlock()
		return nil
	}
	var genesisRoot []byte
	if genesis, ok := application.(DurableApplicationGenesis); ok {
		genesisRoot = genesis.InitialApplicationStateRoot()
		if len(genesisRoot) != 0 && len(genesisRoot) != sha256.Size {
			err := fmt.Errorf("%w: malformed application genesis root", ErrApplicationReceiptConflict)
			e.fenceExecutorRecovery(err)
			return err
		}
	}
	e.mu.Lock()
	e.durableApplication = application
	e.allowUnsafeLegacyApplication = false
	if len(e.stateRoot) == 0 && len(e.receiptRecords) == 0 && len(e.executedOrderedBlocks) == 0 {
		e.stateRoot = append([]byte(nil), genesisRoot...)
	}
	store := e.receiptStore
	receipts := make([]ExecutorReceipt, 0, len(e.receiptRecords))
	for _, receipt := range e.receiptRecords {
		receipts = append(receipts, cloneExecutorReceipt(receipt))
	}
	e.mu.Unlock()
	if store == nil {
		// Keep the application installed so a later SetReceiptStore can complete
		// startup reconciliation, but reject ordered consumption meanwhile.
		return nil
	}
	recovered, err := recoverCompletedPreparedApplications(application, store, receipts, e.GetCurrentValidatorSet())
	if err != nil {
		e.fenceExecutorRecovery(err)
		return err
	}
	for i, receipt := range recovered {
		if !receipt.ExecutionApplied || receipts[i].ExecutionApplied {
			continue
		}
		e.mu.Lock()
		e.receiptRecords[receipt.Rank] = cloneExecutorReceipt(receipt)
		e.executedOrderedBlocks[string(receipt.BlockHash)] = struct{}{}
		if terminalReceipt(receipt.Status) {
			e.stateRoot = append([]byte(nil), receipt.PostStateRoot...)
			e.appliedOrderedBlocks[string(receipt.BlockHash)] = struct{}{}
		}
		e.removePendingReconfigForBlockLocked(receipt.BlockHash)
		for _, data := range cloneReceiptReconfigs(receipt.PendingReconfigs) {
			entry := data
			e.pendingReconfigs = append(e.pendingReconfigs, &pendingReconfigEntry{blockHeight: receipt.BlockHeight, blockHash: append([]byte(nil), receipt.BlockHash...), data: &entry})
		}
		// Only the ambiguous-prepared fence can be discharged by this evidence.
		// Other recovery-required receipts retain their original disposition.
		remainingFence := false
		for _, current := range e.receiptRecords {
			if (current.Status == ReceiptPrepared && !current.ExecutionApplied && !preparedNoOpReceipt(current)) || current.FailureClass == reconfig.RecoveryRequired || current.Disposition == ReceiptDispositionRecoveryFence {
				remainingFence = true
			}
		}
		originalConfigurationMatches := bytes.Equal(receipt.ValidatorDigest, executorValidatorDigest(e.currentValSet))
		if !remainingFence && e.ambiguousPreparedRecovery && originalConfigurationMatches {
			e.recoveryFence = false
			e.recoveryErr = nil
			e.ambiguousPreparedRecovery = false
		}
		e.mu.Unlock()
	}
	if err := reconcileDurableApplicationReceipts(application, recovered); err != nil {
		e.fenceExecutorRecovery(err)
		return err
	}
	return nil
}

// RequireDurableApplication disables the compatibility-only nil-store path.
// It is idempotent and intentionally separate from SetDurableApplication so a
// production bootstrap can establish the fence before loading journals.
func (e *Executor) RequireDurableApplication() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.allowUnsafeLegacyApplication = false
	e.strictProduction = true
	e.mu.Unlock()
}

// AllowUnsafeLegacyApplication is provided only for isolated compatibility
// tests and legacy embedders. It must never be used by a production ordered
// commit path because ExecutionApplied alone is not application evidence.
// Once RequireDurableApplication has been called, this compatibility toggle is
// an irreversible fail-closed boundary and cannot reopen the legacy path.
func (e *Executor) AllowUnsafeLegacyApplication() error {
	if e == nil {
		return ErrUnsafeLegacyApplicationPath
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.strictProduction {
		return ErrUnsafeLegacyApplicationPath
	}
	e.allowUnsafeLegacyApplication = true
	return nil
}

func (e *Executor) durableApplicationSnapshot() (DurableApplication, bool) {
	if e == nil {
		return nil, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.durableApplication, e.durableApplication != nil
}

func applicationReceiptFromExecutorReceipt(receipt ExecutorReceipt) ApplicationReceipt {
	status := ApplicationReceiptApplied
	if receipt.Status == ReceiptRejected {
		status = ApplicationReceiptRejected
	} else if receipt.Status == ReceiptCommitted {
		status = ApplicationReceiptCommitted
	}
	return ApplicationReceipt{
		FormatVersion: ApplicationReceiptFormatVersion,
		Rank:          receipt.Rank,
		BlockHeight:   receipt.BlockHeight,
		BlockHash:     append([]byte(nil), receipt.BlockHash...),
		Status:        status,
		PreStateRoot:  append([]byte(nil), receipt.PreStateRoot...),
		PostStateRoot: append([]byte(nil), receipt.PostStateRoot...),
		FailureClass:  receipt.FailureClass,
		FailureCode:   receipt.FailureCode,
		ReceiptDigest: append([]byte(nil), receipt.ApplicationReceiptDigest...),
	}
}

func applicationReceiptForPrepared(receipt ExecutorReceipt) ApplicationReceipt {
	prepared := applicationReceiptFromExecutorReceipt(receipt)
	prepared.Status = ApplicationReceiptPrepared
	prepared.PostStateRoot = nil
	return prepared
}

func validateApplicationReceiptForExecutor(receipt ApplicationReceipt, rank uint64, block *types.Block, expectedPreStateRoot []byte, requireApplied bool) (ApplicationReceipt, error) {
	receipt, err := receipt.validate()
	if err != nil {
		return ApplicationReceipt{}, err
	}
	if block == nil || receipt.Rank != rank || receipt.BlockHeight != 0 && receipt.BlockHeight != block.Height || !bytes.Equal(receipt.BlockHash, block.Hash) {
		return ApplicationReceipt{}, fmt.Errorf("%w: rank/height/hash mismatch", ErrApplicationReceiptConflict)
	}
	if !bytes.Equal(receipt.PreStateRoot, expectedPreStateRoot) {
		return ApplicationReceipt{}, fmt.Errorf("%w: pre-state-root mismatch", ErrApplicationReceiptConflict)
	}
	if requireApplied && receipt.Status == ApplicationReceiptPrepared {
		return ApplicationReceipt{}, fmt.Errorf("%w: application returned prepared intent after execution", ErrApplicationReceiptMissing)
	}
	if requireApplied && len(receipt.PostStateRoot) == 0 {
		return ApplicationReceipt{}, fmt.Errorf("%w: applied application receipt has no post-state root", ErrApplicationReceiptMissing)
	}
	return receipt, nil
}

func reconcileDurableApplicationReceipts(application DurableApplication, receipts []ExecutorReceipt) error {
	if application == nil {
		return nil
	}
	for _, receipt := range receipts {
		if !receipt.ExecutionApplied && !terminalReceipt(receipt.Status) {
			continue
		}
		if len(receipt.ApplicationReceiptDigest) == 0 {
			return fmt.Errorf("%w at rank %d: executor receipt has no application binding", ErrApplicationReceiptMissing, receipt.Rank)
		}
		expected := applicationReceiptFromExecutorReceipt(receipt)
		actual, err := application.Recover(expected)
		if err != nil {
			return fmt.Errorf("%w at rank %d: %v", ErrApplicationReceiptMissing, receipt.Rank, err)
		}
		actual, err = validateApplicationReceiptForExecutor(actual, receipt.Rank, &types.Block{Height: receipt.BlockHeight, Hash: receipt.BlockHash}, receipt.PreStateRoot, true)
		if err != nil {
			return err
		}
		if !bytes.Equal(actual.ReceiptDigest, receipt.ApplicationReceiptDigest) {
			return fmt.Errorf("%w at rank %d", ErrApplicationReceiptDigestMismatch, receipt.Rank)
		}
	}
	return nil
}

func preparedNoOpReceipt(receipt ExecutorReceipt) bool {
	return receipt.Status == ReceiptPrepared &&
		!receipt.ExecutionApplied &&
		receipt.Disposition == ReceiptDispositionDeterministicNoOp &&
		receipt.FailureCode != "" &&
		len(receipt.PostStateRoot) == 0
}

func recoverPreparedNoOpReceipt(application DurableNoOpApplication, receipt ExecutorReceipt) error {
	if application == nil {
		return ErrDurableNoOpApplicationRequired
	}
	actual, err := application.Recover(applicationReceiptForPrepared(receipt))
	if err != nil {
		return fmt.Errorf("%w at rank %d: %v", ErrApplicationReceiptMissing, receipt.Rank, err)
	}
	if err := validateOrderedNoOpApplicationReceipt(actual, receipt.Rank, &types.Block{Height: receipt.BlockHeight, Hash: receipt.BlockHash}, receipt.PreStateRoot, receipt.FailureCode); err != nil {
		return fmt.Errorf("%w at rank %d: %v", ErrOrderedNoOpReceiptConflict, receipt.Rank, err)
	}
	if len(receipt.ApplicationReceiptDigest) != 0 && !bytes.Equal(actual.ReceiptDigest, receipt.ApplicationReceiptDigest) {
		return fmt.Errorf("%w at rank %d", ErrApplicationReceiptDigestMismatch, receipt.Rank)
	}
	return nil
}

// SetReceiptStore installs or replaces the durable receipt boundary and
// reloads its latest state.  It is safe to call during a restart/reconciliation
// pause while no ordered application is in flight.
func (e *Executor) SetReceiptStore(store ReceiptStore) error {
	if e == nil {
		return ErrExecutorRecoveryFence
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.RLock()
	sealed := e.startupConfigurationSealed
	e.mu.RUnlock()
	if sealed {
		return ErrExecutorStartupConfigurationSealed
	}
	if store == nil {
		e.mu.Lock()
		strict := !e.allowUnsafeLegacyApplication
		if strict {
			e.mu.Unlock()
			err := ErrDurableApplicationRequired
			e.fenceExecutorRecovery(err)
			return err
		}
		e.receiptStore = nil
		e.receiptRecords = make(map[uint64]ExecutorReceipt)
		e.mu.Unlock()
		return nil
	}
	receipts, err := store.LoadReceipts()
	if err != nil {
		e.fenceExecutorRecovery(err)
		return err
	}
	receipts, err = normalizeExecutorReceiptChain(receipts)
	if err != nil {
		e.fenceExecutorRecovery(err)
		return err
	}
	e.mu.RLock()
	application := e.durableApplication
	e.mu.RUnlock()
	receipts, err = recoverCompletedPreparedApplications(application, store, receipts, e.GetCurrentValidatorSet())
	if err != nil {
		e.fenceExecutorRecovery(err)
		return err
	}
	preparedNoOpRecovery := make(map[uint64]error)
	if noOpApplication, ok := application.(DurableNoOpApplication); ok {
		for _, receipt := range receipts {
			if preparedNoOpReceipt(receipt) {
				preparedNoOpRecovery[receipt.Rank] = recoverPreparedNoOpReceipt(noOpApplication, receipt)
			}
		}
	}

	e.mu.Lock()
	e.receiptStore = store
	e.receiptRecords = make(map[uint64]ExecutorReceipt, len(receipts))
	e.recoveryFence = false
	e.recoveryErr = nil
	e.ambiguousPreparedRecovery = false
	e.startupCommitRecoveryRank = 0
	for _, receipt := range receipts {
		receipt = receipt.WithDigest()
		e.receiptRecords[receipt.Rank] = receipt
		if receipt.FailureClass == reconfig.RecoveryRequired || receipt.Disposition == ReceiptDispositionRecoveryFence {
			e.recoveryFence = true
			e.recoveryErr = fmt.Errorf("%w: recovered recovery-required receipt at rank %d", ErrExecutorRecoveryFence, receipt.Rank)
		}
		if receipt.Status == ReceiptPrepared && !receipt.ExecutionApplied {
			if preparedNoOpReceipt(receipt) {
				if recoveryErr, attempted := preparedNoOpRecovery[receipt.Rank]; attempted {
					if recoveryErr != nil {
						e.recoveryFence = true
						e.recoveryErr = fmt.Errorf("%w: %v", ErrExecutorRecoveryFence, recoveryErr)
					}
				} else {
					e.recoveryFence = true
					e.recoveryErr = fmt.Errorf("%w: prepared no-op receipt rank %d has no durable no-op application authority", ErrExecutorRecoveryFence, receipt.Rank)
				}
			} else {
				e.recoveryFence = true
				e.recoveryErr = fmt.Errorf("%w: prepared receipt rank %d has ambiguous execution boundary", ErrExecutorRecoveryFence, receipt.Rank)
				e.ambiguousPreparedRecovery = true
			}
		}
		if receipt.Status == ReceiptPrepared && receipt.ExecutionApplied && receipt.FailureClass == 0 &&
			!bytes.Equal(receipt.ValidatorDigest, executorValidatorDigest(e.currentValSet)) {
			// A later-generation task may restore its application marker from
			// retained original material. The complete activation chain must
			// still authorize its configuration before the task can finish.
			e.recoveryFence = true
			e.ambiguousPreparedRecovery = true
			e.recoveryErr = fmt.Errorf("%w: prepared rank %d requires its original activation chain", ErrExecutorRecoveryFence, receipt.Rank)
		}
	}
	for _, receipt := range receipts {
		if terminalReceipt(receipt.Status) {
			e.stateRoot = append([]byte(nil), receipt.PostStateRoot...)
		}
		if receipt.ExecutionApplied {
			e.executedOrderedBlocks[string(receipt.BlockHash)] = struct{}{}
			if receipt.Status == ReceiptPrepared {
				for _, data := range cloneReceiptReconfigs(receipt.PendingReconfigs) {
					entry := data
					e.pendingReconfigs = append(e.pendingReconfigs, &pendingReconfigEntry{
						blockHeight: receipt.BlockHeight,
						blockHash:   append([]byte(nil), receipt.BlockHash...),
						data:        &entry,
					})
				}
			}
		}
		if terminalReceipt(receipt.Status) {
			e.appliedOrderedBlocks[string(receipt.BlockHash)] = struct{}{}
		}
	}
	e.mu.Unlock()
	if application != nil {
		if err := reconcileDurableApplicationReceipts(application, receipts); err != nil {
			e.fenceExecutorRecovery(err)
			return err
		}
	}
	// This narrow retry identity is derived from the validated journal, not
	// from an error string. Every other failure keeps the recovery fence.
	if len(receipts) != 0 && isStartupCommitWriteFailure(receipts[len(receipts)-1]) {
		e.mu.Lock()
		e.startupCommitRecoveryRank = receipts[len(receipts)-1].Rank
		e.mu.Unlock()
	}
	return nil
}

func (e *Executor) ReceiptStore() ReceiptStore {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.receiptStore
}

func (e *Executor) GetExecutorReceipt(rank uint64) (ExecutorReceipt, bool, error) {
	if e == nil {
		return ExecutorReceipt{}, false, ErrExecutorRecoveryFence
	}
	e.mu.RLock()
	store := e.receiptStore
	cached, cachedOK := e.receiptRecords[rank]
	e.mu.RUnlock()
	if lookup, ok := store.(ReceiptLookupStore); ok {
		// A durable lookup is authoritative across independently running
		// handles.  The executor cache may contain a prepared receipt while a
		// different process has already persisted its terminal transition.
		return lookup.GetReceipt(rank)
	}
	if cachedOK {
		return cloneExecutorReceipt(cached), true, nil
	}
	return ExecutorReceipt{}, false, nil
}

// ExecutorReceipts returns the durable receipt prefix for startup
// reconciliation.  It never exposes the executor's in-memory applied map as
// evidence of execution.
func (e *Executor) ExecutorReceipts() ([]ExecutorReceipt, error) {
	if e == nil {
		return nil, ErrExecutorRecoveryFence
	}
	e.mu.Lock()
	store := e.receiptStore
	e.mu.Unlock()
	if store == nil {
		return nil, ErrDurableApplicationRequired
	}
	return store.LoadReceipts()
}

func (e *Executor) StateRoot() []byte {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]byte(nil), e.stateRoot...)
}

func (e *Executor) GetStateRoot() []byte { return e.StateRoot() }

func (e *Executor) RecoveryFenced() bool {
	if e == nil {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.recoveryFence
}

func (e *Executor) IsRecoveryFenced() bool { return e.RecoveryFenced() }

func (e *Executor) RecoveryFenceError() error { return e.recoveryFenceError() }

// ClearRecoveryFence is only a local publication step for the compatibility
// executor. Strict production recovery must use an authority-bound startup or
// installation capability; a raw call cannot clear its fence.
func (e *Executor) ClearRecoveryFence() error {
	if e == nil {
		return ErrExecutorRawMutationForbidden
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.strictProduction {
		return ErrExecutorRawMutationForbidden
	}
	e.recoveryFence = false
	e.recoveryErr = nil
	return nil
}

func (e *Executor) UnfenceRecovery() error { return e.ClearRecoveryFence() }

// ApplyOrderedReceipt applies a receipt recovered from durable storage to the
// executor mirror.  It never invokes a membership callback; the coordinator's
// durable installation remains the authority for validator-set contents.
func (e *Executor) ApplyOrderedReceipt(receipt ExecutorReceipt) error {
	if e == nil {
		return ErrExecutorRecoveryFence
	}
	receipt, err := receipt.validate()
	if err != nil {
		if executorReceiptIntegrityError(err) {
			e.fenceExecutorRecovery(err)
		}
		return err
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	if application, strictApplication := e.durableApplicationSnapshot(); strictApplication && (receipt.ExecutionApplied || terminalReceipt(receipt.Status)) {
		if len(receipt.ApplicationReceiptDigest) == 0 {
			err := fmt.Errorf("%w at rank %d: recovered receipt has no application binding", ErrApplicationReceiptMissing, receipt.Rank)
			e.fenceExecutorRecovery(err)
			return err
		}
		if err := reconcileDurableApplicationReceipts(application, []ExecutorReceipt{receipt}); err != nil {
			e.fenceExecutorRecovery(err)
			return err
		}
	}
	if e.receiptStore != nil {
		if err := e.receiptStore.AppendReceipt(receipt); err != nil {
			if executorReceiptIntegrityError(err) {
				e.fenceExecutorRecovery(err)
			}
			return err
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.receiptRecords == nil {
		e.receiptRecords = make(map[uint64]ExecutorReceipt)
	}
	if existing, ok := e.receiptRecords[receipt.Rank]; ok {
		if receiptsEqual(existing, receipt) {
			return nil
		}
		if !bytes.Equal(existing.BlockHash, receipt.BlockHash) {
			err := fmt.Errorf("%w at rank %d", ErrReceiptRankConflict, receipt.Rank)
			e.fenceExecutorRecoveryLocked(err)
			return err
		}
		if terminalReceipt(existing.Status) {
			err := fmt.Errorf("%w at rank %d", ErrReceiptConflict, receipt.Rank)
			e.fenceExecutorRecoveryLocked(err)
			return err
		}
		if !receiptIdentityEqual(existing, receipt) {
			err := fmt.Errorf("%w at rank %d", ErrReceiptConflict, receipt.Rank)
			e.fenceExecutorRecoveryLocked(err)
			return err
		}
	}
	if err := executorReceiptRankErrorLocked(e.receiptRecords, receipt.Rank); err != nil {
		e.fenceExecutorRecoveryLocked(err)
		return err
	}
	e.receiptRecords[receipt.Rank] = cloneExecutorReceipt(receipt)
	if receipt.ExecutionApplied {
		e.executedOrderedBlocks[string(receipt.BlockHash)] = struct{}{}
		if receipt.Status == ReceiptPrepared {
			for _, data := range cloneReceiptReconfigs(receipt.PendingReconfigs) {
				entry := data
				e.pendingReconfigs = append(e.pendingReconfigs, &pendingReconfigEntry{
					blockHeight: receipt.BlockHeight,
					blockHash:   append([]byte(nil), receipt.BlockHash...),
					data:        &entry,
				})
			}
		}
	}
	if receipt.Status == ReceiptCommitted {
		e.stateRoot = append([]byte(nil), receipt.PostStateRoot...)
		e.appliedOrderedBlocks[string(receipt.BlockHash)] = struct{}{}
	} else if receipt.Status == ReceiptRejected {
		e.stateRoot = append([]byte(nil), receipt.PostStateRoot...)
		e.appliedOrderedBlocks[string(receipt.BlockHash)] = struct{}{}
	}
	return nil
}

func (e *Executor) ApplyReceipt(receipt ExecutorReceipt) error {
	return e.ApplyOrderedReceipt(receipt)
}
