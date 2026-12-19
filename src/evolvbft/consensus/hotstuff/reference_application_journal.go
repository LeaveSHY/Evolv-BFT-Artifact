package hotstuff

import (
	"bytes"
	"errors"
	"reflect"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

type referenceDurableCommit struct {
	state ReferenceState
	raw   []byte
}

func (a *FileDurableApplication) InitialApplicationStateRoot() []byte {
	if a == nil || a.reference == nil {
		return nil
	}
	return append([]byte(nil), a.reference.initial().Root...)
}

// NewFileReferenceApplication uses the existing journal leases, file sync and
// directory sync. Every v2 frame contains the state and receipt together. Old
// root-only logs cannot be silently promoted to business-state evidence.
func NewFileReferenceApplication(path string, config ReferenceConfig, policy ReferencePolicy) (*FileDurableApplication, error) {
	machine, err := newReferenceMachine(config, policy)
	if err != nil {
		return nil, err
	}
	app, err := NewFileDurableApplication(path)
	if err != nil {
		return nil, err
	}
	app.reference = machine
	app.resetReferenceLocked()
	return app, nil
}
func (a *FileDurableApplication) resetReferenceLocked() {
	if a.referenceSnapshots != nil {
		a.reference = a.referenceSnapshots.initial
		a.referenceEpochs = []ReferenceSnapshotEpoch{{Domain: a.referenceSnapshots.domain, Configuration: append([]byte(nil), a.referenceSnapshots.configuration...)}}
		a.referenceInstalls = make(map[[32]byte]reconfig.StateSnapshot)
	}
	if a.reference != nil {
		a.business = a.reference.initial()
		a.referenceInputs = make(map[uint64][]byte)
	}
}

func (a *FileDurableApplication) recordReferenceTransitionLocked(receipt ApplicationReceipt, raw []byte) {
	if a.referenceSnapshots != nil && len(a.referenceEpochs) > 0 {
		last := &a.referenceEpochs[len(a.referenceEpochs)-1]
		last.Records = append(last.Records, ReferenceSnapshotRecord{cloneApplicationReceipt(receipt), append([]byte(nil), raw...)})
	}
}
func (a *FileDurableApplication) ReferenceStateSnapshot() (ReferenceState, error) {
	if a == nil || a.reference == nil {
		return ReferenceState{}, errors.New("hotstuff: no reference business machine")
	}
	var state ReferenceState
	err := a.withLockedJournal(false, func(bool) error { state = referenceClone(a.business); return nil })
	return state, err
}
func (a *FileDurableApplication) referenceNextRankLocked(rank uint64) bool {
	var max uint64
	for n, r := range a.receipts {
		if !applicationReceiptTerminal(r.Status) {
			return false
		}
		if n > max {
			max = n
		}
	}
	return max != ^uint64(0) && rank == max+1
}

// Reject an invalid initial position/root before creating the journal. The
// write lease rechecks the same guards; this read is not a write authority.
// An already existing empty/torn journal still fails closed during loading.
func (a *FileDurableApplication) referencePreflight(rank uint64, preRoot []byte) error {
	return a.withLockedJournal(false, func(bool) error {
		if _, known := a.receipts[rank]; known {
			return nil
		}
		if !a.referenceNextRankLocked(rank) || !bytes.Equal(preRoot, a.business.Root) {
			return ErrApplicationReceiptConflict
		}
		return nil
	})
}
func (a *FileDurableApplication) loadReferenceFrameLocked(frame durableApplicationFrame, receipt ApplicationReceipt) error {
	if a.reference == nil {
		if frame.Version != 0 || frame.Business != nil || len(frame.OriginalEntry) != 0 || len(frame.ContextDigest) != 0 {
			return errors.New("reference journal requires its configured business machine")
		}
		return nil
	}
	if frame.Version != 2 || frame.Business == nil || !bytes.Equal(frame.ContextDigest, a.reference.digest) {
		return errors.New("reference context missing, changed or root-only legacy journal")
	}
	if err := frame.Business.Validate(); err != nil {
		return err
	}
	previous, known := a.receipts[receipt.Rank]
	if known && (!applicationReceiptIdentityEqual(previous, receipt) || !applicationReceiptTransitionAllowed(previous, receipt)) {
		return ErrApplicationReceiptConflict
	}
	if known && !bytes.Equal(a.referenceInputs[receipt.Rank], frame.OriginalEntry) {
		return errors.New("reference original task bytes changed")
	}
	if !known && !a.referenceNextRankLocked(receipt.Rank) {
		return errors.New("reference ordered position skipped or another task unfinished")
	}
	expected := a.business
	switch receipt.Status {
	case ApplicationReceiptPrepared:
		if !bytes.Equal(receipt.PreStateRoot, a.business.Root) {
			return ErrApplicationReceiptConflict
		}
	case ApplicationReceiptCommitted:
		if !known || previous.Status != ApplicationReceiptPrepared || !bytes.Equal(receipt.PreStateRoot, a.business.Root) {
			return ErrApplicationReceiptConflict
		}
		var err error
		expected, err = a.reference.apply(a.business, receipt.BlockHash, frame.OriginalEntry)
		if err != nil {
			return err
		}
		if !bytes.Equal(receipt.PostStateRoot, expected.Root) {
			return ErrApplicationReceiptConflict
		}
	case ApplicationReceiptRejected:
		// An Orderer nil output is not a certified application carrier. It
		// consumes the global rank while preserving the local business prefix.
		// Committed malformed application carriers use apply above and advance it.
		if receipt.FailureClass != reconfig.DeterministicReject || receipt.FailureCode == "" || len(frame.OriginalEntry) != 0 || !bytes.Equal(receipt.PreStateRoot, a.business.Root) || !bytes.Equal(receipt.PostStateRoot, a.business.Root) {
			return ErrApplicationReceiptConflict
		}
	default:
		return errors.New("reference journal has a nonterminal effect marker")
	}
	if !reflect.DeepEqual(expected, *frame.Business) {
		return errors.New("reference durable state does not match exact replay")
	}
	a.business = referenceClone(*frame.Business)
	a.referenceInputs[receipt.Rank] = append([]byte(nil), frame.OriginalEntry...)
	return nil
}
func (a *FileDurableApplication) referencePrepare(rank uint64, block *types.Block, preRoot []byte) (ApplicationReceipt, error) {
	if rank == 0 || block == nil || len(block.Hash) == 0 {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	if err := a.referencePreflight(rank, preRoot); err != nil {
		return ApplicationReceipt{}, err
	}
	var result ApplicationReceipt
	err := a.withLockedJournal(true, func(created bool) error {
		if old, ok := a.receipts[rank]; ok {
			candidate := ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: rank, BlockHeight: block.Height, BlockHash: block.Hash, PreStateRoot: preRoot}
			if !applicationReceiptIdentityEqual(old, candidate) || !bytes.Equal(a.referenceInputs[rank], block.Data) {
				return ErrApplicationReceiptConflict
			}
			result = cloneApplicationReceipt(old)
			return nil
		}
		if !a.referenceNextRankLocked(rank) || !bytes.Equal(preRoot, a.business.Root) {
			return ErrApplicationReceiptConflict
		}
		candidate := ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: rank, BlockHeight: block.Height, BlockHash: append([]byte(nil), block.Hash...), Status: ApplicationReceiptPrepared, PreStateRoot: append([]byte(nil), preRoot...)}.WithDigest()
		if err := a.appendLocked(candidate, created, referenceDurableCommit{referenceClone(a.business), append([]byte(nil), block.Data...)}); err != nil {
			return err
		}
		result = candidate
		return nil
	})
	return result, err
}
func (a *FileDurableApplication) referenceCompareAndApply(rank uint64, block *types.Block, prepared ApplicationReceipt) (ApplicationReceipt, error) {
	if rank == 0 || block == nil || len(block.Hash) == 0 {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	var result ApplicationReceipt
	err := a.withLockedJournal(false, func(created bool) error {
		validated, err := prepared.validate()
		if err != nil {
			return err
		}
		existing, ok := a.receipts[rank]
		if !ok || !applicationReceiptIdentityEqual(existing, validated) || !bytes.Equal(existing.BlockHash, block.Hash) || existing.BlockHeight != block.Height || !bytes.Equal(a.referenceInputs[rank], block.Data) {
			return ErrApplicationReceiptConflict
		}
		if applicationReceiptTerminal(existing.Status) {
			result = cloneApplicationReceipt(existing)
			return nil
		}
		after, err := a.reference.apply(a.business, block.Hash, a.referenceInputs[rank])
		if err != nil {
			return err
		}
		candidate := ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: rank, BlockHeight: block.Height, BlockHash: append([]byte(nil), block.Hash...), Status: ApplicationReceiptCommitted, PreStateRoot: append([]byte(nil), existing.PreStateRoot...), PostStateRoot: append([]byte(nil), after.Root...)}.WithDigest()
		if err := a.appendLocked(candidate, created, referenceDurableCommit{after, append([]byte(nil), block.Data...)}); err != nil {
			return err
		}
		result = candidate
		return nil
	})
	return result, err
}
func (a *FileDurableApplication) referenceOrderedNoOp(request OrderedNoOpRequest) (ApplicationReceipt, error) {
	if request.Rank == 0 || request.ReasonCode == "" || !bytes.Equal(request.NoOpHash, ComputeOrderedNoOpHash(request.Rank, request.InstanceID, request.LocalHeight)) {
		return ApplicationReceipt{}, ErrOrderedNoOpReceiptConflict
	}
	if err := a.referencePreflight(request.Rank, request.PreStateRoot); err != nil {
		return ApplicationReceipt{}, err
	}
	var result ApplicationReceipt
	err := a.withLockedJournal(true, func(created bool) error {
		candidate := ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: request.Rank, BlockHeight: request.LocalHeight, BlockHash: append([]byte(nil), request.NoOpHash...), Status: ApplicationReceiptRejected, PreStateRoot: append([]byte(nil), request.PreStateRoot...), PostStateRoot: append([]byte(nil), request.PreStateRoot...), FailureClass: reconfig.DeterministicReject, FailureCode: request.ReasonCode}.WithDigest()
		if old, ok := a.receipts[request.Rank]; ok {
			if !bytes.Equal(old.ReceiptDigest, candidate.ReceiptDigest) {
				return ErrApplicationReceiptConflict
			}
			result = cloneApplicationReceipt(old)
			return nil
		}
		if !a.referenceNextRankLocked(request.Rank) || !bytes.Equal(request.PreStateRoot, a.business.Root) {
			return ErrApplicationReceiptConflict
		}
		if err := a.appendLocked(candidate, created, referenceDurableCommit{referenceClone(a.business), nil}); err != nil {
			return err
		}
		result = candidate
		return nil
	})
	return result, err
}
