package hotstuff

import (
	"sort"
)

// GlobalOrdererRecoverySnapshot is the read-only state needed to reconcile
// the global prefix with Executor receipts after restart.
type GlobalOrdererRecoverySnapshot struct {
	NumInstances    uint64
	InitialRank     uint64
	ContractVersion uint64
	AckContractMode AckContractMode
	NextRank        uint64
	AckedPrefix     []OrderedAckReceipt
	InFlight        *OrderedDelivery
	RecoveryFence   bool
	FenceRank       uint64
}

// RecoverySnapshot refreshes the durable WAL prefix without mutating the
// journal, then exposes the resulting prefix for the cross-journal startup
// gate.  Independent orderer handles may be opened before another handle
// appends a delivery, so constructor-time replay alone is not sufficient.
// It retains the historical source-compatible signature; callers that need
// to distinguish a fenced snapshot from a clean one should use
// RecoverySnapshotWithError.
func (o *GlobalOrderer) RecoverySnapshot() GlobalOrdererRecoverySnapshot {
	snapshot, _ := o.RecoverySnapshotWithError()
	return snapshot
}

// RecoverySnapshotWithError is the error-bearing form of RecoverySnapshot.
// It always returns the best available snapshot, including a RecoveryFence
// when the refresh/load/replay operation fails, while also returning that
// failure to callers that can propagate it.  The journal is read and replayed
// under the orderer's mutex but is never mutated by this method.
func (o *GlobalOrderer) RecoverySnapshotWithError() (GlobalOrdererRecoverySnapshot, error) {
	if o == nil {
		return GlobalOrdererRecoverySnapshot{RecoveryFence: true}, ErrGlobalOrdererFailClosed
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	// Keep the durable prefix current for reconciliation.  A load or replay
	// failure is retained in o.storeErr and projected into RecoveryFence below.
	err := o.refreshBeforeOperationLocked()
	snapshot := GlobalOrdererRecoverySnapshot{
		NumInstances:    o.numInstances,
		InitialRank:     o.numInstances,
		ContractVersion: o.contractVersion,
		AckContractMode: o.ackContractMode,
		NextRank:        o.nextRank,
		// A constructor/replay load error leaves the orderer unusable even when
		// no explicit recovery/fail-closed WAL record could be reconstructed.
		// Project that error into the snapshot so cross-journal startup cannot
		// mistake the untrusted initial cursor for a clean prefix.
		RecoveryFence: o.recoveryFence || o.failClosed || o.storeErr != nil,
		FenceRank:     o.fenceRank,
	}
	ranks := make([]uint64, 0, len(o.acked))
	for rank := range o.acked {
		ranks = append(ranks, rank)
	}
	sort.Slice(ranks, func(i, j int) bool { return ranks[i] < ranks[j] })
	for _, rank := range ranks {
		receipt := OrderedAckReceipt{Rank: rank, Hash: append([]byte(nil), o.ackedHash[rank]...), OutputHash: append([]byte(nil), o.ackedHash[rank]...), BlockHash: append([]byte(nil), o.ackedHash[rank]...)}
		if metadata, ok := o.ackedMeta[rank]; ok {
			receipt.ExecutorReceiptDigest = append([]byte(nil), metadata.executorReceiptDigest...)
			receipt.ActivationRecordDigest = append([]byte(nil), metadata.activationRecordDigest...)
			receipt.LaneCutDigest = append([]byte(nil), metadata.laneCutDigest...)
			receipt.GBCCommitDigest = append([]byte(nil), metadata.gbcCommitDigest...)
			receipt.TransitionDigest = append([]byte(nil), metadata.transitionDigest...)
			receipt.Disposition = metadata.disposition
			receipt.ReceiptDisposition = metadata.receiptDisposition
			receipt.ExecutorReceiptDisposition = metadata.executorReceiptDisposition
			receipt.NoOpReceipt = cloneOrderedNoOpReceipt(metadata.noOpReceipt)
		}
		snapshot.AckedPrefix = append(snapshot.AckedPrefix, receipt)
	}
	if o.inFlight != nil {
		delivery := newOrderedDeliveryWithCutRank(o.inFlight.rank, o.inFlight.hash, o.inFlight.output, o.inFlight.cutRank)
		snapshot.InFlight = &delivery
	}
	return snapshot, err
}
