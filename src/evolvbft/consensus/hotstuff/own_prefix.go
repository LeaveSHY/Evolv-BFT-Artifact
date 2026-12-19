package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"evolvbft/evolvbft/types"
)

// OwnPrefixState describes local execution evidence, not migration permission.
// In particular, Complete does not establish minimum service, a terminal
// reservation, a BatchDone signature, or the authority of a supplied cut.
type OwnPrefixState string

const (
	OwnPrefixComplete OwnPrefixState = "complete"
	OwnPrefixWaiting  OwnPrefixState = "waiting-material"
	OwnPrefixRecovery OwnPrefixState = "recovery-required"
	OwnPrefixConflict OwnPrefixState = "input-conflict"
)

// OwnPrefixPosition is an original globally ordered position. Callers obtain
// this list from verified control history, never from a maximum local cursor.
type OwnPrefixPosition struct {
	Rank      uint64
	Height    uint64
	Domain    types.SigningDomain
	BlockHash []byte
}

type OwnPrefixEvidence struct {
	State        OwnPrefixState
	Rank         uint64
	Executions   []ExecutorReceipt
	Applications []ApplicationReceipt
}

// InspectOwnPrefix reopens both independent local journals and recovers the
// exact application results. It performs no execution, signing, installation,
// or network wait. The execution mutex provides a stable prefix while the
// independent durable records are compared; it is released on every return.
// Public state-transfer receipts and other nodes' receipts are not inputs.
func (e *Executor) InspectOwnPrefix(positions []OwnPrefixPosition) (OwnPrefixEvidence, error) {
	result := OwnPrefixEvidence{State: OwnPrefixConflict}
	if e == nil || len(positions) == 0 {
		return result, errors.New("own prefix: missing executor or original positions")
	}
	for i, position := range positions {
		if position.Rank == 0 || position.Height == 0 || position.Domain.Validate() != nil || len(position.BlockHash) != sha256.Size {
			return result, errors.New("own prefix: invalid original position")
		}
		if i > 0 && (positions[i-1].Rank == ^uint64(0) || position.Rank != positions[i-1].Rank+1) {
			return result, errors.New("own prefix: positions are not a complete consecutive range")
		}
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.RLock()
	store, application := e.receiptStore, e.durableApplication
	fenced := e.recoveryFence
	e.mu.RUnlock()
	if store == nil || application == nil || fenced {
		result.State = OwnPrefixRecovery
		return result, ErrDurableApplicationRequired
	}
	receipts, err := store.LoadReceipts()
	if err != nil {
		result.State = OwnPrefixRecovery
		return result, err
	}
	byRank := make(map[uint64]ExecutorReceipt, len(receipts))
	for _, receipt := range receipts {
		if _, exists := byRank[receipt.Rank]; exists {
			return result, ErrReceiptRankConflict
		}
		byRank[receipt.Rank] = receipt
	}
	for _, position := range positions {
		result.Rank = position.Rank
		receipt, exists := byRank[position.Rank]
		if !exists {
			result.State = OwnPrefixWaiting
			return result, nil
		}
		if receipt.FormatVersion != ExecutorReceiptFormatVersion || receipt.Validate() != nil ||
			receipt.BlockHeight != position.Height || !bytes.Equal(receipt.BlockHash, position.BlockHash) {
			return result, fmt.Errorf("own prefix: original position conflicts at rank %d", position.Rank)
		}
		// The original carrier, captured before execution, binds the domain.
		// An installed successor or a downloaded public snapshot cannot supply it.
		if receipt.RecoveryMaterial == nil {
			result.State = OwnPrefixRecovery
			return result, ErrApplicationReceiptMissing
		}
		block, err := executorRecoveryBlock(receipt)
		if err != nil {
			result.State = OwnPrefixRecovery
			return result, err
		}
		domain := types.SigningDomain{DeploymentVersion: block.DeploymentVersion, ConfigID: block.ConfigID, Epoch: block.Epoch, Lane: block.LaneID}
		if domain != position.Domain || block.Height != position.Height || !bytes.Equal(block.Hash, position.BlockHash) {
			return result, ErrApplicationReceiptConflict
		}
		if _, err := executorOriginalRecoveryValidators(receipt, block, nil); err != nil {
			return result, err
		}
		if !terminalReceipt(receipt.Status) || !receipt.ExecutionApplied || len(receipt.ApplicationReceiptDigest) != sha256.Size {
			result.State = OwnPrefixRecovery
			return result, nil
		}
		actual, err := application.Recover(applicationReceiptFromExecutorReceipt(receipt))
		if err != nil {
			result.State = OwnPrefixRecovery
			return result, err
		}
		actual, err = validateApplicationReceiptForExecutor(actual, position.Rank, block, receipt.PreStateRoot, true)
		if err != nil || !applicationReceiptTerminal(actual.Status) || !bytes.Equal(actual.ReceiptDigest, receipt.ApplicationReceiptDigest) || !bytes.Equal(actual.PostStateRoot, receipt.PostStateRoot) {
			result.State = OwnPrefixRecovery
			return result, ErrApplicationReceiptDigestMismatch
		}
		if len(result.Executions) > 0 && !bytes.Equal(result.Executions[len(result.Executions)-1].PostStateRoot, receipt.PreStateRoot) {
			return result, ErrApplicationReceiptConflict
		}
		result.Executions = append(result.Executions, cloneExecutorReceipt(receipt))
		result.Applications = append(result.Applications, cloneApplicationReceipt(actual))
	}
	result.State = OwnPrefixComplete
	return result, nil
}
