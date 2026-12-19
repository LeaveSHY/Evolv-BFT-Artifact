package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// FreezeOriginalMigrationReportV3 takes its reservations from the original
// engine journal, and consumed positions from this node's executor records.
// It does not accept a caller-supplied history, cursor or completion flag.
// Freezing/reporting is not terminal execution qualification.
func (e *Engine) FreezeOriginalMigrationReportV3(attempt []byte, target types.ViewID) (reconfig.MigrationSignedBodyV3, error) {
	if e == nil || e.originalHistory == nil || e.originalMigrationExecutor == nil || e.consensusSigner == nil || e.allowLegacyExperimentKeys || len(attempt) != sha256.Size || target.IsZero() {
		return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
	}
	h := e.originalHistory
	name := fmt.Sprintf("frozen-report-%s", target.String())
	cell := h.cell(name)
	// The first reserved report fixes this target. Later QCs are retained in
	// history for later reports, not used to rewrite a previously signed body.
	if raw, _, err := cell.InspectFrame(); err == nil {
		var report reconfig.MigrationLaneReportV3
		if strictBatchJSON(raw, &report) != nil || !bytes.Equal(report.Attempt, attempt) || !report.TargetView.Equal(target) {
			return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
		}
		if err := cell.Save(raw); err != nil {
			return reconfig.MigrationSignedBodyV3{}, err
		}
		return e.signFrozenMigrationReportV3(raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	records, err := h.Freeze(attempt)
	if err != nil {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	state, err := e.ConsensusSafetySnapshot()
	if err != nil {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	for _, record := range records {
		if record.Kind == "reservation" && record.View.Cmp(target) >= 0 {
			return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
		}
	}
	var consumed []reconfig.FullCutPosition
	// Freeze retained reservations before reading this node's global execution
	// journal. Lane-local speculative execution is never reported as consumed.
	executor := e.originalMigrationExecutor
	executor.commitMu.Lock()
	defer executor.commitMu.Unlock()
	executor.mu.RLock()
	store := executor.receiptStore
	application := executor.durableApplication
	fenced := executor.recoveryFence
	executor.mu.RUnlock()
	batch, ok := application.(*FreshBatchApplication)
	if !ok || batch == nil || fenced || !bytes.Equal(batch.ExecutionContract().Digest(), h.contract) {
		return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
	}
	originRaw, err := h.cell("authenticated-test-origin").Load()
	var origin reconfig.MigrationOriginV3
	if err != nil || strictBatchJSON(originRaw, &origin) != nil || origin.Validate() != nil || !bytes.Equal(origin.Contract, h.contract) {
		return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
	}
	ownerRaw, err := batch.cell("authenticated-test-owner", "evolvbft.original-migration-executor-owner.v3").Load()
	expectedOwner, _ := json.Marshal(originalMigrationExecutorOwnerV3{origin, e.nodeID})
	if err != nil || !bytes.Equal(ownerRaw, expectedOwner) {
		return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
	}
	if store == nil {
		return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
	}
	receipts, err := store.LoadReceipts()
	if err != nil {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	consumedHeight := uint64(0)
	for _, receipt := range receipts {
		if !terminalReceipt(receipt.Status) {
			continue
		}
		block, err := executorRecoveryBlock(receipt)
		if err != nil {
			return reconfig.MigrationSignedBodyV3{}, err
		}
		domain := types.SigningDomain{DeploymentVersion: block.DeploymentVersion, ConfigID: block.ConfigID, Epoch: block.Epoch, Lane: block.LaneID}
		if domain != h.domain {
			continue
		}
		if !receipt.ExecutionApplied || len(receipt.ApplicationReceiptDigest) != sha256.Size {
			return reconfig.MigrationSignedBodyV3{}, ErrBatchMaterial
		}
		consumed = append(consumed, reconfig.FullCutPosition{Rank: receipt.Rank, Height: block.Height, Domain: domain, BlockHash: bytes.Clone(block.Hash)})
		if block.Height > consumedHeight {
			consumedHeight = block.Height
		}
	}
	history, err := json.Marshal(records)
	if err != nil {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	report := reconfig.MigrationLaneReportV3{Version: 3, Attempt: bytes.Clone(attempt), Contract: bytes.Clone(h.contract), Domain: h.domain, Node: e.nodeID, TargetView: target, History: history, HighQC: state.HighQC.Clone(), LockedQC: state.LockedQC.Clone(), ConsumedHeight: consumedHeight, Consumed: consumed}
	raw, err := json.Marshal(report)
	if err != nil {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	if err := cell.Save(raw); err != nil {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	return e.signFrozenMigrationReportV3(raw)
}

func (e *Engine) signFrozenMigrationReportV3(raw []byte) (reconfig.MigrationSignedBodyV3, error) {
	h := e.originalHistory
	sig, err := h.SignOriginal(types.SigningPurposeMigrationReportV3, raw, func() ([]byte, error) {
		if e.keyRegistry == nil || !e.keyRegistry.CanVote(e.nodeID, h.domain) {
			return nil, ErrBatchMaterial
		}
		s, err := e.consensusSigner.Sign(types.SigningPurposeMigrationReportV3, raw)
		if err != nil {
			return nil, err
		}
		if s.SignerID != e.nodeID || s.Domain != h.domain || s.Purpose != types.SigningPurposeMigrationReportV3 {
			return nil, ErrBatchMaterial
		}
		return s.Signature, nil
	})
	if err != nil {
		return reconfig.MigrationSignedBodyV3{}, err
	}
	return reconfig.MigrationSignedBodyV3{Body: bytes.Clone(raw), Signature: types.DomainSignature{SignerID: e.nodeID, Domain: h.domain, Purpose: types.SigningPurposeMigrationReportV3, Signature: sig}}, nil
}
