package hotstuff

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"sync"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// ExecutorRecoveryMaterial retains the input accepted at the original ordered
// application boundary. Reconfigs are the intents admitted there, before any
// application effect. They are not a new membership-installation authority.
type ExecutorRecoveryMaterial struct {
	BlockJSON            []byte               `json:"block_json"`
	VerticesJSON         []byte               `json:"vertices_json,omitempty"`
	Reconfigs            []types.ReconfigData `json:"reconfigs,omitempty"`
	OriginalValidatorSet *types.ValidatorSet  `json:"original_validator_set,omitempty"`
	OriginalDomain       types.SigningDomain  `json:"original_domain,omitempty"`
}

// StartupApplicationRecoveryPermit binds a recovery-only installation to an
// original task whose application completion and complete journal vector were
// checked. It cannot be used as a StartupReleasePermit or release voting.
type StartupApplicationRecoveryPermit interface {
	startupApplicationRecoveryPermit()
}

type startupApplicationRecoveryPermit struct {
	request reconfig.ActivationRequest
	history map[uint64][]byte
	mu      sync.Mutex
	retired bool
}

func (*startupApplicationRecoveryPermit) startupApplicationRecoveryPermit() {}

// StartupApplicationRecoveryRequest returns a copy, so an adapter cannot
// change the request retained by the sealed recovery capability.
func StartupApplicationRecoveryRequest(permit StartupApplicationRecoveryPermit) (reconfig.ActivationRequest, error) {
	bound, ok := permit.(*startupApplicationRecoveryPermit)
	if !ok || bound == nil {
		return reconfig.ActivationRequest{}, ErrStartupReleasePermitRequired
	}
	bound.mu.Lock()
	defer bound.mu.Unlock()
	if bound.retired {
		return reconfig.ActivationRequest{}, ErrStartupReleasePermitInvalid
	}
	encoded, err := json.Marshal(bound.request)
	if err != nil {
		return reconfig.ActivationRequest{}, err
	}
	var request reconfig.ActivationRequest
	if err := json.Unmarshal(encoded, &request); err != nil {
		return reconfig.ActivationRequest{}, err
	}
	return request, nil
}

func ValidateStartupApplicationRecoveryPermit(permit StartupApplicationRecoveryPermit, record reconfig.ClusterActivationRecord) error {
	bound, ok := permit.(*startupApplicationRecoveryPermit)
	if !ok || bound == nil {
		return ErrStartupReleasePermitRequired
	}
	bound.mu.Lock()
	defer bound.mu.Unlock()
	if bound.retired {
		return ErrStartupReleasePermitInvalid
	}
	if err := record.Validate(); err != nil {
		return err
	}
	wanted, err := json.Marshal(bound.request)
	if err != nil {
		return err
	}
	actual, err := json.Marshal(record.Request)
	if err != nil || !bytes.Equal(actual, wanted) {
		if historical, ok := bound.history[record.Request.ActivationRank]; ok {
			encoded, err := json.Marshal(record)
			if err == nil && bytes.Equal(encoded, historical) {
				return nil
			}
		}
		return fmt.Errorf("%w: installation differs from original recovery task", ErrApplicationReceiptConflict)
	}
	return nil
}

// CertifiedStartupInstallationRecovery returns only after actual consumer
// installation succeeds under the task-bound permit. Implementations must
// retain voting fences and must use the certified activation coordinator.
type CertifiedStartupInstallationRecovery func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition, StartupApplicationRecoveryPermit) error

func isStartupCommitWriteFailure(receipt ExecutorReceipt) bool {
	return receipt.Status == ReceiptPrepared && receipt.ExecutionApplied &&
		receipt.Disposition == ReceiptDispositionRecoveryFence &&
		receipt.FailureClass == reconfig.RecoveryRequired &&
		receipt.FailureCode == "executor.receipt.commit" &&
		receipt.RecoveryMaterial != nil && len(receipt.PendingReconfigs) != 0 &&
		len(receipt.ApplicationReceiptDigest) != 0 && len(receipt.PostStateRoot) != 0
}

func isStartupInstallationAfterEffectFailure(receipt ExecutorReceipt) bool {
	return receipt.Status == ReceiptPrepared && receipt.ExecutionApplied &&
		receipt.Disposition == ReceiptDispositionRecoveryFence &&
		receipt.FailureClass == reconfig.RecoveryRequired &&
		(receipt.FailureCode == "executor.barrier.after-effect" || receipt.FailureCode == "executor.installation.after-effect") &&
		receipt.RecoveryMaterial != nil && len(receipt.PendingReconfigs) != 0 &&
		len(receipt.ApplicationReceiptDigest) != 0 && len(receipt.PostStateRoot) != 0
}

// RecoverCertifiedStartupApplication completes an ordinary retained task.
// Membership tasks remain prepared when no recovery installer is supplied.
func (e *Executor) RecoverCertifiedStartupApplication(vector StartupRecoveryVector) (bool, error) {
	return e.RecoverCertifiedStartupApplicationWithInstallation(vector, nil)
}

// RecoverCertifiedStartupApplicationWithInstallation never repeats a business
// effect. The executor completion is appended only after the original task's
// independent application result and actual certified installation are ready.
func (e *Executor) RecoverCertifiedStartupApplicationWithInstallation(vector StartupRecoveryVector, installer CertifiedStartupInstallationRecovery) (bool, error) {
	if e == nil || !vector.RequireComplete || !vector.RequireApplication {
		return false, ErrStartupReleasePermitRequired
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.RLock()
	sealed := e.startupConfigurationSealed
	retryRank := e.startupCommitRecoveryRank
	ambiguous := e.ambiguousPreparedRecovery
	afterEffect := false
	for _, receipt := range e.receiptRecords {
		afterEffect = afterEffect || isStartupInstallationAfterEffectFailure(receipt)
	}
	e.mu.RUnlock()
	if err := e.recoveryFenceError(); err != nil && retryRank == 0 && !ambiguous && !afterEffect {
		return false, err
	}
	if sealed {
		return false, ErrExecutorStartupConfigurationSealed
	}
	copyVector, err := cloneStartupRecoveryVector(vector)
	if err != nil {
		return false, err
	}
	decision := ReconcileCertifiedStartup(copyVector)
	if decision.Ready {
		return false, nil
	}
	if decision.FenceCode != "executor-ambiguous" {
		return false, decision.Cause
	}
	var pending *ExecutorReceipt
	for _, receipt := range copyVector.ExecutorReceipts {
		if receipt.Status == ReceiptPrepared {
			if pending != nil {
				return false, ErrReceiptRankGap
			}
			current := cloneExecutorReceipt(receipt)
			pending = &current
		}
	}
	if pending == nil || !pending.ExecutionApplied || pending.RecoveryMaterial == nil ||
		(pending.FailureClass != 0 && !isStartupInstallationAfterEffectFailure(*pending) && !(retryRank == pending.Rank && isStartupCommitWriteFailure(*pending))) {
		return false, ErrApplicationReceiptMissing
	}
	block, err := executorRecoveryBlock(*pending)
	if err != nil {
		return false, err
	}
	if copyVector.Orderer.InFlight == nil || copyVector.Orderer.NextRank != pending.Rank {
		return false, ErrReceiptRankConflict
	}
	if err := validateExecutorReceiptAgainstInFlightForStartup(*pending, *copyVector.Orderer.InFlight, true); err != nil {
		return false, err
	}
	e.mu.RLock()
	current, exists := e.receiptRecords[pending.Rank]
	vectorRanks := make(map[uint64]bool)
	allReceiptsMatch := true
	for _, receipt := range copyVector.ExecutorReceipts {
		stored, ok := e.receiptRecords[receipt.Rank]
		allReceiptsMatch = allReceiptsMatch && ok && receiptsEqual(stored, receipt)
		vectorRanks[receipt.Rank] = true
	}
	allReceiptsMatch = allReceiptsMatch && len(e.receiptRecords) == len(vectorRanks)
	root := append([]byte(nil), e.stateRoot...)
	bootstrapValidators := e.currentValSet.Copy()
	domain, installed := e.installedDomainSnapshotLocked(block.LaneID)
	e.mu.RUnlock()
	blockDomain := types.SigningDomain{DeploymentVersion: block.DeploymentVersion, ConfigID: block.ConfigID, Epoch: block.Epoch, Lane: block.LaneID}
	validators, err := executorOriginalRecoveryValidators(*pending, block, bootstrapValidators)
	if err != nil {
		return false, err
	}
	if !exists || !allReceiptsMatch || !receiptsEqual(current, *pending) || !bytes.Equal(root, pending.PreStateRoot) || !installed {
		return false, ErrApplicationReceiptConflict
	}
	var prior *reconfig.ClusterActivationRecord
	for i := range copyVector.ActivationHistory {
		record := &copyVector.ActivationHistory[i]
		if record.Request.ActivationRank > pending.Rank {
			return false, ErrApplicationReceiptConflict
		}
		if record.Request.ActivationRank < pending.Rank {
			prior = record
		}
	}
	if prior == nil {
		if !domain.Equal(blockDomain) || !bytes.Equal(validators.Hash(), bootstrapValidators.Hash()) {
			return false, ErrApplicationReceiptConflict
		}
	} else {
		originalInstalled := false
		for _, lane := range prior.Lanes {
			originalInstalled = originalInstalled || (lane.Lane == block.LaneID && lane.Installed.Domain.Equal(blockDomain))
		}
		if !originalInstalled || !bytes.Equal(prior.Request.TargetValidatorSet.Hash(), validators.Hash()) {
			return false, ErrApplicationReceiptConflict
		}
	}
	committedCarrier := false
	for _, prefix := range copyVector.LanePrefixes {
		if prefix.Domain.Equal(blockDomain) && prefix.Height >= block.Height {
			if prefix.Height == block.Height && !bytes.Equal(prefix.Hash, block.Hash) {
				return false, ErrApplicationReceiptConflict
			}
			committedCarrier = true
		}
	}
	if !committedCarrier {
		return false, ErrApplicationReceiptMissing
	}
	if !receiptReconfigsEqual(pending.PendingReconfigs, pending.RecoveryMaterial.Reconfigs) {
		return false, ErrApplicationReceiptConflict
	}
	candidate := validators.Copy()
	var transitions []*types.EpochTransition
	for _, intent := range pending.PendingReconfigs {
		var transition *types.EpochTransition
		candidate, transition = applyReconfig(candidate, &intent, block.Height, pending.Rank)
		if transition != nil {
			transitions = append(transitions, transition)
		}
	}
	if len(transitions) != 0 {
		if installer == nil {
			return false, nil
		}
		lanes := make([]uint64, 0, len(copyVector.LanePrefixes))
		for _, prefix := range copyVector.LanePrefixes {
			lanes = append(lanes, prefix.Domain.Lane)
		}
		oldMembers := make([]uint64, 0, len(validators.Validators))
		for identity, validator := range validators.Validators {
			if validator != nil && validator.IsActive {
				oldMembers = append(oldMembers, identity)
			}
		}
		sort.Slice(lanes, func(i, j int) bool { return lanes[i] < lanes[j] })
		sort.Slice(oldMembers, func(i, j int) bool { return oldMembers[i] < oldMembers[j] })
		request, err := reconfig.BuildActivationRequest(block, pending.Rank, candidate, transitions, lanes, oldMembers)
		if err != nil {
			return false, err
		}
		historical := make(map[uint64][]byte)
		for _, record := range copyVector.ActivationHistory {
			if record.Request.ActivationRank >= pending.Rank {
				continue
			}
			encoded, err := json.Marshal(record)
			if err != nil {
				return false, err
			}
			historical[record.Request.ActivationRank] = encoded
		}
		permit := &startupApplicationRecoveryPermit{request: request, history: historical}
		installErr := installer(block, pending.Rank, candidate.Copy(), cloneEpochTransitions(transitions), permit)
		permit.mu.Lock()
		permit.retired = true
		permit.mu.Unlock()
		if installErr != nil {
			e.fenceExecutorRecovery(installErr)
			return false, installErr
		}
	}
	if err := e.recordExecutorCommit(*pending, block, transitions); err != nil {
		e.fenceExecutorRecovery(err)
		return false, err
	}
	e.mu.Lock()
	if retryRank != 0 || ambiguous || isStartupInstallationAfterEffectFailure(*pending) {
		e.recoveryFence = false
		e.recoveryErr = nil
		e.startupCommitRecoveryRank = 0
		e.ambiguousPreparedRecovery = false
	}
	if len(transitions) != 0 {
		e.currentValSet = candidate.Copy()
	}
	remaining := e.pendingReconfigs[:0]
	for _, entry := range e.pendingReconfigs {
		if entry != nil && !(entry.blockHeight == block.Height && bytes.Equal(entry.blockHash, block.Hash)) {
			remaining = append(remaining, entry)
		}
	}
	e.pendingReconfigs = remaining
	e.appliedOrderedBlocks[string(block.Hash)] = struct{}{}
	e.mu.Unlock()
	return true, nil
}

func cloneExecutorRecoveryMaterial(material *ExecutorRecoveryMaterial) *ExecutorRecoveryMaterial {
	if material == nil {
		return nil
	}
	copyMaterial := &ExecutorRecoveryMaterial{
		BlockJSON:      append([]byte(nil), material.BlockJSON...),
		VerticesJSON:   append([]byte(nil), material.VerticesJSON...),
		Reconfigs:      cloneReceiptReconfigs(material.Reconfigs),
		OriginalDomain: material.OriginalDomain,
	}
	if material.OriginalValidatorSet != nil {
		copyMaterial.OriginalValidatorSet = material.OriginalValidatorSet.Copy()
	}
	return copyMaterial
}

func executorRecoveryMaterialsEqual(left, right *ExecutorRecoveryMaterial) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.OriginalDomain.Equal(right.OriginalDomain) &&
		bytes.Equal(executorValidatorDigest(left.OriginalValidatorSet), executorValidatorDigest(right.OriginalValidatorSet)) &&
		bytes.Equal(left.BlockJSON, right.BlockJSON) && bytes.Equal(left.VerticesJSON, right.VerticesJSON) && receiptReconfigsEqual(left.Reconfigs, right.Reconfigs)
}

// Called while commitMu serializes the ordered application. No business effect
// or pending queue mutation is performed during admission capture.
func (e *Executor) captureExecutorRecoveryMaterial(block *types.Block) (*ExecutorRecoveryMaterial, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	encoded, err := json.Marshal(block)
	if err != nil {
		return nil, err
	}
	material := &ExecutorRecoveryMaterial{BlockJSON: encoded}
	material.OriginalValidatorSet = e.currentValSet.Copy()
	material.OriginalDomain, _ = e.installedDomainSnapshotLocked(block.LaneID)
	var transactions []*types.Transaction
	if len(block.Payload) > 0 {
		vertices, err := e.resolvePayloadVertices(block)
		if err != nil {
			return nil, err
		}
		if len(vertices) != len(block.Payload) {
			return nil, fmt.Errorf("recovery material requires original payload vertices")
		}
		material.VerticesJSON, err = json.Marshal(vertices)
		if err != nil {
			return nil, err
		}
		for _, vertex := range vertices {
			if vertex != nil {
				transactions = append(transactions, vertex.Txs...)
			}
		}
	} else if len(block.Data) > 0 {
		var tx types.Transaction
		if json.Unmarshal(block.Data, &tx) == nil {
			transactions = append(transactions, &tx)
		}
	}
	for _, tx := range transactions {
		if tx == nil {
			continue
		}
		if intent := e.executeTx(tx, block); intent != nil {
			material.Reconfigs = cloneReceiptReconfigs([]types.ReconfigData{*intent})
			break // The original executor admits one intent per ordered block.
		}
	}
	return material, nil
}

func executorRecoveryBlock(receipt ExecutorReceipt) (*types.Block, error) {
	if receipt.RecoveryMaterial == nil {
		return nil, ErrApplicationReceiptMissing
	}
	var block types.Block
	if err := json.Unmarshal(receipt.RecoveryMaterial.BlockJSON, &block); err != nil {
		return nil, err
	}
	if receipt.Disposition == ReceiptDispositionDeterministicNoOp {
		// This typed carrier is captured before the original empty effect. Its
		// identity is the orderer's no-op hash, rather than a proposal block hash.
		domain := receipt.RecoveryMaterial.OriginalDomain
		data, _ := EncodeReferenceBatchInput(nil)
		expected := types.Block{DeploymentVersion: domain.DeploymentVersion, ConfigID: domain.ConfigID, Epoch: domain.Epoch, LaneID: domain.Lane,
			Height: receipt.BlockHeight, Hash: ComputeOrderedNoOpHash(receipt.Rank, domain.Lane, receipt.BlockHeight), Data: data}
		encoded, _ := json.Marshal(expected)
		if domain.Validate() != nil || !bytes.Equal(encoded, receipt.RecoveryMaterial.BlockJSON) || !bytes.Equal(expected.Hash, receipt.BlockHash) ||
			len(receipt.RecoveryMaterial.VerticesJSON) != 0 || len(receipt.RecoveryMaterial.Reconfigs) != 0 || len(receipt.PendingReconfigs) != 0 {
			return nil, ErrApplicationReceiptConflict
		}
		return &block, nil
	}
	if block.Height != receipt.BlockHeight || !bytes.Equal(block.Hash, receipt.BlockHash) || !bytes.Equal(block.ComputeHash(), receipt.BlockHash) {
		return nil, fmt.Errorf("%w: recovery carrier differs from original ordered task", ErrApplicationReceiptConflict)
	}
	if len(receipt.RecoveryMaterial.Reconfigs) > 1 {
		return nil, fmt.Errorf("%w: recovery carrier has multiple admitted intents", ErrApplicationReceiptConflict)
	}
	var transactions []*types.Transaction
	if len(block.Payload) > 0 {
		var vertices []*types.Vertex
		if err := json.Unmarshal(receipt.RecoveryMaterial.VerticesJSON, &vertices); err != nil {
			return nil, err
		}
		if len(vertices) != len(block.Payload) {
			return nil, ErrApplicationReceiptConflict
		}
		if original, present, err := fullProposalVertices(&block); present || err != nil {
			if err != nil {
				return nil, err
			}
			encoded, encodeErr := json.Marshal(original)
			if encodeErr != nil || !bytes.Equal(encoded, receipt.RecoveryMaterial.VerticesJSON) ||
				verifyFullProposalAuthors(&block, receipt.RecoveryMaterial.OriginalValidatorSet) != nil {
				return nil, ErrApplicationReceiptConflict
			}
		}
		for i, certificate := range block.Payload {
			vertex := vertices[i]
			if certificate == nil {
				if vertex != nil {
					return nil, ErrApplicationReceiptConflict
				}
				continue
			}
			if vertex == nil || vertex.Hash != certificate.VertexHash || vertex.Epoch != certificate.Epoch || vertex.Round != certificate.Round {
				return nil, ErrApplicationReceiptConflict
			}
			transactions = append(transactions, vertex.Txs...)
		}
	} else if len(block.Data) > 0 {
		var tx types.Transaction
		if json.Unmarshal(block.Data, &tx) == nil {
			transactions = append(transactions, &tx)
		}
	}
	for _, intent := range receipt.RecoveryMaterial.Reconfigs {
		found := false
		for _, tx := range transactions {
			if tx == nil || tx.Type != types.TxTypeReconfig {
				continue
			}
			var data types.ReconfigData
			if json.Unmarshal(tx.Payload, &data) == nil && receiptReconfigsEqual([]types.ReconfigData{intent}, []types.ReconfigData{data}) {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("%w: admitted intent is absent from original carrier", ErrApplicationReceiptConflict)
		}
	}
	return &block, nil
}

// The original configuration is retained before the effect. Restoring an
// application marker checks this local binding; installation additionally
// checks it against the complete durable activation chain.
func executorOriginalRecoveryValidators(receipt ExecutorReceipt, block *types.Block, fallback *types.ValidatorSet) (*types.ValidatorSet, error) {
	validators := fallback
	if receipt.RecoveryMaterial != nil && receipt.RecoveryMaterial.OriginalValidatorSet != nil {
		validators = receipt.RecoveryMaterial.OriginalValidatorSet
		domain := types.SigningDomain{DeploymentVersion: block.DeploymentVersion, ConfigID: block.ConfigID, Epoch: block.Epoch, Lane: block.LaneID}
		if !receipt.RecoveryMaterial.OriginalDomain.Equal(domain) {
			return nil, ErrApplicationReceiptConflict
		}
	}
	if validators == nil || !bytes.Equal(receipt.ValidatorDigest, executorValidatorDigest(validators)) || !bytes.Equal(receipt.InstalledDomainDigest, executorInstalledDomainDigest(block, validators)) {
		return nil, fmt.Errorf("%w: recovery requires the original certified configuration", ErrApplicationReceiptConflict)
	}
	return validators.Copy(), nil
}

// recoverCompletedPreparedApplications reconciles only independent, completed
// application receipts. It never calls PrepareOrdered or CompareAndApply, never
// advances the executor root, and never installs a configuration or releases a
// voting fence. An old receipt without original material remains ambiguous.
func recoverCompletedPreparedApplications(application DurableApplication, store ReceiptStore, receipts []ExecutorReceipt, originalValidators *types.ValidatorSet) ([]ExecutorReceipt, error) {
	if application == nil {
		return receipts, nil
	}
	result := make([]ExecutorReceipt, len(receipts))
	copy(result, receipts)
	for i, receipt := range receipts {
		if receipt.Status != ReceiptPrepared || receipt.ExecutionApplied || preparedNoOpReceipt(receipt) || receipt.RecoveryMaterial == nil {
			continue
		}
		block, err := executorRecoveryBlock(receipt)
		if err != nil {
			return nil, err
		}
		if _, err := executorOriginalRecoveryValidators(receipt, block, originalValidators); err != nil {
			return nil, err
		}
		if len(receipt.ApplicationReceiptDigest) == 0 {
			continue
		}
		actual, err := application.Recover(applicationReceiptForPrepared(receipt))
		if err != nil {
			return nil, err
		}
		if actual.Status == ApplicationReceiptPrepared {
			continue
		}
		actual, err = validateApplicationReceiptForExecutor(actual, receipt.Rank, block, receipt.PreStateRoot, true)
		if err != nil {
			return nil, err
		}
		recovered := cloneExecutorReceipt(receipt)
		recovered.ExecutionApplied = true
		recovered.PostStateRoot = append([]byte(nil), actual.PostStateRoot...)
		recovered.ApplicationReceiptDigest = append([]byte(nil), actual.ReceiptDigest...)
		if actual.Status != ApplicationReceiptRejected {
			recovered.PendingReconfigs = cloneReceiptReconfigs(receipt.RecoveryMaterial.Reconfigs)
		} else {
			recovered.Status = ReceiptRejected
			recovered.Disposition = ReceiptDispositionDeterministicNoOp
			recovered.FailureClass = actual.FailureClass
			recovered.FailureCode = actual.FailureCode
		}
		recovered = recovered.WithDigest()
		if err := store.AppendReceipt(recovered); err != nil {
			return nil, err
		}
		result[i] = recovered
	}
	return result, nil
}
