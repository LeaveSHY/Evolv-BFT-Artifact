package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type certificateVerificationContext struct {
	domain     types.SigningDomain
	validators *types.ValidatorSet
	leaderHash []byte
	registry   *crypto.KeyRegistry
	legacyKeys bool
}

func (e *Engine) certificateVerificationSnapshot() certificateVerificationContext {
	e.mu.RLock()
	defer e.mu.RUnlock()
	context := certificateVerificationContext{
		domain:     e.signingDomain(e.currentEpoch, 0, e.instanceID),
		registry:   e.keyRegistry,
		legacyKeys: e.allowLegacyExperimentKeys,
	}
	if e.valSet != nil {
		context.validators = e.valSet.Copy()
		context.domain.ConfigID = context.validators.Epoch
		context.leaderHash = append([]byte(nil), context.validators.Hash()...)
	}
	return context
}

func (e *Engine) verifyCertificatePayload(context certificateVerificationContext, signerID uint64, purpose types.SigningPurpose, payload, signature []byte) bool {
	if context.registry != nil {
		return context.registry.VerifyHistorical(context.domain, purpose, payload, types.DomainSignature{
			SignerID: signerID, Domain: context.domain, Purpose: purpose,
			Signature: append([]byte(nil), signature...),
		})
	}
	if !context.legacyKeys || context.domain.Validate() != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	validator := context.validators.Validators[signerID]
	return validator != nil && len(validator.PublicKey) == ed25519.PublicKeySize &&
		ed25519.Verify(validator.PublicKey, payload, signature)
}

func (context certificateVerificationContext) acceptsDeploymentVersion(version uint64) bool {
	return version == context.domain.DeploymentVersion ||
		(version == 0 && context.legacyKeys && context.registry == nil)
}

func (context certificateVerificationContext) deploymentWrappersMatch(wrapper, inner uint64) bool {
	return wrapper == inner || (wrapper == 0 && inner == context.domain.DeploymentVersion &&
		context.legacyKeys && context.registry == nil)
}

type verifiedProposalEntryTC struct {
	certificate *types.TimeoutCertificate
	context     certificateVerificationContext
}

func (e *Engine) verifyProposalEntryTC(tc *types.TimeoutCertificate, leaderHash []byte) *verifiedProposalEntryTC {
	context := e.certificateVerificationSnapshot()
	entry := cloneEntryTimeoutCertificate(tc)
	if !bytes.Equal(leaderHash, context.leaderHash) || !e.verifyTCWithContext(entry, context) {
		return nil
	}
	// Retained entry material follows the same HighestQC checks as a received
	// NewView. An outer product or timeout quorum cannot authenticate that QC.
	if high := entry.HighestQC; high != nil {
		if !context.deploymentWrappersMatch(entry.DeploymentVersion, high.DeploymentVersion) ||
			high.Epoch != entry.Epoch || high.ConfigID != entry.ConfigID || high.Lane != entry.Lane ||
			high.GetViewID().Cmp(entry.GetViewID()) > 0 || !e.verifyQCWithContext(high, context) {
			return nil
		}
	}
	return &verifiedProposalEntryTC{certificate: entry, context: context}
}

func (e *Engine) installVerifiedProposalEntryTC(proof *verifiedProposalEntryTC) bool {
	if proof == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.valSet == nil || e.pacemaker == nil ||
		e.keyRegistry != proof.context.registry || e.allowLegacyExperimentKeys != proof.context.legacyKeys ||
		!e.signingDomain(e.currentEpoch, e.valSet.Epoch, e.instanceID).Equal(proof.context.domain) ||
		!bytes.Equal(e.valSet.Hash(), proof.context.leaderHash) ||
		!proof.certificate.GetViewID().Succ().Equal(e.pacemaker.GetCurrentViewID()) {
		return false
	}
	// The pacemaker has its own lock and may advance after this observation.
	// Consumption rechecks the complete target in a fresh proposal snapshot.
	e.proposalEntryTC = cloneEntryTimeoutCertificate(proof.certificate)
	return true
}

func (e *Engine) restoreProposalEntryTC(tc *types.TimeoutCertificate, leaderHash []byte) bool {
	return e.installVerifiedProposalEntryTC(e.verifyProposalEntryTC(tc, leaderHash))
}

func (e *Engine) newQCBackedNewViewMessage(qc *types.QuorumCertificate) *types.Message {
	if qc == nil {
		return nil
	}
	leaderHash := e.leaderSetHashForConfigID(qc.ConfigID)
	if len(leaderHash) == 0 {
		return nil
	}
	target := qc.GetViewID().Succ()
	legacy, _ := target.Uint64()
	return &types.Message{
		Type: types.MsgNewView, SenderID: e.nodeID, View: legacy, ViewID: target,
		DeploymentVersion: qc.DeploymentVersion, Epoch: qc.Epoch, ConfigID: qc.ConfigID,
		Lane: qc.Lane, Instance: qc.Lane, BarrierView: legacy, BarrierViewID: target,
		LeaderSetHash: append([]byte(nil), leaderHash...), QC: qc.Clone(),
	}
}

func cloneEntryTimeoutCertificate(tc *types.TimeoutCertificate) *types.TimeoutCertificate {
	if tc == nil {
		return nil
	}
	copyTC := *tc
	copyTC.HighestQC = tc.HighestQC.Clone()
	copyTC.Signatures = make(map[uint64][]byte, len(tc.Signatures))
	for id, signature := range tc.Signatures {
		copyTC.Signatures[id] = append([]byte(nil), signature...)
	}
	copyTC.TimeoutVotes = make(map[uint64]types.TimeoutVote, len(tc.TimeoutVotes))
	for id, vote := range tc.TimeoutVotes {
		vote.HighestQC = vote.HighestQC.Clone()
		vote.Signature = append([]byte(nil), vote.Signature...)
		vote.PreparedDigest = append([]byte(nil), vote.PreparedDigest...)
		copyTC.TimeoutVotes[id] = vote
	}
	return &copyTC
}

func sameProposalEntrySnapshot(left, right proposalSnapshot) bool {
	if !left.viewID.Equal(right.viewID) || left.epoch != right.epoch || left.configID != right.configID ||
		left.deploymentVersion != right.deploymentVersion || !bytes.Equal(left.parentHash, right.parentHash) ||
		!bytes.Equal(left.leaderSetHash, right.leaderSetHash) || !sameProposalEntryTC(left.entryTC, right.entryTC) {
		return false
	}
	if left.highQC == nil || right.highQC == nil {
		return left.highQC == nil && right.highQC == nil
	}
	return left.highQC.GetViewID().Equal(right.highQC.GetViewID()) &&
		bytes.Equal(left.highQC.CanonicalBeaconDigest(), right.highQC.CanonicalBeaconDigest())
}

func sameProposalEntryTC(left, right *types.TimeoutCertificate) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	leftBytes, leftErr := json.Marshal(left)
	rightBytes, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBytes, rightBytes)
}

func (e *Engine) proposalEntryReady(snapshot proposalSnapshot) bool {
	if snapshot.highQC == nil {
		return e.allowLegacyExperimentKeys && snapshot.viewID.Equal(types.ViewIDFromUint64(1))
	}
	if snapshot.highQC.GetViewID().IsZero() && snapshot.viewID.Equal(types.ViewIDFromUint64(1)) {
		_, err := e.verifyProposalJustify(e.buildProposalBlockWithSnapshot(nil, snapshot))
		return err == nil
	}
	if e.verifyQC(snapshot.highQC) && snapshot.highQC.GetViewID().Succ().Equal(snapshot.viewID) {
		return true
	}
	entry := snapshot.entryTC
	return entry != nil && entry.GetViewID().Succ().Equal(snapshot.viewID) && e.verifyTC(entry)
}

func (e *Engine) verifyNewViewProduct(wire []byte) *verifiedNewViewProduct {
	message, err := types.DecodeMessage(wire)
	if err != nil || message.SenderID != e.nodeID {
		return nil
	}
	if _, err := newViewNotificationKind(message); err != nil {
		return nil
	}
	input, err := message.SigningBytes()
	if err != nil || !e.verifyConsensusPayload(message.SenderID, types.SigningPurposeNewView,
		notificationDomain(message), input, message.Signature, true) {
		return nil
	}
	return &verifiedNewViewProduct{wire: append([]byte(nil), wire...)}
}

func (e *Engine) notificationStoreError(err error) error {
	if err != nil && !errors.Is(err, ErrStaleNewViewNotification) &&
		!errors.Is(err, ErrConflictingNewViewNotification) && !errors.Is(err, ErrInvalidNewViewNotification) {
		e.setConsensusSafetyFailure(err)
	}
	return err
}

func (e *Engine) retainedNewViewWire(message *types.Message) ([]byte, error) {
	store, ok := e.consensusSafetyStore.(ConsensusNotificationStore)
	if !ok {
		return nil, e.notificationStoreError(errors.New("hotstuff: durable notification store is unavailable"))
	}
	record, err := store.PrepareNewViewNotification(message)
	if err != nil {
		return nil, e.notificationStoreError(err)
	}
	retained, err := newViewNotificationMessage(record)
	if err != nil {
		return nil, e.notificationStoreError(err)
	}
	if len(record.SignedWire) != 0 {
		if e.verifyNewViewProduct(record.SignedWire) == nil {
			return nil, e.notificationStoreError(errors.New("hotstuff: retained new-view signature is invalid"))
		}
		*message = *retained
		if e.originalHistory != nil {
			if err := e.originalHistory.Remember("message", record.SignedWire); err != nil {
				return nil, e.notificationStoreError(err)
			}
		}
		return append([]byte(nil), record.SignedWire...), nil
	}
	// The first signer is re-authorized, including after intent-only recovery.
	// The retained input cannot grant permission after a key or domain fence.
	signature, err := e.signConsensusPayload(types.SigningPurposeNewView, notificationDomain(retained), record.SigningInput)
	if err != nil {
		return nil, err
	}
	retained.Signature = signature
	wire, err := types.EncodeMessage(retained)
	if err != nil {
		return nil, err
	}
	proof := e.verifyNewViewProduct(wire)
	if proof == nil {
		return nil, errors.New("hotstuff: generated new-view product failed actual signature verification")
	}
	finished, err := store.CompleteNewViewNotification(wire, proof)
	if err != nil {
		return nil, e.notificationStoreError(err)
	}
	actual, err := types.DecodeMessage(finished.SignedWire)
	if err != nil {
		return nil, e.notificationStoreError(err)
	}
	*message = *actual
	if e.originalHistory != nil {
		if err := e.originalHistory.Remember("message", finished.SignedWire); err != nil {
			return nil, e.notificationStoreError(err)
		}
	}
	return append([]byte(nil), finished.SignedWire...), nil
}

func (e *Engine) validNewViewAnnouncement(message *types.Message) bool {
	kind, err := newViewNotificationKind(message)
	if err != nil || message.SenderID != e.nodeID || message.Instance != e.instanceID ||
		message.Lane != e.instanceID || message.Epoch != e.currentEpochSnapshot() ||
		message.ConfigID != e.currentConfigIDSnapshot() || message.DeploymentVersion != e.deploymentVersion ||
		!message.GetBarrierViewID().Equal(message.GetViewID()) ||
		!bytes.Equal(message.LeaderSetHash, e.leaderSetHashSnapshot()) {
		return false
	}
	if kind == NewViewQCNotification {
		return e.verifyQC(message.QC) && message.GetViewID().Equal(message.QC.GetViewID().Succ())
	}
	return e.verifyTC(message.TC) && message.GetViewID().Equal(message.TC.GetViewID().Succ())
}

func (e *Engine) publishNewViewNotification(message *types.Message) error {
	if !e.validNewViewAnnouncement(message) {
		return ErrInvalidNewViewNotification
	}
	wire, err := e.retainedNewViewWire(message)
	if err != nil {
		return err
	}
	if message.TC != nil {
		// Restore only the exact validated local entry evidence. A saved
		// intent or arbitrary high QC alone never grants timeout readiness.
		e.restoreProposalEntryTC(message.TC, message.LeaderSetHash)
	}
	if e.network == nil {
		return errors.New("hotstuff: notification transport is unavailable; signed product retained")
	}
	// Publication is outside all state/store locks. Success is not a receipt
	// and cannot erase the durable obligation or change the cached bytes.
	return e.network.PublishTopic(e.consensusTopic, wire)
}

func (e *Engine) retryNextNewViewNotification() {
	if e.network == nil || !e.ConsensusSafetyReady() {
		return
	}
	store, ok := e.consensusSafetyStore.(ConsensusNotificationStore)
	if !ok {
		return
	}
	domain := e.signingDomain(e.currentEpochSnapshot(), e.currentConfigIDSnapshot(), e.instanceID)
	records, err := store.NewViewNotifications(domain)
	if err != nil {
		e.notificationStoreError(err)
		return
	}
	if len(records) == 0 {
		return
	}
	record := records[e.nextNotificationRetryIndex(len(records))]
	message, err := newViewNotificationMessage(record)
	if err != nil {
		e.notificationStoreError(err)
		return
	}
	if err := e.publishNewViewNotification(message); err != nil {
		logger.Error("Retained new-view notification retry: %v", err)
	}
	if e.ConsensusSafetyReady() && message.GetViewID().Equal(e.pacemaker.GetCurrentViewID()) {
		// A recovered entry may arrive after its pending input. Recheck the
		// ordinary proposal guard only after store and engine locks are released.
		e.tryPropose()
	}
}

func (e *Engine) nextNotificationRetryIndex(count int) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if count <= 0 {
		return -1
	}
	// Freeze each finite sweep's end. A growing tail cannot stop the cursor
	// returning to an old prepared or ready obligation on its next sweep.
	if e.notificationSweepEnd == 0 || e.notificationSweepEnd > count || e.notificationCursor >= e.notificationSweepEnd {
		e.notificationCursor = 0
		e.notificationSweepEnd = count
	}
	index := e.notificationCursor
	e.notificationCursor++
	if e.notificationCursor == e.notificationSweepEnd {
		e.notificationCursor = 0
		e.notificationSweepEnd = 0
	}
	return index
}

func notificationRecoveryView(state *ConsensusSafetyState, baseline types.ViewID) types.ViewID {
	if state == nil {
		return baseline
	}
	for _, record := range state.NewViewNotifications {
		if record != nil && record.ViewID.Cmp(baseline) > 0 {
			baseline = record.ViewID
		}
	}
	return baseline
}
