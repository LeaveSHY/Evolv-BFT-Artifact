package reconfig

import (
	"bytes"
	"fmt"
	"sort"

	"evolvbft/evolvbft/types"
)

func attemptEvidenceByLane(material transitionAttemptMaterial) (map[uint64]LaneActivationEvidence, error) {
	lanes := make(map[uint64]LaneActivationEvidence, len(material.Request.Lanes))
	for _, evidence := range material.Evidence.Lanes {
		if _, duplicate := lanes[evidence.Lane]; duplicate || !setContains(material.Request.Lanes, evidence.Lane) {
			return nil, ErrTransitionJournalConflict
		}
		lanes[evidence.Lane] = evidence
	}
	if len(lanes) != len(material.Request.Lanes) {
		return nil, ErrTransitionJournalConflict
	}
	return lanes, nil
}

// A new material attempt can repair authentication evidence, but it cannot
// select another task, predecessor, coordination value or installation value.
func validateAttemptRetryValues(previous, next transitionAttemptMaterial) error {
	if activationRequestDigest(previous.Request) != activationRequestDigest(next.Request) ||
		!bytes.Equal(previous.Evidence.AuthorityState, next.Evidence.AuthorityState) ||
		!sameBudget(previous.Evidence.Budget, next.Evidence.Budget) ||
		!sameRetirementCertificates(previous.Evidence.IdentityRetirements, next.Evidence.IdentityRetirements) {
		return ErrTransitionJournalConflict
	}
	before, err := attemptEvidenceByLane(previous)
	if err != nil {
		return err
	}
	after, err := attemptEvidenceByLane(next)
	if err != nil {
		return err
	}
	oldCuts, err := certifiedLaneCutsFromEvidence(previous.Request, before)
	if err != nil {
		return err
	}
	newCuts, err := certifiedLaneCutsFromEvidence(next.Request, after)
	if err != nil {
		return err
	}
	oldPayload, err := CanonicalMembershipTransitionBytes(previous.Request, previous.Evidence.AuthorityState, oldCuts)
	if err != nil {
		return err
	}
	newPayload, err := CanonicalMembershipTransitionBytes(next.Request, next.Evidence.AuthorityState, newCuts)
	if err != nil || !bytes.Equal(oldPayload, newPayload) {
		return ErrTransitionJournalConflict
	}
	transition := Transition{Version: next.Request.TransitionVersion, OldConfigID: next.Request.OldConfigID, NewConfigID: next.Request.NewConfigID, OldMembers: next.Request.OldMembers, NewMembers: next.Request.NewMembers}
	transitionDigest := CanonicalTransitionDigest(transition)
	for _, lane := range previous.PreviousByLane {
		found := false
		for _, candidate := range next.PreviousByLane {
			if candidate.Lane == lane.Lane {
				found = sameInstalledConfiguration(lane.Installed, candidate.Installed)
			}
		}
		if !found {
			return ErrTransitionJournalConflict
		}
		newBridge := after[lane.Lane].Preparation.Bridge
		newPrepare, oldDecision := newBridge.NewPrepareQC, after[lane.Lane].OldDecisionQC
		// Derive the required bridge value from the original ordered request.
		// An unauthenticated claim in the rejected bridge is not a frozen value.
		if newPrepare.ConfigID != next.Request.NewConfigID || newPrepare.Height != oldDecision.Height ||
			newPrepare.Purpose != types.SigningPurposeBridge || !bytes.Equal(newPrepare.Digest, transitionDigest[:]) ||
			!bytes.Equal(newBridge.LockDigest, oldDecision.Digest) {
			return ErrTransitionJournalConflict
		}
	}
	return nil
}

func validateRecoverableJournalRetry(previous, next TransitionStateRecord) error {
	if previous.FormatVersion != transitionJournalRecoveryFormatVersion || next.FormatVersion != transitionJournalRecoveryFormatVersion ||
		previous.Irreversible || next.Irreversible || len(previous.RecoveryHandoff) != 0 ||
		!bytes.Equal(previous.OldInstalledDigest, next.OldInstalledDigest) || !bytes.Equal(previous.AnchorDigest, next.AnchorDigest) {
		return ErrTransitionJournalConflict
	}
	before, err := decodeTransitionAttempt(previous.RecoveryMaterial)
	if err != nil {
		return err
	}
	after, err := decodeTransitionAttempt(next.RecoveryMaterial)
	if err != nil {
		return err
	}
	if err := validateAttemptRetryValues(before, after); err != nil {
		return err
	}
	if len(previous.RecoveryGBC) != 0 && (!bytes.Equal(previous.RecoveryGBC, next.RecoveryGBC) || !bytes.Equal(previous.GBCDigest, next.GBCDigest)) {
		return ErrTransitionJournalConflict
	}
	return nil
}

// All lanes are checked before the first abort append. If an append fails,
// already aborted lanes remain durable and the next recovery finishes this
// same abort before obtaining new material or advancing its generation.
func (c *CertifiedActivationCoordinator) abortRecoverableAttemptLocked(vector transitionJournalVector, request ActivationRequest) error {
	if !vector.present || len(vector.records) == 0 {
		return ErrTransitionJournalInvalid
	}
	var representative TransitionStateRecord
	for _, record := range vector.records {
		if record.Irreversible || len(record.RecoveryHandoff) != 0 ||
			(record.State != TransitionJournalPending && record.State != TransitionJournalAnchored && record.State != TransitionJournalAborted) {
			return ErrTransitionJournalRecoveryRequired
		}
		representative = record
	}
	material, err := decodeTransitionAttempt(representative.RecoveryMaterial)
	if err != nil {
		return err
	}
	if activationRequestDigest(material.Request) != activationRequestDigest(request) || !sameSet(request.Lanes, mapKeys(c.installedByLane)) {
		return ErrTransitionJournalConflict
	}
	durable, err := c.store.Load()
	if err != nil {
		return err
	}
	if durable != nil && durable.Request.TransitionVersion >= request.TransitionVersion {
		return ErrTransitionJournalInstalled
	}
	previous := make(map[uint64]InstalledConfiguration, len(material.PreviousByLane))
	for _, lane := range material.PreviousByLane {
		if !sameInstalledConfiguration(lane.Installed, c.installedByLane[lane.Lane]) {
			return ErrTransitionJournalConflict
		}
		previous[lane.Lane] = lane.Installed
	}
	evidence, err := attemptEvidenceByLane(material)
	if err != nil {
		return err
	}
	gbc, saved, err := savedAttemptGBC(vector)
	if err != nil {
		return err
	}
	lanes := append([]uint64(nil), request.Lanes...)
	sort.Slice(lanes, func(i, j int) bool { return lanes[i] < lanes[j] })
	for _, lane := range lanes {
		record, exists := vector.records[lane]
		if !exists {
			// A prior failed Pending write can leave a lane without this attempt.
			// First publish the same complete attempt, then abort it.
			tx := cloneTransition(representative.Transition)
			tx.OldDecisionQC = cloneDecisionCertificate(evidence[lane].OldDecisionQC)
			certificate := attemptJournalCertificate(request, previous[lane], tx, evidence[lane].Preparation.Bridge.NewPrepareQC.Domain, representative.RecoveryMaterial, representative.Generation, representative.RetryGeneration)
			if saved {
				if err := saveAttemptGBC(&certificate, gbc); err != nil {
					return err
				}
			}
			if err := c.appendTransitionJournalStateLocked(lane, TransitionJournalPending, certificate); err != nil {
				return fmt.Errorf("reconfig: lane %d incomplete attempt before abort: %w", lane, err)
			}
			record = transitionJournalRecordOf(TransitionJournalPending, certificate)
		}
		if record.State == TransitionJournalAborted {
			continue
		}
		if err := c.appendTransitionJournalStateLocked(lane, TransitionJournalAborted, transitionJournalCertificateOfRecord(record)); err != nil {
			return fmt.Errorf("reconfig: lane %d original attempt abort: %w", lane, err)
		}
	}
	return nil
}

func transitionJournalVectorHasAbort(vector transitionJournalVector) bool {
	for _, record := range vector.records {
		if record.State == TransitionJournalAborted {
			return true
		}
	}
	return false
}
