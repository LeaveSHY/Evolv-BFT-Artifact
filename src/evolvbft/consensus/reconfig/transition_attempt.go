package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"

	"evolvbft/evolvbft/types"
)

const transitionJournalRecoveryFormatVersion uint64 = 2

// HandoffStarted is durable before asking any signer to close its old domain.
// It is journal-only; it does not grant successor voting authority.
const TransitionJournalHandoffStarted TransitionJournalState = 7

// transitionAttemptMaterial contains only public authentication material. The
// request's rank and block hash refer to the original executor/orderer carrier.
// Journaling it does not replace the coordinator's certificate verification.
type transitionAttemptMaterial struct {
	Version        uint64                   `json:"version"`
	Request        ActivationRequest        `json:"request"`
	Evidence       ActivationEvidenceBundle `json:"evidence"`
	PreviousByLane []attemptPreviousLane    `json:"previous_by_lane"`
}

type attemptPreviousLane struct {
	Lane      uint64                 `json:"lane"`
	Installed InstalledConfiguration `json:"installed"`
}

func decodeAttemptObject(raw []byte, target any) error {
	if err := scanTransitionJournalJSON(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("%w: trailing recovery material", ErrTransitionJournalInvalid)
	}
	return nil
}

func decodeTransitionAttempt(raw []byte) (transitionAttemptMaterial, error) {
	var material transitionAttemptMaterial
	if err := decodeAttemptObject(raw, &material); err != nil {
		return material, err
	}
	if material.Version != transitionJournalRecoveryFormatVersion {
		return material, fmt.Errorf("%w: unsupported attempt format", ErrTransitionJournalInvalid)
	}
	if err := material.Request.Validate(); err != nil {
		return material, err
	}
	digest := activationRequestDigest(material.Request)
	if !bytes.Equal(material.Evidence.RequestDigest, digest[:]) || len(material.Evidence.AuthorityState) == 0 || len(material.Evidence.Lanes) != len(material.Request.Lanes) || len(material.PreviousByLane) != len(material.Request.Lanes) {
		return material, fmt.Errorf("%w: incomplete original attempt", ErrTransitionJournalInvalid)
	}
	seen := make(map[uint64]bool)
	for _, lane := range material.PreviousByLane {
		if seen[lane.Lane] || !setContains(material.Request.Lanes, lane.Lane) || lane.Installed.Domain.Lane != lane.Lane || lane.Installed.ID != material.Request.OldConfigID {
			return material, fmt.Errorf("%w: original predecessor lanes differ", ErrTransitionJournalInvalid)
		}
		seen[lane.Lane] = true
	}
	return material, nil
}

func setContains(values []uint64, value uint64) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func validateAttemptCertificate(c TransitionJournalCertificate) error {
	if len(c.RecoveryMaterial) == 0 {
		if len(c.RecoveryGBC) != 0 || len(c.RecoveryHandoff) != 0 {
			return fmt.Errorf("%w: recovery progress lacks original material", ErrTransitionJournalInvalid)
		}
		return nil
	}
	material, err := decodeTransitionAttempt(c.RecoveryMaterial)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(c.RecoveryMaterial)
	if !bytes.Equal(c.EvidenceDigest, digest[:]) || material.Request.TransitionVersion != c.Transition.Version || material.Request.OldConfigID != c.Transition.OldConfigID || material.Request.NewConfigID != c.Transition.NewConfigID || !sameSet(material.Request.OldMembers, c.Transition.OldMembers) || !sameSet(material.Request.NewMembers, c.Transition.NewMembers) {
		return fmt.Errorf("%w: attempt identity differs from journal", ErrTransitionJournalInvalid)
	}
	var previous *InstalledConfiguration
	for _, lane := range material.PreviousByLane {
		if lane.Lane == c.Domain.Lane {
			copy := lane.Installed
			previous = &copy
		}
	}
	if previous == nil || previous.Domain != c.Domain || !bytes.Equal(installedConfigurationDigest(*previous), c.OldInstalledDigest) {
		return fmt.Errorf("%w: attempt predecessor differs from journal", ErrTransitionJournalInvalid)
	}
	if len(c.RecoveryGBC) != 0 {
		var certificate GBCCommitCertificate
		if err := decodeAttemptObject(c.RecoveryGBC, &certificate); err != nil {
			return err
		}
		digest := gbcCommitCertificateDigest(certificate)
		if !bytes.Equal(c.GBCDigest, digest[:]) || !bytes.Equal(c.AnchorDigest, certificate.PayloadDigest) || certificate.ConfigID != c.Transition.NewConfigID {
			return fmt.Errorf("%w: saved coordination certificate differs", ErrTransitionJournalInvalid)
		}
	}
	if len(c.RecoveryHandoff) != 0 {
		var certificate HandoffFenceCertificate
		if err := decodeAttemptObject(c.RecoveryHandoff, &certificate); err != nil {
			return err
		}
		payload, err := types.HandoffFenceStatementSigningBytes(certificate.Statement)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(payload)
		if !bytes.Equal(c.HandoffDigest, digest[:]) || certificate.Statement.OldDomain != c.Domain || certificate.Statement.NewDomain != c.NewDomain {
			return fmt.Errorf("%w: saved handoff certificate differs", ErrTransitionJournalInvalid)
		}
	}
	return nil
}

func recoverableJournalIrreversible(state TransitionJournalState) bool {
	return state == TransitionJournalHandoffStarted || state == TransitionJournalPrepared || state == TransitionJournalInstalled || state == TransitionJournalRecoveryRequired
}

func validateRecoverableJournalProgression(previous, next TransitionJournalRecord) error {
	if !transitionJournalIdentityEqual(previous, next) || previous.Generation != next.Generation || previous.RetryGeneration != next.RetryGeneration || !bytes.Equal(previous.RecoveryMaterial, next.RecoveryMaterial) || !bytes.Equal(previous.EvidenceDigest, next.EvidenceDigest) || !bytes.Equal(previous.OldInstalledDigest, next.OldInstalledDigest) || !bytes.Equal(previous.AnchorDigest, next.AnchorDigest) {
		return ErrTransitionJournalConflict
	}
	// A once-published object cannot be replaced, even by another valid certificate.
	for _, pair := range [][2][]byte{{previous.GBCDigest, next.GBCDigest}, {previous.HandoffDigest, next.HandoffDigest}, {previous.RecoveryGBC, next.RecoveryGBC}, {previous.RecoveryHandoff, next.RecoveryHandoff}} {
		if len(pair[0]) != 0 && !bytes.Equal(pair[0], pair[1]) {
			return ErrTransitionJournalConflict
		}
	}
	if previous.Irreversible && !next.Irreversible {
		return ErrTransitionJournalRecoveryRequired
	}
	allowed := previous.State == next.State
	switch previous.State {
	case TransitionJournalPending:
		allowed = allowed || next.State == TransitionJournalAnchored || next.State == TransitionJournalAborted || next.State == TransitionJournalRecoveryRequired
	case TransitionJournalAnchored:
		allowed = allowed || next.State == TransitionJournalHandoffStarted || next.State == TransitionJournalAborted || next.State == TransitionJournalRecoveryRequired
	case TransitionJournalHandoffStarted:
		allowed = allowed || next.State == TransitionJournalPrepared || next.State == TransitionJournalRecoveryRequired
	case TransitionJournalPrepared:
		allowed = allowed || next.State == TransitionJournalInstalled || next.State == TransitionJournalRecoveryRequired
	case TransitionJournalInstalled, TransitionJournalAborted, TransitionJournalRecoveryRequired:
	}
	if !allowed {
		return ErrTransitionJournalInvalidState
	}
	return nil
}

func (c *CertifiedActivationCoordinator) originalAttemptBytes(request ActivationRequest, evidence ActivationEvidenceBundle) ([]byte, error) {
	material := transitionAttemptMaterial{Version: transitionJournalRecoveryFormatVersion, Request: cloneActivationRequest(request), Evidence: evidence}
	for _, lane := range request.Lanes {
		material.PreviousByLane = append(material.PreviousByLane, attemptPreviousLane{Lane: lane, Installed: cloneConfig(c.installedByLane[lane])})
	}
	raw, err := json.Marshal(material)
	if err != nil {
		return nil, err
	}
	_, err = decodeTransitionAttempt(raw)
	return raw, err
}

// selectRecoverableJournalVector accepts a partially written v2 vector only
// when its complete immutable attempt names exactly the configured lane set.
// Older installed frames remain in snapshots for certified history recovery.
func (c *CertifiedActivationCoordinator) selectRecoverableJournalVector(vector transitionJournalVector) (transitionJournalVector, bool, error) {
	var newest *TransitionStateRecord
	for _, record := range vector.records {
		if newest == nil || record.Transition.Version > newest.Transition.Version || (record.Transition.Version == newest.Transition.Version && record.Generation > newest.Generation) {
			copy := record
			newest = &copy
		}
	}
	if newest == nil || len(newest.RecoveryMaterial) == 0 {
		return vector, false, nil
	}
	material, err := decodeTransitionAttempt(newest.RecoveryMaterial)
	if err != nil || !sameSet(material.Request.Lanes, mapKeys(c.installedByLane)) {
		return vector, false, fmt.Errorf("%w: recoverable attempt lane coverage", ErrTransitionJournalConflict)
	}
	current := make(map[uint64]TransitionStateRecord)
	for lane, record := range vector.records {
		if record.Transition.Version < newest.Transition.Version {
			if record.State != TransitionJournalInstalled || record.Transition.Version+1 != newest.Transition.Version {
				return vector, false, ErrTransitionJournalConflict
			}
			continue
		}
		if record.Generation < newest.Generation {
			if record.State != TransitionJournalAborted || record.Generation == ^uint64(0) || record.RetryGeneration == ^uint64(0) ||
				record.Generation+1 != newest.Generation || record.RetryGeneration+1 != newest.RetryGeneration ||
				newest.State != TransitionJournalPending || newest.Irreversible {
				return vector, false, ErrTransitionJournalConflict
			}
			previous, err := decodeTransitionAttempt(record.RecoveryMaterial)
			if err != nil || validateAttemptRetryValues(previous, material) != nil ||
				(len(record.RecoveryGBC) != 0 && (!bytes.Equal(record.RecoveryGBC, newest.RecoveryGBC) || !bytes.Equal(record.GBCDigest, newest.GBCDigest))) {
				return vector, false, ErrTransitionJournalConflict
			}
			continue
		}
		if !bytes.Equal(record.RecoveryMaterial, newest.RecoveryMaterial) || record.Generation != newest.Generation || record.RetryGeneration != newest.RetryGeneration || !bytes.Equal(record.TransitionDigest, newest.TransitionDigest) {
			return vector, false, ErrTransitionJournalConflict
		}
		current[lane] = record
	}
	vector.records = current
	vector.present = true
	return vector, true, nil
}

func incompleteAttempt(vector transitionJournalVector) (*transitionAttemptMaterial, []byte, error) {
	if !vector.present {
		return nil, nil, nil
	}
	for _, record := range vector.records {
		if len(record.RecoveryMaterial) == 0 {
			return nil, nil, nil
		}
		if record.State == TransitionJournalRecoveryRequired {
			return nil, nil, ErrTransitionJournalRecoveryRequired
		}
		material, err := decodeTransitionAttempt(record.RecoveryMaterial)
		if err == nil && len(vector.records) == len(material.Request.Lanes) && (transitionJournalVectorAllState(vector, TransitionJournalInstalled) || transitionJournalVectorAllState(vector, TransitionJournalAborted)) {
			return nil, nil, nil
		}
		return &material, record.RecoveryMaterial, err
	}
	return nil, nil, nil
}

func recoverableStage(state TransitionJournalState) int {
	switch state {
	case TransitionJournalPending:
		return 1
	case TransitionJournalAnchored:
		return 2
	case TransitionJournalHandoffStarted:
		return 3
	case TransitionJournalPrepared:
		return 4
	case TransitionJournalInstalled:
		return 5
	}
	return 0
}

// A retry can revisit an earlier stage without rewriting a durable later one.
// All material it does supply must agree with the original attempt.
func recoverableRetryMatches(current, expected TransitionStateRecord) bool {
	if !transitionJournalIdentityEqual(current, expected) || current.Generation != expected.Generation || current.RetryGeneration != expected.RetryGeneration || !bytes.Equal(current.RecoveryMaterial, expected.RecoveryMaterial) || !bytes.Equal(current.EvidenceDigest, expected.EvidenceDigest) || !bytes.Equal(current.OldInstalledDigest, expected.OldInstalledDigest) || !bytes.Equal(current.AnchorDigest, expected.AnchorDigest) {
		return false
	}
	for _, pair := range [][2][]byte{{expected.GBCDigest, current.GBCDigest}, {expected.HandoffDigest, current.HandoffDigest}, {expected.RecoveryGBC, current.RecoveryGBC}, {expected.RecoveryHandoff, current.RecoveryHandoff}} {
		if len(pair[0]) != 0 && !bytes.Equal(pair[0], pair[1]) {
			return false
		}
	}
	return true
}

func attemptJournalCertificate(request ActivationRequest, previous InstalledConfiguration, tx Transition, nextDomain types.SigningDomain, raw []byte, generation, retry uint64) TransitionJournalCertificate {
	digest := sha256.Sum256(raw)
	transitionDigest := CanonicalTransitionDigest(tx)
	return TransitionJournalCertificate{
		Transition: cloneTransition(tx), TransitionVersion: request.TransitionVersion,
		TransitionDigest: transitionDigest[:], OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID,
		OldDomain: previous.Domain, Domain: previous.Domain, NewDomain: nextDomain,
		Generation: generation, RetryGeneration: retry, EvidenceDigest: digest[:],
		OldInstalledDigest: installedConfigurationDigest(previous), AnchorDigest: append([]byte(nil), tx.AnchorPayloadDigest...),
		RecoveryMaterial: append([]byte(nil), raw...),
	}
}

func saveAttemptGBC(certificate *TransitionJournalCertificate, gbc GBCCommitCertificate) error {
	raw, err := json.Marshal(gbc)
	if err != nil {
		return err
	}
	digest := gbcCommitCertificateDigest(gbc)
	certificate.RecoveryGBC = raw
	certificate.GBCDigest = digest[:]
	return nil
}

func savedAttemptHandoff(vector transitionJournalVector, lane uint64) (HandoffFenceCertificate, bool, error) {
	raw := vector.records[lane].RecoveryHandoff
	if len(raw) == 0 {
		return HandoffFenceCertificate{}, false, nil
	}
	var certificate HandoffFenceCertificate
	err := decodeAttemptObject(raw, &certificate)
	return certificate, true, err
}

func savedAttemptGBC(vector transitionJournalVector) (GBCCommitCertificate, bool, error) {
	var raw []byte
	for _, record := range vector.records {
		if len(record.RecoveryGBC) == 0 {
			continue
		}
		if raw != nil && !bytes.Equal(raw, record.RecoveryGBC) {
			return GBCCommitCertificate{}, false, ErrTransitionJournalConflict
		}
		raw = record.RecoveryGBC
	}
	if raw == nil {
		return GBCCommitCertificate{}, false, nil
	}
	var certificate GBCCommitCertificate
	err := decodeAttemptObject(raw, &certificate)
	return certificate, true, err
}

func validateAttemptForActivation(record ClusterActivationRecord, lane LaneActivationRecord, journalRecord TransitionStateRecord) error {
	material, err := decodeTransitionAttempt(journalRecord.RecoveryMaterial)
	if err != nil {
		return err
	}
	if activationRequestDigest(material.Request) != activationRequestDigest(record.Request) || !bytes.Equal(material.Evidence.AuthorityState, record.AuthorityState) {
		return ErrTransitionJournalConflict
	}
	var original *LaneActivationEvidence
	for _, evidence := range material.Evidence.Lanes {
		if evidence.Lane == lane.Lane {
			copy := evidence
			original = &copy
		}
	}
	if original == nil {
		return ErrTransitionJournalConflict
	}
	// Bind the original complete evidence to the installed certificate using the
	// same canonical projection as the historical v1 coordinator.
	tx := transitionJournalTransitionForRecord(record, lane)
	originalTx := cloneTransition(tx)
	originalTx.OldDecisionQC = cloneDecisionCertificate(original.OldDecisionQC)
	originalCertificate := lane.Certificate
	originalCertificate.OldDecisionQC = cloneDecisionCertificate(original.OldDecisionQC)
	originalCertificate.StateSyncCertificates = cloneStateSyncCertificates(original.Preparation.StateSyncCertificates)
	originalCertificate.Bridge = cloneBridgeCertificate(original.Preparation.Bridge)
	wanted := coordinatorTransitionJournalEvidenceDigest(material.Request, material.Evidence.AuthorityState, lane.Lane, lane.PreviousInstalled, originalTx, originalCertificate, *original)
	actual := coordinatorTransitionJournalEvidenceDigest(record.Request, record.AuthorityState, lane.Lane, lane.PreviousInstalled, tx, lane.Certificate, laneActivationEvidenceFromRecord(record, lane))
	if !bytes.Equal(wanted, actual) || !sameBudget(material.Evidence.Budget, lane.Certificate.Budget) || !sameRetirementCertificates(material.Evidence.IdentityRetirements, lane.Certificate.IdentityRetirements) {
		return ErrTransitionJournalConflict
	}
	gbc, err := json.Marshal(record.GBC)
	if err != nil || !bytes.Equal(gbc, journalRecord.RecoveryGBC) {
		return ErrTransitionJournalConflict
	}
	handoff, err := json.Marshal(lane.Certificate.HandoffFence)
	if err != nil || !bytes.Equal(handoff, journalRecord.RecoveryHandoff) {
		return ErrTransitionJournalConflict
	}
	return nil
}
