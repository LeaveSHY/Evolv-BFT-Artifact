package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type CertifiedRecoveryEvidence struct {
	Recovery types.RecoveryCertificate `json:"recovery"`
	EpochKey types.EpochKeyCertificate `json:"epoch_key"`
}

// LaneActivationEvidence is the externally transportable, public evidence for
// one data-plane signing lane. It contains no private key material.
type LaneActivationEvidence struct {
	Lane                 uint64                      `json:"lane"`
	OldDecisionQC        DecisionCertificate         `json:"old_decision_qc"`
	Preparation          Preparation                 `json:"preparation"`
	EpochKeyCertificates []types.EpochKeyCertificate `json:"epoch_key_certificates,omitempty"`
	Recoveries           []CertifiedRecoveryEvidence `json:"recoveries,omitempty"`
}

type ActivationEvidenceBundle struct {
	RequestDigest       []byte                                `json:"request_digest"`
	Budget              CertifiedFaultBudget                  `json:"budget"`
	IdentityRetirements []types.IdentityRetirementCertificate `json:"identity_retirements,omitempty"`
	AuthorityState      []byte                                `json:"authority_state"`
	Lanes               []LaneActivationEvidence              `json:"lanes"`
}

type ActivationEvidenceProvider interface {
	EvidenceFor(request ActivationRequest) (ActivationEvidenceBundle, error)
}

type ActivationEvidenceProviderFunc func(ActivationRequest) (ActivationEvidenceBundle, error)

func (f ActivationEvidenceProviderFunc) EvidenceFor(request ActivationRequest) (ActivationEvidenceBundle, error) {
	if f == nil {
		return ActivationEvidenceBundle{}, errors.New("reconfig: activation evidence provider is unavailable")
	}
	return f(request)
}

// ActivationAuthorityStateValidator gives the runtime layer a mandatory,
// package-cycle-free hook for parsing and validating the durable identity/fault
// ledger. A digest alone is not authority: the validator must rederive the
// successor state from the installed ledger, request, budget, and retirement
// certificates both before installation and during restart recovery.
type ActivationAuthorityStateValidator interface {
	ValidateAuthorityState(request ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error
}

type ActivationAuthorityStateValidatorFunc func(ActivationRequest, CertifiedFaultBudget, []types.IdentityRetirementCertificate, []byte) error

func (f ActivationAuthorityStateValidatorFunc) ValidateAuthorityState(request ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
	if f == nil {
		return errors.New("reconfig: activation authority-state validator is unavailable")
	}
	return f(request, budget, retirements, state)
}

type TransitionAnchor interface {
	CommitTransition(payload []byte, targetConfigID uint64) (GBCCommitCertificate, error)
}

type TransitionAnchorFunc func([]byte, uint64) (GBCCommitCertificate, error)

func (f TransitionAnchorFunc) CommitTransition(payload []byte, targetConfigID uint64) (GBCCommitCertificate, error) {
	if f == nil {
		return GBCCommitCertificate{}, errors.New("reconfig: GBC transition anchor is unavailable")
	}
	return f(payload, targetConfigID)
}

// LaneSecurityContext is the package-neutral equivalent of HotStuff's
// successor context. The command/runtime layer converts it only after the
// coordinator has durably installed the all-lane record.
type LaneSecurityContext struct {
	Domain      types.SigningDomain
	Signer      ebcrypto.ConsensusSigner
	KeyRegistry *ebcrypto.KeyRegistry
}

type ClusterActivationInstaller interface {
	InstallCluster(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error
}

type ClusterActivationInstallerFunc func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error

func (f ClusterActivationInstallerFunc) InstallCluster(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
	if f == nil {
		return errors.New("reconfig: cluster activation installer is unavailable")
	}
	return f(record, contexts, recovering)
}

type CertifiedActivationCoordinatorConfig struct {
	LocalIdentity     uint64
	DeploymentVersion uint64
	InstalledByLane   map[uint64]InstalledConfiguration
	RegistriesByLane  map[uint64]*ebcrypto.KeyRegistry
	// TransitionJournalsByLane is the per-data-lane durable DMR state
	// vector.  The coordinator only depends on the narrow certified journal
	// interface so alternate durable backends can be audited independently.
	TransitionJournalsByLane map[uint64]CertifiedTransitionJournal
	// RequireCertifiedTransitionJournal makes the per-lane journal vector a
	// production prerequisite.  It is intentionally opt-in for historical
	// compatibility fixtures; the node runtime sets it to true.
	RequireCertifiedTransitionJournal bool
	AuthorityKeys                     map[string]ed25519.PublicKey
	SignerProvider                    ebcrypto.ConsensusSignerProvider
	EvidenceProvider                  ActivationEvidenceProvider
	AuthorityValidator                ActivationAuthorityStateValidator
	Anchor                            TransitionAnchor
	HandoffAuthority                  HandoffFenceAuthority
	StateSnapshots                    LocalStateSnapshotManager
	Store                             ClusterActivationStore
	// Installer is a legacy compatibility field and is rejected by the
	// coordinator constructor.  Test consumers must adapt it to
	// CertifiedInstaller so the durable permit remains in the call path.
	Installer ClusterActivationInstaller
	// CertifiedInstaller is the only installer accepted by a coordinator.
	CertifiedInstaller        CertifiedClusterActivationInstaller
	RequireCertifiedInstaller bool
	GBCCertificateValid       func(GBCCommitCertificate) bool
	RetirementValid           func(types.IdentityRetirementCertificate) bool
	// Fence is invoked after a durable activation record exists but one of the
	// local consumers cannot reconcile it.  The caller must stop local voting
	// until Recover succeeds; a ledger record alone is never permission to keep
	// using the predecessor view.
	Fence   func(error)
	Unfence func()
	// UnfenceWithError is the fail-closed callback used by production runtimes.
	// The coordinator clears its own fence only after this callback confirms that
	// the complete consumer release succeeded. Unfence remains for compatibility
	// fixtures whose historical callback cannot report an error.
	UnfenceWithError func() error
}

// CertifiedActivationCoordinator is the only production-facing authority that
// can move all local data-plane lanes to a successor configuration. It first
// validates every lane on cloned registries, then appends one durable cluster
// record, and only then invokes the local installer.
type CertifiedActivationCoordinator struct {
	mu                                sync.Mutex
	localIdentity                     uint64
	deploymentVersion                 uint64
	installedByLane                   map[uint64]InstalledConfiguration
	registriesByLane                  map[uint64]*ebcrypto.KeyRegistry
	transitionJournalsByLane          map[uint64]CertifiedTransitionJournal
	requireCertifiedTransitionJournal bool
	authorityKeys                     map[string]ed25519.PublicKey
	signerProvider                    ebcrypto.ConsensusSignerProvider
	evidenceProvider                  ActivationEvidenceProvider
	authorityValidator                ActivationAuthorityStateValidator
	anchor                            TransitionAnchor
	handoffAuthority                  HandoffFenceAuthority
	stateSnapshots                    LocalStateSnapshotManager
	store                             ClusterActivationStore
	installer                         ClusterActivationInstaller
	certifiedInstaller                CertifiedClusterActivationInstaller
	requireCertifiedInstaller         bool
	gbcCertificateValid               func(GBCCommitCertificate) bool
	retirementValid                   func(types.IdentityRetirementCertificate) bool
	fence                             func(error)
	unfence                           func()
	unfenceWithError                  func() error
	fenced                            bool
}

// transitionJournalEvidencePayload is the coordinator-owned, canonical
// evidence projection persisted indirectly through EvidenceDigest.  It binds
// the ordered request, authority snapshot, old-domain decision, successor
// readiness, and lane-specific key provenance without placing the full
// certificate bundle in the compact per-lane journal frame.  Handoff is kept
// out of this digest because it is the irreversible stage-specific field
// represented by HandoffDigest.
type transitionJournalEvidencePayload struct {
	Request               ActivationRequest
	AuthorityState        []byte
	Lane                  uint64
	Transition            Transition
	OldInstalled          InstalledConfiguration
	StateSyncCertificates []types.StateSyncCertificate
	Bridge                BridgeCertificate
	Budget                CertifiedFaultBudget
	IdentityRetirements   []types.IdentityRetirementCertificate
	EpochKeyCertificates  []types.EpochKeyCertificate
	Recoveries            []CertifiedRecoveryEvidence
}

func coordinatorTransitionJournalEvidenceDigest(request ActivationRequest, authorityState []byte, lane uint64, oldInstalled InstalledConfiguration, tx Transition, certificate ActivationCertificate, evidence LaneActivationEvidence) []byte {
	canonicalRequest := cloneActivationRequest(request)
	sort.Slice(canonicalRequest.Lanes, func(i, j int) bool { return canonicalRequest.Lanes[i] < canonicalRequest.Lanes[j] })
	sort.Slice(canonicalRequest.OldMembers, func(i, j int) bool { return canonicalRequest.OldMembers[i] < canonicalRequest.OldMembers[j] })
	sort.Slice(canonicalRequest.NewMembers, func(i, j int) bool { return canonicalRequest.NewMembers[i] < canonicalRequest.NewMembers[j] })
	canonicalTransition := canonicalTransitionForJournal(tx)
	canonicalizeDecisionCertificate(&canonicalTransition.OldDecisionQC)
	canonicalOldInstalled := cloneConfig(oldInstalled)
	sort.Slice(canonicalOldInstalled.Members, func(i, j int) bool { return canonicalOldInstalled.Members[i] < canonicalOldInstalled.Members[j] })
	stateSync := cloneStateSyncCertificates(certificate.StateSyncCertificates)
	// Certificate ordering is not authority.  Sort by the identity selectors
	// carried by each certificate so equivalent bundles produce one digest.
	sort.SliceStable(stateSync, func(i, j int) bool {
		left, leftErr := stateSyncCertificateViewOf(stateSync[i], false)
		right, rightErr := stateSyncCertificateViewOf(stateSync[j], false)
		if leftErr == nil && rightErr == nil && left.targetIdentity != right.targetIdentity {
			return left.targetIdentity < right.targetIdentity
		}
		leftDigest := types.StateSyncCertificateDigest(stateSync[i])
		rightDigest := types.StateSyncCertificateDigest(stateSync[j])
		return bytes.Compare(leftDigest[:], rightDigest[:]) < 0
	})
	bridge := cloneBridgeCertificate(certificate.Bridge)
	sort.Slice(bridge.CarryOverSigners, func(i, j int) bool { return bridge.CarryOverSigners[i] < bridge.CarryOverSigners[j] })
	canonicalizeDecisionCertificate(&bridge.OldDecisionQC)
	canonicalizeDecisionCertificate(&bridge.NewPrepareQC)
	epochKeys := cloneEpochKeyCertificates(evidence.EpochKeyCertificates)
	sort.Slice(epochKeys, func(i, j int) bool { return epochKeys[i].IdentityID < epochKeys[j].IdentityID })
	recoveries := cloneCertifiedRecoveryEvidence(evidence.Recoveries)
	sort.Slice(recoveries, func(i, j int) bool { return recoveries[i].EpochKey.IdentityID < recoveries[j].EpochKey.IdentityID })
	payload := transitionJournalEvidencePayload{
		Request: canonicalRequest, AuthorityState: append([]byte(nil), authorityState...),
		Lane: lane, Transition: canonicalTransition, OldInstalled: canonicalOldInstalled,
		StateSyncCertificates: stateSync, Bridge: bridge,
		Budget:               cloneBudget(certificate.Budget),
		IdentityRetirements:  cloneIdentityRetirementCertificates(certificate.IdentityRetirements),
		EpochKeyCertificates: epochKeys, Recoveries: recoveries,
	}
	canonicalizeRetirementCertificates(payload.IdentityRetirements)
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(encoded)
	return digest[:]
}

func canonicalizeRetirementCertificates(certificates []types.IdentityRetirementCertificate) {
	sort.SliceStable(certificates, func(i, j int) bool {
		return certificates[i].IdentityID < certificates[j].IdentityID
	})
}

func installedConfigurationDigest(configuration InstalledConfiguration) []byte {
	canonical := cloneConfig(configuration)
	sort.Slice(canonical.Members, func(i, j int) bool { return canonical.Members[i] < canonical.Members[j] })
	payload, err := json.Marshal(canonical)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(payload)
	return digest[:]
}

func transitionJournalRecordOf(state TransitionJournalState, certificate TransitionJournalCertificate) TransitionStateRecord {
	transition := cloneTransition(certificate.Transition)
	transitionDigest := append([]byte(nil), certificate.TransitionDigest...)
	if len(transitionDigest) == 0 {
		canonicalDigest := CanonicalTransitionDigest(transition)
		transitionDigest = append([]byte(nil), canonicalDigest[:]...)
	}
	formatVersion := transitionJournalFormatVersion
	if len(certificate.RecoveryMaterial) != 0 {
		formatVersion = transitionJournalRecoveryFormatVersion
	}
	return TransitionStateRecord{
		State: state, Transition: transition,
		TransitionVersion: certificate.TransitionVersion,
		OldConfigID:       certificate.OldConfigID, NewConfigID: certificate.NewConfigID,
		OldDomain: certificate.OldDomain, NewDomain: certificate.NewDomain,
		Domain: certificate.Domain, Generation: certificate.Generation,
		RetryGeneration: certificate.RetryGeneration, TransitionDigest: transitionDigest,
		EvidenceDigest:     append([]byte(nil), certificate.EvidenceDigest...),
		OldInstalledDigest: append([]byte(nil), certificate.OldInstalledDigest...),
		AnchorDigest:       append([]byte(nil), certificate.AnchorDigest...),
		GBCDigest:          append([]byte(nil), certificate.GBCDigest...),
		HandoffDigest:      append([]byte(nil), certificate.HandoffDigest...),
		Irreversible:       certificate.Irreversible || (len(certificate.RecoveryMaterial) != 0 && recoverableJournalIrreversible(state)),
		RecoveryMaterial:   append([]byte(nil), certificate.RecoveryMaterial...), RecoveryGBC: append([]byte(nil), certificate.RecoveryGBC...), RecoveryHandoff: append([]byte(nil), certificate.RecoveryHandoff...),
		FormatVersion: formatVersion,
	}
}

func transitionJournalCertificateOfRecord(record TransitionStateRecord) TransitionJournalCertificate {
	return TransitionJournalCertificate{
		Transition: cloneTransition(record.Transition), TransitionVersion: record.TransitionVersion,
		OldConfigID: record.OldConfigID, NewConfigID: record.NewConfigID,
		OldDomain: record.OldDomain, NewDomain: record.NewDomain, Domain: record.Domain,
		Generation: record.Generation, RetryGeneration: record.RetryGeneration,
		EvidenceDigest:     append([]byte(nil), record.EvidenceDigest...),
		OldInstalledDigest: append([]byte(nil), record.OldInstalledDigest...),
		AnchorDigest:       append([]byte(nil), record.AnchorDigest...),
		GBCDigest:          append([]byte(nil), record.GBCDigest...),
		HandoffDigest:      append([]byte(nil), record.HandoffDigest...),
		Irreversible:       record.Irreversible,
		TransitionDigest:   append([]byte(nil), record.TransitionDigest...),
		RecoveryMaterial:   append([]byte(nil), record.RecoveryMaterial...), RecoveryGBC: append([]byte(nil), record.RecoveryGBC...), RecoveryHandoff: append([]byte(nil), record.RecoveryHandoff...),
	}
}

func transitionJournalSnapshotRecord(snapshot TransitionJournalSnapshot) (TransitionStateRecord, bool) {
	for _, candidate := range []*TransitionStateRecord{snapshot.Record, snapshot.Current, snapshot.Latest, snapshot.Tail} {
		if candidate != nil {
			return cloneTransitionJournalRecord(*candidate), true
		}
	}
	if len(snapshot.Records) > 0 {
		return cloneTransitionJournalRecord(snapshot.Records[len(snapshot.Records)-1]), true
	}
	if len(snapshot.History) > 0 {
		return cloneTransitionJournalRecord(snapshot.History[len(snapshot.History)-1]), true
	}
	return TransitionStateRecord{}, false
}

type transitionJournalVector struct {
	snapshots map[uint64]TransitionJournalSnapshot
	records   map[uint64]TransitionStateRecord
	present   bool
}

func (c *CertifiedActivationCoordinator) loadTransitionJournalVectorLocked() (transitionJournalVector, error) {
	return c.loadTransitionJournalVectorModeLocked(false)
}

func (c *CertifiedActivationCoordinator) loadTransitionJournalVectorModeLocked(recovering bool) (transitionJournalVector, error) {
	vector := transitionJournalVector{}
	if c == nil || !c.requireCertifiedTransitionJournal {
		return vector, nil
	}
	if len(c.transitionJournalsByLane) != len(c.installedByLane) {
		return vector, ErrCertifiedTransitionJournalRequired
	}
	vector.snapshots = make(map[uint64]TransitionJournalSnapshot, len(c.installedByLane))
	vector.records = make(map[uint64]TransitionStateRecord, len(c.installedByLane))
	present := 0
	var first *TransitionStateRecord
	for lane := range c.installedByLane {
		journal := c.transitionJournalsByLane[lane]
		if journal == nil {
			return transitionJournalVector{}, fmt.Errorf("reconfig: certified transition journal for lane %d is unavailable", lane)
		}
		snapshot, err := journal.LoadTransitionJournal()
		if err != nil {
			return transitionJournalVector{}, fmt.Errorf("reconfig: load certified transition journal for lane %d: %w", lane, err)
		}
		vector.snapshots[lane] = snapshot
		record, hasRecord := transitionJournalSnapshotRecord(snapshot)
		if snapshot.Present != hasRecord {
			return transitionJournalVector{}, fmt.Errorf("reconfig: certified transition journal for lane %d has inconsistent presence metadata", lane)
		}
		if !hasRecord {
			continue
		}
		if err := record.Validate(); err != nil {
			return transitionJournalVector{}, fmt.Errorf("reconfig: certified transition journal for lane %d is invalid: %w", lane, err)
		}
		if record.Domain.Lane != lane || record.NewDomain.Lane != lane {
			return transitionJournalVector{}, fmt.Errorf("reconfig: certified transition journal lane %d has a cross-lane domain", lane)
		}
		vector.records[lane] = record
		present++
		if first == nil {
			copyRecord := cloneTransitionJournalRecord(record)
			first = &copyRecord
			continue
		}
		if !recovering && (record.Transition.Version != first.Transition.Version ||
			record.Transition.OldConfigID != first.Transition.OldConfigID || record.Transition.NewConfigID != first.Transition.NewConfigID ||
			record.Generation != first.Generation || record.RetryGeneration != first.RetryGeneration ||
			!bytes.Equal(record.TransitionDigest, first.TransitionDigest) || !sameSet(record.Transition.OldMembers, first.Transition.OldMembers) ||
			!sameSet(record.Transition.NewMembers, first.Transition.NewMembers)) {
			return transitionJournalVector{}, errors.New("reconfig: per-lane transition journals disagree on the current logical state")
		}
	}
	vector.present = present != 0
	if recovering {
		if recovered, applicable, err := c.selectRecoverableJournalVector(vector); applicable || err != nil {
			return recovered, err
		}
		// Legacy vectors have no complete immutable material and remain strict.
		for _, record := range vector.records {
			if first != nil && (record.Transition.Version != first.Transition.Version || record.Generation != first.Generation || record.RetryGeneration != first.RetryGeneration || !bytes.Equal(record.TransitionDigest, first.TransitionDigest)) {
				return transitionJournalVector{}, ErrTransitionJournalConflict
			}
		}
	}
	if present != 0 && present != len(c.installedByLane) {
		return transitionJournalVector{}, errors.New("reconfig: certified transition journal vector is only partially durable")
	}
	vector.present = present != 0
	return vector, nil
}

func transitionJournalRecordsOf(snapshot TransitionJournalSnapshot) []TransitionStateRecord {
	if len(snapshot.History) > 0 {
		out := make([]TransitionStateRecord, len(snapshot.History))
		for index := range snapshot.History {
			out[index] = cloneTransitionJournalRecord(snapshot.History[index])
		}
		return out
	}
	if len(snapshot.Records) > 0 {
		out := make([]TransitionStateRecord, len(snapshot.Records))
		for index := range snapshot.Records {
			out[index] = cloneTransitionJournalRecord(snapshot.Records[index])
		}
		return out
	}
	if record, ok := transitionJournalSnapshotRecord(snapshot); ok {
		return []TransitionStateRecord{record}
	}
	return nil
}

func (c *CertifiedActivationCoordinator) transitionJournalAttemptLocked(request ActivationRequest, vector transitionJournalVector) (uint64, uint64, error) {
	if !c.requireCertifiedTransitionJournal || !vector.present {
		return 1, 0, nil
	}
	var current TransitionStateRecord
	allInstalled := true
	allAborted := true
	for _, record := range vector.records {
		current = record
		allInstalled = allInstalled && record.State == TransitionJournalInstalled
		allAborted = allAborted && record.State == TransitionJournalAborted
		if current.Transition.Version != 0 {
			break
		}
	}
	for _, record := range vector.records {
		allInstalled = allInstalled && record.State == TransitionJournalInstalled
		allAborted = allAborted && record.State == TransitionJournalAborted
	}
	if current.Transition.Version == 0 {
		return 0, 0, errors.New("reconfig: certified transition journal vector lacks a current record")
	}
	if request.TransitionVersion < current.Transition.Version {
		return 0, 0, ErrTransitionJournalStaleCertificate
	}
	if request.TransitionVersion == current.Transition.Version {
		expected := Transition{Version: request.TransitionVersion, OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID, OldMembers: append([]uint64(nil), request.OldMembers...), NewMembers: append([]uint64(nil), request.NewMembers...)}
		expectedDigest := CanonicalTransitionDigest(expected)
		if current.Transition.OldConfigID != expected.OldConfigID || current.Transition.NewConfigID != expected.NewConfigID ||
			!sameSet(current.Transition.OldMembers, expected.OldMembers) || !sameSet(current.Transition.NewMembers, expected.NewMembers) ||
			!bytes.Equal(current.TransitionDigest, expectedDigest[:]) {
			return 0, 0, ErrTransitionJournalConflict
		}
		switch {
		case allAborted:
			if current.Generation == ^uint64(0) || current.RetryGeneration == ^uint64(0) {
				return 0, 0, ErrTransitionJournalStaleCertificate
			}
			return current.Generation + 1, current.RetryGeneration + 1, nil
		case allInstalled:
			return 0, 0, ErrTransitionJournalRecoveryRequired
		default:
			return 0, 0, ErrTransitionJournalRecoveryRequired
		}
	}
	if !allInstalled || request.TransitionVersion != current.Transition.Version+1 || request.OldConfigID != current.Transition.NewConfigID {
		return 0, 0, ErrTransitionJournalStaleCertificate
	}
	return current.Generation + 1, 0, nil
}

func transitionJournalCertificateForLane(request ActivationRequest, authorityState []byte, lane uint64, oldInstalled InstalledConfiguration, tx Transition, certificate ActivationCertificate, evidence LaneActivationEvidence, statement types.HandoffFenceStatement, generation, retryGeneration uint64) TransitionJournalCertificate {
	gbcDigest := gbcCommitCertificateDigest(certificate.GBC)
	transitionDigest := CanonicalTransitionDigest(tx)
	var handoffDigest []byte
	if len(statement.TransitionDigest) > 0 {
		statementBytes, err := types.HandoffFenceStatementSigningBytes(statement)
		if err == nil {
			digest := sha256.Sum256(statementBytes)
			handoffDigest = append([]byte(nil), digest[:]...)
		}
	} else if len(certificate.HandoffFence.Signatures) > 0 {
		// Recovery callers that only have the durable certificate still retain
		// the exact statement; this fallback is defensive for compatibility
		// records and is never used by the production writer.
		statementBytes, err := types.HandoffFenceStatementSigningBytes(certificate.HandoffFence.Statement)
		if err == nil {
			digest := sha256.Sum256(statementBytes)
			handoffDigest = append([]byte(nil), digest[:]...)
		}
	}
	return TransitionJournalCertificate{
		Transition: cloneTransition(tx), TransitionVersion: tx.Version,
		TransitionDigest: append([]byte(nil), transitionDigest[:]...),
		OldConfigID:      tx.OldConfigID, NewConfigID: tx.NewConfigID,
		OldDomain: oldInstalled.Domain, NewDomain: certificate.Bridge.NewPrepareQC.Domain,
		Domain: oldInstalled.Domain, Generation: generation, RetryGeneration: retryGeneration,
		EvidenceDigest:     coordinatorTransitionJournalEvidenceDigest(request, authorityState, lane, oldInstalled, tx, certificate, evidence),
		OldInstalledDigest: installedConfigurationDigest(oldInstalled),
		AnchorDigest:       append([]byte(nil), certificate.GBC.PayloadDigest...),
		GBCDigest:          append([]byte(nil), gbcDigest[:]...), HandoffDigest: handoffDigest,
	}
}

func (c *CertifiedActivationCoordinator) appendTransitionJournalStateLocked(lane uint64, state TransitionJournalState, certificate TransitionJournalCertificate) error {
	if c == nil || !c.requireCertifiedTransitionJournal {
		return nil
	}
	journal := c.transitionJournalsByLane[lane]
	if journal == nil {
		return ErrCertifiedTransitionJournalRequired
	}
	snapshot, err := journal.LoadTransitionJournal()
	if err != nil {
		return err
	}
	current, hasCurrent := transitionJournalSnapshotRecord(snapshot)
	if snapshot.Present != hasCurrent {
		return errors.New("reconfig: certified transition journal presence metadata is inconsistent")
	}
	if hasCurrent {
		if err := current.Validate(); err != nil {
			return err
		}
		if current.State == TransitionJournalRecoveryRequired {
			return ErrTransitionJournalRecoveryRequired
		}
		expected := transitionJournalRecordOf(state, certificate)
		if current.Transition.Version == expected.Transition.Version {
			if !transitionJournalIdentityEqual(current, expected) {
				return ErrTransitionJournalConflict
			}
			if len(current.RecoveryMaterial) != 0 && len(expected.RecoveryMaterial) != 0 && current.State != TransitionJournalAborted {
				if current.State == state && len(current.RecoveryHandoff) != 0 && len(expected.RecoveryHandoff) == 0 {
					if !recoverableRetryMatches(current, expected) {
						return ErrTransitionJournalConflict
					}
					return nil
				}
				if recoverableStage(current.State) > recoverableStage(state) && recoverableStage(state) > 0 {
					if !recoverableRetryMatches(current, expected) {
						return ErrTransitionJournalConflict
					}
					return nil
				}
				return journal.AppendTransitionState(snapshot.TailDigest, expected)
			}
			if current.State == TransitionJournalAborted && state == TransitionJournalPending {
				// Aborted -> Pending is the explicit fresh-attempt boundary;
				// the journal validates the generation/retry advancement and
				// permits new evidence metadata.
			} else if !transitionJournalAttemptMetadataEqual(current, expected) {
				return ErrTransitionJournalConflict
			}
			switch state {
			case TransitionJournalPending:
				if current.State == TransitionJournalPending || current.State == TransitionJournalAnchored {
					return nil
				}
				if current.State != TransitionJournalAborted {
					return ErrTransitionJournalInvalidState
				}
			case TransitionJournalAnchored:
				if current.State == TransitionJournalAnchored || current.State == TransitionJournalPrepared || current.State == TransitionJournalInstalled {
					return nil
				}
				if current.State != TransitionJournalPending {
					return ErrTransitionJournalInvalidState
				}
			case TransitionJournalPrepared:
				if current.State == TransitionJournalPrepared || current.State == TransitionJournalInstalled {
					return nil
				}
				if current.State != TransitionJournalAnchored {
					return ErrTransitionJournalInvalidState
				}
			case TransitionJournalInstalled:
				if current.State == TransitionJournalInstalled {
					return nil
				}
				if current.State != TransitionJournalPrepared {
					return ErrTransitionJournalInvalidState
				}
			case TransitionJournalAborted:
				if current.State == TransitionJournalAborted {
					return nil
				}
				if current.State != TransitionJournalPending && current.State != TransitionJournalAnchored {
					return ErrTransitionJournalInvalidState
				}
			}
		} else if state != TransitionJournalPending || current.State != TransitionJournalInstalled || expected.Transition.Version != current.Transition.Version+1 {
			return ErrTransitionJournalStaleCertificate
		}
	}
	next := transitionJournalRecordOf(state, certificate)
	return journal.AppendTransitionState(snapshot.TailDigest, next)
}

func transitionJournalVectorAllState(vector transitionJournalVector, state TransitionJournalState) bool {
	if !vector.present || len(vector.records) == 0 {
		return false
	}
	for _, record := range vector.records {
		if record.State != state {
			return false
		}
	}
	return true
}

// markTransitionJournalsRecoveryLocked is used only before the cluster
// activation record is durable.  Once the record exists, Prepared is kept as
// the recoverable marker so restart can retry the consumer and publish
// Installed; converting it to a terminal tombstone would lose that path.
func (c *CertifiedActivationCoordinator) markTransitionJournalsRecoveryLocked() {
	if c == nil || !c.requireCertifiedTransitionJournal {
		return
	}
	for lane, journal := range c.transitionJournalsByLane {
		if journal == nil {
			continue
		}
		snapshot, err := journal.LoadTransitionJournal()
		if err != nil {
			continue
		}
		current, ok := transitionJournalSnapshotRecord(snapshot)
		if !ok || current.State == TransitionJournalRecoveryRequired || len(current.RecoveryMaterial) != 0 {
			continue
		}
		certificate := transitionJournalCertificateOfRecord(current)
		next := transitionJournalRecordOf(TransitionJournalRecoveryRequired, certificate)
		if err := journal.AppendTransitionState(snapshot.TailDigest, next); err != nil && !errors.Is(err, ErrTransitionJournalRecoveryRequired) {
			_ = lane
		}
	}
}

func transitionJournalRecordForVersion(snapshot TransitionJournalSnapshot, version uint64) (TransitionStateRecord, bool) {
	records := transitionJournalRecordsOf(snapshot)
	var matched TransitionStateRecord
	found := false
	for _, record := range records {
		if record.Transition.Version == version {
			matched = cloneTransitionJournalRecord(record)
			found = true
		}
	}
	return matched, found
}

func laneActivationEvidenceFromRecord(record ClusterActivationRecord, lane LaneActivationRecord) LaneActivationEvidence {
	return LaneActivationEvidence{
		Lane: lane.Lane, OldDecisionQC: cloneDecisionCertificate(lane.Certificate.OldDecisionQC),
		Preparation: Preparation{
			StateSyncCertificates: cloneStateSyncCertificates(lane.Certificate.StateSyncCertificates),
			Bridge:                cloneBridgeCertificate(lane.Certificate.Bridge),
		},
		EpochKeyCertificates: cloneEpochKeyCertificates(lane.EpochKeyCertificates),
		Recoveries:           cloneCertifiedRecoveryEvidence(lane.Recoveries),
	}
}

func transitionJournalTransitionForRecord(record ClusterActivationRecord, lane LaneActivationRecord) Transition {
	laneCuts := make([]CertifiedLaneCut, 0, len(record.Lanes))
	for _, persistedLane := range record.Lanes {
		laneCuts = append(laneCuts, persistedLane.Cut)
	}
	anchorDigest, err := CanonicalMembershipTransitionDigest(record.Request, record.AuthorityState, laneCuts)
	if err != nil {
		return Transition{}
	}
	return Transition{
		Version: record.Request.TransitionVersion, OldConfigID: record.Request.OldConfigID,
		NewConfigID: record.Request.NewConfigID, OldMembers: append([]uint64(nil), record.Request.OldMembers...),
		NewMembers:          append([]uint64(nil), record.Request.NewMembers...),
		OldDecisionQC:       cloneDecisionCertificate(lane.Certificate.OldDecisionQC),
		AnchorPayloadDigest: append([]byte(nil), anchorDigest[:]...),
	}
}

func validateTransitionJournalRecordForLane(record ClusterActivationRecord, lane LaneActivationRecord, journalRecord TransitionStateRecord, authorities map[string]ed25519.PublicKey) error {
	tx := transitionJournalTransitionForRecord(record, lane)
	if tx.Version == 0 {
		return errors.New("reconfig: durable activation cannot reconstruct its transition journal identity")
	}
	evidence := laneActivationEvidenceFromRecord(record, lane)
	certificate := lane.Certificate
	statement := certificate.HandoffFence.Statement
	expected := transitionJournalCertificateForLane(record.Request, record.AuthorityState, lane.Lane, lane.PreviousInstalled, tx, certificate, evidence, statement, journalRecord.Generation, journalRecord.RetryGeneration)
	if len(journalRecord.RecoveryMaterial) != 0 {
		if err := validateAttemptForActivation(record, lane, journalRecord); err != nil {
			return err
		}
		expected.RecoveryMaterial = append([]byte(nil), journalRecord.RecoveryMaterial...)
		expected.RecoveryGBC = append([]byte(nil), journalRecord.RecoveryGBC...)
		expected.RecoveryHandoff = append([]byte(nil), journalRecord.RecoveryHandoff...)
		digest := sha256.Sum256(expected.RecoveryMaterial)
		expected.EvidenceDigest = digest[:]
	}
	expectedRecord := transitionJournalRecordOf(journalRecord.State, expected)
	if !transitionJournalIdentityEqual(journalRecord, expectedRecord) {
		return errors.New("reconfig: durable activation journal transition identity disagrees with cluster record")
	}
	if !transitionJournalAttemptMetadataEqualExceptIrreversible(journalRecord, expectedRecord) {
		return errors.New("reconfig: durable activation journal authority metadata disagrees with cluster record")
	}
	if journalRecord.State == TransitionJournalRecoveryRequired {
		return ErrTransitionJournalRecoveryRequired
	}
	if journalRecord.State == TransitionJournalAborted {
		return errors.New("reconfig: durable activation journal aborted a persisted cluster activation")
	}
	if journalRecord.Domain != lane.PreviousInstalled.Domain || journalRecord.OldDomain != lane.PreviousInstalled.Domain || journalRecord.NewDomain != lane.Installed.Domain {
		return errors.New("reconfig: durable activation journal domains disagree with cluster record")
	}
	if len(authorities) == 0 {
		// Signature provenance is checked by the existing persisted-record
		// validator; this branch only keeps the helper useful for compact
		// compatibility fixtures with no deployment authority map.
		return nil
	}
	return nil
}

func (c *CertifiedActivationCoordinator) journalStateForRecordLocked(record ClusterActivationRecord, lane LaneActivationRecord, snapshot TransitionJournalSnapshot) (TransitionStateRecord, error) {
	if !c.requireCertifiedTransitionJournal {
		return TransitionStateRecord{}, nil
	}
	journalRecord, ok := transitionJournalRecordForVersion(snapshot, record.Request.TransitionVersion)
	if !ok {
		return TransitionStateRecord{}, fmt.Errorf("reconfig: lane %d has no durable journal state for transition version %d", lane.Lane, record.Request.TransitionVersion)
	}
	if err := validateTransitionJournalRecordForLane(record, lane, journalRecord, c.authorityKeys); err != nil {
		return TransitionStateRecord{}, fmt.Errorf("reconfig: lane %d transition journal consistency: %w", lane.Lane, err)
	}
	return journalRecord, nil
}

func NewCertifiedActivationCoordinator(config CertifiedActivationCoordinatorConfig) (coordinator *CertifiedActivationCoordinator, result error) {
	defer func() {
		result = ensureProtocolError(result)
	}()
	if config.DeploymentVersion == 0 || len(config.InstalledByLane) == 0 || len(config.InstalledByLane) != len(config.RegistriesByLane) {
		return nil, errors.New("reconfig: coordinator lacks a deployment or complete lane state")
	}
	if config.RequireCertifiedTransitionJournal {
		if len(config.TransitionJournalsByLane) != len(config.InstalledByLane) {
			return nil, fmt.Errorf("reconfig: certified transition journal vector is incomplete: have %d journals for %d lanes", len(config.TransitionJournalsByLane), len(config.InstalledByLane))
		}
		for lane := range config.InstalledByLane {
			if config.TransitionJournalsByLane[lane] == nil {
				return nil, fmt.Errorf("reconfig: certified transition journal for lane %d is unavailable", lane)
			}
		}
	}
	if config.EvidenceProvider == nil || config.AuthorityValidator == nil || config.Anchor == nil || config.HandoffAuthority == nil || config.StateSnapshots == nil || config.Store == nil || config.CertifiedInstaller == nil || config.Installer != nil || config.GBCCertificateValid == nil || config.RetirementValid == nil {
		return nil, errors.New("reconfig: coordinator is missing an authority-bearing dependency")
	}
	coordinator = &CertifiedActivationCoordinator{
		localIdentity:                     config.LocalIdentity,
		deploymentVersion:                 config.DeploymentVersion,
		installedByLane:                   make(map[uint64]InstalledConfiguration, len(config.InstalledByLane)),
		registriesByLane:                  make(map[uint64]*ebcrypto.KeyRegistry, len(config.RegistriesByLane)),
		transitionJournalsByLane:          make(map[uint64]CertifiedTransitionJournal, len(config.TransitionJournalsByLane)),
		requireCertifiedTransitionJournal: config.RequireCertifiedTransitionJournal,
		authorityKeys:                     cloneAuthorityKeys(config.AuthorityKeys),
		signerProvider:                    config.SignerProvider,
		evidenceProvider:                  config.EvidenceProvider,
		authorityValidator:                config.AuthorityValidator,
		anchor:                            config.Anchor,
		handoffAuthority:                  config.HandoffAuthority,
		stateSnapshots:                    config.StateSnapshots,
		store:                             config.Store,
		installer:                         config.Installer,
		certifiedInstaller:                config.CertifiedInstaller,
		requireCertifiedInstaller:         true,
		gbcCertificateValid:               config.GBCCertificateValid,
		retirementValid:                   config.RetirementValid,
		fence:                             config.Fence,
		unfence:                           config.Unfence,
		unfenceWithError:                  config.UnfenceWithError,
	}
	for lane, journal := range config.TransitionJournalsByLane {
		coordinator.transitionJournalsByLane[lane] = journal
	}
	var commonVersion uint64
	var commonConfig uint64
	var commonMembers []uint64
	var commonBudget CertifiedFaultBudget
	for lane, installed := range config.InstalledByLane {
		registry := config.RegistriesByLane[lane]
		if registry == nil || installed.Domain.Validate() != nil || installed.Domain.DeploymentVersion != config.DeploymentVersion || installed.Domain.Lane != lane || len(installed.Members) == 0 {
			return nil, fmt.Errorf("reconfig: lane %d has invalid installed security state", lane)
		}
		if len(coordinator.installedByLane) == 0 {
			commonVersion, commonConfig, commonMembers, commonBudget = installed.Version, installed.ID, append([]uint64(nil), installed.Members...), cloneBudget(installed.Budget)
		} else if installed.Version != commonVersion || installed.ID != commonConfig || !sameSet(installed.Members, commonMembers) || !sameBudget(installed.Budget, commonBudget) {
			return nil, errors.New("reconfig: lanes do not share one logical installed configuration")
		}
		coordinator.installedByLane[lane] = cloneConfig(installed)
		coordinator.registriesByLane[lane] = registry
	}
	if err := validateCrossLaneKeyIsolation(coordinator.installedByLane, coordinator.registriesByLane); err != nil {
		return nil, err
	}
	// A durable file store retains the complete transition chain.  Validate the
	// chain here, but defer consumer mutation to Recover so startup can replay
	// every transition from the configured state instead of silently trusting
	// only the latest frame.
	if historyStore, ok := coordinator.store.(ClusterActivationHistoryStore); ok {
		history, err := historyStore.LoadHistory()
		if err != nil {
			return nil, err
		}
		if len(history) > 0 && !configuredStateAppearsInHistory(coordinator.installedByLane, history) {
			return nil, errors.New("reconfig: configured lane state is not a predecessor or successor in the durable activation history")
		}
	} else if record, err := coordinator.store.Load(); err != nil {
		return nil, err
	} else if record != nil {
		if err := record.Validate(); err != nil {
			return nil, err
		}
		if record.Request.TransitionVersion < commonVersion || record.Request.TransitionVersion > commonVersion+1 {
			return nil, errors.New("reconfig: durable cluster activation is not adjacent to the configured lane state")
		}
		for _, laneRecord := range record.Lanes {
			configured, ok := coordinator.installedByLane[laneRecord.Lane]
			if !ok {
				return nil, errors.New("reconfig: durable cluster activation names an unknown lane")
			}
			if record.Request.TransitionVersion == commonVersion {
				if !sameInstalledConfiguration(configured, laneRecord.Installed) {
					return nil, errors.New("reconfig: durable successor conflicts with configured lane state")
				}
			} else if !sameInstalledConfiguration(configured, laneRecord.PreviousInstalled) {
				return nil, errors.New("reconfig: durable predecessor conflicts with configured lane state")
			}
		}
	}
	return coordinator, nil
}

// validateClusterActivationHistory checks the append-only transition chain
// independently of the current in-memory consumer state.  This is the
// journal-level invariant that makes replay deterministic after a process has
// crossed more than one configuration boundary.
func validateClusterActivationHistory(history []ClusterActivationRecord) error {
	ranks := make(map[uint64][]byte, len(history))
	blocks := make(map[string]uint64, len(history))
	for index := range history {
		record := history[index]
		if err := record.Validate(); err != nil {
			return fmt.Errorf("reconfig: invalid durable history record %d: %w", index, err)
		}
		blockKey := hex.EncodeToString(record.Request.CommittedBlockHash)
		if previousHash, exists := ranks[record.Request.ActivationRank]; exists {
			if bytes.Equal(previousHash, record.Request.CommittedBlockHash) {
				return fmt.Errorf("reconfig: durable activation history duplicates rank %d and block hash %x", record.Request.ActivationRank, record.Request.CommittedBlockHash)
			}
			return fmt.Errorf("reconfig: durable activation history reuses rank %d with a different block hash", record.Request.ActivationRank)
		}
		if previousRank, exists := blocks[blockKey]; exists && previousRank != record.Request.ActivationRank {
			return fmt.Errorf("reconfig: durable activation history reuses block hash %x at ranks %d and %d", record.Request.CommittedBlockHash, previousRank, record.Request.ActivationRank)
		}
		ranks[record.Request.ActivationRank] = append([]byte(nil), record.Request.CommittedBlockHash...)
		blocks[blockKey] = record.Request.ActivationRank
		if index == 0 {
			continue
		}
		previous := history[index-1]
		if record.Request.TransitionVersion != previous.Request.TransitionVersion+1 ||
			record.Request.OldConfigID != previous.Request.NewConfigID ||
			record.Request.OldConfigID != previous.Lanes[0].Installed.ID {
			return fmt.Errorf("reconfig: durable history record %d does not follow its predecessor", index)
		}
		if len(record.Lanes) != len(previous.Lanes) {
			return fmt.Errorf("reconfig: durable history record %d changes the lane count", index)
		}
		for _, lane := range record.Lanes {
			var predecessor *LaneActivationRecord
			for i := range previous.Lanes {
				if previous.Lanes[i].Lane == lane.Lane {
					predecessor = &previous.Lanes[i]
					break
				}
			}
			if predecessor == nil || !sameInstalledConfiguration(lane.PreviousInstalled, predecessor.Installed) {
				return fmt.Errorf("reconfig: durable history lane %d has a non-monotone predecessor", lane.Lane)
			}
		}
	}
	return nil
}

// ValidateClusterActivationHistory exposes the same append-only recurrence
// check used by coordinator recovery to other startup authorities.  It does
// not mutate any consumer or grant an installation capability; callers use it
// only to reject a journal whose successor/lane predecessor chain is broken.
func ValidateClusterActivationHistory(history []ClusterActivationRecord) error {
	return validateClusterActivationHistory(history)
}

func configuredStateAppearsInHistory(installed map[uint64]InstalledConfiguration, history []ClusterActivationRecord) bool {
	if len(history) == 0 || len(installed) != len(history[0].Lanes) {
		return len(history) == 0
	}
	for index, record := range history {
		matches := true
		for _, lane := range record.Lanes {
			configured, ok := installed[lane.Lane]
			if !ok || !sameInstalledConfiguration(configured, lane.Installed) {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
		if index == 0 {
			matches = true
			for _, lane := range record.Lanes {
				configured, ok := installed[lane.Lane]
				if !ok || !sameInstalledConfiguration(configured, lane.PreviousInstalled) {
					matches = false
					break
				}
			}
			if matches {
				return true
			}
		}
	}
	return false
}

func cloneAuthorityKeys(keys map[string]ed25519.PublicKey) map[string]ed25519.PublicKey {
	if len(keys) == 0 {
		return nil
	}
	out := make(map[string]ed25519.PublicKey, len(keys))
	for keyID, publicKey := range keys {
		out[keyID] = append(ed25519.PublicKey(nil), publicKey...)
	}
	return out
}

func validateCrossLaneKeyIsolation(installed map[uint64]InstalledConfiguration, registries map[uint64]*ebcrypto.KeyRegistry) error {
	owners := make(map[string]keyOwner)
	for lane, configuration := range installed {
		registry := registries[lane]
		snapshot, err := registry.Snapshot()
		if err != nil {
			return fmt.Errorf("reconfig: lane %d key registry snapshot: %w", lane, err)
		}
		for _, entry := range snapshot.Entries {
			owner := keyOwner{Domain: entry.Domain, IdentityID: entry.IdentityID}
			fingerprint := hex.EncodeToString(entry.PublicKey)
			if existing, duplicate := owners[fingerprint]; duplicate && existing != owner {
				return fmt.Errorf("reconfig: one consensus key is reused by %+v and %+v", existing, owner)
			}
			owners[fingerprint] = owner
		}
		for _, identityID := range configuration.Members {
			if _, _, exists := registry.ResolvePublicKey(identityID, configuration.Domain); !exists {
				return fmt.Errorf("reconfig: lane %d identity %d lacks its installed domain key", lane, identityID)
			}
		}
	}
	return nil
}

func (c *CertifiedActivationCoordinator) enterFenceLocked(cause error) {
	if c == nil {
		return
	}
	if !c.fenced {
		c.fenced = true
		if c.fence != nil {
			c.fence(cause)
		}
	}
}

func (c *CertifiedActivationCoordinator) leaveFenceLocked() error {
	if c == nil {
		return nil
	}
	if c.unfenceWithError != nil {
		if err := c.unfenceWithError(); err != nil {
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, fmt.Errorf("reconfig: certified unfence failed: %w", err))
			// The callback may have released some consumers before reporting a
			// failure. Re-arm the coordinator fence and invoke the fence callback
			// even when it was already set so a partial release cannot escape.
			c.fenced = false
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
	} else if c.unfence != nil {
		c.unfence()
	}
	c.fenced = false
	return nil
}

// installClusterLocked is the sole consumer mutation choke point.  The
// permit is created only after the durable record exists, then revalidated by
// the production installer before it touches Membership/Hydra/HotStuff or
// the key registry.  The legacy branch is intentionally retained only for
// compatibility fixtures must adapt their consumer to the certified installer
// interface explicitly; the coordinator itself never invokes the legacy
// installer field.
func (c *CertifiedActivationCoordinator) installClusterLocked(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
	if c == nil {
		return errors.New("reconfig: nil certified activation coordinator")
	}
	permit := newCertifiedInstallPermit(record, recovering)
	if c.certifiedInstaller == nil || c.installer != nil || !c.requireCertifiedInstaller {
		return errors.New("reconfig: production coordinator has no certified install consumer")
	}
	if err := ValidateCertifiedInstallPermit(permit, record, recovering); err != nil {
		return err
	}
	return c.certifiedInstaller.InstallClusterWithPermit(cloneClusterActivationRecord(record), contexts, permit, recovering)
}

// IsFenced reports whether a durable activation is waiting for consumer
// reconciliation.  A fenced coordinator must not be treated as a successful
// activation merely because its journal append completed.
func (c *CertifiedActivationCoordinator) IsFenced() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fenced
}

type keyOwner struct {
	Domain     types.SigningDomain
	IdentityID uint64
}

func (c *CertifiedActivationCoordinator) AuthorizeAndInstall(request ActivationRequest) (result error) {
	return c.authorizeAndInstall(request, true)
}

// AuthorizeAndInstallForRecovery completes only the certified installation.
// The caller must keep process startup fenced and reconcile the executor and
// orderer journals before invoking the normal release path.
func (c *CertifiedActivationCoordinator) AuthorizeAndInstallForRecovery(request ActivationRequest) error {
	return c.authorizeAndInstall(request, false)
}

func (c *CertifiedActivationCoordinator) authorizeAndInstall(request ActivationRequest, release bool) (result error) {
	defer func() {
		result = ensureProtocolError(result)
	}()
	if c == nil {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, errors.New("reconfig: nil certified activation coordinator"))
	}
	if err := request.Validate(); err != nil {
		return coordinatorFailure(DeterministicReject, CodeInvalidRequest, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fenced && release {
		return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, errors.New("reconfig: coordinator is fenced; explicit recovery is required before authorization"))
	}
	if !release {
		vector, err := c.loadTransitionJournalVectorModeLocked(true)
		if err != nil {
			return err
		}
		material, _, err := incompleteAttempt(vector)
		if err != nil {
			return err
		}
		durable, err := c.store.Load()
		if err != nil {
			return err
		}
		if c.fenced && material == nil && durable == nil && !transitionJournalVectorAllState(vector, TransitionJournalAborted) {
			return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, errors.New("reconfig: fenced continuation lacks original authenticated material"))
		}
		if material != nil && (durable == nil || durable.Request.TransitionVersion < material.Request.TransitionVersion) && activationRequestDigest(material.Request) != activationRequestDigest(request) {
			conflict := coordinatorFailure(DeterministicReject, CodeConflictingRequest, ErrTransitionJournalConflict)
			c.enterFenceLocked(conflict)
			return conflict
		}
		if material == nil && transitionJournalVectorAllState(vector, TransitionJournalAborted) {
			for _, record := range vector.records {
				if len(record.RecoveryMaterial) == 0 {
					continue
				}
				original, err := decodeTransitionAttempt(record.RecoveryMaterial)
				if err != nil {
					return err
				}
				if activationRequestDigest(original.Request) != activationRequestDigest(request) {
					conflict := coordinatorFailure(DeterministicReject, CodeConflictingRequest, ErrTransitionJournalConflict)
					c.enterFenceLocked(conflict)
					return conflict
				}
			}
		}
		if durable != nil || material != nil || transitionJournalVectorAllState(vector, TransitionJournalAborted) {
			if err := c.recoverLocked(); err != nil {
				return err
			}
		}
	}
	return c.authorizeAndInstallLocked(request, release, nil, nil)
}

// The caller owns c.mu. Recovery supplies the original durable material and
// never releases voting authority or replaces a certificate already saved.
func (c *CertifiedActivationCoordinator) authorizeAndInstallLocked(request ActivationRequest, release bool, resume *transitionAttemptMaterial, original []byte) (result error) {
	journaled := resume != nil
	phase1CloseBoundaryReached := false
	attempts := make(map[uint64]TransitionJournalCertificate)
	defer func() {
		if result != nil && journaled && c.requireCertifiedTransitionJournal {
			if !phase1CloseBoundaryReached && Classify(result) == DeterministicReject {
				vector, abortErr := c.loadTransitionJournalVectorModeLocked(true)
				if abortErr == nil {
					abortErr = c.abortRecoverableAttemptLocked(vector, request)
				}
				if abortErr != nil {
					result = coordinatorFailure(RecoveryRequired, CodeJournalFailure, errors.Join(result, abortErr))
				}
			}
			c.enterFenceLocked(result)
		}
	}()

	journalVector, err := c.loadTransitionJournalVectorModeLocked(resume != nil)
	if err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	if resume != nil {
		for lane, record := range journalVector.records {
			attempts[lane] = transitionJournalCertificateOfRecord(record)
		}
	}
	durable, err := c.store.Load()
	if err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	if resume == nil && durable == nil && journalVector.present && !transitionJournalVectorAllState(journalVector, TransitionJournalAborted) {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, errors.New("reconfig: certified transition journals exist without a durable cluster activation record"))
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	if durable != nil && durable.Request.TransitionVersion >= request.TransitionVersion {
		digest := activationRequestDigest(request)
		if durable.Request.TransitionVersion == request.TransitionVersion && bytes.Equal(durable.RequestDigest, digest[:]) {
			if err := c.recoverRecordLocked(*durable); err != nil {
				recoveryErr := coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, err)
				c.enterFenceLocked(recoveryErr)
				return recoveryErr
			}
			if err := c.finishInstallationLocked(release); err != nil {
				return err
			}
			return nil
		}
		return coordinatorFailure(DeterministicReject, CodeConflictingRequest, errors.New("reconfig: stale or conflicting activation request follows a durable installation"))
	}
	if err := c.requestFollowsInstalledLocked(request); err != nil {
		return coordinatorFailure(DeterministicReject, CodeInvalidRequest, err)
	}
	var generation, retryGeneration uint64
	if resume != nil {
		for _, record := range journalVector.records {
			generation, retryGeneration = record.Generation, record.RetryGeneration
			break
		}
		if generation == 0 {
			return ErrTransitionJournalInvalid
		}
		for _, lane := range resume.PreviousByLane {
			if !sameInstalledConfiguration(c.installedByLane[lane.Lane], lane.Installed) {
				return ErrTransitionJournalConflict
			}
		}
	} else {
		generation, retryGeneration, err = c.transitionJournalAttemptLocked(request, journalVector)
	}
	if err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	var retryOriginal *transitionAttemptMaterial
	if resume == nil && transitionJournalVectorAllState(journalVector, TransitionJournalAborted) {
		for _, record := range journalVector.records {
			if record.Transition.Version == request.TransitionVersion && len(record.RecoveryMaterial) != 0 {
				material, err := decodeTransitionAttempt(record.RecoveryMaterial)
				if err != nil {
					return err
				}
				retryOriginal = &material
				break
			}
		}
	}
	var evidence ActivationEvidenceBundle
	if resume != nil {
		evidence = resume.Evidence
	} else {
		evidence, err = c.evidenceProvider.EvidenceFor(cloneActivationRequest(request))
	}
	if err != nil {
		return coordinatorFailure(TransientUnavailable, CodeEvidenceUnavailable, fmt.Errorf("reconfig: obtain activation evidence: %w", err))
	}
	requestDigest := activationRequestDigest(request)
	if len(evidence.RequestDigest) != sha256.Size || !bytes.Equal(evidence.RequestDigest, requestDigest[:]) || len(evidence.AuthorityState) == 0 {
		return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, errors.New("reconfig: activation evidence is not bound to the ordered request/authority state"))
	}
	if len(evidence.Lanes) != len(c.installedByLane) || !sameRetirementCertificates(evidence.IdentityRetirements, request.EpochTransitions[0].IdentityRetirements) {
		return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, errors.New("reconfig: activation evidence has incomplete lanes or mismatched retirements"))
	}
	byLane := make(map[uint64]LaneActivationEvidence, len(evidence.Lanes))
	requestedLanes := setOf(request.Lanes)
	for _, laneEvidence := range evidence.Lanes {
		if _, requested := requestedLanes[laneEvidence.Lane]; !requested {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, errors.New("reconfig: activation evidence names an unrequested lane"))
		}
		if _, duplicate := byLane[laneEvidence.Lane]; duplicate {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, errors.New("reconfig: activation evidence duplicates a lane"))
		}
		byLane[laneEvidence.Lane] = laneEvidence
	}
	if err := c.authorityValidator.ValidateAuthorityState(cloneActivationRequest(request), cloneBudget(evidence.Budget), cloneIdentityRetirementCertificates(evidence.IdentityRetirements), append([]byte(nil), evidence.AuthorityState...)); err != nil {
		return coordinatorFailure(DeterministicReject, CodeAuthorityStateRejected, fmt.Errorf("reconfig: activation authority state rejected: %w", err))
	}
	laneCuts, err := certifiedLaneCutsFromEvidence(request, byLane)
	if err != nil {
		return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, fmt.Errorf("reconfig: derive certified lane cuts: %w", err))
	}
	cutByLane := make(map[uint64]CertifiedLaneCut, len(laneCuts))
	for _, cut := range laneCuts {
		cutByLane[cut.Lane] = cut
	}
	baseTransition := Transition{Version: request.TransitionVersion, OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID, OldMembers: append([]uint64(nil), request.OldMembers...), NewMembers: append([]uint64(nil), request.NewMembers...)}
	membershipPayload, err := CanonicalMembershipTransitionBytes(request, evidence.AuthorityState, laneCuts)
	if err != nil {
		return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, fmt.Errorf("reconfig: build canonical GBC membership payload: %w", err))
	}
	membershipPayloadDigest := sha256.Sum256(membershipPayload)
	baseTransition.AnchorPayloadDigest = append([]byte(nil), membershipPayloadDigest[:]...)
	orderedLanes := append([]uint64(nil), request.Lanes...)
	sort.Slice(orderedLanes, func(i, j int) bool { return orderedLanes[i] < orderedLanes[j] })
	if resume == nil {
		original, err = c.originalAttemptBytes(request, evidence)
		if err != nil {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, err)
		}
		if retryOriginal != nil {
			fresh, err := decodeTransitionAttempt(original)
			if err == nil {
				err = validateAttemptRetryValues(*retryOriginal, fresh)
			}
			if err != nil {
				return coordinatorFailure(DeterministicReject, CodeConflictingRequest, err)
			}
		}
	}
	gbcCertificate, saved, err := savedAttemptGBC(journalVector)
	if resume == nil && retryOriginal == nil {
		saved = false
		err = nil
	}
	if err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	attempts = make(map[uint64]TransitionJournalCertificate, len(orderedLanes))
	for _, lane := range orderedLanes {
		tx := cloneTransition(baseTransition)
		tx.OldDecisionQC = cloneDecisionCertificate(byLane[lane].OldDecisionQC)
		attempts[lane] = attemptJournalCertificate(request, c.installedByLane[lane], tx, byLane[lane].Preparation.Bridge.NewPrepareQC.Domain, original, generation, retryGeneration)
		if (resume != nil || retryOriginal != nil) && saved {
			certificate := attempts[lane]
			if err := saveAttemptGBC(&certificate, gbcCertificate); err != nil {
				return err
			}
			attempts[lane] = certificate
		}
		journaled = true
		if err := c.appendTransitionJournalStateLocked(lane, TransitionJournalPending, attempts[lane]); err != nil {
			return coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: lane %d original attempt: %w", lane, err))
		}
	}
	savedVector := transitionJournalVector{}
	if resume != nil {
		savedVector = journalVector
	}
	if err == nil && !saved {
		gbcCertificate, err = c.anchor.CommitTransition(membershipPayload, request.NewConfigID)
	}
	if err != nil {
		return coordinatorFailure(TransientUnavailable, CodeGBCUnavailable, fmt.Errorf("reconfig: anchor transition in GBC: %w", err))
	}
	if !gbcCertificate.HasQuorum() || !c.gbcCertificateValid(gbcCertificate) || gbcCertificate.EntryType != GBCEntryTypeMembership || gbcCertificate.ConfigID != request.NewConfigID || !bytes.Equal(gbcCertificate.Payload, membershipPayload) || !bytes.Equal(gbcCertificate.PayloadDigest, membershipPayloadDigest[:]) {
		return coordinatorFailure(DeterministicReject, CodeGBCInvalidCertificate, errors.New("reconfig: GBC returned an invalid transition certificate"))
	}

	// Persist the certificate that actually returned before any old-domain close.
	for _, lane := range orderedLanes {
		certificate := attempts[lane]
		if err := saveAttemptGBC(&certificate, gbcCertificate); err != nil {
			return err
		}
		attempts[lane] = certificate
		if err := c.appendTransitionJournalStateLocked(lane, TransitionJournalAnchored, certificate); err != nil {
			return coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: lane %d saved coordination certificate: %w", lane, err))
		}
	}
	type preparedLane struct {
		lane        uint64
		installed   InstalledConfiguration
		evidence    LaneActivationEvidence
		registry    *ebcrypto.KeyRegistry
		transition  Transition
		certificate ActivationCertificate
		context     LaneSecurityContext
		statement   types.HandoffFenceStatement
		journal     TransitionJournalCertificate
	}
	prepared := make([]preparedLane, 0, len(orderedLanes))
	keyOwners := make(map[string]keyOwner)
	// Phase 1 is side-effect free with respect to all production consumers and
	// old-domain signer fences. Every lane is checked on a private registry
	// clone before any correct signer can be asked to stop predecessor voting.
	for _, lane := range orderedLanes {
		installed, exists := c.installedByLane[lane]
		if !exists {
			return coordinatorFailure(DeterministicReject, CodeInvalidRequest, fmt.Errorf("reconfig: activation request names unknown lane %d", lane))
		}
		laneEvidence, ok := byLane[lane]
		if !ok {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, fmt.Errorf("reconfig: activation evidence is missing lane %d", lane))
		}
		registry, err := c.registriesByLane[lane].Clone()
		if err != nil {
			return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: clone lane %d key registry: %w", lane, err))
		}
		tx := cloneTransition(baseTransition)
		tx.OldDecisionQC = cloneDecisionCertificate(laneEvidence.OldDecisionQC)
		if err := stageLaneKeys(registry, tx, gbcCertificate, laneEvidence, keyOwners); err != nil {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, fmt.Errorf("reconfig: lane %d successor keys: %w", lane, err))
		}
		if err := c.preflightLaneOldEvidence(registry, installed, tx, laneEvidence.Preparation, request, cutByLane[lane]); err != nil {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, fmt.Errorf("reconfig: lane %d old evidence: %w", lane, err))
		}
		if err := c.ensureLocalStateSnapshot(registry, laneEvidence.Preparation.StateSyncCertificates, request.NewMembers, installed.Budget, request, tx, cutByLane[lane]); err != nil {
			return coordinatorFailure(TransientUnavailable, CodeEvidenceUnavailable, fmt.Errorf("reconfig: lane %d local state snapshot: %w", lane, err))
		}
		certificate := ActivationCertificate{
			TransitionVersion:     request.TransitionVersion,
			OldConfigID:           request.OldConfigID,
			NewConfigID:           request.NewConfigID,
			OldDecisionQC:         cloneDecisionCertificate(laneEvidence.OldDecisionQC),
			GBC:                   cloneGBCCert(gbcCertificate),
			StateSyncCertificates: cloneStateSyncCertificates(laneEvidence.Preparation.StateSyncCertificates),
			Bridge:                cloneBridgeCertificate(laneEvidence.Preparation.Bridge),
			Budget:                cloneBudget(evidence.Budget),
			IdentityRetirements:   cloneIdentityRetirementCertificates(evidence.IdentityRetirements),
		}
		if err := c.preflightLanePreparation(registry, installed, tx, laneEvidence.Preparation, certificate.GBC, request, cutByLane[lane]); err != nil {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, fmt.Errorf("reconfig: lane %d preparation: %w", lane, err))
		}
		context, err := c.resolvePreparedContext(registry, laneEvidence.Preparation.Bridge.NewPrepareQC.Domain, request.NewMembers)
		if err != nil {
			return coordinatorFailure(TransientUnavailable, CodeEvidenceUnavailable, fmt.Errorf("reconfig: lane %d successor signer: %w", lane, err))
		}
		statement, err := buildHandoffFenceStatement(request, evidence.AuthorityState, gbcCertificate, tx, laneEvidence)
		if err != nil {
			return coordinatorFailure(DeterministicReject, CodeEvidenceInvalid, fmt.Errorf("reconfig: lane %d handoff statement: %w", lane, err))
		}
		journalCertificate := attempts[lane]
		statementBytes, err := types.HandoffFenceStatementSigningBytes(statement)
		if err != nil {
			return err
		}
		statementDigest := sha256.Sum256(statementBytes)
		journalCertificate.HandoffDigest = statementDigest[:]
		prepared = append(prepared, preparedLane{
			lane: lane, installed: installed, evidence: laneEvidence, registry: registry,
			transition: tx, certificate: certificate, context: context, statement: statement,
			journal: journalCertificate,
		})
	}

	// Phase 2 is irreversible. Fence every local engine before the first share
	// is released; from this point, any failure remains fenced and is completed
	// only by the same ordered transition or restart reconciliation.
	phase1CloseBoundaryReached = true
	c.enterFenceLocked(errors.New("reconfig: predecessor handoff fence in progress"))
	contexts := make(map[uint64]LaneSecurityContext, len(prepared))
	laneRecords := make([]LaneActivationRecord, 0, len(prepared))
	for index := range prepared {
		laneState := &prepared[index]
		oldQuorum := len(request.OldMembers) - laneState.installed.Budget.Value
		if err := c.appendTransitionJournalStateLocked(laneState.lane, TransitionJournalHandoffStarted, laneState.journal); err != nil {
			return coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: lane %d durable close boundary: %w", laneState.lane, err))
		}
		handoffCertificate, saved, err := savedAttemptHandoff(savedVector, laneState.lane)
		if err == nil && !saved {
			handoffCertificate, err = c.handoffAuthority.Certify(cloneHandoffFenceStatement(laneState.statement), append([]uint64(nil), request.OldMembers...), oldQuorum, laneState.registry)
		}
		if err != nil {
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, fmt.Errorf("reconfig: lane %d handoff fence: %w", laneState.lane, err))
			c.markTransitionJournalsRecoveryLocked()
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
		actualStatement, err := types.HandoffFenceStatementSigningBytes(handoffCertificate.Statement)
		actualStatementDigest := sha256.Sum256(actualStatement)
		if err != nil || !bytes.Equal(laneState.journal.HandoffDigest, actualStatementDigest[:]) || !VerifyHandoffFenceCertificate(laneState.registry, handoffCertificate, request.OldMembers, oldQuorum) {
			return coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, errors.New("reconfig: returned handoff certificate does not authenticate the original statement"))
		}
		laneState.certificate.HandoffFence = cloneHandoffFenceCertificate(handoffCertificate)
		laneState.journal.RecoveryHandoff, err = json.Marshal(handoffCertificate)
		if err != nil {
			return err
		}
		// Save the returned shares before validating/installing consumers.
		if err := c.appendTransitionJournalStateLocked(laneState.lane, TransitionJournalHandoffStarted, laneState.journal); err != nil {
			return err
		}
		nextInstalled, err := c.validateLaneActivation(laneState.registry, laneState.installed, laneState.transition, laneState.evidence.Preparation, laneState.certificate, false, request, cutByLane[laneState.lane])
		if err != nil {
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, fmt.Errorf("reconfig: lane %d activation after handoff fence: %w", laneState.lane, err))
			c.markTransitionJournalsRecoveryLocked()
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
		contexts[laneState.lane] = laneState.context
		postInstallRegistry, err := laneState.registry.Clone()
		if err != nil {
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, fmt.Errorf("reconfig: lane %d post-install registry clone: %w", laneState.lane, err))
			c.markTransitionJournalsRecoveryLocked()
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
		if err := postInstallRegistry.ActivateSuccessorDomain(laneState.installed.Domain, nextInstalled.Domain, request.NewMembers); err != nil {
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, fmt.Errorf("reconfig: lane %d post-install key state: %w", laneState.lane, err))
			c.markTransitionJournalsRecoveryLocked()
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
		if err := c.appendTransitionJournalStateLocked(laneState.lane, TransitionJournalPrepared, laneState.journal); err != nil {
			c.markTransitionJournalsRecoveryLocked()
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, fmt.Errorf("reconfig: lane %d prepared transition journal append: %w", laneState.lane, err))
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
		snapshot, err := postInstallRegistry.Snapshot()
		if err != nil {
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, fmt.Errorf("reconfig: lane %d post-install registry snapshot: %w", laneState.lane, err))
			c.markTransitionJournalsRecoveryLocked()
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
		certificateDigest := activationCertificateDigest(laneState.certificate)
		laneRecords = append(laneRecords, LaneActivationRecord{
			Lane:                 laneState.lane,
			Cut:                  cutByLane[laneState.lane],
			Certificate:          laneState.certificate,
			PreviousInstalled:    cloneConfig(laneState.installed),
			Installed:            nextInstalled,
			EpochKeyCertificates: cloneEpochKeyCertificates(laneState.evidence.EpochKeyCertificates),
			Recoveries:           cloneCertifiedRecoveryEvidence(laneState.evidence.Recoveries),
			RegistrySnapshot:     snapshot,
			ActivationDigest:     certificateDigest[:],
		})
	}
	record := ClusterActivationRecord{
		FormatVersion:  clusterActivationRecordFormatVersion,
		Request:        cloneActivationRequest(request),
		GBC:            cloneGBCCert(gbcCertificate),
		Lanes:          laneRecords,
		AuthorityState: append([]byte(nil), evidence.AuthorityState...),
	}
	if err := validatePreparedLaneContexts(contexts, request.NewMembers); err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, err)
		c.markTransitionJournalsRecoveryLocked()
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	finalizeClusterActivationRecord(&record)
	if err := record.Validate(); err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeIrreversibleHandoff, err)
		c.markTransitionJournalsRecoveryLocked()
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	expectedVersion := firstInstalledVersion(c.installedByLane)
	if err := c.store.CompareAndInstall(expectedVersion, record); err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: durable cluster compare-and-install failed: %w", err))
		c.markTransitionJournalsRecoveryLocked()
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	recovering := resume != nil || retryOriginal != nil
	if recovering {
		// Recovery consumers require the installed registry from the durable
		// record. Restoring it does not release the process voting fence.
		for _, lane := range record.Lanes {
			registry, err := ebcrypto.RestoreKeyRegistry(lane.RegistrySnapshot, c.authorityKeys)
			if err != nil {
				return err
			}
			context := contexts[lane.Lane]
			context.KeyRegistry = registry
			contexts[lane.Lane] = context
		}
	}
	if err := c.installClusterLocked(record, contexts, recovering); err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, fmt.Errorf("reconfig: durable activation awaits local reconciliation: %w", err))
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	if err := c.adoptInstalledContextsLocked(record, contexts, recovering); err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, err)
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	for _, laneState := range prepared {
		if err := c.appendTransitionJournalStateLocked(laneState.lane, TransitionJournalInstalled, laneState.journal); err != nil {
			recoveryErr := coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: lane %d installed transition journal append: %w", laneState.lane, err))
			// The cluster activation record is already durable at this point.
			// Keep any lane that failed to publish Installed in Prepared so a
			// restart can retry the consumer/journal finalization.  Marking every
			// lane RecoveryRequired here would destroy that recoverable boundary;
			// Legacy tombstones remain terminal. Version 2 keeps the exact
			// authenticated phase available for restart reconciliation.
			c.enterFenceLocked(recoveryErr)
			return recoveryErr
		}
	}
	if err := c.finishInstallationLocked(release); err != nil {
		return err
	}
	return nil
}

func (c *CertifiedActivationCoordinator) finishInstallationLocked(release bool) error {
	if release {
		return c.leaveFenceLocked()
	}
	c.enterFenceLocked(errors.New("reconfig: certified installation awaits cross-journal startup reconciliation"))
	return nil
}

func validatePreparedLaneContexts(contexts map[uint64]LaneSecurityContext, members []uint64) error {
	if len(contexts) == 0 {
		return errors.New("reconfig: no prepared lane security contexts")
	}
	for lane, context := range contexts {
		if context.KeyRegistry == nil || context.Domain.Lane != lane {
			return fmt.Errorf("reconfig: lane %d has an incomplete prepared security context", lane)
		}
		for _, identityID := range members {
			if state := context.KeyRegistry.State(identityID, context.Domain); state != types.KeyStateRekeyCertified {
				return fmt.Errorf("reconfig: lane %d identity %d left prepared state before durable installation: %s", lane, identityID, state)
			}
		}
	}
	return nil
}

func firstInstalledVersion(installed map[uint64]InstalledConfiguration) uint64 {
	for _, configuration := range installed {
		return configuration.Version
	}
	return 0
}

func (c *CertifiedActivationCoordinator) requestFollowsInstalledLocked(request ActivationRequest) error {
	configuredLanes := make([]uint64, 0, len(c.installedByLane))
	for lane := range c.installedByLane {
		configuredLanes = append(configuredLanes, lane)
	}
	if !sameSet(request.Lanes, configuredLanes) {
		return errors.New("reconfig: request does not bind the complete installed lane set")
	}
	for lane, installed := range c.installedByLane {
		if request.TransitionVersion != installed.Version+1 || request.OldConfigID != installed.ID || !sameSet(request.OldMembers, installed.Members) {
			return fmt.Errorf("reconfig: request does not follow installed lane %d", lane)
		}
	}
	return nil
}

func (c *CertifiedActivationCoordinator) preflightLaneOldEvidence(registry *ebcrypto.KeyRegistry, installed InstalledConfiguration, tx Transition, preparation Preparation, request ActivationRequest, cut CertifiedLaneCut) error {
	if tx.OldDecisionQC.Domain != installed.Domain || preparation.Bridge.OldDecisionQC.Domain != installed.Domain || preparation.Bridge.NewPrepareQC.Domain.Lane != installed.Domain.Lane || preparation.Bridge.NewPrepareQC.Domain.DeploymentVersion != c.deploymentVersion {
		return errors.New("certificate domains do not bind one lane/deployment")
	}
	digest := CanonicalTransitionDigest(tx)
	oldQuorum := len(tx.OldMembers) - installed.Budget.Value
	if !bytes.Equal(tx.OldDecisionQC.Digest, digest[:]) || !registry.VerifyHistoricalQuorum(installed.Domain, types.SigningPurposeQC, digest[:], tx.OldDecisionQC.Signatures, oldQuorum) {
		return errors.New("old transition decision QC failed cryptographic verification")
	}
	contextBuilder := StateSyncAuthorityContextBuilder(func(targetIdentity uint64, transition Transition, budget CertifiedFaultBudget) (types.StateSyncAuthorityContextV2, error) {
		return stateSyncAuthorityContextForLane(request, transition, cut, targetIdentity, len(transition.OldMembers)-budget.Value)
	})
	if !stateSyncCertificatesValidForModeWithAuthority(preparation.StateSyncCertificates, tx, installed.Budget, func(certificate types.StateSyncCertificate, _ Transition, _ CertifiedFaultBudget) bool {
		view, viewErr := stateSyncCertificateViewOf(certificate, true)
		if viewErr != nil {
			return false
		}
		context, err := contextBuilder(view.targetIdentity, tx, installed.Budget)
		if err != nil {
			return false
		}
		v2, err := certificate.V2Certificate()
		return err == nil && registry.VerifyStateSyncCertificateV2WithAuthorityContext(v2, context)
	}, true, contextBuilder) {
		return errors.New("state-sync certificate set failed exact-lock or signature verification")
	}
	for _, certificate := range preparation.StateSyncCertificates {
		view, err := stateSyncCertificateViewOf(certificate, true)
		if err != nil || view.newDomain != preparation.Bridge.NewPrepareQC.Domain {
			return errors.New("state-sync certificate is not bound to the successor readiness domain")
		}
	}
	return nil
}

func verifyHistoricalStateSyncCertificate(registry *ebcrypto.KeyRegistry, certificate types.StateSyncCertificate, oldMembers []uint64, quorum int) bool {
	// Production activation must carry the explicit V2 statement and durable
	// receipt.  The old witness quorum is historical evidence during replay: the
	// predecessor keys may already be fenced as HistoricalOnly, so this path
	// deliberately uses VerifyHistoricalQuorum rather than the live voting-key
	// verifier.  Successor acknowledgement and receipt checks retain their
	// certified-key semantics.
	if registry == nil || quorum <= 0 {
		return false
	}
	v2, err := certificate.V2Certificate()
	if err != nil || v2.Quorum != quorum || types.ValidateStateSyncCertificateV2Shape(v2) != nil {
		return false
	}
	if err := types.ValidateStateSyncStatementV2Signers(v2.Statement, v2.Signatures, oldMembers, quorum); err != nil {
		return false
	}
	payload, err := types.StateSyncStatementV2SigningBytes(v2.Statement)
	if err != nil || !registry.VerifyHistoricalQuorum(v2.Statement.OldDomain, types.SigningPurposeStateSync, payload, v2.Signatures, quorum) {
		return false
	}
	return registry.VerifyStateSyncTargetAcknowledgementV2(v2.Statement, v2.TargetAcknowledgement) && registry.VerifyStateSyncReceiptV2(v2.Statement, v2.Receipt)
}

// verifyLiveStateSyncCertificate is used only while AuthorizeAndInstall is
// staging a new transition.  The old-domain witness quorum must still be
// produced by InstalledVoting, unexposed keys; historical verification is
// reserved for replaying an already durable activation record after the
// predecessor domain has been fenced.
func verifyLiveStateSyncCertificate(registry *ebcrypto.KeyRegistry, certificate types.StateSyncCertificate, oldMembers []uint64, quorum int) bool {
	if registry == nil || quorum <= 0 {
		return false
	}
	v2, err := certificate.V2Certificate()
	if err != nil || v2.Quorum != quorum || types.ValidateStateSyncCertificateV2Shape(v2) != nil {
		return false
	}
	return registry.VerifyStateSyncCertificateV2(v2, oldMembers, quorum)
}

func (c *CertifiedActivationCoordinator) ensureLocalStateSnapshot(registry *ebcrypto.KeyRegistry, certificates []types.StateSyncCertificate, newMembers []uint64, budget CertifiedFaultBudget, request ActivationRequest, tx Transition, cut CertifiedLaneCut) error {
	if _, localMember := setOf(newMembers)[c.localIdentity]; !localMember {
		return nil
	}
	for _, certificate := range certificates {
		view, err := stateSyncCertificateViewOf(certificate, true)
		if err != nil {
			return err
		}
		if view.targetIdentity == c.localIdentity {
			contextBuilder := stateSyncContextBuilderForLane(request, cut)
			context, contextErr := contextBuilder(view.targetIdentity, tx, budget)
			if contextErr != nil {
				return contextErr
			}
			expected, expectedErr := context.CanonicalStatement()
			if expectedErr != nil || !types.EqualStateSyncStatementV2(certificateV2Statement(certificate), expected) {
				if expectedErr != nil {
					return expectedErr
				}
				return errors.New("reconfig: local state snapshot certificate does not match the authoritative V2 statement")
			}
			if authorityManager, ok := c.stateSnapshots.(AuthorityBoundStateSnapshotManager); ok {
				return authorityManager.EnsureLocalSnapshotWithAuthorityContext(certificate, registry, context)
			}
			return c.stateSnapshots.EnsureLocalSnapshot(certificate, registry)
		}
	}
	return errors.New("state-sync certificate set does not cover the local successor identity")
}

func stageLaneKeys(registry *ebcrypto.KeyRegistry, tx Transition, gbc GBCCommitCertificate, evidence LaneActivationEvidence, globalOwners map[string]keyOwner) error {
	stateSyncDigests := make(map[uint64][32]byte, len(evidence.Preparation.StateSyncCertificates))
	for _, certificate := range evidence.Preparation.StateSyncCertificates {
		view, err := stateSyncCertificateViewOf(certificate, true)
		if err != nil {
			return fmt.Errorf("state-sync certificate normalization: %w", err)
		}
		stateSyncDigests[view.targetIdentity] = types.StateSyncCertificateDigest(certificate)
	}
	certificates := make(map[uint64]types.EpochKeyCertificate, len(evidence.EpochKeyCertificates)+len(evidence.Recoveries))
	recovered := make(map[uint64]CertifiedRecoveryEvidence, len(evidence.Recoveries))
	for _, certificate := range evidence.EpochKeyCertificates {
		if _, duplicate := certificates[certificate.IdentityID]; duplicate {
			return errors.New("successor key evidence duplicates an identity")
		}
		certificates[certificate.IdentityID] = certificate
	}
	for _, recovery := range evidence.Recoveries {
		identityID := recovery.EpochKey.IdentityID
		if _, duplicate := certificates[identityID]; duplicate {
			return errors.New("identity appears in both normal and recovered key evidence")
		}
		certificates[identityID] = recovery.EpochKey
		recovered[identityID] = recovery
	}
	if len(certificates) != len(tx.NewMembers) {
		return errors.New("successor key evidence does not cover every new member")
	}
	transitionDigest := CanonicalTransitionDigest(tx)
	newMemberSet := setOf(tx.NewMembers)
	for identityID, certificate := range certificates {
		stateSyncDigest, ok := stateSyncDigests[identityID]
		if _, member := newMemberSet[identityID]; !member || !ok || certificate.OldDomain != evidence.OldDecisionQC.Domain || certificate.NewDomain != evidence.Preparation.Bridge.NewPrepareQC.Domain || !bytes.Equal(certificate.StateSyncDigest, stateSyncDigest[:]) || !bytes.Equal(certificate.AuthorizationQCDigest, transitionDigest[:]) || !bytes.Equal(certificate.GBCDigest, gbc.Digest) {
			return fmt.Errorf("successor key certificate for identity %d is not bound to the lane transition", identityID)
		}
		fingerprint := hex.EncodeToString(certificate.PublicKey)
		owner := keyOwner{Domain: certificate.NewDomain, IdentityID: identityID}
		if existing, duplicate := globalOwners[fingerprint]; duplicate && existing != owner {
			return errors.New("one successor key is reused across identities or signing domains")
		}
		globalOwners[fingerprint] = owner
	}
	normal := make([]types.EpochKeyCertificate, 0, len(evidence.EpochKeyCertificates))
	for identityID, certificate := range certificates {
		recovery, isRecovery := recovered[identityID]
		if !isRecovery {
			normal = append(normal, certificate)
			continue
		}
		if err := registry.AdvanceRecoveryAndInstall(recovery.Recovery, recovery.EpochKey); err != nil {
			return err
		}
	}
	sort.Slice(normal, func(i, j int) bool { return normal[i].IdentityID < normal[j].IdentityID })
	if len(normal) > 0 {
		if err := registry.InstallSuccessorKeys(normal); err != nil {
			return err
		}
	}
	return nil
}

func (c *CertifiedActivationCoordinator) configuredLaneActivationManager(registry *ebcrypto.KeyRegistry, installed InstalledConfiguration, historicalReplay bool, contextBuilder StateSyncAuthorityContextBuilder) *ActivationManager {
	manager := newProductionActivationManager(installed)
	manager.SetGBCCertificateValidator(c.gbcCertificateValid)
	manager.SetIdentityRetirementValidator(c.deploymentVersion, c.retirementValid)
	manager.SetStateSyncAuthorityContextBuilder(contextBuilder)
	manager.SetStateSyncCertificateValidator(func(stateSync types.StateSyncCertificate, transition Transition, budget CertifiedFaultBudget) bool {
		quorum := len(transition.OldMembers) - budget.Value
		if contextBuilder != nil {
			view, viewErr := stateSyncCertificateViewOf(stateSync, true)
			if viewErr != nil {
				return false
			}
			context, err := contextBuilder(view.targetIdentity, transition, budget)
			if err != nil {
				return false
			}
			v2, err := stateSync.V2Certificate()
			if err != nil {
				return false
			}
			if historicalReplay {
				return registry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(v2, context)
			}
			return registry.VerifyStateSyncCertificateV2WithAuthorityContext(v2, context)
		}
		if historicalReplay {
			return verifyHistoricalStateSyncCertificate(registry, stateSync, transition.OldMembers, quorum)
		}
		return verifyLiveStateSyncCertificate(registry, stateSync, transition.OldMembers, quorum)
	})
	manager.SetDecisionCertificateValidator(func(decision DecisionCertificate, _ []uint64, quorum int, readiness bool) bool {
		if readiness {
			return registry.VerifyCertifiedQuorum(decision.Domain, decision.Purpose, decision.Digest, decision.Signatures, quorum)
		}
		return registry.VerifyHistoricalQuorum(decision.Domain, decision.Purpose, decision.Digest, decision.Signatures, quorum)
	})
	manager.SetHandoffFenceValidator(func(certificate HandoffFenceCertificate, transition Transition, budget CertifiedFaultBudget) bool {
		quorum := len(transition.OldMembers) - budget.Value
		return VerifyHandoffFenceCertificate(registry, certificate, transition.OldMembers, quorum)
	})
	return manager
}

func (c *CertifiedActivationCoordinator) preflightLanePreparation(registry *ebcrypto.KeyRegistry, installed InstalledConfiguration, tx Transition, preparation Preparation, gbcCertificate GBCCommitCertificate, request ActivationRequest, cut CertifiedLaneCut) error {
	contextBuilder := stateSyncContextBuilderForLane(request, cut)
	manager := c.configuredLaneActivationManager(registry, installed, false, contextBuilder)
	if err := manager.Begin(tx); err != nil {
		return err
	}
	if err := manager.Anchor(tx.Version, gbcCertificate); err != nil {
		return err
	}
	if err := manager.Prepare(tx.Version, preparation); err != nil {
		return err
	}
	return nil
}

func (c *CertifiedActivationCoordinator) validateLaneActivation(registry *ebcrypto.KeyRegistry, installed InstalledConfiguration, tx Transition, preparation Preparation, certificate ActivationCertificate, historicalReplay bool, request ActivationRequest, cut CertifiedLaneCut) (InstalledConfiguration, error) {
	contextBuilder := stateSyncContextBuilderForLane(request, cut)
	manager := c.configuredLaneActivationManager(registry, installed, historicalReplay, contextBuilder)
	if err := manager.Begin(tx); err != nil {
		return InstalledConfiguration{}, err
	}
	if err := manager.Anchor(tx.Version, certificate.GBC); err != nil {
		return InstalledConfiguration{}, err
	}
	if err := manager.Prepare(tx.Version, preparation); err != nil {
		return InstalledConfiguration{}, err
	}
	if err := manager.Activate(tx.Version, certificate); err != nil {
		return InstalledConfiguration{}, err
	}
	return manager.Installed(), nil
}

func (c *CertifiedActivationCoordinator) resolvePreparedContext(registry *ebcrypto.KeyRegistry, domain types.SigningDomain, newMembers []uint64) (LaneSecurityContext, error) {
	context := LaneSecurityContext{Domain: domain, KeyRegistry: registry}
	if _, localMember := setOf(newMembers)[c.localIdentity]; !localMember {
		return context, nil
	}
	if c.signerProvider == nil {
		return LaneSecurityContext{}, errors.New("local successor signer provider is unavailable")
	}
	publicKey, state, exists := registry.ResolvePublicKey(c.localIdentity, domain)
	if !exists || state != types.KeyStateRekeyCertified {
		return LaneSecurityContext{}, errors.New("local successor key is not staged")
	}
	signer, err := c.signerProvider.SignerFor(c.localIdentity, domain, publicKey)
	if err != nil {
		return LaneSecurityContext{}, err
	}
	if signer == nil || signer.IdentityID() != c.localIdentity || signer.Domain() != domain || !bytes.Equal(signer.PublicKey(), publicKey) {
		return LaneSecurityContext{}, errors.New("successor signer provider returned a mismatched signer")
	}
	context.Signer = signer
	return context, nil
}

func (c *CertifiedActivationCoordinator) Recover() error {
	if c == nil {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, errors.New("reconfig: nil certified activation coordinator"))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	vector, err := c.loadTransitionJournalVectorModeLocked(true)
	if err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	material, _, err := incompleteAttempt(vector)
	if err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	latest, err := c.store.Load()
	if err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	resuming := material != nil && (latest == nil || latest.Request.TransitionVersion < material.Request.TransitionVersion)
	if err := c.recoverLocked(); err != nil {
		recoveryErr := coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, err)
		c.enterFenceLocked(recoveryErr)
		return recoveryErr
	}
	if resuming {
		// Cross-journal task completion must precede any voting release.
		return nil
	}
	if err := c.leaveFenceLocked(); err != nil {
		return err
	}
	return nil
}

// RecoverConsumers revalidates and installs durable certificates without
// invoking either unfence callback. A successful return means the actual
// consumers and transition journals were reconciled, not that voting is ready.
func (c *CertifiedActivationCoordinator) RecoverConsumers() error {
	if c == nil {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, errors.New("reconfig: nil certified activation coordinator"))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.enterFenceLocked(errors.New("reconfig: startup consumer recovery"))
	if err := c.recoverLocked(); err != nil {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, err)
	}
	return nil
}

func (c *CertifiedActivationCoordinator) recoverLocked() error {
	vector, err := c.loadTransitionJournalVectorModeLocked(true)
	if err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	material, original, err := incompleteAttempt(vector)
	if err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	var durable *ClusterActivationRecord
	if historyStore, ok := c.store.(ClusterActivationHistoryStore); ok {
		history, err := historyStore.LoadHistory()
		if err != nil {
			return err
		}
		if len(history) > 0 {
			if err := validateClusterActivationHistory(history); err != nil {
				return err
			}
			if err := c.recoverHistoryLocked(history); err != nil {
				return err
			}
			durable = &history[len(history)-1]
		}
	} else {
		durable, err = c.store.Load()
		if err != nil {
			return err
		}
		if durable != nil {
			if err := c.recoverRecordLocked(*durable); err != nil {
				return err
			}
		}
	}
	if material != nil && (durable == nil || durable.Request.TransitionVersion < material.Request.TransitionVersion) {
		c.enterFenceLocked(errors.New("reconfig: resume authenticated durable attempt"))
		if transitionJournalVectorHasAbort(vector) {
			if err := c.abortRecoverableAttemptLocked(vector, material.Request); err != nil {
				return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
			}
			return c.authorizeAndInstallLocked(material.Request, false, nil, nil)
		}
		err := c.authorizeAndInstallLocked(material.Request, false, material, original)
		if err != nil && Classify(err) == DeterministicReject {
			aborted, loadErr := c.loadTransitionJournalVectorModeLocked(true)
			if loadErr != nil {
				return coordinatorFailure(RecoveryRequired, CodeJournalFailure, loadErr)
			}
			if transitionJournalVectorAllState(aborted, TransitionJournalAborted) {
				// Try fresh evidence at most once per recovery call.
				return c.authorizeAndInstallLocked(material.Request, false, nil, nil)
			}
		}
		return err
	}
	if vector.present && transitionJournalVectorAllState(vector, TransitionJournalAborted) {
		var abortedRequest *ActivationRequest
		for _, record := range vector.records {
			if len(record.RecoveryMaterial) != 0 {
				mat, err := decodeTransitionAttempt(record.RecoveryMaterial)
				if err == nil {
					req := mat.Request
					abortedRequest = &req
					break
				}
			}
		}
		if abortedRequest != nil && (durable == nil || durable.Request.TransitionVersion < abortedRequest.TransitionVersion) {
			c.enterFenceLocked(errors.New("reconfig: retry aborted transition attempt"))
			return c.authorizeAndInstallLocked(*abortedRequest, false, nil, nil)
		}
	}
	if durable == nil && vector.present && !transitionJournalVectorAllState(vector, TransitionJournalAborted) {
		return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, errors.New("reconfig: original authenticated attempt material is unavailable"))
	}
	return nil
}

// recoverHistoryLocked replays each durable transition that is ahead of the
// configured consumer state.  If consumers already restored the final record,
// the last record is revalidated idempotently instead.  This prevents a
// restart after multiple transitions from either skipping ledger recurrence or
// applying the same transition twice.
func (c *CertifiedActivationCoordinator) recoverHistoryLocked(history []ClusterActivationRecord) error {
	start := -1
	for index, record := range history {
		if historyStateMatchesInstalled(c.installedByLane, record) {
			start = index + 1
		}
	}
	if start < 0 {
		// The only valid pre-history state is the predecessor of the first frame.
		if !historyStateMatchesPredecessor(c.installedByLane, history[0]) {
			return coordinatorFailure(RecoveryRequired, CodeJournalFailure, errors.New("reconfig: restart state does not match any durable activation boundary"))
		}
		start = 0
	}
	if start >= len(history) {
		// Revalidate the final record and its registry snapshots even when the
		// consumers were restored independently of this coordinator.
		return c.recoverRecordLocked(history[len(history)-1])
	}
	for index := start; index < len(history); index++ {
		if err := c.recoverRecordLocked(history[index]); err != nil {
			return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: replay durable activation %d: %w", index, err))
		}
	}
	return nil
}

func historyStateMatchesInstalled(installed map[uint64]InstalledConfiguration, record ClusterActivationRecord) bool {
	if len(installed) != len(record.Lanes) {
		return false
	}
	for _, lane := range record.Lanes {
		configured, ok := installed[lane.Lane]
		if !ok || !sameInstalledConfiguration(configured, lane.Installed) {
			return false
		}
	}
	return true
}

func historyStateMatchesPredecessor(installed map[uint64]InstalledConfiguration, record ClusterActivationRecord) bool {
	if len(installed) != len(record.Lanes) {
		return false
	}
	for _, lane := range record.Lanes {
		configured, ok := installed[lane.Lane]
		if !ok || !sameInstalledConfiguration(configured, lane.PreviousInstalled) {
			return false
		}
	}
	return true
}

func (c *CertifiedActivationCoordinator) recoverRecordLocked(record ClusterActivationRecord) error {
	if err := record.Validate(); err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	if !sameSet(record.Request.Lanes, mapKeys(c.installedByLane)) || len(record.Lanes) != len(c.installedByLane) {
		return errors.New("reconfig: durable cluster activation does not cover the configured lane set")
	}
	budget, retirements, err := commonRecordAuthorityInputs(record)
	if err != nil {
		return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	if err := c.authorityValidator.ValidateAuthorityState(cloneActivationRequest(record.Request), budget, retirements, append([]byte(nil), record.AuthorityState...)); err != nil {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: durable authority state rejected: %w", err))
	}
	journalRecords := make(map[uint64]TransitionStateRecord, len(record.Lanes))
	if c.requireCertifiedTransitionJournal {
		vector, err := c.loadTransitionJournalVectorModeLocked(true)
		if err != nil {
			return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
		}
		for _, laneRecord := range record.Lanes {
			snapshot, ok := vector.snapshots[laneRecord.Lane]
			if !ok {
				return coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: missing certified transition journal for lane %d", laneRecord.Lane))
			}
			journalRecord, err := c.journalStateForRecordLocked(record, laneRecord, snapshot)
			if err != nil {
				return coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
			}
			journalRecords[laneRecord.Lane] = journalRecord
		}
	}
	configuredAtSuccessor := true
	configuredAtPredecessor := true
	for _, laneRecord := range record.Lanes {
		configured, ok := c.installedByLane[laneRecord.Lane]
		if !ok {
			return fmt.Errorf("reconfig: durable record names unknown lane %d", laneRecord.Lane)
		}
		configuredAtSuccessor = configuredAtSuccessor && sameInstalledConfiguration(configured, laneRecord.Installed)
		configuredAtPredecessor = configuredAtPredecessor && sameInstalledConfiguration(configured, laneRecord.PreviousInstalled)
	}
	if configuredAtSuccessor {
		for _, laneRecord := range record.Lanes {
			if c.requireCertifiedTransitionJournal {
				journalRecord := journalRecords[laneRecord.Lane]
				if journalRecord.State != TransitionJournalPrepared && journalRecord.State != TransitionJournalInstalled {
					return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, fmt.Errorf("reconfig: lane %d consumer is successor but journal state is %s", laneRecord.Lane, journalRecord.State))
				}
			}
			registry := c.registriesByLane[laneRecord.Lane]
			if registry == nil {
				return errors.New("reconfig: installed successor lacks a key registry")
			}
			if err := validatePersistedLaneAuthorityEvidence(registry, laneRecord.PreviousInstalled, record.Request, record.GBC, laneRecord, c.authorityKeys); err != nil {
				return fmt.Errorf("reconfig: installed lane %d key provenance: %w", laneRecord.Lane, err)
			}
			if err := c.ensureLocalStateSnapshot(registry, laneRecord.Certificate.StateSyncCertificates, record.Request.NewMembers, budget, record.Request, Transition{Version: record.Request.TransitionVersion, OldConfigID: record.Request.OldConfigID, NewConfigID: record.Request.NewConfigID, OldMembers: append([]uint64(nil), record.Request.OldMembers...), NewMembers: append([]uint64(nil), record.Request.NewMembers...), OldDecisionQC: cloneDecisionCertificate(laneRecord.Certificate.OldDecisionQC)}, laneRecord.Cut); err != nil {
				return fmt.Errorf("reconfig: installed lane %d state snapshot: %w", laneRecord.Lane, err)
			}
			actualSnapshot, err := registry.Snapshot()
			if err != nil {
				return err
			}
			if !keyRegistrySnapshotsEqual(actualSnapshot, laneRecord.RegistrySnapshot) {
				return fmt.Errorf("reconfig: installed lane %d key registry conflicts with the durable snapshot", laneRecord.Lane)
			}
		}
		if err := validateCrossLaneKeyIsolation(c.installedByLane, c.registriesByLane); err != nil {
			return err
		}
		if c.requireCertifiedTransitionJournal {
			for _, laneRecord := range record.Lanes {
				journalRecord := journalRecords[laneRecord.Lane]
				if journalRecord.State == TransitionJournalPrepared {
					certificate := transitionJournalCertificateOfRecord(journalRecord)
					if err := c.appendTransitionJournalStateLocked(laneRecord.Lane, TransitionJournalInstalled, certificate); err != nil {
						return coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: finalize lane %d transition journal: %w", laneRecord.Lane, err))
					}
				}
			}
		}
		return nil
	}
	if !configuredAtPredecessor {
		return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, errors.New("reconfig: configured lanes are neither the durable predecessor nor the durable successor"))
	}
	contexts := make(map[uint64]LaneSecurityContext, len(record.Lanes))
	for _, laneRecord := range record.Lanes {
		if c.requireCertifiedTransitionJournal {
			journalRecord := journalRecords[laneRecord.Lane]
			if journalRecord.State != TransitionJournalPrepared && !(journalRecord.FormatVersion == transitionJournalRecoveryFormatVersion && journalRecord.State == TransitionJournalInstalled) {
				return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, fmt.Errorf("reconfig: lane %d durable record requires Prepared journal state, found %s", laneRecord.Lane, journalRecord.State))
			}
		}
		registry, err := ebcrypto.RestoreKeyRegistry(laneRecord.RegistrySnapshot, c.authorityKeys)
		if err != nil {
			return fmt.Errorf("reconfig: restore lane %d key registry: %w", laneRecord.Lane, err)
		}
		oldInstalled := laneRecord.PreviousInstalled
		if err := validatePersistedLaneAuthorityEvidence(registry, oldInstalled, record.Request, record.GBC, laneRecord, c.authorityKeys); err != nil {
			return fmt.Errorf("reconfig: durable lane %d key provenance: %w", laneRecord.Lane, err)
		}
		if err := c.ensureLocalStateSnapshot(registry, laneRecord.Certificate.StateSyncCertificates, record.Request.NewMembers, budget, record.Request, Transition{Version: record.Request.TransitionVersion, OldConfigID: record.Request.OldConfigID, NewConfigID: record.Request.NewConfigID, OldMembers: append([]uint64(nil), record.Request.OldMembers...), NewMembers: append([]uint64(nil), record.Request.NewMembers...), OldDecisionQC: cloneDecisionCertificate(laneRecord.Certificate.OldDecisionQC)}, laneRecord.Cut); err != nil {
			return fmt.Errorf("reconfig: durable lane %d state snapshot: %w", laneRecord.Lane, err)
		}
		laneCuts := make([]CertifiedLaneCut, 0, len(record.Lanes))
		for _, persistedLane := range record.Lanes {
			laneCuts = append(laneCuts, persistedLane.Cut)
		}
		anchorDigest, err := CanonicalMembershipTransitionDigest(record.Request, record.AuthorityState, laneCuts)
		if err != nil {
			return fmt.Errorf("reconfig: durable membership payload: %w", err)
		}
		tx := Transition{Version: record.Request.TransitionVersion, OldConfigID: record.Request.OldConfigID, NewConfigID: record.Request.NewConfigID, OldMembers: append([]uint64(nil), record.Request.OldMembers...), NewMembers: append([]uint64(nil), record.Request.NewMembers...), OldDecisionQC: cloneDecisionCertificate(laneRecord.Certificate.OldDecisionQC), AnchorPayloadDigest: append([]byte(nil), anchorDigest[:]...)}
		preparation := Preparation{StateSyncCertificates: cloneStateSyncCertificates(laneRecord.Certificate.StateSyncCertificates), Bridge: cloneBridgeCertificate(laneRecord.Certificate.Bridge)}
		if _, err := c.validateLaneActivation(registry, oldInstalled, tx, preparation, laneRecord.Certificate, true, record.Request, laneRecord.Cut); err != nil {
			return fmt.Errorf("reconfig: durable lane %d certificate revalidation: %w", laneRecord.Lane, err)
		}
		context := LaneSecurityContext{Domain: laneRecord.Installed.Domain, KeyRegistry: registry}
		if _, localMember := setOf(record.Request.NewMembers)[c.localIdentity]; localMember {
			if c.signerProvider == nil {
				return errors.New("reconfig: local successor signer provider is unavailable during recovery")
			}
			publicKey, state, exists := registry.ResolvePublicKey(c.localIdentity, context.Domain)
			if !exists || state != types.KeyStateInstalledVoting {
				return errors.New("reconfig: recovered local key is not installed-voting")
			}
			signer, err := c.signerProvider.SignerFor(c.localIdentity, context.Domain, publicKey)
			if err != nil {
				return err
			}
			if signer == nil || signer.IdentityID() != c.localIdentity || signer.Domain() != context.Domain || !bytes.Equal(signer.PublicKey(), publicKey) {
				return errors.New("reconfig: recovered signer is mismatched")
			}
			context.Signer = signer
		}
		contexts[laneRecord.Lane] = context
	}
	if err := c.installClusterLocked(record, contexts, true); err != nil {
		return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, fmt.Errorf("reconfig: reconcile durable cluster activation: %w", err))
	}
	if err := c.adoptInstalledContextsLocked(record, contexts, true); err != nil {
		return coordinatorFailure(RecoveryRequired, CodeConsumerReconciliation, err)
	}
	if c.requireCertifiedTransitionJournal {
		for _, laneRecord := range record.Lanes {
			if journalRecords[laneRecord.Lane].State == TransitionJournalInstalled {
				continue
			}
			certificate := transitionJournalCertificateOfRecord(journalRecords[laneRecord.Lane])
			if err := c.appendTransitionJournalStateLocked(laneRecord.Lane, TransitionJournalInstalled, certificate); err != nil {
				return coordinatorFailure(RecoveryRequired, CodeJournalFailure, fmt.Errorf("reconfig: finalize lane %d transition journal: %w", laneRecord.Lane, err))
			}
		}
	}
	return nil
}

func sameInstalledConfiguration(left, right InstalledConfiguration) bool {
	return left.Version == right.Version && left.ID == right.ID && left.Domain == right.Domain && sameSet(left.Members, right.Members) && sameBudget(left.Budget, right.Budget)
}

func mapKeys[V any](values map[uint64]V) []uint64 {
	out := make([]uint64, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	return out
}

func commonRecordAuthorityInputs(record ClusterActivationRecord) (CertifiedFaultBudget, []types.IdentityRetirementCertificate, error) {
	if len(record.Lanes) == 0 {
		return CertifiedFaultBudget{}, nil, errors.New("reconfig: durable record has no lane authority inputs")
	}
	budget := cloneBudget(record.Lanes[0].Certificate.Budget)
	retirements := cloneIdentityRetirementCertificates(record.Lanes[0].Certificate.IdentityRetirements)
	for _, lane := range record.Lanes[1:] {
		if !sameBudget(budget, lane.Certificate.Budget) || !sameRetirementCertificates(retirements, lane.Certificate.IdentityRetirements) {
			return CertifiedFaultBudget{}, nil, errors.New("reconfig: durable lanes disagree on fault authority inputs")
		}
	}
	return budget, retirements, nil
}

func validatePersistedLaneAuthorityEvidence(registry *ebcrypto.KeyRegistry, oldInstalled InstalledConfiguration, request ActivationRequest, gbc GBCCommitCertificate, lane LaneActivationRecord, authorities map[string]ed25519.PublicKey) error {
	tx := Transition{Version: request.TransitionVersion, OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID, OldMembers: append([]uint64(nil), request.OldMembers...), NewMembers: append([]uint64(nil), request.NewMembers...)}
	tx.OldDecisionQC = cloneDecisionCertificate(lane.Certificate.OldDecisionQC)
	transitionDigest := CanonicalTransitionDigest(tx)
	if registry == nil {
		return errors.New("reconfig: successor recovery has no key registry")
	}
	if err := request.Validate(); err != nil {
		return fmt.Errorf("reconfig: persisted successor request is invalid: %w", err)
	}
	if err := oldInstalled.Domain.Validate(); err != nil {
		return fmt.Errorf("reconfig: persisted predecessor domain is invalid: %w", err)
	}
	if err := lane.Cut.Validate(); err != nil {
		return fmt.Errorf("reconfig: persisted lane cut is invalid: %w", err)
	}
	if lane.Cut.Lane != lane.Lane || lane.Cut.OldDomain != oldInstalled.Domain || lane.Cut.NewDomain != lane.Installed.Domain ||
		!bytes.Equal(lane.Cut.CommittedBlockHash, request.CommittedBlockHash) ||
		lane.Certificate.OldDecisionQC.Domain != oldInstalled.Domain ||
		lane.Certificate.OldDecisionQC.Height != lane.Cut.CommittedHeight {
		return errors.New("reconfig: persisted state-sync evidence is not bound to the durable lane cut")
	}
	if len(lane.Certificate.StateSyncCertificates) != len(request.NewMembers) || len(lane.Certificate.StateSyncCertificates) == 0 {
		return errors.New("reconfig: persisted state-sync evidence does not cover the complete successor set")
	}
	contextBuilder := stateSyncContextBuilderForLane(request, lane.Cut)
	stateSyncDigests := make(map[uint64][32]byte, len(lane.Certificate.StateSyncCertificates))
	for _, certificate := range lane.Certificate.StateSyncCertificates {
		view, err := stateSyncCertificateViewOf(certificate, true)
		if err != nil {
			return fmt.Errorf("state-sync certificate normalization: %w", err)
		}
		if _, alreadySeen := stateSyncDigests[view.targetIdentity]; alreadySeen {
			return errors.New("reconfig: persisted state-sync evidence duplicates a successor identity")
		}
		if _, successor := setOf(request.NewMembers)[view.targetIdentity]; !successor {
			return errors.New("reconfig: persisted state-sync evidence names an identity outside the successor")
		}
		context, contextErr := contextBuilder(view.targetIdentity, tx, lane.Certificate.Budget)
		if contextErr != nil {
			return fmt.Errorf("reconfig: persisted state-sync authority context: %w", contextErr)
		}
		expected, expectedErr := context.CanonicalStatement()
		if expectedErr != nil || !types.EqualStateSyncStatementV2(certificateV2Statement(certificate), expected) {
			if expectedErr != nil {
				return fmt.Errorf("reconfig: persisted state-sync authority context: %w", expectedErr)
			}
			return errors.New("reconfig: persisted state-sync statement is outside the durable lane cut")
		}
		v2, v2Err := certificate.V2Certificate()
		if v2Err != nil || !registry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(v2, context) {
			if v2Err != nil {
				return fmt.Errorf("reconfig: persisted state-sync certificate: %w", v2Err)
			}
			return errors.New("reconfig: persisted state-sync certificate failed historical authority verification")
		}
		stateSyncDigests[view.targetIdentity] = types.StateSyncCertificateDigest(certificate)
	}
	seen := make(map[uint64]struct{}, len(request.NewMembers))
	validateEpochKey := func(certificate types.EpochKeyCertificate, recovery *types.RecoveryCertificate) error {
		if _, duplicate := seen[certificate.IdentityID]; duplicate {
			return errors.New("successor key provenance duplicates an identity")
		}
		seen[certificate.IdentityID] = struct{}{}
		stateSyncDigest, ok := stateSyncDigests[certificate.IdentityID]
		if !ok || certificate.OldDomain != oldInstalled.Domain || certificate.NewDomain != lane.Installed.Domain || !bytes.Equal(certificate.StateSyncDigest, stateSyncDigest[:]) || !bytes.Equal(certificate.AuthorizationQCDigest, transitionDigest[:]) || !bytes.Equal(certificate.GBCDigest, gbc.Digest) {
			return errors.New("successor key certificate is not bound to the durable transition")
		}
		if !types.VerifyEpochKeyCertificate(certificate, authorities) {
			return errors.New("successor key authority signature is invalid")
		}
		publicKey, state, exists := registry.ResolvePublicKey(certificate.IdentityID, certificate.NewDomain)
		if !exists || state != types.KeyStateInstalledVoting || !bytes.Equal(publicKey, certificate.PublicKey) {
			return errors.New("successor key certificate does not match the installed registry snapshot")
		}
		if recovery == nil {
			if len(certificate.RecoveryDigest) != 0 {
				return errors.New("normal successor key unexpectedly carries recovery provenance")
			}
			return nil
		}
		if !types.VerifyRecoveryCertificate(*recovery, authorities) || recovery.IdentityID != certificate.IdentityID || recovery.OldDomain != certificate.OldDomain || recovery.NewDomain != certificate.NewDomain || !bytes.Equal(recovery.RecoveryNonce, certificate.RecoveryNonce) || !bytes.Equal(recovery.StateSyncDigest, certificate.StateSyncDigest) || !bytes.Equal(recovery.AuthorizationQCDigest, certificate.AuthorizationQCDigest) || !bytes.Equal(recovery.GBCDigest, certificate.GBCDigest) {
			return errors.New("recovery authority evidence does not bind the successor key")
		}
		recoveryDigest := types.RecoveryCertificateDigest(*recovery)
		newKeyDigest := sha256.Sum256(certificate.PublicKey)
		oldKey, _, oldExists := registry.ResolvePublicKey(certificate.IdentityID, certificate.OldDomain)
		oldKeyDigest := sha256.Sum256(oldKey)
		if !oldExists || !bytes.Equal(certificate.RecoveryDigest, recoveryDigest[:]) || !bytes.Equal(recovery.NewKeyDigest, newKeyDigest[:]) || !bytes.Equal(recovery.OldKeyDigest, oldKeyDigest[:]) {
			return errors.New("recovery authority evidence substitutes a key or certificate")
		}
		return nil
	}
	for _, certificate := range lane.EpochKeyCertificates {
		if err := validateEpochKey(certificate, nil); err != nil {
			return err
		}
	}
	for _, recovery := range lane.Recoveries {
		copyRecovery := recovery.Recovery
		if err := validateEpochKey(recovery.EpochKey, &copyRecovery); err != nil {
			return err
		}
	}
	if len(seen) != len(request.NewMembers) {
		return errors.New("successor key authority evidence is incomplete")
	}
	return nil
}

func (c *CertifiedActivationCoordinator) adoptInstalledContextsLocked(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
	for _, laneRecord := range record.Lanes {
		context, ok := contexts[laneRecord.Lane]
		if !ok || context.KeyRegistry == nil || context.Domain != laneRecord.Installed.Domain {
			return errors.New("reconfig: installer returned incomplete lane contexts")
		}
		for _, identityID := range record.Request.NewMembers {
			if !context.KeyRegistry.CanVote(identityID, context.Domain) {
				if recovering {
					return fmt.Errorf("reconfig: recovered lane %d identity %d is not voting", laneRecord.Lane, identityID)
				}
				return fmt.Errorf("reconfig: installer did not activate lane %d identity %d", laneRecord.Lane, identityID)
			}
		}
		c.installedByLane[laneRecord.Lane] = cloneConfig(laneRecord.Installed)
		c.registriesByLane[laneRecord.Lane] = context.KeyRegistry
	}
	return validateCrossLaneKeyIsolation(c.installedByLane, c.registriesByLane)
}

func (c *CertifiedActivationCoordinator) InstalledByLane() map[uint64]InstalledConfiguration {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[uint64]InstalledConfiguration, len(c.installedByLane))
	for lane, installed := range c.installedByLane {
		out[lane] = cloneConfig(installed)
	}
	return out
}

// DurableActivationHistory exposes the validated append-only transition
// prefix for startup reconciliation.  It never returns the mutable in-memory
// installed map as evidence.
func (c *CertifiedActivationCoordinator) DurableActivationHistory() ([]ClusterActivationRecord, error) {
	if c == nil {
		return nil, errors.New("reconfig: nil certified activation coordinator")
	}
	c.mu.Lock()
	store := c.store
	c.mu.Unlock()
	if store == nil {
		return nil, errors.New("reconfig: certified activation store is unavailable")
	}
	if historyStore, ok := store.(ClusterActivationHistoryStore); ok {
		history, err := historyStore.LoadHistory()
		if err != nil {
			return nil, err
		}
		if err := validateClusterActivationHistory(history); err != nil {
			return nil, err
		}
		return history, nil
	}
	record, err := store.Load()
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, nil
	}
	if err := record.Validate(); err != nil {
		return nil, err
	}
	return []ClusterActivationRecord{*record}, nil
}

// CertifiedRecoveryStateForExecutor returns the exact durable successor state
// that a restart must mirror into the global Executor.  The returned permit
// is minted from the validated activation record and is only valid for the
// recovery path (recovering=true); callers cannot select a validator set or
// lane domain independently of the record.  An empty history is the genesis
// case and returns ok=false, in which case the executor's genesis mirror is
// already authoritative.
func (c *CertifiedActivationCoordinator) CertifiedRecoveryStateForExecutor() (
	installed *types.ValidatorSet,
	domains map[uint64]types.SigningDomain,
	record ClusterActivationRecord,
	permit CertifiedInstallPermit,
	ok bool,
	err error,
) {
	if c == nil {
		return nil, nil, ClusterActivationRecord{}, nil, false, errors.New("reconfig: nil certified activation coordinator")
	}
	history, err := c.DurableActivationHistory()
	if err != nil {
		return nil, nil, ClusterActivationRecord{}, nil, false, err
	}
	if len(history) == 0 {
		return nil, nil, ClusterActivationRecord{}, nil, false, nil
	}
	latest := history[len(history)-1]
	if err := latest.Validate(); err != nil {
		return nil, nil, ClusterActivationRecord{}, nil, false, fmt.Errorf("reconfig: latest activation record is invalid: %w", err)
	}
	if latest.Request.TargetValidatorSet == nil || len(latest.Lanes) == 0 {
		return nil, nil, ClusterActivationRecord{}, nil, false, errors.New("reconfig: latest activation record lacks complete successor state")
	}
	domains = make(map[uint64]types.SigningDomain, len(latest.Lanes))
	for _, lane := range latest.Lanes {
		if _, duplicate := domains[lane.Lane]; duplicate {
			return nil, nil, ClusterActivationRecord{}, nil, false, fmt.Errorf("reconfig: latest activation record duplicates lane %d", lane.Lane)
		}
		if err := lane.Installed.Domain.Validate(); err != nil {
			return nil, nil, ClusterActivationRecord{}, nil, false, fmt.Errorf("reconfig: latest activation lane %d has invalid domain: %w", lane.Lane, err)
		}
		if lane.Installed.Domain.Lane != lane.Lane {
			return nil, nil, ClusterActivationRecord{}, nil, false, fmt.Errorf("reconfig: latest activation lane %d domain mismatch", lane.Lane)
		}
		domains[lane.Lane] = lane.Installed.Domain
	}
	return latest.Request.TargetValidatorSet.Copy(), domains, cloneClusterActivationRecord(latest), newCertifiedInstallPermit(latest, true), true, nil
}

// ActivationAckDigests is the complete durable cross-journal binding carried
// by an ordered activation ACK. Every digest is copied from the validated
// activation record; callers must not reconstruct any field from mutable
// installed state or from the latest record without an exact rank/hash key.
type ActivationAckDigests struct {
	Rank                   uint64 `json:"rank"`
	BlockHash              []byte `json:"block_hash"`
	ActivationRecordDigest []byte `json:"activation_record_digest"`
	LaneCutDigest          []byte `json:"lane_cut_digest"`
	GBCCommitDigest        []byte `json:"gbc_commit_digest"`
	TransitionDigest       []byte `json:"transition_digest"`
}

func cloneActivationAckDigests(digests ActivationAckDigests) ActivationAckDigests {
	digests.BlockHash = append([]byte(nil), digests.BlockHash...)
	digests.ActivationRecordDigest = append([]byte(nil), digests.ActivationRecordDigest...)
	digests.LaneCutDigest = append([]byte(nil), digests.LaneCutDigest...)
	digests.GBCCommitDigest = append([]byte(nil), digests.GBCCommitDigest...)
	digests.TransitionDigest = append([]byte(nil), digests.TransitionDigest...)
	return digests
}

func activationAckDigestsEqual(left, right ActivationAckDigests) bool {
	return left.Rank == right.Rank && bytes.Equal(left.BlockHash, right.BlockHash) &&
		bytes.Equal(left.ActivationRecordDigest, right.ActivationRecordDigest) &&
		bytes.Equal(left.LaneCutDigest, right.LaneCutDigest) &&
		bytes.Equal(left.GBCCommitDigest, right.GBCCommitDigest) &&
		bytes.Equal(left.TransitionDigest, right.TransitionDigest)
}

func (d ActivationAckDigests) validate() error {
	if d.Rank == 0 || len(d.BlockHash) != sha256.Size {
		return errors.New("reconfig: activation ACK digest binding lacks rank or block hash")
	}
	for name, digest := range map[string][]byte{
		"activation record": d.ActivationRecordDigest,
		"lane cut":          d.LaneCutDigest,
		"GBC commit":        d.GBCCommitDigest,
		"transition":        d.TransitionDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("reconfig: activation ACK digest binding has invalid %s digest", name)
		}
	}
	return nil
}

func activationAckDigestsFromRecord(record ClusterActivationRecord) (ActivationAckDigests, error) {
	if err := record.Validate(); err != nil {
		return ActivationAckDigests{}, fmt.Errorf("reconfig: durable activation record failed validation: %w", err)
	}
	cuts := make([]CertifiedLaneCut, 0, len(record.Lanes))
	for _, lane := range record.Lanes {
		cuts = append(cuts, lane.Cut)
	}
	laneCutDigest, err := LaneCutsDigest(cuts)
	if err != nil {
		return ActivationAckDigests{}, fmt.Errorf("reconfig: compute durable lane-cut digest: %w", err)
	}
	if len(record.GBC.Digest) != sha256.Size {
		return ActivationAckDigests{}, errors.New("reconfig: durable activation record has an invalid GBC commit digest")
	}
	expectedPayloadDigest := sha256.Sum256(record.GBC.Payload)
	if len(record.GBC.PayloadDigest) != sha256.Size || !bytes.Equal(record.GBC.PayloadDigest, expectedPayloadDigest[:]) {
		return ActivationAckDigests{}, errors.New("reconfig: durable activation record has an invalid GBC payload digest")
	}
	expectedMembershipDigest, err := CanonicalMembershipTransitionDigest(record.Request, record.AuthorityState, cuts)
	if err != nil {
		return ActivationAckDigests{}, fmt.Errorf("reconfig: compute durable transition digest: %w", err)
	}
	if !bytes.Equal(record.GBC.PayloadDigest, expectedMembershipDigest[:]) {
		return ActivationAckDigests{}, errors.New("reconfig: durable activation record transition digest does not match the canonical membership payload")
	}
	expectedRecordDigest := clusterActivationRecordDigest(record)
	if !bytes.Equal(record.RecordDigest, expectedRecordDigest[:]) {
		return ActivationAckDigests{}, errors.New("reconfig: durable activation record digest mismatch")
	}
	digests := ActivationAckDigests{
		Rank:                   record.Request.ActivationRank,
		BlockHash:              append([]byte(nil), record.Request.CommittedBlockHash...),
		ActivationRecordDigest: append([]byte(nil), record.RecordDigest...),
		LaneCutDigest:          append([]byte(nil), laneCutDigest[:]...),
		GBCCommitDigest:        append([]byte(nil), record.GBC.Digest...),
		TransitionDigest:       append([]byte(nil), record.GBC.PayloadDigest...),
	}
	if err := digests.validate(); err != nil {
		return ActivationAckDigests{}, err
	}
	return digests, nil
}

// DurableActivationDigestsFor returns the digests for the exact durable
// activation identified by its ordered rank and committed block hash.  The
// latest-record shortcut is intentionally not used here: an older delivery
// may still be awaiting its ACK after a later transition has been persisted.
// In that case binding the ACK to the latest record would create a
// cross-transition certificate and force an avoidable recovery fence.
func (c *CertifiedActivationCoordinator) DurableActivationDigestsFor(rank uint64, blockHash []byte) (digests ActivationAckDigests, err error) {
	var zero ActivationAckDigests
	if c == nil {
		return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, errors.New("reconfig: nil certified activation coordinator"))
	}
	if rank == 0 || len(blockHash) != sha256.Size {
		return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, errors.New("reconfig: activation digest lookup lacks rank or block hash"))
	}
	lookupHash := append([]byte(nil), blockHash...)
	c.mu.Lock()
	store := c.store
	c.mu.Unlock()
	if store == nil {
		return zero, coordinatorFailure(RecoveryRequired, CodeJournalFailure, errors.New("reconfig: certified activation store is unavailable"))
	}
	var records []ClusterActivationRecord
	if historyStore, ok := store.(ClusterActivationHistoryStore); ok {
		records, err = historyStore.LoadHistory()
	} else {
		var record *ClusterActivationRecord
		record, err = store.Load()
		if err == nil && record != nil {
			records = []ClusterActivationRecord{*record}
		}
	}
	if err != nil {
		return zero, coordinatorFailure(RecoveryRequired, CodeJournalFailure, err)
	}
	if len(records) == 0 {
		return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: no durable activation record for rank %d and committed block hash %x", rank, lookupHash))
	}
	if err := validateClusterActivationHistory(records); err != nil {
		return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, err)
	}
	var matched *ClusterActivationRecord
	for index := range records {
		record := records[index]
		// Derive every ACK field from every complete durable frame before using
		// the lookup key.  A structurally valid record with a substituted
		// detached digest must not become ACK authority merely because its
		// RecordDigest was copied along with the frame.
		if _, deriveErr := activationAckDigestsFromRecord(record); deriveErr != nil {
			return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: durable activation history record %d cannot supply ACK digests: %w", index, deriveErr))
		}
		if record.Request.ActivationRank != rank {
			continue
		}
		if !bytes.Equal(record.Request.CommittedBlockHash, lookupHash) {
			return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: durable activation rank %d is bound to a different block hash", rank))
		}
		if matched != nil {
			return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: durable activation history duplicates rank %d and block hash %x", rank, lookupHash))
		}
		copyRecord := cloneClusterActivationRecord(record)
		matched = &copyRecord
	}
	if matched == nil {
		return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: no durable activation record for rank %d and committed block hash %x", rank, lookupHash))
	}
	digests, err = activationAckDigestsFromRecord(*matched)
	if err != nil {
		return zero, coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, err)
	}
	return digests, nil
}

// ValidateActivationAckDigests is the coordinator-owned ACK acceptance gate.
// The candidate is never trusted as an authority source: the coordinator
// reloads and validates the complete durable activation history, re-derives
// every digest, and compares the candidate to the exact rank/block-hash frame.
// Any mismatch is recovery-required because the caller and durable journals
// have crossed a safety-critical boundary with inconsistent evidence.
func (c *CertifiedActivationCoordinator) ValidateActivationAckDigests(rank uint64, blockHash []byte, candidate ActivationAckDigests) error {
	if c == nil {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, errors.New("reconfig: nil certified activation coordinator"))
	}
	if rank == 0 || len(blockHash) != sha256.Size {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, errors.New("reconfig: activation ACK validation lacks rank or block hash"))
	}
	if err := candidate.validate(); err != nil {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: activation ACK candidate is malformed: %w", err))
	}
	if candidate.Rank != rank || !bytes.Equal(candidate.BlockHash, blockHash) {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: activation ACK candidate key does not match rank %d and committed block hash %x", rank, blockHash))
	}
	expected, err := c.DurableActivationDigestsFor(rank, blockHash)
	if err != nil {
		return err
	}
	if !activationAckDigestsEqual(candidate, expected) {
		return coordinatorFailure(RecoveryRequired, CodeRecoveryFailure, fmt.Errorf("reconfig: activation ACK candidate does not match durable rank %d and committed block hash %x", rank, blockHash))
	}
	return nil
}
