package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

const transitionJournalFormatVersion uint64 = 1

// TransitionJournalState is the durable state of one certified membership
// transition.  It aliases the package's existing State type so callers can
// construct TransitionStateRecord values with the familiar Pending,
// Anchored, Prepared, AbortPending, and Installed constants.  RecoveryRequired
// occupies a journal-only value after the existing AbortPending value.
//
// The alias is intentional: this file is an adapter boundary and must not
// create a second, subtly incompatible state enum for ActivationManager.
type TransitionJournalState = State

const (
	TransitionJournalPending          TransitionJournalState = Pending
	TransitionJournalAnchored         TransitionJournalState = Anchored
	TransitionJournalPrepared         TransitionJournalState = Prepared
	TransitionJournalInstalled        TransitionJournalState = Installed
	TransitionJournalAborted          TransitionJournalState = AbortPending
	TransitionJournalRecoveryRequired TransitionJournalState = 6
)

// TransitionState is the public name used by the DMR journal contract.
type TransitionState = TransitionJournalState

const (
	TransitionStatePending          = TransitionJournalPending
	TransitionStateAnchored         = TransitionJournalAnchored
	TransitionStatePrepared         = TransitionJournalPrepared
	TransitionStateInstalled        = TransitionJournalInstalled
	TransitionStateAbortPending     = TransitionJournalAborted
	TransitionStateAborted          = TransitionJournalAborted
	TransitionStateRecoveryRequired = TransitionJournalRecoveryRequired
)

// Short aliases make the state names convenient without colliding with the
// existing ActivationManager State constants (Pending, Anchored, etc.).
const (
	JournalPending          = TransitionJournalPending
	JournalAnchored         = TransitionJournalAnchored
	JournalPrepared         = TransitionJournalPrepared
	JournalInstalled        = TransitionJournalInstalled
	JournalAborted          = TransitionJournalAborted
	JournalRecoveryRequired = TransitionJournalRecoveryRequired
)

var (
	ErrCertifiedTransitionJournalRequired = errors.New("reconfig: certified transition journal is required")
	ErrTransitionJournalUninitialized     = errors.New("reconfig: certified transition journal is uninitialized")
	ErrTransitionJournalCorrupt           = errors.New("reconfig: certified transition journal is corrupt")
	ErrTransitionJournalInvalid           = errors.New("reconfig: certified transition journal record is invalid")
	ErrTransitionJournalInvalidState      = errors.New("reconfig: certified transition journal state transition is invalid")
	ErrTransitionJournalConflict          = errors.New("reconfig: conflicting certified transition at the same version")
	ErrTransitionJournalStaleCertificate  = errors.New("reconfig: stale certified transition certificate")
	ErrTransitionJournalRecoveryRequired  = errors.New("reconfig: certified transition requires recovery")
	ErrTransitionJournalInstalled         = errors.New("reconfig: installed transition cannot be changed")
	ErrTransitionJournalTailMismatch      = errors.New("reconfig: certified transition journal tail digest mismatch")
	// ErrTransitionJournalStaleTail is retained as a descriptive alias for
	// callers that classify an optimistic-concurrency failure as stale state.
	ErrTransitionJournalStaleTail = ErrTransitionJournalTailMismatch
)

// CertifiedTransitionJournal is the narrow production-facing DMR contract.
// The concrete file implementation below deliberately exposes additional
// convenience methods, but production coordinators depend only on this
// compare-and-append surface so an in-memory or alternate durable backend can
// be audited independently.
type CertifiedTransitionJournal interface {
	LoadTransitionJournal() (TransitionJournalSnapshot, error)
	AppendTransitionState(expectedTailDigest []byte, next TransitionStateRecord) error
}

// TransitionJournalCertificate is the compact authority envelope accepted by
// the journal. Evidence bytes are used only to derive EvidenceDigest and are
// never stored in the journal; callers may instead provide a precomputed
// EvidenceDigest when the evidence lives in another durable log.
//
// TransitionVersion and TransitionDigest are optional compatibility aliases
// for callers that carry the transition identity separately. When present,
// they must agree with Transition; the journal never trusts either value over
// the canonical digest recomputed from Transition.
type TransitionJournalCertificate struct {
	Transition         Transition          `json:"transition"`
	TransitionVersion  uint64              `json:"transition_version,omitempty"`
	TransitionDigest   []byte              `json:"transition_digest,omitempty"`
	OldConfigID        uint64              `json:"old_config_id,omitempty"`
	NewConfigID        uint64              `json:"new_config_id,omitempty"`
	OldDomain          types.SigningDomain `json:"old_domain,omitempty"`
	NewDomain          types.SigningDomain `json:"new_domain,omitempty"`
	Domain             types.SigningDomain `json:"domain"`
	Generation         uint64              `json:"generation"`
	RetryGeneration    uint64              `json:"retry_generation,omitempty"`
	Evidence           []byte              `json:"-"`
	EvidenceDigest     []byte              `json:"evidence_digest,omitempty"`
	RecoveryMaterial   []byte              `json:"recovery_material,omitempty"`
	RecoveryGBC        []byte              `json:"recovery_gbc,omitempty"`
	RecoveryHandoff    []byte              `json:"recovery_handoff,omitempty"`
	OldInstalledDigest []byte              `json:"old_installed_digest,omitempty"`
	AnchorDigest       []byte              `json:"anchor_digest,omitempty"`
	GBCDigest          []byte              `json:"gbc_digest,omitempty"`
	HandoffDigest      []byte              `json:"handoff_digest,omitempty"`
	Irreversible       bool                `json:"irreversible,omitempty"`
}

// CertifiedTransition is an alias for code that names the authority object
// as a transition rather than a journal certificate.
type CertifiedTransition = TransitionJournalCertificate

// TransitionJournalRecord is one fsync-complete state frame. Digest is the
// canonical record digest (excluding Digest and Checksum); Checksum covers the
// complete canonical record including Digest but excluding Checksum. PrevDigest
// therefore forms a tamper-evident chain across every state publication.
type TransitionJournalRecord struct {
	FormatVersion uint64                 `json:"format_version"`
	State         TransitionJournalState `json:"state"`
	Transition    Transition             `json:"transition"`
	// These identity aliases make a record self-describing for callers that do
	// not retain the full Transition object. They are filled from Transition on
	// write and checked against it on load.
	TransitionVersion uint64              `json:"transition_version,omitempty"`
	OldConfigID       uint64              `json:"old_config_id,omitempty"`
	NewConfigID       uint64              `json:"new_config_id,omitempty"`
	OldDomain         types.SigningDomain `json:"old_domain,omitempty"`
	NewDomain         types.SigningDomain `json:"new_domain,omitempty"`
	TransitionDigest  []byte              `json:"transition_digest"`
	Domain            types.SigningDomain `json:"domain"`
	Generation        uint64              `json:"generation"`
	RetryGeneration   uint64              `json:"retry_generation,omitempty"`
	EvidenceDigest    []byte              `json:"evidence_digest"`
	RecoveryMaterial  []byte              `json:"recovery_material,omitempty"`
	RecoveryGBC       []byte              `json:"recovery_gbc,omitempty"`
	RecoveryHandoff   []byte              `json:"recovery_handoff,omitempty"`
	// The component aliases are optional in the compact certificate API, but
	// when present they are persisted and included in the record digest.
	OldInstalledDigest []byte `json:"old_installed_digest,omitempty"`
	AnchorDigest       []byte `json:"anchor_digest,omitempty"`
	GBCDigest          []byte `json:"gbc_digest,omitempty"`
	HandoffDigest      []byte `json:"handoff_digest,omitempty"`
	Sequence           uint64 `json:"sequence"`
	PrevDigest         []byte `json:"prev_digest,omitempty"`
	PreviousDigest     []byte `json:"previous_digest,omitempty"`
	Digest             []byte `json:"digest"`
	RecordDigest       []byte `json:"record_digest,omitempty"`
	Checksum           []byte `json:"checksum"`
	Irreversible       bool   `json:"irreversible,omitempty"`
}

// TransitionStateRecord is the stable name in the DMR journal interface.
// TransitionJournalRecord remains available to compatibility callers.
type TransitionStateRecord = TransitionJournalRecord

// TransitionJournalSnapshot is an immutable read-side view of the durable
// transition stream. All records and byte slices are independent copies.
type TransitionJournalSnapshot struct {
	FormatVersion uint64                 `json:"format_version"`
	Present       bool                   `json:"present"`
	Sequence      uint64                 `json:"sequence"`
	TailDigest    []byte                 `json:"tail_digest"`
	LastDigest    []byte                 `json:"last_digest,omitempty"`
	State         TransitionJournalState `json:"state"`
	RecoveryFence bool                   `json:"recovery_fence"`

	// These aliases accommodate both names used by existing callers while
	// exposing one canonical record stream in Records/History.
	Record  *TransitionStateRecord  `json:"record,omitempty"`
	Current *TransitionStateRecord  `json:"current,omitempty"`
	Latest  *TransitionStateRecord  `json:"latest,omitempty"`
	Tail    *TransitionStateRecord  `json:"tail,omitempty"`
	Records []TransitionStateRecord `json:"records,omitempty"`
	History []TransitionStateRecord `json:"history,omitempty"`
}

func cloneTransitionJournalCertificate(c TransitionJournalCertificate) TransitionJournalCertificate {
	c.Transition = cloneTransition(c.Transition)
	c.TransitionDigest = append([]byte(nil), c.TransitionDigest...)
	c.OldInstalledDigest = append([]byte(nil), c.OldInstalledDigest...)
	c.AnchorDigest = append([]byte(nil), c.AnchorDigest...)
	c.GBCDigest = append([]byte(nil), c.GBCDigest...)
	c.HandoffDigest = append([]byte(nil), c.HandoffDigest...)
	c.Evidence = append([]byte(nil), c.Evidence...)
	c.EvidenceDigest = append([]byte(nil), c.EvidenceDigest...)
	c.RecoveryMaterial = append([]byte(nil), c.RecoveryMaterial...)
	c.RecoveryGBC = append([]byte(nil), c.RecoveryGBC...)
	c.RecoveryHandoff = append([]byte(nil), c.RecoveryHandoff...)
	return c
}

func cloneTransitionJournalRecord(r TransitionJournalRecord) TransitionJournalRecord {
	r.Transition = cloneTransition(r.Transition)
	r.TransitionDigest = append([]byte(nil), r.TransitionDigest...)
	r.EvidenceDigest = append([]byte(nil), r.EvidenceDigest...)
	r.RecoveryMaterial = append([]byte(nil), r.RecoveryMaterial...)
	r.RecoveryGBC = append([]byte(nil), r.RecoveryGBC...)
	r.RecoveryHandoff = append([]byte(nil), r.RecoveryHandoff...)
	r.OldInstalledDigest = append([]byte(nil), r.OldInstalledDigest...)
	r.AnchorDigest = append([]byte(nil), r.AnchorDigest...)
	r.GBCDigest = append([]byte(nil), r.GBCDigest...)
	r.HandoffDigest = append([]byte(nil), r.HandoffDigest...)
	r.PrevDigest = append([]byte(nil), r.PrevDigest...)
	r.PreviousDigest = append([]byte(nil), r.PreviousDigest...)
	r.Digest = append([]byte(nil), r.Digest...)
	r.RecordDigest = append([]byte(nil), r.RecordDigest...)
	r.Checksum = append([]byte(nil), r.Checksum...)
	return r
}

func validTransitionJournalState(state TransitionJournalState) bool {
	return (state >= TransitionJournalPending && state <= TransitionJournalRecoveryRequired) || state == TransitionJournalHandoffStarted
}

func canonicalTransitionForJournal(tx Transition) Transition {
	tx = cloneTransition(tx)
	sort.Slice(tx.OldMembers, func(i, j int) bool { return tx.OldMembers[i] < tx.OldMembers[j] })
	sort.Slice(tx.NewMembers, func(i, j int) bool { return tx.NewMembers[i] < tx.NewMembers[j] })
	sort.Slice(tx.OldDecisionQC.Signers, func(i, j int) bool { return tx.OldDecisionQC.Signers[i] < tx.OldDecisionQC.Signers[j] })
	sort.Slice(tx.OldDecisionQC.Signatures, func(i, j int) bool {
		return tx.OldDecisionQC.Signatures[i].SignerID < tx.OldDecisionQC.Signatures[j].SignerID
	})
	return tx
}

func transitionJournalEvidenceDigest(evidence []byte) [32]byte {
	return sha256.Sum256(evidence)
}

func validateTransitionJournalComponentDigest(name string, digest []byte) error {
	if len(digest) != 0 && len(digest) != sha256.Size {
		return fmt.Errorf("%w: %s digest has size %d, want %d", ErrTransitionJournalInvalid, name, len(digest), sha256.Size)
	}
	return nil
}

func normalizeTransitionJournalCertificate(input TransitionJournalCertificate) (TransitionJournalCertificate, error) {
	c := cloneTransitionJournalCertificate(input)
	if c.Transition.Version == 0 && c.TransitionVersion != 0 {
		c.Transition.Version = c.TransitionVersion
	}
	if c.TransitionVersion != 0 && c.Transition.Version != c.TransitionVersion {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: transition version alias disagrees with transition", ErrTransitionJournalInvalid)
	}
	if c.Generation == 0 {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: generation is zero", ErrTransitionJournalInvalid)
	}
	if err := c.Domain.Validate(); err != nil {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: signing domain: %v", ErrTransitionJournalInvalid, err)
	}
	tx := c.Transition
	if tx.Version == 0 || tx.NewConfigID <= tx.OldConfigID || len(tx.OldMembers) == 0 || len(tx.NewMembers) == 0 {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: incomplete transition identity", ErrTransitionJournalInvalid)
	}
	if c.OldConfigID != 0 && c.OldConfigID != tx.OldConfigID {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: old config alias disagrees with transition", ErrTransitionJournalInvalid)
	}
	if c.NewConfigID != 0 && c.NewConfigID != tx.NewConfigID {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: new config alias disagrees with transition", ErrTransitionJournalInvalid)
	}
	c.OldConfigID = tx.OldConfigID
	c.NewConfigID = tx.NewConfigID
	if c.OldDomain != (types.SigningDomain{}) && c.OldDomain.ConfigID != tx.OldConfigID {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: old domain alias disagrees with transition", ErrTransitionJournalInvalid)
	}
	if c.NewDomain != (types.SigningDomain{}) && c.NewDomain.ConfigID != tx.NewConfigID {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: new domain alias disagrees with transition", ErrTransitionJournalInvalid)
	}
	if c.OldDomain == (types.SigningDomain{}) {
		c.OldDomain = types.SigningDomain{DeploymentVersion: c.Domain.DeploymentVersion, ConfigID: tx.OldConfigID, Epoch: c.Domain.Epoch, Lane: c.Domain.Lane}
	}
	if c.NewDomain == (types.SigningDomain{}) {
		c.NewDomain = types.SigningDomain{DeploymentVersion: c.Domain.DeploymentVersion, ConfigID: tx.NewConfigID, Epoch: c.Domain.Epoch, Lane: c.Domain.Lane}
	}
	if c.Domain.ConfigID != tx.OldConfigID {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: domain config %d does not match old config %d", ErrTransitionJournalInvalid, c.Domain.ConfigID, tx.OldConfigID)
	}
	if c.OldDomain != c.Domain {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: old authority domain is not the transition domain", ErrTransitionJournalInvalid)
	}
	if err := c.NewDomain.Validate(); err != nil {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: successor signing domain: %v", ErrTransitionJournalInvalid, err)
	}
	if !c.NewDomain.IsSuccessorOf(c.OldDomain) || c.NewDomain.DeploymentVersion != c.OldDomain.DeploymentVersion || c.NewDomain.Lane != c.OldDomain.Lane || c.NewDomain.Epoch < c.OldDomain.Epoch || c.NewDomain.ConfigID != tx.NewConfigID {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: successor domain crosses deployment, epoch, lane, or config boundary", ErrTransitionJournalInvalid)
	}
	if len(setOf(tx.OldMembers)) != len(tx.OldMembers) || len(setOf(tx.NewMembers)) != len(tx.NewMembers) {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: transition membership contains duplicates", ErrTransitionJournalInvalid)
	}
	canonicalDigest := CanonicalTransitionDigest(tx)
	if len(c.TransitionDigest) != 0 && !bytes.Equal(c.TransitionDigest, canonicalDigest[:]) {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: supplied transition digest does not match canonical transition", ErrTransitionJournalInvalid)
	}
	c.TransitionDigest = append([]byte(nil), canonicalDigest[:]...)
	if len(c.Evidence) != 0 {
		evidenceDigest := transitionJournalEvidenceDigest(c.Evidence)
		if len(c.EvidenceDigest) != 0 && !bytes.Equal(c.EvidenceDigest, evidenceDigest[:]) {
			return TransitionJournalCertificate{}, fmt.Errorf("%w: supplied evidence digest does not match evidence", ErrTransitionJournalInvalid)
		}
		c.EvidenceDigest = append([]byte(nil), evidenceDigest[:]...)
	} else if len(c.EvidenceDigest) == sha256.Size {
		c.EvidenceDigest = append([]byte(nil), c.EvidenceDigest...)
	} else {
		return TransitionJournalCertificate{}, fmt.Errorf("%w: evidence digest is missing", ErrTransitionJournalInvalid)
	}
	for _, component := range []struct {
		name   string
		digest []byte
	}{
		{name: "old installed", digest: c.OldInstalledDigest},
		{name: "anchor", digest: c.AnchorDigest},
		{name: "GBC", digest: c.GBCDigest},
		{name: "handoff", digest: c.HandoffDigest},
	} {
		if err := validateTransitionJournalComponentDigest(component.name, component.digest); err != nil {
			return TransitionJournalCertificate{}, err
		}
	}
	c.Transition = canonicalTransitionForJournal(tx)
	c.TransitionVersion = c.Transition.Version
	if err := validateAttemptCertificate(c); err != nil {
		return TransitionJournalCertificate{}, err
	}
	return c, nil
}

func (r TransitionJournalRecord) logicalValidate() error {
	if (r.FormatVersion != transitionJournalFormatVersion && r.FormatVersion != transitionJournalRecoveryFormatVersion) || !validTransitionJournalState(r.State) {
		return fmt.Errorf("%w: format=%d state=%d", ErrTransitionJournalInvalid, r.FormatVersion, r.State)
	}
	if (r.FormatVersion == transitionJournalRecoveryFormatVersion) != (len(r.RecoveryMaterial) != 0) {
		return fmt.Errorf("%w: recovery format/material mismatch", ErrTransitionJournalInvalid)
	}
	if r.FormatVersion == transitionJournalFormatVersion && (len(r.RecoveryGBC) != 0 || len(r.RecoveryHandoff) != 0 || r.State == TransitionJournalHandoffStarted) {
		return ErrTransitionJournalInvalid
	}
	if r.FormatVersion == transitionJournalRecoveryFormatVersion {
		if r.Irreversible != recoverableJournalIrreversible(r.State) {
			return ErrTransitionJournalInvalid
		}
		if r.State != TransitionJournalPending && r.State != TransitionJournalAborted && r.State != TransitionJournalRecoveryRequired && len(r.RecoveryGBC) == 0 {
			return ErrTransitionJournalInvalid
		}
		if (r.State == TransitionJournalPrepared || r.State == TransitionJournalInstalled) && len(r.RecoveryHandoff) == 0 {
			return ErrTransitionJournalInvalid
		}
	}
	certificate := TransitionJournalCertificate{
		RecoveryMaterial: r.RecoveryMaterial, RecoveryGBC: r.RecoveryGBC, RecoveryHandoff: r.RecoveryHandoff,
		Transition:         r.Transition,
		TransitionVersion:  r.TransitionVersion,
		TransitionDigest:   r.TransitionDigest,
		OldConfigID:        r.OldConfigID,
		NewConfigID:        r.NewConfigID,
		OldDomain:          r.OldDomain,
		NewDomain:          r.NewDomain,
		Domain:             r.Domain,
		Generation:         r.Generation,
		RetryGeneration:    r.RetryGeneration,
		EvidenceDigest:     r.EvidenceDigest,
		OldInstalledDigest: r.OldInstalledDigest,
		AnchorDigest:       r.AnchorDigest,
		GBCDigest:          r.GBCDigest,
		HandoffDigest:      r.HandoffDigest,
		Irreversible:       r.Irreversible,
	}
	normalized, err := normalizeTransitionJournalCertificate(certificate)
	if err != nil {
		return err
	}
	if r.TransitionVersion != normalized.TransitionVersion || r.OldConfigID != normalized.OldConfigID || r.NewConfigID != normalized.NewConfigID || r.OldDomain != normalized.OldDomain || r.NewDomain != normalized.NewDomain {
		return fmt.Errorf("%w: transition identity aliases do not match canonical transition", ErrTransitionJournalInvalid)
	}
	if !bytes.Equal(r.TransitionDigest, normalized.TransitionDigest) || !bytes.Equal(r.EvidenceDigest, normalized.EvidenceDigest) {
		return fmt.Errorf("%w: transition/evidence digest aliases do not match canonical values", ErrTransitionJournalInvalid)
	}
	if (r.State == TransitionJournalInstalled || r.State == TransitionJournalRecoveryRequired) && !r.Irreversible {
		return fmt.Errorf("%w: terminal record is not irreversible", ErrTransitionJournalInvalid)
	}
	if r.State == TransitionJournalAborted && r.Irreversible {
		return fmt.Errorf("%w: aborted record crosses an irreversible boundary", ErrTransitionJournalInvalid)
	}
	if r.Sequence == 0 || len(r.Digest) != sha256.Size || len(r.Checksum) != sha256.Size {
		return fmt.Errorf("%w: durable sequence/digest/checksum is incomplete", ErrTransitionJournalInvalid)
	}
	if len(r.PrevDigest) != 0 && len(r.PrevDigest) != sha256.Size {
		return fmt.Errorf("%w: predecessor digest has size %d", ErrTransitionJournalInvalid, len(r.PrevDigest))
	}
	if len(r.PreviousDigest) != len(r.PrevDigest) || !bytes.Equal(r.PreviousDigest, r.PrevDigest) {
		return fmt.Errorf("%w: previous digest alias does not match predecessor digest", ErrTransitionJournalInvalid)
	}
	if len(r.RecordDigest) != sha256.Size || !bytes.Equal(r.RecordDigest, r.Digest) {
		return fmt.Errorf("%w: record digest alias does not match digest", ErrTransitionJournalInvalid)
	}
	if expected, err := transitionJournalRecordDigest(r); err != nil || !bytes.Equal(r.Digest, expected[:]) {
		return fmt.Errorf("%w: record digest mismatch", ErrTransitionJournalInvalid)
	}
	if expected, err := transitionJournalChecksum(r); err != nil || !bytes.Equal(r.Checksum, expected[:]) {
		return fmt.Errorf("%w: record checksum mismatch", ErrTransitionJournalInvalid)
	}
	return nil
}

// Validate checks a loaded, durable record, including its canonical identity
// fields. It intentionally does not verify external certificate signatures;
// those remain the responsibility of the GBC/DMR authority validators.
func (r TransitionJournalRecord) Validate() error {
	return r.logicalValidate()
}

type transitionJournalCanonicalPayload struct {
	FormatVersion      uint64                 `json:"format_version"`
	State              TransitionJournalState `json:"state"`
	Transition         Transition             `json:"transition"`
	TransitionVersion  uint64                 `json:"transition_version"`
	OldConfigID        uint64                 `json:"old_config_id"`
	NewConfigID        uint64                 `json:"new_config_id"`
	OldDomain          types.SigningDomain    `json:"old_domain"`
	NewDomain          types.SigningDomain    `json:"new_domain"`
	TransitionDigest   []byte                 `json:"transition_digest"`
	Domain             types.SigningDomain    `json:"domain"`
	Generation         uint64                 `json:"generation"`
	RetryGeneration    uint64                 `json:"retry_generation,omitempty"`
	EvidenceDigest     []byte                 `json:"evidence_digest"`
	RecoveryMaterial   []byte                 `json:"recovery_material,omitempty"`
	RecoveryGBC        []byte                 `json:"recovery_gbc,omitempty"`
	RecoveryHandoff    []byte                 `json:"recovery_handoff,omitempty"`
	OldInstalledDigest []byte                 `json:"old_installed_digest,omitempty"`
	AnchorDigest       []byte                 `json:"anchor_digest,omitempty"`
	GBCDigest          []byte                 `json:"gbc_digest,omitempty"`
	HandoffDigest      []byte                 `json:"handoff_digest,omitempty"`
	Sequence           uint64                 `json:"sequence"`
	PrevDigest         []byte                 `json:"prev_digest,omitempty"`
	Irreversible       bool                   `json:"irreversible,omitempty"`
}

func transitionJournalCanonicalPayloadOf(r TransitionJournalRecord) transitionJournalCanonicalPayload {
	return transitionJournalCanonicalPayload{
		FormatVersion:     r.FormatVersion,
		State:             r.State,
		Transition:        canonicalTransitionForJournal(r.Transition),
		TransitionVersion: r.TransitionVersion,
		OldConfigID:       r.OldConfigID,
		NewConfigID:       r.NewConfigID,
		OldDomain:         r.OldDomain,
		NewDomain:         r.NewDomain,
		TransitionDigest:  append([]byte(nil), r.TransitionDigest...),
		Domain:            r.Domain,
		Generation:        r.Generation,
		RetryGeneration:   r.RetryGeneration,
		EvidenceDigest:    append([]byte(nil), r.EvidenceDigest...),
		RecoveryMaterial:  append([]byte(nil), r.RecoveryMaterial...), RecoveryGBC: append([]byte(nil), r.RecoveryGBC...), RecoveryHandoff: append([]byte(nil), r.RecoveryHandoff...),
		OldInstalledDigest: append([]byte(nil), r.OldInstalledDigest...),
		AnchorDigest:       append([]byte(nil), r.AnchorDigest...),
		GBCDigest:          append([]byte(nil), r.GBCDigest...),
		HandoffDigest:      append([]byte(nil), r.HandoffDigest...),
		Sequence:           r.Sequence,
		PrevDigest:         append([]byte(nil), r.PrevDigest...),
		Irreversible:       r.Irreversible,
	}
}

func transitionJournalRecordDigest(r TransitionJournalRecord) ([32]byte, error) {
	payload, err := json.Marshal(transitionJournalCanonicalPayloadOf(r))
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

func transitionJournalChecksum(r TransitionJournalRecord) ([32]byte, error) {
	frame, err := json.Marshal(struct {
		Record TransitionJournalRecord `json:"record"`
	}{Record: func() TransitionJournalRecord {
		copyRecord := cloneTransitionJournalRecord(r)
		copyRecord.Checksum = nil
		return copyRecord
	}()})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(frame), nil
}

func transitionJournalRecordFromCertificate(state TransitionJournalState, certificate TransitionJournalCertificate, sequence uint64, previous []byte) (TransitionJournalRecord, error) {
	if !validTransitionJournalState(state) {
		return TransitionJournalRecord{}, fmt.Errorf("%w: unknown state %d", ErrTransitionJournalInvalidState, state)
	}
	c, err := normalizeTransitionJournalCertificate(certificate)
	if err != nil {
		return TransitionJournalRecord{}, err
	}
	// The irreversible bit is a statement about the state transition, not a
	// caller-controlled annotation.  Installed and RecoveryRequired are the
	// only states that may cross the handoff/key boundary; accepting the bit on
	// Pending/Anchored/Prepared/Aborted would make a retry unexpectedly
	// terminal and would let a caller bypass the explicit recovery path.
	if c.Irreversible && state != TransitionJournalInstalled && state != TransitionJournalRecoveryRequired && !(len(c.RecoveryMaterial) != 0 && recoverableJournalIrreversible(state)) {
		return TransitionJournalRecord{}, fmt.Errorf("%w: non-terminal state cannot be irreversible", ErrTransitionJournalInvalid)
	}
	if state == TransitionJournalAborted && c.Irreversible {
		return TransitionJournalRecord{}, fmt.Errorf("%w: aborted record crosses an irreversible boundary", ErrTransitionJournalInvalid)
	}
	record := TransitionJournalRecord{
		FormatVersion: transitionJournalFormatVersion, State: state,
		Transition: c.Transition, TransitionDigest: append([]byte(nil), c.TransitionDigest...),
		TransitionVersion: c.TransitionVersion,
		OldConfigID:       c.OldConfigID, NewConfigID: c.NewConfigID,
		OldDomain: c.OldDomain, NewDomain: c.NewDomain,
		Domain: c.Domain, Generation: c.Generation, RetryGeneration: c.RetryGeneration,
		EvidenceDigest:   append([]byte(nil), c.EvidenceDigest...),
		RecoveryMaterial: append([]byte(nil), c.RecoveryMaterial...), RecoveryGBC: append([]byte(nil), c.RecoveryGBC...), RecoveryHandoff: append([]byte(nil), c.RecoveryHandoff...),
		OldInstalledDigest: append([]byte(nil), c.OldInstalledDigest...),
		AnchorDigest:       append([]byte(nil), c.AnchorDigest...),
		GBCDigest:          append([]byte(nil), c.GBCDigest...),
		HandoffDigest:      append([]byte(nil), c.HandoffDigest...),
		Sequence:           sequence, PrevDigest: append([]byte(nil), previous...), PreviousDigest: append([]byte(nil), previous...),
		Irreversible: c.Irreversible || state == TransitionJournalInstalled || state == TransitionJournalRecoveryRequired,
	}
	if len(c.RecoveryMaterial) != 0 {
		record.FormatVersion = transitionJournalRecoveryFormatVersion
		record.Irreversible = recoverableJournalIrreversible(state)
	} else if state == TransitionJournalHandoffStarted {
		return TransitionJournalRecord{}, ErrTransitionJournalInvalidState
	}
	digest, err := transitionJournalRecordDigest(record)
	if err != nil {
		return TransitionJournalRecord{}, err
	}
	record.Digest = append([]byte(nil), digest[:]...)
	record.RecordDigest = append([]byte(nil), record.Digest...)
	checksum, err := transitionJournalChecksum(record)
	if err != nil {
		return TransitionJournalRecord{}, err
	}
	record.Checksum = append([]byte(nil), checksum[:]...)
	return record, nil
}

// FileCertifiedTransitionJournal is the checksummed append-only file
// implementation of CertifiedTransitionJournal. Every operation reloads the
// durable prefix while holding the in-process mutex and the existing
// cross-process sidecar lock.
type FileCertifiedTransitionJournal struct {
	mu                            sync.Mutex
	path                          string
	loaded                        bool
	sequence                      uint64
	lastDigest                    []byte
	record                        *TransitionJournalRecord
	records                       []TransitionJournalRecord
	createdDirectories            []string
	firstFrameDirectoryProvenance []string
	syncDirectory                 func(string) error
}

var _ CertifiedTransitionJournal = (*FileCertifiedTransitionJournal)(nil)

func NewCertifiedTransitionJournal(path string) (*FileCertifiedTransitionJournal, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("reconfig: certified transition journal path is empty")
	}
	return &FileCertifiedTransitionJournal{path: clean, syncDirectory: durable.SyncDirectory}, nil
}

// NewFileCertifiedTransitionJournal is an explicit constructor alias for
// callers that want the concrete file implementation named in their config.
func NewFileCertifiedTransitionJournal(path string) (*FileCertifiedTransitionJournal, error) {
	return NewCertifiedTransitionJournal(path)
}

func (j *FileCertifiedTransitionJournal) Path() string {
	if j == nil {
		return ""
	}
	return j.path
}

func (j *FileCertifiedTransitionJournal) withLocked(action func() error) (err error) {
	return j.withLockedMode(true, action)
}

func (j *FileCertifiedTransitionJournal) withLockedMode(create bool, action func() error) (err error) {
	if j == nil {
		return ErrCertifiedTransitionJournalRequired
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	lease, err := acquireReconfigJournalLeaseMode(j.path, create)
	if err != nil {
		return err
	}
	defer func() {
		if lease != nil && lease.JournalLease != nil {
			if closeErr := lease.Close(); err == nil && closeErr != nil {
				err = closeErr
			}
		}
	}()
	j.loaded = false
	j.sequence = 0
	j.lastDigest = nil
	j.record = nil
	j.records = nil
	j.createdDirectories = nil
	if lease == nil || lease.missing {
		j.loaded = true
		return action()
	}
	j.createdDirectories = lease.CreatedDirectories()
	if err := j.loadLocked(lease.created); err != nil {
		if !lease.created || !errors.Is(err, ErrTransitionJournalUninitialized) {
			return err
		}
		// This write lease created the zero-byte object. Only its holder may
		// install the pending genesis frame; pre-existing empty files fail closed.
		j.loaded = true
		j.sequence = 0
		j.lastDigest = nil
		j.record = nil
		j.records = nil
	}
	if j.sequence == 1 && len(j.createdDirectories) != 0 {
		if err := durable.SyncCreatedDirectoryChain(j.path, j.createdDirectories, j.syncDirectory); err != nil {
			j.firstFrameDirectoryProvenance = append([]string(nil), j.createdDirectories...)
			return err
		}
		j.firstFrameDirectoryProvenance = nil
		j.createdDirectories = nil
	}
	if err := j.firstFrameDirectorySyncLocked(); err != nil {
		return err
	}
	return action()
}

func (j *FileCertifiedTransitionJournal) firstFrameDirectorySyncLocked() error {
	if j.sequence != 1 || len(j.firstFrameDirectoryProvenance) == 0 {
		return nil
	}
	if err := durable.SyncCreatedDirectoryChain(j.path, j.firstFrameDirectoryProvenance, j.syncDirectory); err != nil {
		return err
	}
	j.firstFrameDirectoryProvenance = nil
	return nil
}

// Load reloads the latest complete durable frame. A torn suffix after at
// least one complete frame is truncated and synced; a torn-only first frame
// is rejected as uninitialized/corrupt rather than treated as genesis.
func (j *FileCertifiedTransitionJournal) Load() (*TransitionJournalRecord, error) {
	var record *TransitionJournalRecord
	err := j.withLockedMode(false, func() error {
		if j.record == nil {
			return nil
		}
		copyRecord := cloneTransitionJournalRecord(*j.record)
		record = &copyRecord
		return nil
	})
	return record, err
}

func (j *FileCertifiedTransitionJournal) Current() (*TransitionJournalRecord, error) {
	return j.Load()
}

// snapshotLocked returns an owned read-side view. The caller must hold j.mu
// and the cross-process journal lock (withLocked does both). Keeping the
// snapshot construction here ensures production coordinators never consume a
// stale constructor-time cache after another process appended a transition.
func (j *FileCertifiedTransitionJournal) snapshotLocked() TransitionJournalSnapshot {
	snapshot := TransitionJournalSnapshot{
		FormatVersion: transitionJournalFormatVersion,
		Present:       j.record != nil,
		Sequence:      j.sequence,
		TailDigest:    append([]byte(nil), j.lastDigest...),
		LastDigest:    append([]byte(nil), j.lastDigest...),
		RecoveryFence: j.record != nil && j.record.State == TransitionJournalRecoveryRequired,
		Records:       make([]TransitionStateRecord, 0, len(j.records)),
		History:       make([]TransitionStateRecord, 0, len(j.records)),
	}
	for _, record := range j.records {
		copyRecord := cloneTransitionJournalRecord(record)
		snapshot.Records = append(snapshot.Records, copyRecord)
		snapshot.History = append(snapshot.History, cloneTransitionJournalRecord(record))
	}
	if j.record != nil {
		latest := cloneTransitionJournalRecord(*j.record)
		snapshot.State = latest.State
		snapshot.Record = &latest
		current := cloneTransitionJournalRecord(*j.record)
		snapshot.Current = &current
		latestAlias := cloneTransitionJournalRecord(*j.record)
		snapshot.Latest = &latestAlias
		tail := cloneTransitionJournalRecord(*j.record)
		snapshot.Tail = &tail
	}
	return snapshot
}

// LoadTransitionJournal reloads the complete durable prefix and returns an
// immutable snapshot. It is the production-facing method required by the DMR
// coordinator; unlike a cached getter, it observes appends made by another
// process before making a transition decision.
func (j *FileCertifiedTransitionJournal) LoadTransitionJournal() (TransitionJournalSnapshot, error) {
	var snapshot TransitionJournalSnapshot
	err := j.withLockedMode(false, func() error {
		snapshot = j.snapshotLocked()
		return nil
	})
	return snapshot, err
}

func (j *FileCertifiedTransitionJournal) loadLocked(allowCreatedEmpty bool) error {
	j.loaded, j.sequence, j.lastDigest, j.record, j.records = false, 0, nil, nil, nil
	payload, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		j.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: read journal: %v", ErrTransitionJournalCorrupt, err)
	}
	if len(payload) == 0 {
		if allowCreatedEmpty {
			return fmt.Errorf("%w: zero-byte journal", ErrTransitionJournalUninitialized)
		}
		return fmt.Errorf("%w: zero-byte journal", ErrTransitionJournalUninitialized)
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			return fmt.Errorf("%w: first frame is torn", ErrTransitionJournalCorrupt)
		}
		complete = payload[:lastNewline+1]
		tornTail = true
	}
	var previous *TransitionJournalRecord
	var previousDigest []byte
	loadedRecords := make([]TransitionJournalRecord, 0)
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var record TransitionJournalRecord
		if err := decodeTransitionJournalRecordStrict(line, &record); err != nil {
			return fmt.Errorf("%w: decode frame %d: %v", ErrTransitionJournalCorrupt, lineNumber+1, err)
		}
		if err := record.logicalValidate(); err != nil {
			return fmt.Errorf("%w: frame %d: %v", ErrTransitionJournalCorrupt, lineNumber+1, err)
		}
		if previous == nil {
			if len(record.PrevDigest) != 0 || record.Sequence != 1 || record.State != TransitionJournalPending {
				return fmt.Errorf("%w: first frame has invalid sequence, predecessor, or state", ErrTransitionJournalCorrupt)
			}
		} else {
			if record.Sequence != previous.Sequence+1 || !bytes.Equal(record.PrevDigest, previousDigest) {
				return fmt.Errorf("%w: frame %d breaks sequence/predecessor continuity", ErrTransitionJournalCorrupt, lineNumber+1)
			}
			if err := validateTransitionJournalProgression(*previous, record); err != nil {
				return fmt.Errorf("%w: frame %d progression: %v", ErrTransitionJournalCorrupt, lineNumber+1, err)
			}
		}
		digest, err := transitionJournalRecordDigest(record)
		if err != nil || !bytes.Equal(record.Digest, digest[:]) {
			return fmt.Errorf("%w: frame %d digest mismatch", ErrTransitionJournalCorrupt, lineNumber+1)
		}
		checksum, err := transitionJournalChecksum(record)
		if err != nil || !bytes.Equal(record.Checksum, checksum[:]) {
			return fmt.Errorf("%w: frame %d checksum mismatch", ErrTransitionJournalCorrupt, lineNumber+1)
		}
		copyRecord := cloneTransitionJournalRecord(record)
		previous = &copyRecord
		loadedRecords = append(loadedRecords, copyRecord)
		previousDigest = append(previousDigest[:0], record.Digest...)
	}
	if previous == nil {
		return fmt.Errorf("%w: no complete frame", ErrTransitionJournalUninitialized)
	}
	if tornTail {
		if err := truncateCertifiedTransitionJournal(j.path, int64(len(complete))); err != nil {
			return err
		}
	}
	j.sequence = previous.Sequence
	j.lastDigest = append([]byte(nil), previous.Digest...)
	j.record = previous
	j.records = loadedRecords
	j.loaded = true
	return nil
}

// decodeTransitionJournalRecordStrict is the journal schema boundary.  Plain
// json.Unmarshal accepts duplicate object members and silently ignores
// unknown fields; either behavior would allow two recovery implementations to
// interpret the same durable bytes differently.  Scan the complete JSON value
// first, then apply a typed decoder with unknown-field rejection.
func decodeTransitionJournalRecordStrict(raw []byte, record *TransitionJournalRecord) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty transition journal frame")
	}
	if err := scanTransitionJournalJSON(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(record); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("transition journal frame has trailing JSON")
		}
		return fmt.Errorf("transition journal frame has trailing data: %w", err)
	}
	return nil
}

// scanTransitionJournalJSON rejects duplicate object members and explicit
// nulls at every nesting level before the typed decoder applies the schema.
func scanTransitionJournalJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanTransitionJournalJSONValue(decoder, "record"); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("transition journal frame has trailing JSON")
		}
		return fmt.Errorf("transition journal frame has trailing data: %w", err)
	}
	return nil
}

func scanTransitionJournalJSONValue(decoder *json.Decoder, path string) error {
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("transition journal %s: %w", path, err)
	}
	// Nil slices and optional nested values are emitted as JSON null by the
	// existing v1 record schema.  They are validated by the typed record
	// checks below; the ambiguity this scanner closes is duplicate keys and
	// unknown members, not the representation of an omitted byte slice.
	if token == nil {
		return nil
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, keyErr := decoder.Token()
				if keyErr != nil {
					return fmt.Errorf("transition journal %s key: %w", path, keyErr)
				}
				key, ok := keyToken.(string)
				if !ok {
					return fmt.Errorf("transition journal %s has a non-string object key", path)
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("transition journal %s has duplicate field %q", path, key)
				}
				seen[key] = struct{}{}
				if err := scanTransitionJournalJSONValue(decoder, path+"."+key); err != nil {
					return err
				}
			}
			end, endErr := decoder.Token()
			if endErr != nil || end != json.Delim('}') {
				if endErr == nil {
					endErr = errors.New("missing object terminator")
				}
				return fmt.Errorf("transition journal %s: %w", path, endErr)
			}
		case '[':
			index := 0
			for decoder.More() {
				if err := scanTransitionJournalJSONValue(decoder, fmt.Sprintf("%s[%d]", path, index)); err != nil {
					return err
				}
				index++
			}
			end, endErr := decoder.Token()
			if endErr != nil || end != json.Delim(']') {
				if endErr == nil {
					endErr = errors.New("missing array terminator")
				}
				return fmt.Errorf("transition journal %s: %w", path, endErr)
			}
		}
	}
	return nil
}

func truncateCertifiedTransitionJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("%w: open torn suffix: %v", ErrTransitionJournalCorrupt, err)
	}
	truncateErr := file.Truncate(size)
	if truncateErr == nil {
		truncateErr = file.Sync()
	}
	closeErr := file.Close()
	if truncateErr != nil {
		return fmt.Errorf("%w: truncate torn suffix: %v", ErrTransitionJournalCorrupt, truncateErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: close truncated journal: %v", ErrTransitionJournalCorrupt, closeErr)
	}
	return nil
}

func transitionJournalIdentityEqual(previous, next TransitionJournalRecord) bool {
	return previous.Transition.Version == next.Transition.Version &&
		previous.TransitionVersion == next.TransitionVersion &&
		previous.OldConfigID == next.OldConfigID && previous.NewConfigID == next.NewConfigID &&
		previous.OldDomain == next.OldDomain && previous.NewDomain == next.NewDomain &&
		previous.Domain == next.Domain && bytes.Equal(previous.TransitionDigest, next.TransitionDigest)
}

func transitionJournalAttemptMetadataEqual(previous, next TransitionJournalRecord) bool {
	return transitionJournalAttemptMetadataEqualExceptIrreversible(previous, next) && previous.Irreversible == next.Irreversible
}

func transitionJournalAttemptMetadataEqualExceptIrreversible(previous, next TransitionJournalRecord) bool {
	return previous.Generation == next.Generation && previous.RetryGeneration == next.RetryGeneration &&
		bytes.Equal(previous.EvidenceDigest, next.EvidenceDigest) &&
		bytes.Equal(previous.OldInstalledDigest, next.OldInstalledDigest) &&
		bytes.Equal(previous.AnchorDigest, next.AnchorDigest) &&
		bytes.Equal(previous.GBCDigest, next.GBCDigest) &&
		bytes.Equal(previous.HandoffDigest, next.HandoffDigest)
}

func transitionJournalCertificateIdentityEqual(certificate TransitionJournalCertificate, record TransitionJournalRecord) bool {
	return certificate.Transition.Version == record.Transition.Version &&
		certificate.TransitionVersion == record.TransitionVersion &&
		certificate.OldConfigID == record.OldConfigID && certificate.NewConfigID == record.NewConfigID &&
		certificate.OldDomain == record.OldDomain && certificate.NewDomain == record.NewDomain &&
		certificate.Domain == record.Domain && bytes.Equal(certificate.TransitionDigest, record.TransitionDigest)
}

func transitionJournalCertificateAttemptEqual(certificate TransitionJournalCertificate, record TransitionJournalRecord) bool {
	return certificate.Generation == record.Generation && certificate.RetryGeneration == record.RetryGeneration &&
		bytes.Equal(certificate.EvidenceDigest, record.EvidenceDigest) &&
		bytes.Equal(certificate.OldInstalledDigest, record.OldInstalledDigest) &&
		bytes.Equal(certificate.AnchorDigest, record.AnchorDigest) &&
		bytes.Equal(certificate.GBCDigest, record.GBCDigest) &&
		bytes.Equal(certificate.HandoffDigest, record.HandoffDigest)
}

func validateTransitionJournalProgression(previous, next TransitionJournalRecord) error {
	if previous.Transition.Version == next.Transition.Version && previous.FormatVersion == transitionJournalRecoveryFormatVersion && !(previous.State == TransitionJournalAborted && next.State == TransitionJournalPending) {
		if next.FormatVersion != transitionJournalRecoveryFormatVersion {
			return ErrTransitionJournalConflict
		}
		return validateRecoverableJournalProgression(previous, next)
	}
	validateRetry := func() error {
		if next.Generation != previous.Generation+1 {
			return ErrTransitionJournalStaleCertificate
		}
		// RetryGeneration was added after Generation.  Keep the zero/zero pair
		// valid for records produced by the compatibility API, but once either
		// side carries the explicit retry counter it must advance monotonically
		// with the same +1 rule as Generation.
		if previous.RetryGeneration != 0 || next.RetryGeneration != 0 {
			if next.RetryGeneration != previous.RetryGeneration+1 {
				return ErrTransitionJournalStaleCertificate
			}
		}
		return nil
	}
	sameVersion := previous.Transition.Version == next.Transition.Version
	if sameVersion {
		if !transitionJournalIdentityEqual(previous, next) {
			return ErrTransitionJournalConflict
		}
		// Aborted is the only reversible retry boundary. The transition digest
		// and domains remain fixed, while a new generation may carry fresh
		// anchor/GBC/handoff evidence.
		if previous.State == TransitionJournalAborted && next.State == TransitionJournalPending {
			if err := validateRetry(); err != nil {
				return err
			}
			if previous.FormatVersion == transitionJournalRecoveryFormatVersion {
				if err := validateRecoverableJournalRetry(previous, next); err != nil {
					return err
				}
			}
		} else if next.State == TransitionJournalRecoveryRequired && (previous.State == TransitionJournalPrepared || previous.State == TransitionJournalInstalled || previous.Irreversible) {
			if next.Generation != previous.Generation || next.RetryGeneration != previous.RetryGeneration {
				return ErrTransitionJournalStaleCertificate
			}
		} else if previous.State == next.State {
			if !transitionJournalAttemptMetadataEqual(previous, next) {
				return ErrTransitionJournalConflict
			}
		} else if !transitionJournalAttemptMetadataEqualExceptIrreversible(previous, next) {
			return ErrTransitionJournalConflict
		}
	} else {
		if previous.State == TransitionJournalRecoveryRequired {
			return ErrTransitionJournalRecoveryRequired
		}
		if previous.State != TransitionJournalInstalled {
			return ErrTransitionJournalInvalidState
		}
		if next.Transition.Version != previous.Transition.Version+1 ||
			next.Generation != previous.Generation+1 ||
			next.Transition.OldConfigID != previous.Transition.NewConfigID ||
			next.Domain != previous.NewDomain || next.OldDomain != previous.NewDomain ||
			next.Domain.ConfigID != next.Transition.OldConfigID ||
			next.Domain.DeploymentVersion != previous.Domain.DeploymentVersion ||
			next.Domain.Lane != previous.Domain.Lane ||
			next.Domain.Epoch < previous.Domain.Epoch {
			return ErrTransitionJournalStaleCertificate
		}
		// A successor version starts at Pending.  RecoveryRequired is a
		// terminal marker for the predecessor attempt and must remain tied to
		// that exact transition version, including when a durable journal is
		// replayed after a crash.
		if next.State != TransitionJournalPending {
			return ErrTransitionJournalInvalidState
		}
	}
	switch previous.State {
	case TransitionJournalPending:
		if next.State != TransitionJournalPending && next.State != TransitionJournalAnchored && next.State != TransitionJournalAborted && next.State != TransitionJournalRecoveryRequired {
			return ErrTransitionJournalInvalidState
		}
	case TransitionJournalAnchored:
		if next.State != TransitionJournalAnchored && next.State != TransitionJournalPrepared && next.State != TransitionJournalAborted && next.State != TransitionJournalRecoveryRequired {
			return ErrTransitionJournalInvalidState
		}
	case TransitionJournalPrepared:
		if next.State != TransitionJournalPrepared && next.State != TransitionJournalInstalled && next.State != TransitionJournalRecoveryRequired {
			return ErrTransitionJournalInvalidState
		}
	case TransitionJournalInstalled:
		if !sameVersion && next.State == TransitionJournalPending {
			return nil
		}
		if next.State == TransitionJournalRecoveryRequired {
			return nil
		}
		if next.State != TransitionJournalInstalled {
			return ErrTransitionJournalInstalled
		}
	case TransitionJournalAborted:
		if next.State != TransitionJournalPending && next.State != TransitionJournalAborted {
			return ErrTransitionJournalInvalidState
		}
	case TransitionJournalRecoveryRequired:
		if next.State != TransitionJournalRecoveryRequired {
			return ErrTransitionJournalRecoveryRequired
		}
	default:
		return ErrTransitionJournalInvalidState
	}
	if previous.Irreversible && next.State == TransitionJournalAborted {
		return ErrTransitionJournalRecoveryRequired
	}
	if previous.State == TransitionJournalInstalled && next.State == TransitionJournalInstalled && !next.Irreversible {
		return ErrTransitionJournalInvalid
	}
	return nil
}

func (j *FileCertifiedTransitionJournal) appendRecordLocked(state TransitionJournalState, certificate TransitionJournalCertificate) error {
	record, err := transitionJournalRecordFromCertificate(state, certificate, j.sequence+1, j.lastDigest)
	if err != nil {
		return err
	}
	if j.record != nil {
		if err := validateTransitionJournalProgression(*j.record, record); err != nil {
			return err
		}
	}
	file, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("%w: open journal: %v", ErrTransitionJournalCorrupt, err)
	}
	frame, err := json.Marshal(record)
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("%w: encode frame: %v", ErrTransitionJournalCorrupt, err)
	}
	writeErr := error(nil)
	if _, err := file.Write(append(frame, '\n')); err != nil {
		writeErr = err
	} else if err := file.Sync(); err != nil {
		writeErr = err
	}
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("%w: persist frame: %v", ErrTransitionJournalCorrupt, writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: close journal: %v", ErrTransitionJournalCorrupt, closeErr)
	}
	if record.Sequence == 1 && len(j.createdDirectories) != 0 {
		j.firstFrameDirectoryProvenance = append([]string(nil), j.createdDirectories...)
		if err := durable.SyncCreatedDirectoryChain(j.path, j.firstFrameDirectoryProvenance, j.syncDirectory); err != nil {
			return fmt.Errorf("%w: sync created journal directory: %w", ErrTransitionJournalCorrupt, err)
		}
		j.firstFrameDirectoryProvenance = nil
		j.createdDirectories = nil
	} else if err := syncClusterActivationDirectoryWithDefault(filepath.Dir(j.path), j.syncDirectory); err != nil {
		return fmt.Errorf("%w: sync journal directory: %w", ErrTransitionJournalCorrupt, err)
	}
	copyRecord := cloneTransitionJournalRecord(record)
	j.record = &copyRecord
	j.records = append(j.records, cloneTransitionJournalRecord(record))
	j.sequence = record.Sequence
	j.lastDigest = append([]byte(nil), record.Digest...)
	j.loaded = true
	return nil
}

func (j *FileCertifiedTransitionJournal) appendStateLocked(state TransitionJournalState, certificate TransitionJournalCertificate) error {
	if len(certificate.RecoveryMaterial) != 0 {
		next, err := transitionJournalRecordFromCertificate(state, certificate, j.sequence+1, j.lastDigest)
		if err != nil {
			return err
		}
		if err := next.logicalValidate(); err != nil {
			return err
		}
		if j.record != nil {
			if err := validateTransitionJournalProgression(*j.record, next); err != nil {
				return err
			}
			if j.record.State == next.State && j.record.Transition.Version == next.Transition.Version && transitionJournalAttemptMetadataEqual(*j.record, next) && bytes.Equal(j.record.RecoveryMaterial, next.RecoveryMaterial) && bytes.Equal(j.record.RecoveryGBC, next.RecoveryGBC) && bytes.Equal(j.record.RecoveryHandoff, next.RecoveryHandoff) {
				return nil
			}
		}
		return j.appendRecordLocked(state, certificate)
	}
	normalized, err := normalizeTransitionJournalCertificate(certificate)
	if err != nil {
		return err
	}
	// Irreversibility is owned by the terminal state, not by a caller's
	// annotation. Canonicalize before same-state comparison so an Installed
	// retry that omits the bit is identical to the durable terminal record.
	if state == TransitionJournalInstalled || state == TransitionJournalRecoveryRequired {
		normalized.Irreversible = true
	}
	if j.record != nil {
		current := *j.record
		version := normalized.Transition.Version
		if version < current.Transition.Version {
			return ErrTransitionJournalStaleCertificate
		}
		if version == current.Transition.Version {
			if !transitionJournalCertificateIdentityEqual(normalized, current) {
				return ErrTransitionJournalConflict
			}
			// An aborted transition may be retried before an irreversible handoff.
			// Its canonical transition identity is fixed, but the new attempt must
			// advance generation and may carry fresh anchor/evidence digests.
			if state == TransitionJournalPending && current.State == TransitionJournalAborted {
				if normalized.Generation != current.Generation+1 {
					return ErrTransitionJournalStaleCertificate
				}
				if current.RetryGeneration != 0 || normalized.RetryGeneration != 0 {
					if normalized.RetryGeneration != current.RetryGeneration+1 {
						return ErrTransitionJournalStaleCertificate
					}
				}
				return j.appendRecordLocked(state, normalized)
			}
			// Prepared and Installed have crossed (or are about to cross) the
			// irreversible boundary.  An abort therefore records a durable
			// RecoveryRequired tombstone.  Do this before the generic same-version
			// attempt-metadata comparison so the recovery evidence may describe the
			// failing handoff while retaining the transition identity and attempt
			// generation.
			if state == TransitionJournalAborted && (current.State == TransitionJournalPrepared || current.State == TransitionJournalInstalled) {
				if normalized.Generation != current.Generation || normalized.RetryGeneration != current.RetryGeneration {
					return ErrTransitionJournalStaleCertificate
				}
				return j.appendRecoveryLocked(normalized)
			}
			if state == TransitionJournalRecoveryRequired && current.State == TransitionJournalInstalled {
				if normalized.Generation != current.Generation || normalized.RetryGeneration != current.RetryGeneration {
					return ErrTransitionJournalStaleCertificate
				}
				return j.appendRecoveryLocked(normalized)
			}
			if state == TransitionJournalRecoveryRequired && current.State == TransitionJournalRecoveryRequired {
				if normalized.Generation != current.Generation || normalized.RetryGeneration != current.RetryGeneration {
					return ErrTransitionJournalStaleCertificate
				}
				normalized.Irreversible = true
				if transitionJournalCertificateAttemptEqual(normalized, current) {
					return nil
				}
				return ErrTransitionJournalConflict
			}
			if normalized.Generation < current.Generation {
				return ErrTransitionJournalStaleCertificate
			}
			if normalized.Generation != current.Generation {
				return ErrTransitionJournalStaleCertificate
			}
			if state == current.State {
				wantIrreversible := current.Irreversible
				if state == TransitionJournalInstalled || state == TransitionJournalRecoveryRequired {
					wantIrreversible = true
				}
				if transitionJournalCertificateAttemptEqual(normalized, current) && normalized.Irreversible == wantIrreversible {
					return nil
				}
				return ErrTransitionJournalConflict
			}
		}
		if current.State == TransitionJournalRecoveryRequired {
			return ErrTransitionJournalRecoveryRequired
		}
		// A recovery tombstone belongs to the currently installed transition.
		// It must never be minted under the identity of a successor version:
		// the successor may begin only with Pending after the current version is
		// durably installed.  Otherwise a caller could consume a valid
		// successor-shaped certificate and turn it into a misleading terminal
		// recovery frame for the new version.
		if state == TransitionJournalRecoveryRequired && version != current.Transition.Version {
			return ErrTransitionJournalStaleCertificate
		}
		if state == TransitionJournalAborted && current.State == TransitionJournalInstalled {
			if normalized.Generation != current.Generation || normalized.RetryGeneration != current.RetryGeneration {
				return ErrTransitionJournalStaleCertificate
			}
			return j.appendRecoveryLocked(normalized)
		}
		if current.State == TransitionJournalInstalled && version == current.Transition.Version {
			return ErrTransitionJournalInstalled
		}
	}
	if j.record == nil && state != TransitionJournalPending {
		return fmt.Errorf("%w: first state must be Pending", ErrTransitionJournalInvalidState)
	}
	if state == TransitionJournalRecoveryRequired {
		// A recovery marker is itself a durable fence.  The exact same marker is
		// handled above as an idempotent retry; every new marker must be written
		// with the irreversible bit set and returns the fence error to callers.
		normalized.Irreversible = true
		return j.appendRecoveryLocked(normalized)
	}
	if state == TransitionJournalAborted {
		if j.record == nil || j.record.Irreversible || j.record.State == TransitionJournalPrepared {
			return j.appendRecoveryLocked(normalized)
		}
	}
	return j.appendRecordLocked(state, normalized)
}

func (j *FileCertifiedTransitionJournal) appendState(state TransitionJournalState, certificate TransitionJournalCertificate) error {
	// Reject an irreversible non-terminal request before acquiring a write lease.
	// Otherwise a malformed first request would materialize a zero-byte journal;
	// a subsequent read must (correctly) fail closed on that pre-existing empty
	// object, obscuring the original validation error and leaving avoidable state.
	if state != TransitionJournalInstalled && state != TransitionJournalRecoveryRequired && certificate.Irreversible && !(len(certificate.RecoveryMaterial) != 0 && recoverableJournalIrreversible(state)) {
		return fmt.Errorf("%w: irreversible bit is reserved for terminal states", ErrTransitionJournalInvalid)
	}
	return j.withLocked(func() error { return j.appendStateLocked(state, certificate) })
}

func (j *FileCertifiedTransitionJournal) appendRecoveryLocked(certificate TransitionJournalCertificate) error {
	if j.record == nil {
		return fmt.Errorf("%w: no durable transition to recover", ErrTransitionJournalRecoveryRequired)
	}
	// RecoveryRequired is a durable tombstone for the irreversible boundary.
	// Even if the preceding Prepared record had not yet set Irreversible, the
	// recovery marker itself must fence voting and prevent an old key from being
	// re-enabled after a crash.
	certificate.Irreversible = true
	err := j.appendRecordLocked(TransitionJournalRecoveryRequired, certificate)
	if err != nil {
		return err
	}
	return ErrTransitionJournalRecoveryRequired
}

// Append persists a caller-supplied logical state using the journal's own
// sequence, predecessor, digest, and checksum. Durable metadata supplied in
// the record is deliberately ignored and recomputed.
func (j *FileCertifiedTransitionJournal) Append(record TransitionJournalRecord) error {
	certificate := TransitionJournalCertificate{
		Transition: record.Transition, TransitionVersion: record.TransitionVersion,
		TransitionDigest: record.TransitionDigest,
		OldConfigID:      record.OldConfigID, NewConfigID: record.NewConfigID,
		OldDomain: record.OldDomain, NewDomain: record.NewDomain,
		Domain: record.Domain, Generation: record.Generation, RetryGeneration: record.RetryGeneration,
		EvidenceDigest:     record.EvidenceDigest,
		OldInstalledDigest: record.OldInstalledDigest, AnchorDigest: record.AnchorDigest,
		GBCDigest: record.GBCDigest, HandoffDigest: record.HandoffDigest,
		Irreversible:     record.Irreversible,
		RecoveryMaterial: record.RecoveryMaterial, RecoveryGBC: record.RecoveryGBC, RecoveryHandoff: record.RecoveryHandoff,
	}
	return j.appendState(record.State, certificate)
}

// AppendTransitionState appends one logical state after checking the caller's
// observed tail digest. The expected-tail check is performed after a fresh
// durable reload and before any normalization or write, so a stale coordinator
// cannot append over a transition committed by another process.
func (j *FileCertifiedTransitionJournal) AppendTransitionState(expectedTailDigest []byte, next TransitionStateRecord) error {
	return j.withLocked(func() error {
		if !bytes.Equal(expectedTailDigest, j.lastDigest) {
			return ErrTransitionJournalTailMismatch
		}
		certificate := TransitionJournalCertificate{
			Transition: next.Transition, TransitionVersion: next.TransitionVersion,
			TransitionDigest: next.TransitionDigest,
			OldConfigID:      next.OldConfigID, NewConfigID: next.NewConfigID,
			OldDomain: next.OldDomain, NewDomain: next.NewDomain,
			Domain: next.Domain, Generation: next.Generation, RetryGeneration: next.RetryGeneration,
			EvidenceDigest:     next.EvidenceDigest,
			OldInstalledDigest: next.OldInstalledDigest, AnchorDigest: next.AnchorDigest,
			GBCDigest: next.GBCDigest, HandoffDigest: next.HandoffDigest,
			Irreversible:     next.Irreversible,
			RecoveryMaterial: next.RecoveryMaterial, RecoveryGBC: next.RecoveryGBC, RecoveryHandoff: next.RecoveryHandoff,
		}
		return j.appendStateLocked(next.State, certificate)
	})
}

func (j *FileCertifiedTransitionJournal) AppendPending(certificate TransitionJournalCertificate) error {
	return j.appendState(TransitionJournalPending, certificate)
}

func (j *FileCertifiedTransitionJournal) AppendAnchored(certificate TransitionJournalCertificate) error {
	return j.appendState(TransitionJournalAnchored, certificate)
}

func (j *FileCertifiedTransitionJournal) AppendPrepared(certificate TransitionJournalCertificate) error {
	return j.appendState(TransitionJournalPrepared, certificate)
}

func (j *FileCertifiedTransitionJournal) AppendInstalled(certificate TransitionJournalCertificate) error {
	certificate.Irreversible = true
	return j.appendState(TransitionJournalInstalled, certificate)
}

// Abort is reversible while the transition has not crossed a handoff/key
// boundary. Once Prepared or Irreversible is durable, it records a recovery
// fence and returns ErrTransitionJournalRecoveryRequired.
func (j *FileCertifiedTransitionJournal) Abort(certificate TransitionJournalCertificate) error {
	return j.appendState(TransitionJournalAborted, certificate)
}

func (j *FileCertifiedTransitionJournal) AppendAborted(certificate TransitionJournalCertificate) error {
	return j.Abort(certificate)
}

func (j *FileCertifiedTransitionJournal) RequireRecovery(certificate TransitionJournalCertificate) error {
	return j.appendState(TransitionJournalRecoveryRequired, certificate)
}

func (j *FileCertifiedTransitionJournal) AppendRecoveryRequired(certificate TransitionJournalCertificate) error {
	return j.RequireRecovery(certificate)
}

// Existing activation terminology remains available as thin, auditable
// aliases for callers that use Begin/Anchor/Prepare/Install.
func (j *FileCertifiedTransitionJournal) Begin(certificate TransitionJournalCertificate) error {
	return j.AppendPending(certificate)
}

func (j *FileCertifiedTransitionJournal) Anchor(certificate TransitionJournalCertificate) error {
	return j.AppendAnchored(certificate)
}

func (j *FileCertifiedTransitionJournal) Prepare(certificate TransitionJournalCertificate) error {
	return j.AppendPrepared(certificate)
}

func (j *FileCertifiedTransitionJournal) Install(certificate TransitionJournalCertificate) error {
	return j.AppendInstalled(certificate)
}

func (j *FileCertifiedTransitionJournal) Retry(certificate TransitionJournalCertificate) error {
	return j.AppendPending(certificate)
}
