// Package reconfig implements the certified, commit-then-activate membership
// state machine used by the data plane and the Global Beacon Chain (GBC).
//
// The package deliberately keeps the transition contract independent from a
// concrete transport.  A caller may collect a certificate over any transport,
// but it cannot install a successor voting set until the certificate and all
// bridge/state-sync guards have been checked together.
package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"

	"evolvbft/evolvbft/types"
)

// GBCLane is reserved for metadata consensus and cannot be confused with a
// data-plane lane.  It is intentionally outside the normal lane range.
const GBCLane uint64 = ^uint64(0)

// GBCEntryTypeMembership is duplicated as a transport-neutral string to avoid
// an import cycle with the concrete gbc package. Production activation accepts
// only a certificate whose signed entry preimage has this semantic type.
const GBCEntryTypeMembership = "membership"

// State is the externally visible transition state.
type State uint8

const (
	Decided State = iota
	Pending
	Anchored
	Prepared
	Installed
	AbortPending
)

func (s State) String() string {
	switch s {
	case Decided:
		return "Decided"
	case Pending:
		return "Pending"
	case Anchored:
		return "Anchored/Confirmed"
	case Prepared:
		return "Prepared"
	case Installed:
		return "Installed/Activated"
	case AbortPending:
		return "Abort-Pending/ViewChange"
	case TransitionJournalRecoveryRequired:
		return "RecoveryRequired"
	default:
		return "Unknown"
	}
}

// CertifiedFaultBudget is an identity-aware upper bound.  Value is never
// decreased by a trust score; ProvenByzantine identities can be retired only
// when a cryptographic fault certificate proves their identity and removal.
type CertifiedFaultBudget struct {
	Value           int
	Version         uint64
	ProvenByzantine []uint64
}

// CertifiedGBCPrefixEvidence is the verifier-owned context required before a
// production global identity retirement may reduce the certified fault
// budget.  The prefix is deliberately represented independently of a local
// GBC implementation: the concrete GBC node supplies the verifier, while
// this package enforces the tuple that the verifier must authenticate.
//
// PrefixHeight/PrefixDigest identify the exact committed GBC prefix.  The
// committee version and complete signing domain prevent a prefix from one
// committee, deployment, epoch, or lane from being reused at another
// boundary.  RetirementEntryDigest identifies the certified GBC entry which
// contains the retirement/rotation fact; it is not a caller-provided boolean
// and therefore cannot by itself authorize a budget change.
type CertifiedGBCPrefixEvidence struct {
	Version               uint64              `json:"version"`
	DeploymentVersion     uint64              `json:"deployment_version"`
	OldConfigID           uint64              `json:"old_config_id"`
	NewConfigID           uint64              `json:"new_config_id"`
	TransitionDigest      []byte              `json:"transition_digest"`
	PrefixHeight          uint64              `json:"prefix_height"`
	PrefixDigest          []byte              `json:"prefix_digest"`
	CommitteeVersion      uint64              `json:"committee_version"`
	CommitteeDomain       types.SigningDomain `json:"committee_domain"`
	RetirementEntryDigest []byte              `json:"retirement_entry_digest"`
}

const certifiedGBCPrefixEvidenceVersion uint64 = 1

// GBCPrefixEvidenceVerifier is installed by the authority that owns the
// current durable GBC log.  It must re-load/validate the committed prefix and
// the retirement entry, rather than trusting the fields in the evidence
// object.  Returning an error keeps a failed freshness/provenance check
// distinguishable from a valid proof.
type GBCPrefixEvidenceVerifier func(CertifiedGBCPrefixEvidence, types.IdentityRetirementCertificate) error

// ValidateFor checks the non-cryptographic binding of a prefix proof.  The
// verifier callback remains mandatory for freshness and committee quorum;
// this method only prevents obvious cross-deployment/configuration/domain
// substitution before the callback is reached.
func (e CertifiedGBCPrefixEvidence) ValidateFor(deploymentVersion, oldConfigID, newConfigID uint64, transitionDigest []byte) error {
	if e.Version != certifiedGBCPrefixEvidenceVersion {
		return fmt.Errorf("reconfig: unsupported GBC prefix evidence version %d", e.Version)
	}
	if deploymentVersion == 0 || oldConfigID == 0 || newConfigID <= oldConfigID {
		return errors.New("reconfig: GBC prefix evidence has an incomplete transition context")
	}
	if e.DeploymentVersion != deploymentVersion || e.OldConfigID != oldConfigID || e.NewConfigID != newConfigID {
		return errors.New("reconfig: GBC prefix evidence is bound to another deployment/configuration")
	}
	if len(transitionDigest) != sha256.Size || !bytes.Equal(e.TransitionDigest, transitionDigest) {
		return errors.New("reconfig: GBC prefix evidence is bound to another transition")
	}
	if e.PrefixHeight == 0 || len(e.PrefixDigest) != sha256.Size || len(e.RetirementEntryDigest) != sha256.Size {
		return errors.New("reconfig: GBC prefix evidence lacks a complete committed prefix/entry digest")
	}
	if e.CommitteeVersion == 0 || e.CommitteeDomain.Validate() != nil ||
		e.CommitteeDomain.DeploymentVersion != deploymentVersion ||
		e.CommitteeDomain.ConfigID != e.CommitteeVersion ||
		e.CommitteeDomain.Lane != GBCLane {
		return errors.New("reconfig: GBC prefix evidence has an invalid committee signing domain")
	}
	return nil
}

// RetirementEvidenceDigest binds a retirement certificate's signed evidence
// digest to the exact GBC prefix tuple and identity.  The concrete verifier
// still checks that this tuple is present in a fresh committed prefix; this
// deterministic digest closes the otherwise-ambiguous certificate-to-prefix
// association.
func (e CertifiedGBCPrefixEvidence) RetirementEvidenceDigest(identityID uint64) [32]byte {
	type canonical struct {
		Protocol              string              `json:"protocol"`
		Version               uint64              `json:"version"`
		DeploymentVersion     uint64              `json:"deployment_version"`
		OldConfigID           uint64              `json:"old_config_id"`
		NewConfigID           uint64              `json:"new_config_id"`
		TransitionDigest      []byte              `json:"transition_digest"`
		PrefixHeight          uint64              `json:"prefix_height"`
		PrefixDigest          []byte              `json:"prefix_digest"`
		CommitteeVersion      uint64              `json:"committee_version"`
		CommitteeDomain       types.SigningDomain `json:"committee_domain"`
		RetirementEntryDigest []byte              `json:"retirement_entry_digest"`
		IdentityID            uint64              `json:"identity_id"`
	}
	payload, _ := json.Marshal(canonical{
		Protocol: "evolvbft/gbc-prefix-retirement/v1", Version: e.Version,
		DeploymentVersion: e.DeploymentVersion, OldConfigID: e.OldConfigID, NewConfigID: e.NewConfigID,
		TransitionDigest: append([]byte(nil), e.TransitionDigest...), PrefixHeight: e.PrefixHeight,
		PrefixDigest: append([]byte(nil), e.PrefixDigest...), CommitteeVersion: e.CommitteeVersion,
		CommitteeDomain: e.CommitteeDomain, RetirementEntryDigest: append([]byte(nil), e.RetirementEntryDigest...),
		IdentityID: identityID,
	})
	return sha256.Sum256(payload)
}

// RetirementEvidence carries signed, boundary-bound identity retirement
// certificates plus the verified deployment context.  An empty value means
// that no budget reduction is authorized.  RequireFreshGBCPrefix is enabled
// only by the certified global-retirement path; local pipeline recurrence can
// remain compatible with historical fixtures until its caller supplies the
// independent GBC proof.
type RetirementEvidence struct {
	DeploymentVersion uint64
	OldConfigID       uint64
	NewConfigID       uint64
	// TransitionDigest is reconstructed by the caller from the complete old
	// and successor identity sets.  A prefix proof must match this digest; a
	// self-consistent prefix object cannot choose its own transition context.
	TransitionDigest      []byte
	Certificates          []types.IdentityRetirementCertificate
	Verify                func(types.IdentityRetirementCertificate) bool
	GBCPrefix             *CertifiedGBCPrefixEvidence
	VerifyGBCPrefix       GBCPrefixEvidenceVerifier
	RequireFreshGBCPrefix bool
}

// VerifiedIdentities returns the unique retired identities only after every
// certificate is signature-checked and bound to this exact transition.
func (e RetirementEvidence) VerifiedIdentities() ([]uint64, error) {
	if len(e.Certificates) == 0 {
		return nil, nil
	}
	if e.DeploymentVersion == 0 || e.NewConfigID <= e.OldConfigID || e.Verify == nil {
		return nil, errors.New("reconfig: retirement evidence lacks verified deployment/config context")
	}
	identities := make([]uint64, 0, len(e.Certificates))
	seen := make(map[uint64]struct{}, len(e.Certificates))
	for _, certificate := range e.Certificates {
		if certificate.DeploymentVersion != e.DeploymentVersion || certificate.OldConfigID != e.OldConfigID || certificate.NewConfigID != e.NewConfigID {
			return nil, errors.New("reconfig: identity retirement certificate is stale or bound to another configuration")
		}
		if _, duplicate := seen[certificate.IdentityID]; duplicate {
			return nil, fmt.Errorf("reconfig: duplicate identity retirement certificate for %d", certificate.IdentityID)
		}
		if !e.Verify(certificate) {
			return nil, fmt.Errorf("reconfig: identity retirement certificate for %d failed authority verification", certificate.IdentityID)
		}
		if e.RequireFreshGBCPrefix {
			if e.GBCPrefix == nil || e.VerifyGBCPrefix == nil {
				return nil, errors.New("reconfig: global identity retirement lacks a certified fresh GBC prefix verifier")
			}
			if len(e.TransitionDigest) != sha256.Size {
				return nil, errors.New("reconfig: global identity retirement lacks the canonical transition digest")
			}
			transitionDigest := append([]byte(nil), e.TransitionDigest...)
			if err := e.GBCPrefix.ValidateFor(e.DeploymentVersion, e.OldConfigID, e.NewConfigID, transitionDigest); err != nil {
				return nil, err
			}
			expectedDigest := e.GBCPrefix.RetirementEvidenceDigest(certificate.IdentityID)
			if !bytes.Equal(certificate.EvidenceDigest, expectedDigest[:]) {
				return nil, fmt.Errorf("reconfig: retirement certificate for %d is not bound to the certified GBC prefix", certificate.IdentityID)
			}
			if err := e.VerifyGBCPrefix(*e.GBCPrefix, certificate); err != nil {
				return nil, fmt.Errorf("reconfig: certified GBC prefix rejected retirement %d: %w", certificate.IdentityID, err)
			}
		}
		seen[certificate.IdentityID] = struct{}{}
		identities = append(identities, certificate.IdentityID)
	}
	sort.Slice(identities, func(i, j int) bool { return identities[i] < identities[j] })
	return identities, nil
}

// DecisionCertificate is the identity-bearing certificate formed by the old
// installed configuration.  A boolean "old QC" flag is not sufficient for a
// reconfiguration boundary: the digest, configuration identifier, and signer
// set must all be carried into the activation certificate.
type DecisionCertificate struct {
	ConfigID   uint64
	Height     uint64
	Digest     []byte
	Signers    []uint64
	Quorum     int
	Domain     types.SigningDomain
	Purpose    types.SigningPurpose
	Signatures []types.DomainSignature
}

// ValidFor checks the structural part of a decision QC.  Signature
// verification belongs to the data-plane consensus implementation; this
// boundary still rejects forged identities, duplicate signers, wrong config,
// and a caller-supplied weakened quorum.
func (c DecisionCertificate) ValidFor(configID uint64, members []uint64, expectedQuorum int) bool {
	if c.ConfigID != configID || c.Height == 0 || len(c.Digest) != sha256.Size || expectedQuorum <= 0 || c.Quorum != expectedQuorum || c.Domain.ConfigID != configID || c.Domain.Validate() != nil {
		return false
	}
	if c.Purpose != types.SigningPurposeQC && c.Purpose != types.SigningPurposeBridge {
		return false
	}
	allowed := setOf(members)
	seen := make(map[uint64]struct{}, len(c.Signers))
	for _, id := range c.Signers {
		if _, ok := allowed[id]; !ok {
			return false
		}
		if _, duplicate := seen[id]; duplicate {
			return false
		}
		seen[id] = struct{}{}
	}
	if len(seen) < expectedQuorum || len(c.Signatures) != len(seen) {
		return false
	}
	signatureIDs := make(map[uint64]struct{}, len(c.Signatures))
	for _, signature := range c.Signatures {
		if signature.Domain != c.Domain || signature.Purpose != c.Purpose {
			return false
		}
		if _, listed := seen[signature.SignerID]; !listed {
			return false
		}
		if _, duplicate := signatureIDs[signature.SignerID]; duplicate {
			return false
		}
		signatureIDs[signature.SignerID] = struct{}{}
	}
	return len(signatureIDs) == len(seen)
}

type transitionDigestPayload struct {
	Protocol  string   `json:"protocol"`
	Version   uint64   `json:"version"`
	OldConfig uint64   `json:"old_config"`
	NewConfig uint64   `json:"new_config"`
	Old       []uint64 `json:"old_members"`
	New       []uint64 `json:"new_members"`
}

// CanonicalTransitionBytes is the exact GBC membership payload and the input
// to every transition certificate. Keeping one canonical encoding prevents a
// commit certificate for unrelated metadata from authorizing the same target
// configuration identifier.
func CanonicalTransitionBytes(tx Transition) []byte {
	oldMembers := append([]uint64(nil), tx.OldMembers...)
	newMembers := append([]uint64(nil), tx.NewMembers...)
	sort.Slice(oldMembers, func(i, j int) bool { return oldMembers[i] < oldMembers[j] })
	sort.Slice(newMembers, func(i, j int) bool { return newMembers[i] < newMembers[j] })
	payload, _ := json.Marshal(transitionDigestPayload{
		Protocol: "evolvbft/reconfiguration-transition/v1",
		Version:  tx.Version, OldConfig: tx.OldConfigID, NewConfig: tx.NewConfigID,
		Old: oldMembers, New: newMembers,
	})
	return payload
}

// CanonicalTransitionDigest is the single value certified by the old
// decision QC, successor readiness certificate, state-sync certificates, GBC
// payload certificate, and activation record.
func CanonicalTransitionDigest(tx Transition) [32]byte {
	return sha256.Sum256(CanonicalTransitionBytes(tx))
}

// GBCCommitCertificate is the metadata quorum certificate that anchors a
// transition.  Signers are identity-bearing committee members, not a count
// supplied by the caller.
type GBCCommitCertificate struct {
	DeploymentVersion uint64
	Epoch             uint64
	CommitteeVersion  uint64
	MetadataHeight    uint64
	// MetadataView, EntryType, and Payload are part of the signed GBC entry.
	// Keeping the preimage in the exported certificate lets a production
	// verifier recompute Digest instead of trusting caller-supplied labels or a
	// detached PayloadDigest.  This prevents a valid checkpoint certificate from
	// being relabelled as a membership or committee-rotation certificate.
	MetadataView uint64
	EntryType    string
	Payload      []byte
	ConfigID     uint64
	Lane         uint64
	Digest       []byte
	// PayloadDigest commits to the metadata payload whose prepare/commit
	// attestations produced Digest. Membership activation requires this value
	// to equal CanonicalTransitionDigest(tx); ConfigID alone is not authority.
	PayloadDigest []byte
	Signers       []uint64
	// Signatures carries the identity-bound attestation material into the
	// activation boundary.  The log layer already verifies these shares; an
	// explicit production committee re-verifies them before activation so a
	// signer-count-only local record cannot become voting authority.
	Signatures map[uint64][]byte
	Quorum     int
	// Genesis marks the trusted deployment root.  It is valid only for the
	// canonical height-1 committee record and is never accepted for a normal
	// membership target.
	Genesis bool
	// Rotation fields are populated for committee-rotation records.  They are
	// deliberately separate from ConfigID: ConfigID names the data-plane
	// successor, while TargetCommitteeVersion names the next GBC committee.
	TargetCommitteeVersion uint64
	TargetCommitteeDigest  []byte
}

func (c GBCCommitCertificate) HasQuorum() bool {
	if c.MetadataHeight == 0 || len(c.Digest) == 0 || c.Quorum <= 0 || c.Lane != GBCLane {
		return false
	}
	if c.Genesis && (c.ConfigID != 0 || c.MetadataHeight != 1) {
		return false
	}
	seen := make(map[uint64]struct{}, len(c.Signers))
	for _, id := range c.Signers {
		if _, duplicate := seen[id]; duplicate {
			return false
		}
		seen[id] = struct{}{}
	}
	// A structural certificate may omit signatures only for compatibility with
	// isolated test doubles.  Whenever signatures are supplied, they must be
	// exactly identity-bound to the listed signer set; an explicit committee
	// with public keys (see gbc.GBCCommitteeConfig) upgrades this to cryptographic
	// verification.
	if len(c.Signatures) > 0 {
		if len(c.Signatures) != len(seen) {
			return false
		}
		for id, sig := range c.Signatures {
			if _, ok := seen[id]; !ok || len(sig) == 0 {
				return false
			}
		}
	}
	return len(seen) >= c.Quorum
}

// BridgeCertificate binds the old voting history to the successor.  An
// explicit bridge is required even when the two configurations overlap.
type BridgeCertificate struct {
	// The bridge is a joint certificate, not an asserted boolean.  It binds the
	// old decision QC, the successor prepare QC, and the identities that carry
	// the locked prefix across the installation boundary.
	TransitionVersion uint64
	OldConfigID       uint64
	NewConfigID       uint64
	TransitionDigest  []byte
	// LockDigest binds the successor prepare certificate to the exact old
	// decision that must be carried across the handoff. A transition digest
	// identifies membership, but not the committed application prefix.
	LockDigest       []byte
	OldDecisionQC    DecisionCertificate
	NewPrepareQC     DecisionCertificate
	CarryOverSigners []uint64
	OldQuorum        int
	NewQuorum        int
}

// Transition is recorded by the old configuration.  It has no voting effect
// until an ActivationCertificate is installed.
type Transition struct {
	Version       uint64
	OldConfigID   uint64
	NewConfigID   uint64
	OldMembers    []uint64
	NewMembers    []uint64
	OldDecisionQC DecisionCertificate
	// AnchorPayloadDigest is the digest of the complete EntryMembership
	// envelope committed by GBC.  The old/new quorum certificates continue to
	// sign CanonicalTransitionDigest, while production activation additionally
	// requires GBC to bind the ordered block, target validator-set hash, full
	// lane set, and authority-state digest.  Empty is accepted only by isolated
	// compatibility tests whose GBC payload is CanonicalTransitionBytes.
	AnchorPayloadDigest []byte
	// StateSyncAuthorityContext is reconstructed by the certified coordinator
	// from the ordered request and lane cut. It is deliberately excluded from
	// CanonicalTransitionBytes: the transition digest remains the signed
	// membership recurrence, while the complete V2 tuple is bound by the GBC
	// membership payload and this verifier-owned context.
	StateSyncAuthorityContext types.StateSyncAuthorityContextV2 `json:"-"`
}

// Preparation records the non-voting successor's readiness.
type Preparation struct {
	StateSyncCertificates []types.StateSyncCertificate
	Bridge                BridgeCertificate
}

// ActivationCertificate atomically binds the transition version, GBC commit,
// successor readiness, bridge, and certified fault budget.
type ActivationCertificate struct {
	TransitionVersion uint64
	OldConfigID       uint64
	NewConfigID       uint64
	OldDecisionQC     DecisionCertificate
	GBC               GBCCommitCertificate
	// HandoffFence is an old-domain quorum whose correct members durably
	// stopped predecessor signing before any successor key became voting.
	// Bridge overlap alone does not close a mixed-local-view execution.
	HandoffFence          HandoffFenceCertificate
	StateSyncCertificates []types.StateSyncCertificate
	Bridge                BridgeCertificate
	Budget                CertifiedFaultBudget
	// IdentityRetirements contains deployment-authority certificates. Raw
	// identity lists and trust/evidence IDs cannot reduce the budget.
	IdentityRetirements []types.IdentityRetirementCertificate
}

// InstalledConfiguration is the only voting view consulted by the activation
// manager.  Members is copied on input/output to prevent aliasing races.
type InstalledConfiguration struct {
	Version uint64
	ID      uint64
	Domain  types.SigningDomain
	Members []uint64
	Budget  CertifiedFaultBudget
}

func (c InstalledConfiguration) MembersHash() []byte {
	ids := append([]uint64(nil), c.Members...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	h := sha256.New()
	for _, id := range ids {
		var b [8]byte
		for i := uint(0); i < 8; i++ {
			b[7-i] = byte(id >> (i * 8))
		}
		h.Write(b[:])
	}
	return h.Sum(nil)
}

func cloneBudget(b CertifiedFaultBudget) CertifiedFaultBudget {
	b.ProvenByzantine = append([]uint64(nil), b.ProvenByzantine...)
	return b
}

func cloneConfig(c InstalledConfiguration) InstalledConfiguration {
	c.Members = append([]uint64(nil), c.Members...)
	c.Budget = cloneBudget(c.Budget)
	return c
}

func setOf(ids []uint64) map[uint64]struct{} {
	out := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out
}

// UpdateCertifiedFaultBudget applies the monotone budget rule.  Additions
// increase the budget; only proven identities that are removed may decrease it.
func UpdateCertifiedFaultBudget(current CertifiedFaultBudget, currentMembers, successorMembers []uint64, retirement RetirementEvidence) (CertifiedFaultBudget, error) {
	if current.Value < 0 {
		return CertifiedFaultBudget{}, errors.New("reconfig: negative certified fault budget")
	}
	oldSet := setOf(currentMembers)
	newSet := setOf(successorMembers)
	if len(newSet) == 0 {
		return CertifiedFaultBudget{}, errors.New("reconfig: empty successor configuration")
	}
	cryptographicFaults, err := retirement.VerifiedIdentities()
	if err != nil {
		return CertifiedFaultBudget{}, err
	}
	// A verified retirement list is an authority-bearing input. Reject an ID
	// that was not already covered by the installed certificate, or that remains
	// in the successor, instead of silently ignoring it.
	for _, id := range cryptographicFaults {
		if _, certified := setOf(current.ProvenByzantine)[id]; !certified {
			return CertifiedFaultBudget{}, fmt.Errorf("reconfig: fault certificate %d is not in the installed proven set", id)
		}
		if _, removed := newSet[id]; removed {
			return CertifiedFaultBudget{}, fmt.Errorf("reconfig: fault certificate %d does not retire an identity", id)
		}
	}
	added := 0
	for id := range newSet {
		if _, ok := oldSet[id]; !ok {
			added++
		}
	}
	next := cloneBudget(current)
	next.Version++
	next.Value += added
	proven := setOf(current.ProvenByzantine)
	faultProof := setOf(cryptographicFaults)
	remainingProven := make([]uint64, 0, len(current.ProvenByzantine))
	for _, id := range current.ProvenByzantine {
		_, stillPresent := newSet[id]
		if stillPresent {
			// A removal without a cryptographic proof does not lower the budget.
			remainingProven = append(remainingProven, id)
			continue
		}
		if _, provenByCert := faultProof[id]; provenByCert {
			if next.Value > 0 {
				next.Value--
			}
			delete(proven, id)
			continue
		}
		// The identity is no longer active, so it leaves the diagnostic active
		// proven set. The conservative numeric budget is intentionally unchanged
		// unless a boundary-bound retirement certificate authorized the decrement.
		delete(proven, id)
	}
	// Keep only proven identities still represented in the successor unless a
	// proof explicitly retired them; this list is diagnostic, not a trust input.
	for id := range proven {
		if _, ok := newSet[id]; ok {
			found := false
			for _, existing := range remainingProven {
				if existing == id {
					found = true
					break
				}
			}
			if !found {
				remainingProven = append(remainingProven, id)
			}
		}
	}
	sort.Slice(remainingProven, func(i, j int) bool { return remainingProven[i] < remainingProven[j] })
	next.ProvenByzantine = remainingProven
	return next, nil
}

// ActivationManager serializes all transition states and keeps the old
// configuration authoritative until Activate commits the successor.
type ActivationManager struct {
	mu        sync.Mutex
	installed InstalledConfiguration
	pending   map[uint64]*pendingTransition
	committed map[uint64]ActivationCertificate
	store     ActivationStore
	record    *ActivationRecord
	// gbcValidator binds an activation to the currently installed independent
	// GBC committee.  It is mandatory: a local metadata record without this
	// validator can never authorize a safety-critical membership change.
	gbcValidator func(GBCCommitCertificate) bool
	// retirementValidator is rooted in the signed deployment certificate and
	// is required before any identity retirement may lower a certified budget.
	deploymentVersion   uint64
	retirementValidator func(types.IdentityRetirementCertificate) bool
	// stateSyncValidator re-verifies every target-bound old-configuration
	// quorum certificate. A boolean readiness assertion is never sufficient.
	stateSyncValidator func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool
	// stateSyncContextBuilder reconstructs the expected V2 statement from
	// verifier-owned transition/commit metadata. It receives only the target
	// identity selected by the certificate; the certificate itself is never
	// exposed as an authority input. It is installed by the certified
	// coordinator; compatibility managers may leave it unset.
	stateSyncContextBuilder StateSyncAuthorityContextBuilder
	decisionValidator       func(DecisionCertificate, []uint64, int, bool) bool
	handoffValidator        func(HandoffFenceCertificate, Transition, CertifiedFaultBudget) bool
	requireStateSyncV2      bool
}

// StateSyncAuthorityContextBuilder reconstructs one verifier-owned V2
// authority context. The target identity is a selector into the authoritative
// successor membership, not a certificate payload. Keeping the certificate out
// of this callback prevents a self-consistent substituted tuple from becoming
// its own expected context.
type StateSyncAuthorityContextBuilder func(targetIdentity uint64, tx Transition, budget CertifiedFaultBudget) (types.StateSyncAuthorityContextV2, error)

type pendingTransition struct {
	tx      Transition
	state   State
	gbc     GBCCommitCertificate
	prepare Preparation
	cert    ActivationCertificate
}

// NewActivationManager creates a manager with one installed voting view.
func NewActivationManager(installed InstalledConfiguration) *ActivationManager {
	return &ActivationManager{
		installed: cloneConfig(installed),
		pending:   make(map[uint64]*pendingTransition),
		committed: make(map[uint64]ActivationCertificate),
	}
}

// newProductionActivationManager is the strict constructor used by the
// coordinator.  NewActivationManager remains the compatibility constructor
// for isolated legacy/test fixtures; production activation never falls back to
// the v1 state-sync envelope.
func newProductionActivationManager(installed InstalledConfiguration) *ActivationManager {
	manager := NewActivationManager(installed)
	manager.requireStateSyncV2 = true
	return manager
}

// NewDurableActivationManager restores the latest fsync-complete installation
// before exposing a voting view. A corrupt/conflicting record is a startup
// error, so a process cannot silently return to its genesis configuration.
func NewDurableActivationManager(installed InstalledConfiguration, store ActivationStore) (*ActivationManager, error) {
	if store == nil {
		return nil, errors.New("reconfig: durable activation store is required")
	}
	manager := NewActivationManager(installed)
	// This exported constructor is retained for isolated compatibility/test
	// fixtures.  Certified production startup uses the coordinator's strict
	// V2 path; it never obtains a voting view through this legacy constructor.
	manager.requireStateSyncV2 = false
	manager.store = store
	record, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("reconfig: load durable activation: %w", err)
	}
	if record == nil {
		return manager, nil
	}
	if err := record.Validate(); err != nil {
		return nil, err
	}
	if record.Installed.Version < installed.Version {
		return nil, errors.New("reconfig: durable activation is older than the configured bootstrap view")
	}
	if record.Installed.Version == installed.Version && (record.Installed.ID != installed.ID || record.Installed.Domain != installed.Domain || !sameSet(record.Installed.Members, installed.Members) || !sameBudget(record.Installed.Budget, installed.Budget)) {
		return nil, errors.New("reconfig: durable activation conflicts with the configured bootstrap view")
	}
	copyRecord := cloneActivationRecord(*record)
	manager.record = &copyRecord
	manager.installed = cloneConfig(record.Installed)
	return manager, nil
}

// SetGBCCertificateValidator installs the committee/version/signature
// validation used by Anchor and Activate.  A quorum count without identity
// provenance is not sufficient for a safety-critical membership transition.
func (m *ActivationManager) SetGBCCertificateValidator(fn func(GBCCommitCertificate) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gbcValidator = fn
}

// SetIdentityRetirementValidator binds later retirement certificates to the
// same deployment authority that created the installed fault ledger.
func (m *ActivationManager) SetIdentityRetirementValidator(deploymentVersion uint64, fn func(types.IdentityRetirementCertificate) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deploymentVersion = deploymentVersion
	m.retirementValidator = fn
}

func (m *ActivationManager) SetStateSyncCertificateValidator(fn func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateSyncValidator = fn
}

// SetStateSyncAuthorityContextBuilder installs the verifier-owned canonical
// V2 tuple reconstruction used by production activation. The certificate is
// checked against the reconstructed statement before its cryptographic
// validator is consulted.
func (m *ActivationManager) SetStateSyncAuthorityContextBuilder(fn StateSyncAuthorityContextBuilder) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stateSyncContextBuilder = fn
}

// SetDecisionCertificateValidator installs the cryptographic verifier for
// old-domain decision QCs and successor-domain readiness statements. The
// successor flag is true only for the non-voting bridge/readiness certificate.
func (m *ActivationManager) SetDecisionCertificateValidator(fn func(DecisionCertificate, []uint64, int, bool) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decisionValidator = fn
}

// SetHandoffFenceValidator installs the old-domain quorum verifier. It is
// deliberately independent of the bridge/readiness verifier: the bridge
// carries the prefix, while the fence prevents that prefix from being extended
// by a still-live predecessor quorum during asynchronous local installation.
func (m *ActivationManager) SetHandoffFenceValidator(fn func(HandoffFenceCertificate, Transition, CertifiedFaultBudget) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handoffValidator = fn
}

func (m *ActivationManager) Installed() InstalledConfiguration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneConfig(m.installed)
}

func (m *ActivationManager) IsVoting(id uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, member := range m.installed.Members {
		if member == id {
			return true
		}
	}
	return false
}

func (m *ActivationManager) Begin(tx Transition) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tx.Version != m.installed.Version+1 {
		return fmt.Errorf("reconfig: transition version %d is not next after %d", tx.Version, m.installed.Version)
	}
	if tx.OldConfigID != m.installed.ID || !sameSet(tx.OldMembers, m.installed.Members) {
		return errors.New("reconfig: transition does not bind the installed configuration")
	}
	if m.installed.Domain.Validate() != nil || tx.OldDecisionQC.Domain != m.installed.Domain {
		return errors.New("reconfig: transition decision QC is not bound to the installed signing domain")
	}
	if len(tx.NewMembers) == 0 || len(setOf(tx.NewMembers)) != len(tx.NewMembers) {
		return errors.New("reconfig: successor identity set is empty or contains duplicates")
	}
	oldQuorum := len(m.installed.Members) - m.installed.Budget.Value
	transitionDigest := CanonicalTransitionDigest(tx)
	if m.decisionValidator == nil || tx.OldDecisionQC.Purpose != types.SigningPurposeQC || !bytes.Equal(tx.OldDecisionQC.Digest, transitionDigest[:]) || !tx.OldDecisionQC.ValidFor(tx.OldConfigID, m.installed.Members, oldQuorum) || !m.decisionValidator(tx.OldDecisionQC, m.installed.Members, oldQuorum, false) {
		return errors.New("reconfig: old decision QC is not identity/version bound to the installed configuration")
	}
	if existing, exists := m.pending[tx.Version]; exists {
		if existing.state != AbortPending {
			return errors.New("reconfig: transition already pending")
		}
		// A timeout/view-change abort leaves the old installed view intact but
		// permits the same monotone transition version to be retried with a
		// newly anchored GBC certificate.
		delete(m.pending, tx.Version)
	}
	m.pending[tx.Version] = &pendingTransition{tx: cloneTransition(tx), state: Pending}
	return nil
}

func (m *ActivationManager) Anchor(version uint64, cert GBCCommitCertificate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[version]
	if !ok || p.state != Pending {
		return errors.New("reconfig: transition is not pending")
	}
	if m.gbcValidator == nil {
		return errors.New("reconfig: no certified GBC committee validator installed")
	}
	transitionDigest := CanonicalTransitionDigest(p.tx)
	expectedPayloadDigest := transitionDigest[:]
	if len(p.tx.AnchorPayloadDigest) != 0 {
		if len(p.tx.AnchorPayloadDigest) != sha256.Size {
			return errors.New("reconfig: transition has an invalid GBC anchor payload digest")
		}
		expectedPayloadDigest = p.tx.AnchorPayloadDigest
		if cert.EntryType != GBCEntryTypeMembership || len(cert.Payload) == 0 {
			return errors.New("reconfig: production GBC anchor lacks the signed membership-entry preimage")
		}
		payloadDigest := sha256.Sum256(cert.Payload)
		if !bytes.Equal(payloadDigest[:], expectedPayloadDigest) {
			return errors.New("reconfig: signed membership-entry payload does not match the transition anchor")
		}
	}
	if !cert.HasQuorum() || cert.ConfigID != p.tx.NewConfigID || len(cert.PayloadDigest) != sha256.Size || !bytes.Equal(cert.PayloadDigest, expectedPayloadDigest) {
		return errors.New("reconfig: invalid GBC commit certificate")
	}
	if !m.gbcValidator(cert) {
		return errors.New("reconfig: GBC certificate is not bound to the installed committee")
	}
	p.gbc = cloneGBCCert(cert)
	p.state = Anchored
	return nil
}

func (m *ActivationManager) Prepare(version uint64, prep Preparation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[version]
	if !ok || p.state != Anchored {
		return errors.New("reconfig: transition is not anchored")
	}
	if !hasQuorumOverlap(p.tx.OldMembers, p.tx.NewMembers, m.installed.Budget.Value) {
		return errors.New("reconfig: successor is not synchronized or bridge is invalid")
	}
	if m.requireStateSyncV2 && m.stateSyncContextBuilder == nil {
		return errors.New("reconfig: production activation requires a state-sync authority context builder")
	}
	if !stateSyncCertificatesValidForModeWithAuthority(prep.StateSyncCertificates, p.tx, m.installed.Budget, m.stateSyncValidator, m.requireStateSyncV2, m.stateSyncContextBuilder) {
		return errors.New("reconfig: successor lacks target-bound state-sync quorum certificates")
	}
	if !bridgePrepareValid(prep.Bridge, p.tx, m.installed.Budget) {
		return errors.New("reconfig: bridge is not an identity-bound joint certificate")
	}
	oldQuorum := len(p.tx.OldMembers) - m.installed.Budget.Value
	if m.decisionValidator == nil || !m.decisionValidator(prep.Bridge.OldDecisionQC, p.tx.OldMembers, oldQuorum, false) || !m.decisionValidator(prep.Bridge.NewPrepareQC, p.tx.NewMembers, prep.Bridge.NewPrepareQC.Quorum, true) {
		return errors.New("reconfig: bridge decision/readiness signatures failed cryptographic verification")
	}
	for _, stateSync := range prep.StateSyncCertificates {
		view, err := stateSyncCertificateViewOf(stateSync, m.requireStateSyncV2)
		if err != nil || view.oldDomain != prep.Bridge.OldDecisionQC.Domain || view.newDomain != prep.Bridge.NewPrepareQC.Domain || !bytes.Equal(view.transitionDigest, prep.Bridge.TransitionDigest) {
			return errors.New("reconfig: bridge and state-sync certificates bind different domains or transitions")
		}
	}
	p.prepare = clonePreparation(prep)
	p.state = Prepared
	return nil
}

func (m *ActivationManager) Activate(version uint64, cert ActivationCertificate) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.record != nil && m.record.TransitionVersion == version {
		digest := activationCertificateDigest(cert)
		if bytes.Equal(m.record.ActivationDigest, digest[:]) {
			return nil
		}
		return errors.New("reconfig: conflicting activation certificate for durable transition version")
	}
	if existing, ok := m.committed[version]; ok {
		if activationEqual(existing, cert) {
			return nil // replay of the same certificate is idempotent
		}
		return errors.New("reconfig: conflicting activation certificate for transition version")
	}
	p, ok := m.pending[version]
	if !ok || p.state != Prepared {
		return errors.New("reconfig: transition is not prepared")
	}
	if cert.TransitionVersion != version || cert.OldConfigID != p.tx.OldConfigID || cert.NewConfigID != p.tx.NewConfigID {
		return errors.New("reconfig: activation certificate does not bind transition")
	}
	if !decisionCertificateEqual(cert.OldDecisionQC, p.tx.OldDecisionQC) {
		return errors.New("reconfig: activation does not carry the decided old-configuration QC")
	}
	if !cert.GBC.HasQuorum() || cert.GBC.ConfigID != p.tx.NewConfigID || !bytes.Equal(cert.GBC.Digest, p.gbc.Digest) || !bytes.Equal(cert.GBC.PayloadDigest, p.gbc.PayloadDigest) {
		return errors.New("reconfig: activation lacks the anchored GBC certificate")
	}
	if m.gbcValidator == nil || !m.gbcValidator(cert.GBC) {
		return errors.New("reconfig: activation GBC certificate is not committee-bound")
	}
	if !stateSyncCertificatesEqual(cert.StateSyncCertificates, p.prepare.StateSyncCertificates) || !bridgeEqual(cert.Bridge, p.prepare.Bridge) {
		return errors.New("reconfig: activation readiness does not match preparation")
	}
	if m.requireStateSyncV2 && m.stateSyncContextBuilder == nil {
		return errors.New("reconfig: production activation requires a state-sync authority context builder")
	}
	if !stateSyncCertificatesValidForModeWithAuthority(cert.StateSyncCertificates, p.tx, m.installed.Budget, m.stateSyncValidator, m.requireStateSyncV2, m.stateSyncContextBuilder) {
		return errors.New("reconfig: activation state-sync certificates failed re-verification")
	}
	if !handoffFenceMatchesActivation(cert.HandoffFence, p.tx, cert, m.requireStateSyncV2) || m.handoffValidator == nil || !m.handoffValidator(cert.HandoffFence, p.tx, m.installed.Budget) {
		return errors.New("reconfig: activation lacks a valid old-domain handoff fence quorum")
	}
	expectedBudget, budgetErr := UpdateCertifiedFaultBudget(m.installed.Budget, p.tx.OldMembers, p.tx.NewMembers, RetirementEvidence{
		DeploymentVersion: m.deploymentVersion,
		OldConfigID:       p.tx.OldConfigID,
		NewConfigID:       p.tx.NewConfigID,
		Certificates:      cert.IdentityRetirements,
		Verify:            m.retirementValidator,
	})
	if budgetErr != nil || !sameBudget(expectedBudget, cert.Budget) {
		return errors.New("reconfig: certified fault budget is not the authenticated transition recurrence")
	}
	if len(p.tx.NewMembers) < 3*cert.Budget.Value+1+1 {
		return errors.New("reconfig: successor violates certified 3f+1+delta safety bound")
	}
	if !bridgeValidFor(cert.Bridge, p.tx, m.installed.Budget, cert.Budget) {
		return errors.New("reconfig: joint bridge does not prove cross-configuration quorum intersection")
	}
	oldQuorum := len(p.tx.OldMembers) - m.installed.Budget.Value
	newQuorum := len(p.tx.NewMembers) - cert.Budget.Value
	if m.decisionValidator == nil || !m.decisionValidator(cert.Bridge.OldDecisionQC, p.tx.OldMembers, oldQuorum, false) || !m.decisionValidator(cert.Bridge.NewPrepareQC, p.tx.NewMembers, newQuorum, true) {
		return errors.New("reconfig: activation bridge signatures failed cryptographic re-verification")
	}
	nextInstalled := InstalledConfiguration{Version: version, ID: p.tx.NewConfigID, Domain: cert.Bridge.NewPrepareQC.Domain, Members: append([]uint64(nil), p.tx.NewMembers...), Budget: cloneBudget(cert.Budget)}
	if m.store != nil {
		record, err := activationRecordFromCertificate(cert, nextInstalled, m.requireStateSyncV2)
		if err != nil {
			return err
		}
		if err := m.store.CompareAndInstall(m.installed.Version, record); err != nil {
			return fmt.Errorf("reconfig: durable compare-and-install failed: %w", err)
		}
		copyRecord := cloneActivationRecord(record)
		m.record = &copyRecord
	}
	m.installed = nextInstalled
	p.cert = cloneActivationCert(cert)
	p.state = Installed
	m.committed[version] = cloneActivationCert(cert)
	return nil
}

func (m *ActivationManager) AbortPending(version uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[version]
	if !ok {
		return errors.New("reconfig: transition is not pending")
	}
	if p.state == Installed {
		return errors.New("reconfig: installed transition cannot be aborted")
	}
	p.state = AbortPending
	return nil
}

func (m *ActivationManager) State(version uint64) State {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.pending[version]; ok {
		return p.state
	}
	return Decided
}

func sameSet(left, right []uint64) bool {
	if len(setOf(left)) != len(setOf(right)) {
		return false
	}
	for id := range setOf(left) {
		if _, ok := setOf(right)[id]; !ok {
			return false
		}
	}
	return true
}

func hasOverlap(left, right []uint64) bool {
	r := setOf(right)
	for _, id := range left {
		if _, ok := r[id]; ok {
			return true
		}
	}
	return false
}

func hasQuorumOverlap(oldMembers, newMembers []uint64, oldBudget int) bool {
	if oldBudget < 0 {
		return false
	}
	oldSet := setOf(oldMembers)
	newSet := setOf(newMembers)
	overlap := 0
	for id := range oldSet {
		if _, ok := newSet[id]; ok {
			overlap++
		}
	}
	return overlap >= len(oldSet)-oldBudget
}

func cloneTransition(tx Transition) Transition {
	tx.OldMembers = append([]uint64(nil), tx.OldMembers...)
	tx.NewMembers = append([]uint64(nil), tx.NewMembers...)
	tx.OldDecisionQC = cloneDecisionCertificate(tx.OldDecisionQC)
	tx.AnchorPayloadDigest = append([]byte(nil), tx.AnchorPayloadDigest...)
	tx.StateSyncAuthorityContext.TransitionDigest = append([]byte(nil), tx.StateSyncAuthorityContext.TransitionDigest...)
	tx.StateSyncAuthorityContext.CommittedBlockHash = append([]byte(nil), tx.StateSyncAuthorityContext.CommittedBlockHash...)
	tx.StateSyncAuthorityContext.StateRoot = append([]byte(nil), tx.StateSyncAuthorityContext.StateRoot...)
	tx.StateSyncAuthorityContext.SnapshotDigest = append([]byte(nil), tx.StateSyncAuthorityContext.SnapshotDigest...)
	tx.StateSyncAuthorityContext.PredecessorPrefixDigest = append([]byte(nil), tx.StateSyncAuthorityContext.PredecessorPrefixDigest...)
	tx.StateSyncAuthorityContext.RequestID = append([]byte(nil), tx.StateSyncAuthorityContext.RequestID...)
	tx.StateSyncAuthorityContext.OldMembers = append([]uint64(nil), tx.StateSyncAuthorityContext.OldMembers...)
	return tx
}

func cloneGBCCert(c GBCCommitCertificate) GBCCommitCertificate {
	c.Digest = append([]byte(nil), c.Digest...)
	c.Payload = append([]byte(nil), c.Payload...)
	c.PayloadDigest = append([]byte(nil), c.PayloadDigest...)
	c.Signers = append([]uint64(nil), c.Signers...)
	if len(c.Signatures) > 0 {
		c.Signatures = make(map[uint64][]byte, len(c.Signatures))
		for id, sig := range c.Signatures {
			c.Signatures[id] = append([]byte(nil), sig...)
		}
	}
	c.TargetCommitteeDigest = append([]byte(nil), c.TargetCommitteeDigest...)
	return c
}

func clonePreparation(p Preparation) Preparation {
	p.StateSyncCertificates = cloneStateSyncCertificates(p.StateSyncCertificates)
	p.Bridge = cloneBridgeCertificate(p.Bridge)
	return p
}

func cloneActivationCert(c ActivationCertificate) ActivationCertificate {
	c.OldDecisionQC = cloneDecisionCertificate(c.OldDecisionQC)
	c.GBC = cloneGBCCert(c.GBC)
	c.HandoffFence = cloneHandoffFenceCertificate(c.HandoffFence)
	c.StateSyncCertificates = cloneStateSyncCertificates(c.StateSyncCertificates)
	c.Bridge = cloneBridgeCertificate(c.Bridge)
	c.Budget = cloneBudget(c.Budget)
	c.IdentityRetirements = cloneIdentityRetirementCertificates(c.IdentityRetirements)
	return c
}

func activationEqual(a, b ActivationCertificate) bool {
	return a.TransitionVersion == b.TransitionVersion &&
		a.OldConfigID == b.OldConfigID && a.NewConfigID == b.NewConfigID &&
		stateSyncCertificatesEqual(a.StateSyncCertificates, b.StateSyncCertificates) &&
		decisionCertificateEqual(a.OldDecisionQC, b.OldDecisionQC) &&
		bridgeEqual(a.Bridge, b.Bridge) &&
		bytes.Equal(a.GBC.Digest, b.GBC.Digest) &&
		bytes.Equal(a.GBC.Payload, b.GBC.Payload) &&
		bytes.Equal(a.GBC.PayloadDigest, b.GBC.PayloadDigest) &&
		handoffFenceCertificatesEqual(a.HandoffFence, b.HandoffFence) &&
		a.GBC.DeploymentVersion == b.GBC.DeploymentVersion &&
		a.GBC.Epoch == b.GBC.Epoch &&
		a.GBC.CommitteeVersion == b.GBC.CommitteeVersion &&
		a.GBC.MetadataHeight == b.GBC.MetadataHeight &&
		a.GBC.MetadataView == b.GBC.MetadataView &&
		a.GBC.EntryType == b.GBC.EntryType &&
		a.GBC.ConfigID == b.GBC.ConfigID &&
		a.GBC.Lane == b.GBC.Lane &&
		a.GBC.Genesis == b.GBC.Genesis &&
		sameSignatures(a.GBC.Signatures, b.GBC.Signatures) &&
		a.Budget.Value == b.Budget.Value &&
		a.Budget.Version == b.Budget.Version &&
		sameSet(a.Budget.ProvenByzantine, b.Budget.ProvenByzantine) &&
		sameRetirementCertificates(a.IdentityRetirements, b.IdentityRetirements)
}

func cloneStateSyncCertificates(certificates []types.StateSyncCertificate) []types.StateSyncCertificate {
	if len(certificates) == 0 {
		return nil
	}
	out := make([]types.StateSyncCertificate, len(certificates))
	for i, certificate := range certificates {
		out[i] = certificate
		out[i].StateRoot = append([]byte(nil), certificate.StateRoot...)
		out[i].SnapshotDigest = append([]byte(nil), certificate.SnapshotDigest...)
		out[i].TransitionDigest = append([]byte(nil), certificate.TransitionDigest...)
		out[i].TargetAcknowledgement.Signature = append([]byte(nil), certificate.TargetAcknowledgement.Signature...)
		out[i].Signatures = make([]types.DomainSignature, len(certificate.Signatures))
		for j, signature := range certificate.Signatures {
			out[i].Signatures[j] = signature
			out[i].Signatures[j].Signature = append([]byte(nil), signature.Signature...)
		}
		if certificate.V2 != nil {
			v2 := *certificate.V2
			v2.Statement = cloneStateSyncStatementV2(v2.Statement)
			v2.TargetAcknowledgement = cloneDomainSignature(v2.TargetAcknowledgement)
			v2.Signatures = cloneDomainSignatures(v2.Signatures)
			v2.Receipt = cloneStateSyncReceiptV2(v2.Receipt)
			out[i].V2 = &v2
		}
		if certificate.StatementV2 != nil {
			statement := cloneStateSyncStatementV2(*certificate.StatementV2)
			out[i].StatementV2 = &statement
		}
		if certificate.ReceiptV2 != nil {
			receipt := cloneStateSyncReceiptV2(*certificate.ReceiptV2)
			out[i].ReceiptV2 = &receipt
		}
	}
	return out
}

func cloneStateSyncStatementV2(statement types.StateSyncStatementV2) types.StateSyncStatementV2 {
	statement.TransitionDigest = append([]byte(nil), statement.TransitionDigest...)
	statement.CommittedBlockHash = append([]byte(nil), statement.CommittedBlockHash...)
	statement.StateRoot = append([]byte(nil), statement.StateRoot...)
	statement.SnapshotDigest = append([]byte(nil), statement.SnapshotDigest...)
	statement.PredecessorPrefixDigest = append([]byte(nil), statement.PredecessorPrefixDigest...)
	statement.RequestID = append([]byte(nil), statement.RequestID...)
	statement.BlockHash = append([]byte(nil), statement.BlockHash...)
	return statement
}

func cloneStateSyncReceiptV2(receipt types.StateSyncReceiptV2) types.StateSyncReceiptV2 {
	receipt.StatementDigest = append([]byte(nil), receipt.StatementDigest...)
	receipt.RequestID = append([]byte(nil), receipt.RequestID...)
	receipt.RecomputedStateRoot = append([]byte(nil), receipt.RecomputedStateRoot...)
	receipt.RecomputedSnapshotDigest = append([]byte(nil), receipt.RecomputedSnapshotDigest...)
	receipt.ReceiptDigest = append([]byte(nil), receipt.ReceiptDigest...)
	receipt.CertificateDigest = append([]byte(nil), receipt.CertificateDigest...)
	receipt.StateRoot = append([]byte(nil), receipt.StateRoot...)
	receipt.SnapshotDigest = append([]byte(nil), receipt.SnapshotDigest...)
	receipt.TargetAcknowledgement = cloneDomainSignature(receipt.TargetAcknowledgement)
	return receipt
}

type stateSyncCertificateView struct {
	transitionVersion       uint64
	oldConfigID             uint64
	newConfigID             uint64
	committedHeight         uint64
	committedBlockHash      []byte
	stateRoot               []byte
	snapshotDigest          []byte
	snapshotStart           uint64
	snapshotEnd             uint64
	predecessorPrefixDigest []byte
	requestID               []byte
	transitionDigest        []byte
	targetIdentity          uint64
	oldDomain               types.SigningDomain
	newDomain               types.SigningDomain
}

func stateSyncCertificateTargetIdentity(certificate types.StateSyncCertificate) uint64 {
	if view, err := stateSyncCertificateViewOf(certificate, true); err == nil {
		return view.targetIdentity
	}
	return certificate.TargetIdentity
}

func stateSyncCertificateViewOf(certificate types.StateSyncCertificate, requireV2 bool) (stateSyncCertificateView, error) {
	usingV2 := certificate.V2 != nil || certificate.StatementV2 != nil || certificate.ReceiptV2 != nil
	if usingV2 {
		v2, err := certificate.V2Certificate()
		if err != nil {
			return stateSyncCertificateView{}, err
		}
		if err := types.ValidateStateSyncCertificateV2Shape(v2); err != nil {
			return stateSyncCertificateView{}, err
		}
		statement := v2.Statement
		return stateSyncCertificateView{
			transitionVersion:       statement.TransitionVersion,
			oldConfigID:             statement.OldDomain.ConfigID,
			newConfigID:             statement.NewDomain.ConfigID,
			committedHeight:         statement.CommittedHeight,
			committedBlockHash:      append([]byte(nil), statement.CommittedBlockHash...),
			stateRoot:               statement.StateRoot,
			snapshotDigest:          statement.SnapshotDigest,
			snapshotStart:           statement.SnapshotStart,
			snapshotEnd:             statement.SnapshotEnd,
			predecessorPrefixDigest: append([]byte(nil), statement.PredecessorPrefixDigest...),
			requestID:               append([]byte(nil), statement.RequestID...),
			transitionDigest:        statement.TransitionDigest,
			targetIdentity:          statement.TargetIdentity,
			oldDomain:               statement.OldDomain,
			newDomain:               statement.NewDomain,
		}, nil
	}
	if requireV2 {
		return stateSyncCertificateView{}, errors.New("reconfig: production activation requires an explicit state-sync V2 certificate")
	}
	if err := types.ValidateStateSyncCertificateShape(certificate); err != nil {
		return stateSyncCertificateView{}, err
	}
	return stateSyncCertificateView{
		transitionVersion:       certificate.TransitionVersion,
		oldConfigID:             certificate.OldConfigID,
		newConfigID:             certificate.NewConfigID,
		committedHeight:         certificate.CommittedHeight,
		committedBlockHash:      nil,
		stateRoot:               certificate.StateRoot,
		snapshotDigest:          certificate.SnapshotDigest,
		snapshotStart:           0,
		snapshotEnd:             0,
		predecessorPrefixDigest: nil,
		requestID:               nil,
		transitionDigest:        certificate.TransitionDigest,
		targetIdentity:          certificate.TargetIdentity,
		oldDomain:               certificate.OldDomain,
		newDomain:               certificate.NewDomain,
	}, nil
}

func stateSyncCertificatesValid(certificates []types.StateSyncCertificate, tx Transition, budget CertifiedFaultBudget, validator func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool) bool {
	return stateSyncCertificatesValidForMode(certificates, tx, budget, validator, false)
}

func stateSyncCertificatesValidForMode(certificates []types.StateSyncCertificate, tx Transition, budget CertifiedFaultBudget, validator func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool, requireV2 bool) bool {
	return stateSyncCertificatesValidForModeWithAuthority(certificates, tx, budget, validator, requireV2, nil)
}

func certificateV2Statement(certificate types.StateSyncCertificate) types.StateSyncStatementV2 {
	v2, err := certificate.V2Certificate()
	if err != nil {
		return types.StateSyncStatementV2{}
	}
	return v2.Statement
}

func stateSyncCertificatesValidForModeWithAuthority(certificates []types.StateSyncCertificate, tx Transition, budget CertifiedFaultBudget, validator func(types.StateSyncCertificate, Transition, CertifiedFaultBudget) bool, requireV2 bool, contextBuilder StateSyncAuthorityContextBuilder) bool {
	if validator == nil || len(certificates) != len(tx.NewMembers) || len(certificates) == 0 {
		return false
	}
	expectedTransitionDigest := CanonicalTransitionDigest(tx)
	targets := make(map[uint64]struct{}, len(certificates))
	allowed := setOf(tx.NewMembers)
	var first *stateSyncCertificateView
	for i := range certificates {
		certificate := certificates[i]
		view, err := stateSyncCertificateViewOf(certificate, requireV2)
		if err != nil || view.transitionVersion != tx.Version || view.oldConfigID != tx.OldConfigID || view.newConfigID != tx.NewConfigID || view.oldDomain != tx.OldDecisionQC.Domain || view.committedHeight != tx.OldDecisionQC.Height || !bytes.Equal(view.transitionDigest, expectedTransitionDigest[:]) {
			return false
		}
		if _, ok := allowed[view.targetIdentity]; !ok {
			return false
		}
		if _, duplicate := targets[view.targetIdentity]; duplicate {
			return false
		}
		targets[view.targetIdentity] = struct{}{}
		if first == nil {
			first = &view
		} else if first.committedHeight != view.committedHeight || first.oldDomain != view.oldDomain || first.newDomain != view.newDomain ||
			!bytes.Equal(first.committedBlockHash, view.committedBlockHash) || !bytes.Equal(first.stateRoot, view.stateRoot) ||
			!bytes.Equal(first.snapshotDigest, view.snapshotDigest) || first.snapshotStart != view.snapshotStart ||
			first.snapshotEnd != view.snapshotEnd || !bytes.Equal(first.predecessorPrefixDigest, view.predecessorPrefixDigest) ||
			!bytes.Equal(first.requestID, view.requestID) || !bytes.Equal(first.transitionDigest, view.transitionDigest) {
			return false
		}
		if contextBuilder != nil {
			context, contextErr := contextBuilder(view.targetIdentity, tx, budget)
			if contextErr != nil {
				return false
			}
			expected, expectedErr := context.CanonicalStatement()
			if expectedErr != nil || !types.EqualStateSyncStatementV2(certificateV2Statement(certificate), expected) {
				return false
			}
		}
		if !validator(certificate, tx, budget) {
			return false
		}
	}
	return len(targets) == len(allowed)
}

func stateSyncCertificatesEqual(left, right []types.StateSyncCertificate) bool {
	if len(left) != len(right) {
		return false
	}
	byTarget := make(map[uint64][32]byte, len(left))
	for _, certificate := range left {
		target := stateSyncCertificateTargetIdentity(certificate)
		if _, duplicate := byTarget[target]; duplicate {
			return false
		}
		byTarget[target] = types.StateSyncCertificateDigest(certificate)
	}
	for _, certificate := range right {
		target := stateSyncCertificateTargetIdentity(certificate)
		digest, ok := byTarget[target]
		if !ok || digest != types.StateSyncCertificateDigest(certificate) {
			return false
		}
	}
	return true
}

func cloneIdentityRetirementCertificates(certificates []types.IdentityRetirementCertificate) []types.IdentityRetirementCertificate {
	if len(certificates) == 0 {
		return nil
	}
	out := make([]types.IdentityRetirementCertificate, len(certificates))
	for i, certificate := range certificates {
		out[i] = certificate
		out[i].EvidenceDigest = append([]byte(nil), certificate.EvidenceDigest...)
		out[i].Signature = append([]byte(nil), certificate.Signature...)
	}
	return out
}

func sameRetirementCertificates(left, right []types.IdentityRetirementCertificate) bool {
	if len(left) != len(right) {
		return false
	}
	byIdentity := make(map[uint64]types.IdentityRetirementCertificate, len(left))
	for _, certificate := range left {
		if _, duplicate := byIdentity[certificate.IdentityID]; duplicate {
			return false
		}
		byIdentity[certificate.IdentityID] = certificate
	}
	for _, certificate := range right {
		other, ok := byIdentity[certificate.IdentityID]
		if !ok || other.DeploymentVersion != certificate.DeploymentVersion || other.OldConfigID != certificate.OldConfigID || other.NewConfigID != certificate.NewConfigID || other.IssuerKeyID != certificate.IssuerKeyID || !bytes.Equal(other.EvidenceDigest, certificate.EvidenceDigest) || !bytes.Equal(other.Signature, certificate.Signature) {
			return false
		}
	}
	return true
}

func sameSignatures(a, b map[uint64][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for id, sig := range a {
		if !bytes.Equal(sig, b[id]) {
			return false
		}
	}
	return true
}

func cloneDecisionCertificate(c DecisionCertificate) DecisionCertificate {
	c.Digest = append([]byte(nil), c.Digest...)
	c.Signers = append([]uint64(nil), c.Signers...)
	c.Signatures = cloneDomainSignatures(c.Signatures)
	return c
}

func cloneBridgeCertificate(c BridgeCertificate) BridgeCertificate {
	c.TransitionDigest = append([]byte(nil), c.TransitionDigest...)
	c.LockDigest = append([]byte(nil), c.LockDigest...)
	c.OldDecisionQC = cloneDecisionCertificate(c.OldDecisionQC)
	c.NewPrepareQC = cloneDecisionCertificate(c.NewPrepareQC)
	c.CarryOverSigners = append([]uint64(nil), c.CarryOverSigners...)
	return c
}

func decisionCertificateEqual(a, b DecisionCertificate) bool {
	return a.ConfigID == b.ConfigID && a.Height == b.Height && a.Quorum == b.Quorum &&
		a.Domain == b.Domain && a.Purpose == b.Purpose && bytes.Equal(a.Digest, b.Digest) && sameSet(a.Signers, b.Signers) && sameDomainSignatures(a.Signatures, b.Signatures)
}

func cloneDomainSignatures(signatures []types.DomainSignature) []types.DomainSignature {
	out := make([]types.DomainSignature, len(signatures))
	for i, signature := range signatures {
		out[i] = signature
		out[i].Signature = append([]byte(nil), signature.Signature...)
	}
	return out
}

func sameDomainSignatures(left, right []types.DomainSignature) bool {
	if len(left) != len(right) {
		return false
	}
	byIdentity := make(map[uint64]types.DomainSignature, len(left))
	for _, signature := range left {
		if _, duplicate := byIdentity[signature.SignerID]; duplicate {
			return false
		}
		byIdentity[signature.SignerID] = signature
	}
	for _, signature := range right {
		other, ok := byIdentity[signature.SignerID]
		if !ok || other.Domain != signature.Domain || other.Purpose != signature.Purpose || !bytes.Equal(other.Signature, signature.Signature) {
			return false
		}
	}
	return true
}

func sameBudget(a, b CertifiedFaultBudget) bool {
	return a.Value == b.Value && a.Version == b.Version && sameSet(a.ProvenByzantine, b.ProvenByzantine)
}

// bridgePrepareValid checks the identity-bound portion that is available before
// the successor budget is fixed in the activation certificate.
func bridgePrepareValid(bridge BridgeCertificate, tx Transition, oldBudget CertifiedFaultBudget) bool {
	transitionDigest := CanonicalTransitionDigest(tx)
	if bridge.TransitionVersion != tx.Version || bridge.OldConfigID != tx.OldConfigID || bridge.NewConfigID != tx.NewConfigID || len(bridge.TransitionDigest) != sha256.Size || !bytes.Equal(bridge.TransitionDigest, transitionDigest[:]) || len(bridge.LockDigest) != sha256.Size || !bytes.Equal(bridge.LockDigest, bridge.OldDecisionQC.Digest) {
		return false
	}
	oldQuorum := len(tx.OldMembers) - oldBudget.Value
	if bridge.OldQuorum != oldQuorum || !decisionCertificateEqual(bridge.OldDecisionQC, tx.OldDecisionQC) ||
		!bridge.OldDecisionQC.ValidFor(tx.OldConfigID, tx.OldMembers, oldQuorum) {
		return false
	}
	if bridge.OldDecisionQC.Purpose != types.SigningPurposeQC || bridge.NewPrepareQC.Purpose != types.SigningPurposeBridge || bridge.NewPrepareQC.ConfigID != tx.NewConfigID || bridge.NewPrepareQC.Height == 0 || !bytes.Equal(bridge.NewPrepareQC.Digest, transitionDigest[:]) || bridge.NewPrepareQC.Quorum <= 0 || !bridge.NewPrepareQC.ValidFor(tx.NewConfigID, tx.NewMembers, bridge.NewPrepareQC.Quorum) {
		return false
	}
	if !bridge.NewPrepareQC.Domain.IsSuccessorOf(bridge.OldDecisionQC.Domain) || len(bridge.CarryOverSigners) == 0 || len(setOf(bridge.CarryOverSigners)) != len(bridge.CarryOverSigners) {
		return false
	}
	return signerSetSubset(bridge.CarryOverSigners, tx.OldMembers) &&
		signerSetSubset(bridge.CarryOverSigners, tx.NewMembers) &&
		signerSetSubset(bridge.CarryOverSigners, bridge.OldDecisionQC.Signers) &&
		signerSetSubset(bridge.CarryOverSigners, bridge.NewPrepareQC.Signers) &&
		len(bridge.CarryOverSigners) > oldBudget.Value
}

// bridgeValidFor is the final joint-certificate check.  The strict
// |H_bridge| > b_old+b_new condition is what prevents adversarial timing from
// selecting an overlap whose honest identity disappears at the boundary.
func bridgeValidFor(bridge BridgeCertificate, tx Transition, oldBudget, newBudget CertifiedFaultBudget) bool {
	if !bridgePrepareValid(bridge, tx, oldBudget) {
		return false
	}
	newQuorum := len(tx.NewMembers) - newBudget.Value
	if newQuorum <= 0 || bridge.NewQuorum != newQuorum || len(bridge.LockDigest) != sha256.Size || !bytes.Equal(bridge.LockDigest, bridge.OldDecisionQC.Digest) || !bridge.NewPrepareQC.ValidFor(tx.NewConfigID, tx.NewMembers, newQuorum) {
		return false
	}
	return len(bridge.CarryOverSigners) > oldBudget.Value+newBudget.Value
}

func bridgeEqual(a, b BridgeCertificate) bool {
	return a.TransitionVersion == b.TransitionVersion &&
		a.OldConfigID == b.OldConfigID && a.NewConfigID == b.NewConfigID &&
		a.OldQuorum == b.OldQuorum && a.NewQuorum == b.NewQuorum &&
		bytes.Equal(a.TransitionDigest, b.TransitionDigest) && bytes.Equal(a.LockDigest, b.LockDigest) && sameSet(a.CarryOverSigners, b.CarryOverSigners) &&
		decisionCertificateEqual(a.OldDecisionQC, b.OldDecisionQC) &&
		decisionCertificateEqual(a.NewPrepareQC, b.NewPrepareQC)
}

func signerSetSubset(signers, members []uint64) bool {
	allowed := setOf(members)
	seen := make(map[uint64]struct{}, len(signers))
	for _, id := range signers {
		if _, ok := allowed[id]; !ok {
			return false
		}
		if _, duplicate := seen[id]; duplicate {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}
