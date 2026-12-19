package gbc

// EntryType identifies the semantic class carried by the GBC log.
type EntryType string

const (
	EntryQC                EntryType = "qc"
	EntryCheckpoint        EntryType = "checkpoint"
	EntryPolicyUpdate      EntryType = "policy_update"
	EntryMembership        EntryType = "membership"
	EntryTrust             EntryType = "trust"          // cross-instance trust reports (Limitation i defense)
	EntryConfigVersion     EntryType = "config_version" // versioned adaptive config with reversible rollback (§III-D)
	EntryCommitteeRotation EntryType = "committee_rotation"
	EntryMigrationV3       EntryType = "migration_evidence_v3"
)

// AttestationPhase separates prepare votes from commit votes.  Phase zero is
// accepted as a legacy prepare vote by compatibility-only log paths; certified
// runtime nodes always emit an explicit phase.
type AttestationPhase uint8

const (
	AttestationLegacy  AttestationPhase = 0
	AttestationPrepare AttestationPhase = 1
	AttestationCommit  AttestationPhase = 2
)

// Attestation is a signature from one independent GBC committee member.
type Attestation struct {
	SignerID  uint64 // GBC committee identity
	Phase     AttestationPhase
	Signature []byte // Ed25519 or threshold signature over a phase-separated entry digest
}

// Entry is one record in the GBC append-only log.
// When Attestations contains the configured committee quorum of valid
// signatures, property G4 holds.  For the minimum n=3f+1 committee this is
// 2f+1; enlarged committees use n-f.
type Entry struct {
	Height            uint64
	View              uint64
	DeploymentVersion uint64
	Epoch             uint64
	Type              EntryType
	Payload           []byte
	Attestations      []Attestation // prepare certificate
	// CommitAttestations is a second, phase-separated quorum.  A certified
	// runtime entry is final only after both the prepare and commit quorums are
	// present; this extra phase supplies the lock evidence required by a safe
	// Byzantine-primary view change.
	CommitAttestations []Attestation
	// CommitteeVersion and Lane bind safety-critical metadata to the
	// independent GBC committee. Legacy entries leave these fields at zero.
	CommitteeVersion uint64
	Lane             uint64
}

// QuorumSize returns the legacy count-only quorum (2f+1 for the largest
// fault bound implied by n). Explicit GBC committees use
// CommitteeQuorumSize instead so enlarged committees retain n-f intersection.
func QuorumSize(numMembers int) int {
	if numMembers <= 0 {
		return 0
	}
	f := (numMembers - 1) / 3
	return 2*f + 1
}

// CommitteeQuorumSize returns n-f for an explicitly configured committee.
// The committee must satisfy n >= 3f+1; otherwise no safe quorum exists.
func CommitteeQuorumSize(numMembers, faults int) int {
	if numMembers <= 0 || faults < 0 || numMembers < 3*faults+1 {
		return 0
	}
	return numMembers - faults
}

// HasQuorum returns true if the entry carries at least the legacy
// QuorumSize(numMembers) distinct attestations. Certified runtime paths use
// HasQuorumRequired with the explicit committee quorum.
func (e Entry) HasQuorum(numMembers int) bool {
	return e.HasQuorumRequired(QuorumSize(numMembers))
}

// HasQuorumRequired checks a caller-supplied committee quorum. Keeping this
// separate from HasQuorum prevents an enlarged GBC committee from silently
// falling back to the legacy 2f+1 calculation.
func (e Entry) HasQuorumRequired(needed int) bool {
	return attestationsHaveQuorum(e.Attestations, needed)
}

// HasCommitQuorumRequired checks the phase-separated finality quorum.
func (e Entry) HasCommitQuorumRequired(needed int) bool {
	return attestationsHaveQuorum(e.CommitAttestations, needed)
}

func attestationsHaveQuorum(attestations []Attestation, needed int) bool {
	if needed <= 0 {
		return false
	}
	if len(attestations) < needed {
		return false
	}
	// Count distinct signers
	seen := make(map[uint64]bool, len(attestations))
	for _, att := range attestations {
		seen[att.SignerID] = true
	}
	return len(seen) >= needed
}
