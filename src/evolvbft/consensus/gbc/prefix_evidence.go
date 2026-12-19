package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// DurablePrefixEvidenceVerifier returns a verifier rooted in this node's
// durable GBC state.  The returned callback deliberately reloads the state
// store on every invocation; a prefix read at construction time is not fresh
// authority for a later identity-retirement decision.
func (n *Node) DurablePrefixEvidenceVerifier() reconfig.GBCPrefixEvidenceVerifier {
	if n == nil {
		return nil
	}
	return func(evidence reconfig.CertifiedGBCPrefixEvidence, retirement types.IdentityRetirementCertificate) error {
		return n.VerifyCertifiedGBCPrefixEvidence(evidence, retirement)
	}
}

// VerifyFreshGBCPrefixForTransition derives the verifier-owned prefix tuple
// from the currently durable GBC log and checks the retirement certificate
// against the matching committed membership entry.  Unlike the transport
// evidence callback, this method does not accept a caller-supplied prefix
// object: the only candidate it constructs is obtained from a fresh durable
// reload and an entry whose canonical transition digest matches transition.
// It is used by the runtime authority boundary for global retirements, where
// accepting a cached or operator-selected prefix would re-open the eviction
// attack this verifier is intended to close.
func (n *Node) VerifyFreshGBCPrefixForTransition(transition reconfig.Transition, retirement types.IdentityRetirementCertificate) error {
	if n == nil {
		return errors.New("gbc: nil node while deriving durable transition prefix")
	}
	if n.stateStore == nil {
		return errors.New("gbc: durable transition prefix requires a state store")
	}
	if transition.Version == 0 || transition.NewConfigID <= transition.OldConfigID || len(transition.OldMembers) == 0 || len(transition.NewMembers) == 0 {
		return errors.New("gbc: transition prefix request is incomplete")
	}
	transitionDigest := reconfig.CanonicalTransitionDigest(transition)
	durable, err := n.stateStore.Load()
	if err != nil {
		return fmt.Errorf("gbc: reload durable state for transition prefix: %w", err)
	}
	if durable == nil {
		return errors.New("gbc: durable transition prefix has no persisted state")
	}

	n.mu.Lock()
	if n.persistenceErr != nil {
		err := fmt.Errorf("gbc: live GBC state is not durable: %w", n.persistenceErr)
		n.mu.Unlock()
		return err
	}
	if err := n.validateDurablePrefixIdentityLocked(*durable); err != nil {
		n.mu.Unlock()
		return err
	}
	liveEntries := n.log.Entries()
	if !reflect.DeepEqual(liveEntries, durable.CommittedEntries) {
		n.mu.Unlock()
		return errors.New("gbc: durable GBC prefix disagrees with the live committed log")
	}
	prefixHeight, prefixDigest, err := CommittedPrefixDigest(durable.CommittedEntries)
	if err != nil {
		n.mu.Unlock()
		return fmt.Errorf("gbc: recompute durable transition prefix: %w", err)
	}
	var candidate *reconfig.CertifiedGBCPrefixEvidence
	for _, entry := range durable.CommittedEntries {
		if entry.Type != EntryMembership {
			continue
		}
		var payload reconfig.MembershipTransitionPayload
		decoder := json.NewDecoder(bytes.NewReader(entry.Payload))
		decoder.DisallowUnknownFields()
		if decodeErr := decoder.Decode(&payload); decodeErr != nil {
			continue
		}
		var trailing any
		if trailingErr := decoder.Decode(&trailing); trailingErr != io.EOF {
			continue
		}
		if payload.TransitionVersion != transition.NewConfigID || payload.OldConfigID != transition.OldConfigID || payload.NewConfigID != transition.NewConfigID || !bytes.Equal(payload.TransitionDigest, transitionDigest[:]) {
			continue
		}
		certificate, certErr := n.log.CommitCertificate(entry.Height, transition.NewConfigID)
		if certErr != nil {
			continue
		}
		candidateValue := reconfig.CertifiedGBCPrefixEvidence{
			Version:               1,
			DeploymentVersion:     entry.DeploymentVersion,
			OldConfigID:           transition.OldConfigID,
			NewConfigID:           transition.NewConfigID,
			TransitionDigest:      append([]byte(nil), transitionDigest[:]...),
			PrefixHeight:          prefixHeight,
			PrefixDigest:          append([]byte(nil), prefixDigest[:]...),
			CommitteeVersion:      entry.CommitteeVersion,
			CommitteeDomain:       types.SigningDomain{DeploymentVersion: entry.DeploymentVersion, ConfigID: entry.CommitteeVersion, Epoch: entry.Epoch, Lane: entry.Lane},
			RetirementEntryDigest: append([]byte(nil), certificate.Digest...),
		}
		candidate = &candidateValue
		break
	}
	n.mu.Unlock()
	if candidate == nil {
		return errors.New("gbc: durable prefix has no committed membership entry for the requested transition")
	}
	return n.VerifyCertifiedGBCPrefixEvidence(*candidate, retirement)
}

// VerifyCertifiedGBCPrefixEvidence verifies the complete evidence tuple
// against a newly loaded durable prefix.  It is intentionally stricter than a
// cached-prefix comparison:
//
//   - the durable state must have the same node/deployment/epoch/committee
//     identity as the live node;
//   - the entire committed prefix must equal the live append-only log;
//   - every committed entry must still carry a valid committee quorum; and
//   - the retirement evidence digest must identify an actual committed
//     membership entry whose transition digest matches the requested change.
//
// A mismatch returns an error and never mutates the node or the caller-owned
// evidence.  This method does not verify the deployment authority signature on
// the retirement certificate; that check remains the responsibility of the
// independent deployment-fault authority validator.
func (n *Node) VerifyCertifiedGBCPrefixEvidence(evidence reconfig.CertifiedGBCPrefixEvidence, retirement types.IdentityRetirementCertificate) error {
	if n == nil {
		return errors.New("gbc: nil node while verifying durable prefix evidence")
	}
	if n.stateStore == nil {
		return errors.New("gbc: durable prefix evidence requires a state store")
	}
	if err := evidence.ValidateFor(evidence.DeploymentVersion, evidence.OldConfigID, evidence.NewConfigID, evidence.TransitionDigest); err != nil {
		return err
	}
	if retirement.DeploymentVersion != evidence.DeploymentVersion || retirement.OldConfigID != evidence.OldConfigID || retirement.NewConfigID != evidence.NewConfigID {
		return errors.New("gbc: retirement certificate is bound to another deployment/configuration")
	}

	// Load before taking the node lock.  A concurrent commit after this read
	// makes the subsequent live/durable comparison fail closed instead of
	// allowing a stale prefix to authorize an identity change.
	durable, err := n.stateStore.Load()
	if err != nil {
		return fmt.Errorf("gbc: reload durable state for prefix evidence: %w", err)
	}
	if durable == nil {
		return errors.New("gbc: durable prefix evidence has no persisted state")
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.persistenceErr != nil {
		return fmt.Errorf("gbc: live GBC state is not durable: %w", n.persistenceErr)
	}
	if err := n.validateDurablePrefixIdentityLocked(*durable); err != nil {
		return err
	}
	liveEntries := n.log.Entries()
	if !reflect.DeepEqual(liveEntries, durable.CommittedEntries) {
		return errors.New("gbc: durable GBC prefix disagrees with the live committed log")
	}
	prefixHeight, prefixDigest, err := CommittedPrefixDigest(durable.CommittedEntries)
	if err != nil {
		return fmt.Errorf("gbc: recompute durable GBC prefix: %w", err)
	}
	if evidence.PrefixHeight != prefixHeight || !bytes.Equal(evidence.PrefixDigest, prefixDigest[:]) {
		return errors.New("gbc: certified GBC prefix is stale or has a substituted digest")
	}

	// Validate every durable entry, not just the entry named by the retirement
	// digest.  Otherwise an attacker could retain a valid tail while replacing
	// an earlier quorum-certified frame and recompute a caller-controlled root.
	for _, entry := range durable.CommittedEntries {
		certificate, certErr := n.log.CommitCertificate(entry.Height, evidence.NewConfigID)
		if certErr != nil {
			return fmt.Errorf("gbc: durable committed entry %d lacks a valid quorum certificate: %w", entry.Height, certErr)
		}
		if err := n.log.VerifyEntry(entry, true); err != nil {
			return fmt.Errorf("gbc: durable committed entry %d failed quorum verification: %w", entry.Height, err)
		}
		if entry.Type != EntryMembership || !bytes.Equal(certificate.PayloadDigest, prefixPayloadDigest(entry.Payload)) {
			continue
		}
		if err := verifyMembershipRetirementEntry(entry, evidence); err != nil {
			// A valid but unrelated membership entry is not the retirement fact
			// named by this certificate. Continue searching the prefix; malformed
			// payloads are handled by the log certificate check and are not an
			// authority match.
			continue
		}
		candidate := reconfig.CertifiedGBCPrefixEvidence{
			Version:               evidence.Version,
			DeploymentVersion:     evidence.DeploymentVersion,
			OldConfigID:           evidence.OldConfigID,
			NewConfigID:           evidence.NewConfigID,
			TransitionDigest:      append([]byte(nil), evidence.TransitionDigest...),
			PrefixHeight:          prefixHeight,
			PrefixDigest:          append([]byte(nil), prefixDigest[:]...),
			CommitteeVersion:      entry.CommitteeVersion,
			CommitteeDomain:       types.SigningDomain{DeploymentVersion: entry.DeploymentVersion, ConfigID: entry.CommitteeVersion, Epoch: entry.Epoch, Lane: entry.Lane},
			RetirementEntryDigest: append([]byte(nil), certificate.Digest...),
		}
		if err := candidate.ValidateFor(evidence.DeploymentVersion, evidence.OldConfigID, evidence.NewConfigID, evidence.TransitionDigest); err != nil {
			return fmt.Errorf("gbc: committed retirement entry %d has invalid signing domain: %w", entry.Height, err)
		}
		if candidate.CommitteeVersion != evidence.CommitteeVersion || candidate.CommitteeDomain != evidence.CommitteeDomain {
			return errors.New("gbc: certified GBC prefix committee domain does not match the committed retirement entry")
		}
		expectedEvidenceDigest := candidate.RetirementEvidenceDigest(retirement.IdentityID)
		if bytes.Equal(retirement.EvidenceDigest, expectedEvidenceDigest[:]) {
			if !bytes.Equal(evidence.RetirementEntryDigest, certificate.Digest) {
				return errors.New("gbc: certified retirement entry digest does not identify the committed entry")
			}
			if err := verifyMembershipRetirementEntry(entry, candidate); err != nil {
				return fmt.Errorf("gbc: committed retirement entry %d is not bound to the transition: %w", entry.Height, err)
			}
			return nil
		}
	}
	return errors.New("gbc: durable GBC prefix contains no certified retirement entry bound to the evidence")
}

// validateDurablePrefixIdentityLocked checks the fields which are not part of
// CommittedPrefixDigest but are needed to prevent a state file from another
// node, deployment, epoch, or committee history being reused as fresh proof.
func (n *Node) validateDurablePrefixIdentityLocked(state NodeState) error {
	if state.FormatVersion != gbcNodeStateFormatVersion {
		return fmt.Errorf("gbc: durable prefix has unsupported state format %d", state.FormatVersion)
	}
	if state.NodeID != n.config.NodeID || state.DeploymentVersion != n.config.DeploymentVersion || state.Epoch != n.config.Epoch {
		return errors.New("gbc: durable prefix state identity does not match the live node")
	}
	if n.committee == nil || len(state.Committees) == 0 || state.CurrentCommitteeVersion != n.committee.Version {
		return errors.New("gbc: durable prefix has no matching current committee")
	}
	if len(state.Committees) != len(n.committeeHistory) {
		return errors.New("gbc: durable prefix committee history is stale or incomplete")
	}
	for index, current := range n.committeeHistory {
		persisted, err := persistedCommitteeFromConfig(current)
		if err != nil || !persistedCommitteesEqual(persisted, state.Committees[index]) {
			return errors.New("gbc: durable prefix committee history does not match the live authority")
		}
	}
	return nil
}

func prefixPayloadDigest(payload []byte) []byte {
	// Keep this tiny helper local so the evidence verifier can compare the
	// certificate's payload digest without retaining a mutable array alias.
	digest := sha256.Sum256(payload)
	return digest[:]
}

func verifyMembershipRetirementEntry(entry Entry, evidence reconfig.CertifiedGBCPrefixEvidence) error {
	var payload reconfig.MembershipTransitionPayload
	decoder := json.NewDecoder(bytes.NewReader(entry.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return fmt.Errorf("decode membership payload: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode trailing membership payload: %w", err)
	} else if err == nil {
		return errors.New("membership payload has trailing JSON")
	}
	if payload.TransitionVersion != evidence.NewConfigID || payload.OldConfigID != evidence.OldConfigID || payload.NewConfigID != evidence.NewConfigID || !bytes.Equal(payload.TransitionDigest, evidence.TransitionDigest) {
		return errors.New("membership payload does not bind the requested transition")
	}
	return nil
}
