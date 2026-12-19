package gbc

import (
	"crypto/ed25519"
	"errors"

	"evolvbft/evolvbft/types"
)

// Verify against the original committee, including retired domains. These
// are historical certificates, not a request to create a new voting right.
func (n *Node) verifyOriginalPreparedEntry(entry Entry) error {
	domain := types.SigningDomain{DeploymentVersion: entry.DeploymentVersion, ConfigID: entry.CommitteeVersion, Epoch: entry.Epoch, Lane: entry.Lane}
	for _, committee := range n.committeeHistory {
		if committee.Version != entry.CommitteeVersion {
			continue
		}
		if domain.Validate() != nil || entry.Lane != GBCLane || entry.DeploymentVersion != n.config.DeploymentVersion || entry.Epoch != n.config.Epoch {
			break
		}
		digest := digestForEntry(entry)
		payload, err := types.DomainSigningBytes(domain, types.SigningPurposeGBCPrepare, digest[:])
		if err != nil {
			return err
		}
		seen := map[uint64]bool{}
		for _, att := range entry.Attestations {
			key := committee.PublicKeys[att.SignerID]
			if att.Phase != AttestationPrepare || seen[att.SignerID] || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, payload, att.Signature) {
				return errors.New("gbc: invalid original prepared certificate")
			}
			seen[att.SignerID] = true
		}
		if len(seen) >= committee.Quorum {
			return nil
		}
	}
	return errors.New("gbc: original prepared certificate lacks its original quorum")
}

// Only callers that already verified the target view's complete timeout
// certificate and selected its maximum may use this comparison. Version six
// permits the paper's strictly higher prepared evidence; legacy behavior is
// retained. Equal-view conflicts, lower evidence and bottom never unlock.
func (n *Node) originalPreparedCarryAllowed(local, selected *Entry) bool {
	if local == nil || selected == nil || selected.View < local.View {
		return false
	}
	if samePreparedValue(local, selected) {
		return true
	}
	return n.originalEvidence != nil && selected.View > local.View && n.verifyOriginalPreparedEntry(*selected) == nil
}

func (n *Node) restoreOriginalPreparedHistory(state NodeState) error {
	for _, entry := range state.OriginalPreparedHistory {
		if n.verifyOriginalPreparedEntry(entry) != nil {
			return errors.New("gbc: invalid complete original prepared history")
		}
		digest := digestForEntry(entry)
		if _, duplicate := n.preparedEvidence[digest]; duplicate {
			return errors.New("gbc: duplicate original prepared history")
		}
		n.preparedEvidence[digest] = cloneEntry(entry)
	}
	if state.CurrentView == 0 && state.OriginalEntrySelection != nil {
		return errors.New("gbc: initial view has an entry selection")
	}
	return nil
}
