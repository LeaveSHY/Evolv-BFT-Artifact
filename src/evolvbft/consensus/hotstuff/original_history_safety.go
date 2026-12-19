package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// Binding is permitted only before this domain's first original reservation.
// It does not import or rewrite any prior domain or legacy signing history.
type originalHistoryBindingStore interface {
	BindOriginalHistoryV3(types.SigningDomain, []byte) error
}

func pristineOriginalHistoryDomain(state ConsensusSafetyState) bool {
	return state.HighestSignedVote == nil && state.HighestSignedProposal == nil && state.HighestSignedTimeout == nil && state.HighestSignedNewView == nil && len(state.NewViewNotifications) == 0 && state.HighQC != nil && state.LockedQC != nil && state.CommitQC != nil && state.HighQC.GetViewID().IsZero() && state.LockedQC.GetViewID().IsZero() && state.CommitQC.GetViewID().IsZero() && state.LastCommittedHeight == state.CertifiedAnchorHeight
}

func originalHistoryBoundState(current *ConsensusSafetyState, domain types.SigningDomain, binding []byte) (ConsensusSafetyState, bool, error) {
	if current == nil || current.Domain != domain || len(binding) != sha256.Size {
		return ConsensusSafetyState{}, false, ErrBatchContract
	}
	if len(current.OriginalHistory) != 0 {
		if !bytes.Equal(current.OriginalHistory, binding) {
			return ConsensusSafetyState{}, false, ErrBatchContract
		}
		return *current, false, nil
	}
	if !pristineOriginalHistoryDomain(*current) {
		return ConsensusSafetyState{}, false, errors.New("original history: existing domain cannot be upgraded")
	}
	next := cloneConsensusSafetyState(*current)
	next.FormatVersion = originalHistorySafetyFormatVersion
	next.OriginalHistory = bytes.Clone(binding)
	return next, true, nil
}

func (s *MemoryConsensusSafetyStore) BindOriginalHistoryV3(domain types.SigningDomain, binding []byte) error {
	if s == nil {
		return ErrBatchContract
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next, changed, err := originalHistoryBoundState(s.latestLocked(), domain, binding)
	if err != nil || !changed {
		return err
	}
	return s.appendLocked(next)
}

func (s *FileConsensusSafetyStore) BindOriginalHistoryV3(domain types.SigningDomain, binding []byte) error {
	return s.withLockedJournal(func() error {
		var current *ConsensusSafetyState
		if len(s.history) != 0 {
			current = &s.history[len(s.history)-1]
		}
		next, changed, err := originalHistoryBoundState(current, domain, binding)
		if err != nil || !changed {
			return err
		}
		return s.appendLocked(next)
	})
}

func (h *OriginalConsensusHistory) binding() []byte {
	return reconfig.MigrationDigest("original-consensus-origin/v3", struct {
		Node     uint64
		Domain   types.SigningDomain
		Contract []byte
	}{h.node, h.domain, h.contract})
}

func (h *OriginalConsensusHistory) validateSafety(state ConsensusSafetyState) error {
	if h == nil || state.NodeID != h.node || state.Domain != h.domain || !bytes.Equal(state.OriginalHistory, h.binding()) {
		return ErrBatchContract
	}
	records, err := h.Records()
	if err != nil {
		return err
	}
	for _, saved := range []*DurableSignedStatement{state.HighestSignedVote, state.HighestSignedProposal, state.HighestSignedTimeout, state.HighestSignedNewView} {
		if saved == nil {
			continue
		}
		found := false
		for _, record := range records {
			if record.Kind != "reservation" || record.Purpose != saved.Purpose || !record.View.Equal(saved.GetViewID()) {
				continue
			}
			d := sha256.Sum256(record.Payload)
			if bytes.Equal(d[:], saved.PayloadDigest) {
				found = true
			}
		}
		if !found {
			return errors.New("original history: safety reservation has no original record")
		}
	}
	return nil
}
