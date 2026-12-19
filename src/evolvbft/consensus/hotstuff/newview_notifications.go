package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"evolvbft/evolvbft/types"
)

type NewViewNotificationKind string

const (
	NewViewQCNotification NewViewNotificationKind = "qc"
	NewViewTCNotification NewViewNotificationKind = "tc"
)

var ErrStaleNewViewNotification = errors.New("hotstuff: stale new-view notification")
var ErrConflictingNewViewNotification = errors.New("hotstuff: conflicting new-view notification")
var ErrInvalidNewViewNotification = errors.New("hotstuff: invalid new-view notification")

// Every finite prefix has a finite list, without a capacity-based eviction.
// Publication success, higher views and local progress never remove an item.
// SigningInput is immutable after Prepare; SignedWire is the first complete
// product saved after signature validation. It is never encoded again to retry.
type DurableNewViewNotification struct {
	Kind          NewViewNotificationKind `json:"kind"`
	ViewID        types.ViewID            `json:"view_id"`
	SigningInput  []byte                  `json:"signing_input"`
	PayloadDigest []byte                  `json:"payload_digest"`
	SignedWire    []byte                  `json:"signed_wire,omitempty"`
}

// This supplements the existing safety store, not a second journal. The
// evidence kind is derived from the message, never supplied by the caller.
type ConsensusNotificationStore interface {
	AdvanceQCsWithNotification(types.SigningDomain, *types.QuorumCertificate, *types.QuorumCertificate, *types.QuorumCertificate, uint64, *types.Message) error
	PrepareNewViewNotification(*types.Message) (*DurableNewViewNotification, error)
	CompleteNewViewNotification([]byte, *verifiedNewViewProduct) (*DurableNewViewNotification, error)
	NewViewNotifications(types.SigningDomain) ([]*DurableNewViewNotification, error)
}

func advanceQCsWithNotification(state ConsensusSafetyState, domain types.SigningDomain,
	high, locked, committed *types.QuorumCertificate, height uint64, message *types.Message) (ConsensusSafetyState, bool, error) {
	if !state.Domain.Equal(domain) || message == nil || message.QC == nil || message.TC != nil {
		return state, false, ErrInvalidNewViewNotification
	}
	next, changed, err := advanceQCsInState(state, high, locked, committed, height)
	if err != nil {
		return state, false, err
	}
	prepared, _, retained, err := prepareNewViewNotification(next, message)
	if err != nil {
		return state, false, err
	}
	return prepared, changed || retained, nil
}

func (s *MemoryConsensusSafetyStore) AdvanceQCsWithNotification(domain types.SigningDomain,
	high, locked, committed *types.QuorumCertificate, height uint64, message *types.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.latestLocked()
	if current == nil {
		return errors.New("hotstuff: notification safety state is unavailable")
	}
	next, changed, err := advanceQCsWithNotification(*current, domain, high, locked, committed, height, message)
	if err == nil && changed {
		err = s.appendLocked(next)
	}
	return err
}

func (s *FileConsensusSafetyStore) AdvanceQCsWithNotification(domain types.SigningDomain,
	high, locked, committed *types.QuorumCertificate, height uint64, message *types.Message) error {
	return s.withLockedJournalMode(false, func() error {
		current := s.latestLocked()
		if current == nil {
			return errors.New("hotstuff: notification safety state is unavailable")
		}
		next, changed, err := advanceQCsWithNotification(*current, domain, high, locked, committed, height, message)
		if err != nil || !changed {
			return err
		}
		return s.appendLocked(next)
	})
}

// Only Engine's actual signature verifier creates a product capability.
// Exact-wire matching prevents it being used with a changed cached message.
type verifiedNewViewProduct struct{ wire []byte }

func newViewNotificationKind(message *types.Message) (NewViewNotificationKind, error) {
	if message == nil || message.Type != types.MsgNewView || message.GetViewID().IsZero() {
		return "", ErrInvalidNewViewNotification
	}
	if message.QC != nil && message.TC == nil {
		return NewViewQCNotification, nil
	}
	if message.TC != nil && message.QC == nil {
		return NewViewTCNotification, nil
	}
	return "", ErrInvalidNewViewNotification
}

func notificationDomain(message *types.Message) types.SigningDomain {
	return types.SigningDomain{DeploymentVersion: message.DeploymentVersion,
		Epoch: message.Epoch, ConfigID: message.ConfigID, Lane: message.Lane}
}

func cloneNewViewNotification(record *DurableNewViewNotification) *DurableNewViewNotification {
	if record == nil {
		return nil
	}
	copyRecord := *record
	copyRecord.SigningInput = append([]byte(nil), record.SigningInput...)
	copyRecord.PayloadDigest = append([]byte(nil), record.PayloadDigest...)
	copyRecord.SignedWire = append([]byte(nil), record.SignedWire...)
	return &copyRecord
}

func cloneNewViewNotifications(records []*DurableNewViewNotification) []*DurableNewViewNotification {
	if records == nil {
		return nil
	}
	result := make([]*DurableNewViewNotification, len(records))
	for index, record := range records {
		result[index] = cloneNewViewNotification(record)
	}
	return result
}

func newViewNotificationMessage(record *DurableNewViewNotification) (*types.Message, error) {
	if record == nil {
		return nil, ErrInvalidNewViewNotification
	}
	if len(record.SignedWire) != 0 {
		return types.DecodeMessage(record.SignedWire)
	}
	var message types.Message
	if err := json.Unmarshal(record.SigningInput, &message); err != nil {
		return nil, err
	}
	return &message, nil
}

func validateNewViewNotification(record *DurableNewViewNotification, state ConsensusSafetyState) error {
	if record == nil || record.ViewID.IsZero() || len(record.SigningInput) == 0 {
		return ErrInvalidNewViewNotification
	}
	sum := sha256.Sum256(record.SigningInput)
	if !bytes.Equal(sum[:], record.PayloadDigest) {
		return fmt.Errorf("%w: retained input digest", ErrInvalidNewViewNotification)
	}
	var prepared types.Message
	if err := json.Unmarshal(record.SigningInput, &prepared); err != nil {
		return err
	}
	input, err := prepared.SigningBytes()
	kind, kindErr := newViewNotificationKind(&prepared)
	if err != nil || kindErr != nil || kind != record.Kind ||
		!prepared.GetViewID().Equal(record.ViewID) || prepared.SenderID != state.NodeID ||
		!notificationDomain(&prepared).Equal(state.Domain) ||
		len(prepared.Signature) != 0 || !bytes.Equal(input, record.SigningInput) {
		return ErrInvalidNewViewNotification
	}
	if len(record.SignedWire) != 0 {
		product, err := types.DecodeMessage(record.SignedWire)
		if err != nil {
			return err
		}
		signedInput, err := product.SigningBytes()
		if err != nil || !bytes.Equal(signedInput, record.SigningInput) || len(product.Signature) != ed25519.SignatureSize {
			return fmt.Errorf("%w: retained signed product", ErrInvalidNewViewNotification)
		}
	}
	return nil
}

func validateNewViewNotifications(state ConsensusSafetyState) error {
	for index, record := range state.NewViewNotifications {
		if err := validateNewViewNotification(record, state); err != nil {
			return err
		}
		for _, earlier := range state.NewViewNotifications[:index] {
			if earlier.Kind == record.Kind && earlier.ViewID.Equal(record.ViewID) {
				return fmt.Errorf("%w: duplicated notification identity", ErrInvalidNewViewNotification)
			}
		}
	}
	return nil
}

func newViewNotificationsMonotone(previous, next []*DurableNewViewNotification) error {
	if len(next) < len(previous) {
		return errors.New("hotstuff: notification obligations were deleted")
	}
	for index, before := range previous {
		after := next[index]
		if before == nil || after == nil || before.Kind != after.Kind ||
			!before.ViewID.Equal(after.ViewID) || !bytes.Equal(before.SigningInput, after.SigningInput) ||
			!bytes.Equal(before.PayloadDigest, after.PayloadDigest) ||
			(len(before.SignedWire) != 0 && !bytes.Equal(before.SignedWire, after.SignedWire)) {
			return errors.New("hotstuff: immutable notification obligation changed")
		}
	}
	return nil
}

func prepareNewViewNotification(state ConsensusSafetyState, message *types.Message) (ConsensusSafetyState, *DurableNewViewNotification, bool, error) {
	kind, err := newViewNotificationKind(message)
	if err != nil || message.SenderID != state.NodeID || !notificationDomain(message).Equal(state.Domain) {
		return state, nil, false, ErrInvalidNewViewNotification
	}
	view := message.GetViewID()
	// An existing identity always recovers the first exact input and product.
	// It is found before the high-water test, including after a higher Finish.
	for _, record := range state.NewViewNotifications {
		if record.Kind == kind && record.ViewID.Equal(view) {
			return state, cloneNewViewNotification(record), false, nil
		}
	}
	for _, record := range state.NewViewNotifications {
		if record.Kind == kind && record.ViewID.Cmp(view) > 0 {
			return state, nil, false, ErrStaleNewViewNotification
		}
	}
	input, err := message.SigningBytes()
	if err != nil {
		return state, nil, false, err
	}
	sum := sha256.Sum256(input)
	if legacy := state.HighestSignedNewView; legacy != nil {
		comparison := view.Cmp(legacy.GetViewID())
		if comparison < 0 {
			return state, nil, false, ErrStaleNewViewNotification
		}
		if comparison == 0 && !bytes.Equal(sum[:], legacy.PayloadDigest) {
			return state, nil, false, ErrConflictingNewViewNotification
		}
	}
	next := cloneConsensusSafetyState(state)
	if next.FormatVersion < consensusSafetyFormatVersion {
		next.FormatVersion = consensusSafetyFormatVersion
	}
	record := &DurableNewViewNotification{Kind: kind, ViewID: view,
		SigningInput: append([]byte(nil), input...), PayloadDigest: append([]byte(nil), sum[:]...)}
	next.NewViewNotifications = append(next.NewViewNotifications, record)
	if err := validateConsensusSafetyTransition(&state, next); err != nil {
		return state, nil, false, err
	}
	return next, cloneNewViewNotification(record), true, nil
}

func completeNewViewNotification(state ConsensusSafetyState, wire []byte, proof *verifiedNewViewProduct) (ConsensusSafetyState, *DurableNewViewNotification, bool, error) {
	if proof == nil || !bytes.Equal(proof.wire, wire) {
		return state, nil, false, ErrInvalidNewViewNotification
	}
	message, err := types.DecodeMessage(wire)
	if err != nil {
		return state, nil, false, err
	}
	kind, err := newViewNotificationKind(message)
	if err != nil || message.SenderID != state.NodeID || !notificationDomain(message).Equal(state.Domain) {
		return state, nil, false, ErrInvalidNewViewNotification
	}
	input, err := message.SigningBytes()
	if err != nil {
		return state, nil, false, err
	}
	for index, record := range state.NewViewNotifications {
		if record.Kind != kind || !record.ViewID.Equal(message.GetViewID()) {
			continue
		}
		if !bytes.Equal(input, record.SigningInput) {
			return state, nil, false, ErrConflictingNewViewNotification
		}
		if len(record.SignedWire) != 0 {
			return state, cloneNewViewNotification(record), false, nil
		}
		next := cloneConsensusSafetyState(state)
		next.NewViewNotifications[index].SignedWire = append([]byte(nil), wire...)
		if err := validateConsensusSafetyTransition(&state, next); err != nil {
			return state, nil, false, err
		}
		return next, cloneNewViewNotification(next.NewViewNotifications[index]), true, nil
	}
	return state, nil, false, ErrInvalidNewViewNotification
}

func (s *MemoryConsensusSafetyStore) PrepareNewViewNotification(message *types.Message) (*DurableNewViewNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.latestLocked()
	if current == nil {
		return nil, errors.New("hotstuff: notification safety state is unavailable")
	}
	next, record, changed, err := prepareNewViewNotification(*current, message)
	if err == nil && changed {
		err = s.appendLocked(next)
	}
	return record, err
}

func (s *MemoryConsensusSafetyStore) CompleteNewViewNotification(wire []byte, proof *verifiedNewViewProduct) (*DurableNewViewNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := s.latestLocked()
	if current == nil {
		return nil, errors.New("hotstuff: notification safety state is unavailable")
	}
	next, record, changed, err := completeNewViewNotification(*current, wire, proof)
	if err == nil && changed {
		err = s.appendLocked(next)
	}
	return record, err
}

func (s *MemoryConsensusSafetyStore) NewViewNotifications(domain types.SigningDomain) ([]*DurableNewViewNotification, error) {
	state, err := s.LoadDomain(domain)
	if err != nil || state == nil {
		return nil, err
	}
	return cloneNewViewNotifications(state.NewViewNotifications), nil
}

func (s *FileConsensusSafetyStore) PrepareNewViewNotification(message *types.Message) (record *DurableNewViewNotification, err error) {
	err = s.withLockedJournalMode(false, func() error {
		current := s.latestLocked()
		if current == nil {
			return errors.New("hotstuff: notification safety state is unavailable")
		}
		next, saved, changed, err := prepareNewViewNotification(*current, message)
		if err != nil {
			return err
		}
		if changed {
			if err := s.appendLocked(next); err != nil {
				return err
			}
		}
		record = saved
		return nil
	})
	return record, err
}

func (s *FileConsensusSafetyStore) CompleteNewViewNotification(wire []byte, proof *verifiedNewViewProduct) (record *DurableNewViewNotification, err error) {
	err = s.withLockedJournalMode(false, func() error {
		current := s.latestLocked()
		if current == nil {
			return errors.New("hotstuff: notification safety state is unavailable")
		}
		next, saved, changed, err := completeNewViewNotification(*current, wire, proof)
		if err != nil {
			return err
		}
		if changed {
			if err := s.appendLocked(next); err != nil {
				return err
			}
		}
		record = saved
		return nil
	})
	return record, err
}

func (s *FileConsensusSafetyStore) NewViewNotifications(domain types.SigningDomain) ([]*DurableNewViewNotification, error) {
	state, err := s.LoadDomain(domain)
	if err != nil || state == nil {
		return nil, err
	}
	return cloneNewViewNotifications(state.NewViewNotifications), nil
}

// The original raw State preserves the old field layout before value upgrade.
// The normal typed path is still tried first, preserving its existing field-
// reordering tolerance for the ViewID-aware format-1 writer. The fallback also
// accepts source-generated older layouts that do not contain ViewID fields.
func legacyConsensusSafetyChecksumMatches(line []byte, frame consensusSafetyFrame, provided []byte) bool {
	if frame.State.FormatVersion != legacyConsensusSafetyFormatVersion {
		return false
	}
	var raw struct {
		State json.RawMessage `json:"state"`
	}
	if json.Unmarshal(line, &raw) != nil {
		return false
	}
	payload := struct {
		Sequence                   uint64          `json:"sequence"`
		State                      json.RawMessage `json:"state"`
		CreatedDirectoryProvenance []string        `json:"created_directory_provenance,omitempty"`
	}{frame.Sequence, raw.State, frame.CreatedDirectoryProvenance}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(canonical)
	return bytes.Equal(sum[:], provided)
}
