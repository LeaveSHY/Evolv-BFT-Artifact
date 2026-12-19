package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type stagedCommitteeSecurity struct {
	registry         *ebcrypto.KeyRegistry
	baseSnapshot     ebcrypto.KeyRegistrySnapshot
	signer           ebcrypto.ConsensusSigner
	authorityRecords []RotationAuthorityRecordV1
}

func (n *Node) restoreOrInitializeState() error {
	if n == nil || n.stateStore == nil {
		return nil
	}
	state, err := n.stateStore.Load()
	if err != nil {
		return fmt.Errorf("gbc: load durable node state: %w", err)
	}
	if state == nil {
		return n.stateStore.Save(n.snapshotStateLocked())
	}
	if err := n.restoreState(*state); err != nil {
		return fmt.Errorf("gbc: reject durable node state: %w", err)
	}
	return nil
}

func (n *Node) restoreState(state NodeState) error {
	expectedFormat := gbcNodeStateFormatVersion
	if n.originalEvidence != nil {
		expectedFormat = gbcOriginalEvidenceStateVersion
	}
	if state.FormatVersion != expectedFormat || !bytes.Equal(state.OriginalEvidenceBinding, n.originalEvidenceBinding) {
		return fmt.Errorf("unsupported state format %d", state.FormatVersion)
	}
	if n.originalEvidence == nil && (state.OriginalEntrySelection != nil || len(state.OriginalPreparedHistory) != 0) {
		return errors.New("legacy state cannot carry original-history qualification")
	}
	if state.NodeID != n.config.NodeID || state.DeploymentVersion != n.config.DeploymentVersion || state.Epoch != n.config.Epoch {
		return fmt.Errorf("state identity/deployment/epoch %d/%d/%d does not match runtime %d/%d/%d", state.NodeID, state.DeploymentVersion, state.Epoch, n.config.NodeID, n.config.DeploymentVersion, n.config.Epoch)
	}
	if err := validateRotationAuthoritySeeds(state.RotationAuthoritySeeds); err != nil {
		return err
	}
	if err := validateRotationAuthorityRecords(state.RotationAuthorityRecords); err != nil {
		return err
	}
	if err := validatePendingHistoricalPrefixState(state); err != nil {
		return err
	}
	if err := validateRotationAuthorityRecordHistory(state.CommittedEntries, state.RotationAuthorityRecords, state.PendingHistoricalPrefix); err != nil {
		return err
	}
	n.rotationAuthoritySeeds = cloneRotationAuthoritySeeds(state.RotationAuthoritySeeds)
	n.rotationAuthorityRecords = cloneRotationAuthorityRecords(state.RotationAuthorityRecords)
	n.pendingHistoricalPrefix = clonePendingHistoricalPrefix(state.PendingHistoricalPrefix)
	if n.committee == nil {
		return errors.New("durable state requires an explicit GBC committee")
	}
	if len(state.Committees) == 0 {
		return errors.New("state has no certified committee history")
	}
	genesisPersisted, err := persistedCommitteeFromConfig(*n.committee)
	if err != nil {
		return err
	}
	if !persistedCommitteesEqual(genesisPersisted, state.Committees[0]) {
		return errors.New("durable state genesis committee does not match certified runtime committee")
	}
	committees := make([]GBCCommitteeConfig, len(state.Committees))
	for index, persisted := range state.Committees {
		committee, err := committeeConfigFromPersisted(persisted)
		if err != nil {
			return fmt.Errorf("decode committee history index %d: %w", index, err)
		}
		committees[index] = committee
	}
	current := committees[0]
	n.committeeHistory = []GBCCommitteeConfig{cloneCommitteeConfig(current)}
	nextCommitteeIndex := 1
	for index, entry := range state.CommittedEntries {
		if entry.Height != uint64(index+1) {
			return fmt.Errorf("committed prefix is non-contiguous at index %d height %d", index, entry.Height)
		}
		if entry.CommitteeVersion != current.Version {
			return fmt.Errorf("entry %d names committee %d while %d is installed", entry.Height, entry.CommitteeVersion, current.Version)
		}
		if entry.Type == EntryCommitteeRotation {
			if nextCommitteeIndex >= len(committees) {
				return fmt.Errorf("rotation at height %d has no persisted successor committee", entry.Height)
			}
			next, err := prepareCommitteeRotationWithVerifier(current, entry, n.config.VerifyFunc)
			if err != nil {
				return fmt.Errorf("verify rotation at height %d: %w", entry.Height, err)
			}
			nextPersisted, err := persistedCommitteeFromConfig(next)
			if err != nil || !persistedCommitteesEqual(nextPersisted, state.Committees[nextCommitteeIndex]) {
				return fmt.Errorf("rotation at height %d does not match persisted successor", entry.Height)
			}
			stagedSecurity, err := n.stageCertifiedCommitteeSecurityLockedHistorical(entry, next)
			if err != nil {
				return fmt.Errorf("restore certified committee security at height %d: %w", entry.Height, err)
			}
			if err := n.log.PublishCommitted(entry); err != nil {
				return fmt.Errorf("restore committed rotation %d: %w", entry.Height, err)
			}
			if err := n.publishStagedCommitteeSecurityLocked(stagedSecurity); err != nil {
				return fmt.Errorf("restore certified successor security at height %d: %w", entry.Height, err)
			}
			if err := n.installCommitteeLocked(next); err != nil {
				return fmt.Errorf("restore committee after height %d: %w", entry.Height, err)
			}
			current = next
			nextCommitteeIndex++
			continue
		}
		if entry.Type == EntryMigrationV3 {
			if err := n.validateProposalSemanticsLocked(entry); err != nil {
				return fmt.Errorf("restore migration entry %d: %w", entry.Height, err)
			}
		}
		if err := n.log.PublishCommitted(entry); err != nil {
			return fmt.Errorf("restore committed entry %d: %w", entry.Height, err)
		}
	}
	if pending := state.PendingHistoricalPrefix; pending != nil {
		// The final successor is deliberately represented by the durable
		// pending selector rather than by a committed log entry.  It is safe to
		// install that successor only after the exact old-domain rotation has
		// been verified against the predecessor committee and the persisted
		// successor binding.  The log remains at the recovered prefix height.
		if nextCommitteeIndex != len(committees)-1 {
			return fmt.Errorf("pending historical prefix has %d unauthenticated successor records", len(committees)-nextCommitteeIndex)
		}
		if current.Version != pending.OldCommitteeVersion {
			return fmt.Errorf("pending historical prefix expects predecessor committee %d, reconstructed %d", pending.OldCommitteeVersion, current.Version)
		}
		oldDomain := gbcSigningDomain(n.config)
		if !pending.PredecessorDomain.Equal(oldDomain) {
			return errors.New("pending historical prefix predecessor domain does not match the installed predecessor")
		}
		newDomain := oldDomain
		newDomain.ConfigID = pending.NewCommitteeVersion
		if !pending.SuccessorDomain.Equal(newDomain) {
			return errors.New("pending historical prefix successor domain does not match the immediate successor")
		}
		next, err := prepareCommitteeRotationWithVerifier(current, pending.RotationEntry, n.config.VerifyFunc)
		if err != nil {
			return fmt.Errorf("verify pending historical rotation at height %d: %w", pending.EntryHeight, err)
		}
		nextPersisted, err := persistedCommitteeFromConfig(next)
		if err != nil || !persistedCommitteesEqual(nextPersisted, state.Committees[nextCommitteeIndex]) {
			return fmt.Errorf("pending historical rotation at height %d does not match persisted successor", pending.EntryHeight)
		}
		if next.Version != pending.NewCommitteeVersion || hex.EncodeToString(next.GenesisDigest) != pending.NewCommitteeDigestHex {
			return errors.New("pending historical rotation has a mismatched successor digest")
		}
		if uint64(len(state.CommittedEntries)) > pending.PredecessorHeight || pending.EntryHeight != uint64(len(state.CommittedEntries))+1 && uint64(len(state.CommittedEntries)) == pending.PredecessorHeight {
			return errors.New("pending historical rotation does not follow the recovered prefix")
		}
		stagedSecurity, err := n.stageCertifiedCommitteeSecurityLockedHistorical(pending.RotationEntry, next)
		if err != nil {
			return fmt.Errorf("restore pending certified committee security at height %d: %w", pending.EntryHeight, err)
		}
		if err := n.publishStagedCommitteeSecurityLocked(stagedSecurity); err != nil {
			return fmt.Errorf("restore pending certified successor security at height %d: %w", pending.EntryHeight, err)
		}
		if err := n.installCommitteeLocked(next); err != nil {
			return fmt.Errorf("restore pending successor after height %d: %w", pending.EntryHeight, err)
		}
		current = next
	} else if nextCommitteeIndex != len(committees) {
		return fmt.Errorf("committee history has %d unauthenticated successor records", len(committees)-nextCommitteeIndex)
	}
	if state.CurrentCommitteeVersion != current.Version {
		return fmt.Errorf("state current committee %d does not match reconstructed %d", state.CurrentCommitteeVersion, current.Version)
	}
	n.adoptCommitteeRuntimeLocked(current)
	for _, signed := range state.SignedEntries {
		if signed.Height == 0 {
			return errors.New("signed-entry state contains height zero")
		}
		if signed.Phase != AttestationPrepare && signed.Phase != AttestationCommit {
			return fmt.Errorf("signed-entry state contains invalid phase %d", signed.Phase)
		}
		digestBytes, err := hex.DecodeString(signed.DigestHex)
		if err != nil || len(digestBytes) != 32 {
			return fmt.Errorf("signed-entry state has invalid digest at height %d", signed.Height)
		}
		var digest [32]byte
		copy(digest[:], digestBytes)
		key := voteRecordKey{Height: signed.Height, View: signed.View, Phase: signed.Phase}
		if previous, duplicate := n.signedDigests[key]; duplicate && previous != digest {
			return fmt.Errorf("signed-entry state conflicts at height %d view %d phase %d", signed.Height, signed.View, signed.Phase)
		}
		n.signedDigests[key] = digest
	}
	// Timeout records are part of the no-reuse safety state.  In particular,
	// a record for the current height/view must survive a restart; otherwise a
	// replica could sign a timeout, crash, and re-enter the old view with a
	// different prepared value.
	seenTimeouts := make(map[string]DurableTimeoutVote, len(state.TimeoutVotes))
	for _, timeout := range state.TimeoutVotes {
		if timeout.Height == 0 {
			return errors.New("timeout-vote state contains height zero")
		}
		if timeout.Height > n.log.Height() {
			return fmt.Errorf("timeout-vote state names future height %d beyond local height %d", timeout.Height, n.log.Height())
		}
		if timeout.PreparedDigestHex == "" {
			if timeout.PreparedHeight != 0 || timeout.PreparedView != 0 {
				return fmt.Errorf("timeout-vote state has incomplete prepared claim at height %d view %d", timeout.Height, timeout.View)
			}
		} else {
			digest, err := hex.DecodeString(timeout.PreparedDigestHex)
			if err != nil || len(digest) != 32 || timeout.PreparedHeight != timeout.Height || timeout.PreparedView > timeout.View {
				return fmt.Errorf("timeout-vote state has invalid prepared claim at height %d view %d", timeout.Height, timeout.View)
			}
		}
		if timeout.SignatureHex != "" {
			signature, err := hex.DecodeString(timeout.SignatureHex)
			if err != nil || len(signature) == 0 {
				return fmt.Errorf("timeout-vote state has invalid signature at height %d view %d", timeout.Height, timeout.View)
			}
		}
		if timeout.DeploymentVersion != n.config.DeploymentVersion || timeout.Epoch != n.config.Epoch {
			return fmt.Errorf("timeout-vote state domain %d/%d does not match runtime %d/%d", timeout.DeploymentVersion, timeout.Epoch, n.config.DeploymentVersion, n.config.Epoch)
		}
		knownCommittee := false
		for _, committee := range committees {
			if committee.Version == timeout.ConfigID {
				knownCommittee = true
				break
			}
		}
		if !knownCommittee {
			return fmt.Errorf("timeout-vote state names unknown committee version %d", timeout.ConfigID)
		}
		key := fmt.Sprintf("%d/%d/%d/%d/%d/%d", timeout.Height, timeout.View, timeout.DeploymentVersion, timeout.ConfigID, timeout.Epoch, timeout.Lane)
		if previous, duplicate := seenTimeouts[key]; duplicate && !sameDurableTimeoutVote(previous, timeout) {
			return fmt.Errorf("timeout-vote state conflicts at height %d view %d", timeout.Height, timeout.View)
		}
		seenTimeouts[key] = timeout
		n.timeoutVotes = append(n.timeoutVotes, timeout)
	}
	for _, entry := range n.log.Entries() {
		if signed, ok := n.signedDigests[voteRecordKey{Height: entry.Height, View: entry.View, Phase: AttestationCommit}]; ok && signed != commitDigestForEntry(entry) {
			return fmt.Errorf("local commit lock conflicts with committed entry at height %d", entry.Height)
		}
	}
	n.rebuildViewChangeManagerLocked()
	n.currentView = state.CurrentView
	if n.originalEvidence != nil {
		if err := n.restoreOriginalPreparedHistory(state); err != nil {
			return err
		}
	}
	if state.CurrentView == 0 && state.HighestTimeoutCertificate != nil {
		return errors.New("genesis view must not carry a timeout certificate")
	}
	if state.CurrentView == 0 {
		if state.HighestPrepared != nil {
			selected := cloneEntry(*state.HighestPrepared)
			if selected.View != 0 || selected.Height != n.log.Height() || !n.validCommitteeEntry(selected) || n.log.VerifyPreparedEntry(selected) != nil {
				return errors.New("genesis view carries invalid highest prepared evidence")
			}
			n.highestPrepared = cloneEntryPointer(&selected)
			digest := digestForEntry(selected)
			n.preparedEvidence[digest] = cloneEntry(selected)
		}
	} else {
		if state.HighestTimeoutCertificate == nil || n.viewChange == nil || !n.viewChange.AcceptNewView(state.HighestTimeoutCertificate, state.CurrentView) {
			return errors.New("non-genesis view lacks a valid committee-bound timeout certificate")
		}
		entrySelection := state.HighestPrepared
		if n.originalEvidence != nil {
			entrySelection = state.OriginalEntrySelection
		}
		selected, ok := n.validatePreparedSelection(state.HighestTimeoutCertificate, entrySelection)
		if !ok {
			return errors.New("durable view carries invalid highest prepared evidence")
		}
		n.highestTC = cloneTimeoutCertificate(state.HighestTimeoutCertificate)
		n.highestPrepared = cloneEntryPointer(selected)
		if n.originalEvidence != nil {
			n.originalEntrySelection = cloneEntryPointer(selected)
			latest := state.HighestPrepared
			if latest != nil {
				if latest.Height != n.log.Height() || latest.View > state.CurrentView || n.verifyOriginalPreparedEntry(*latest) != nil ||
					(selected != nil && (latest.View < selected.View || (latest.View == selected.View && !samePreparedValue(latest, selected)))) {
					return errors.New("original current prepared evidence does not extend entry selection")
				}
				if _, retained := n.preparedEvidence[digestForEntry(*latest)]; !retained {
					return errors.New("original current prepared evidence missing from complete history")
				}
				n.highestPrepared = cloneEntryPointer(latest)
			} else if selected != nil {
				return errors.New("original latest prepared evidence omitted entry selection")
			}
		}
		if selected != nil {
			digest := digestForEntry(*selected)
			n.preparedEvidence[digest] = cloneEntry(*selected)
		}
	}
	// A durable commit-phase signature at the current (not-yet-committed)
	// height is a prepared-value lock.  It is unsafe to resume if the journal
	// cannot reconstruct the quorum-certified value that caused that lock: a
	// later timeout vote could otherwise omit it and authorize a conflicting
	// proposal in a higher view.  This check deliberately fails closed for
	// legacy/torn snapshots instead of guessing the missing value.
	for key, signedDigest := range n.signedDigests {
		if key.Height != n.log.Height() || key.Phase != AttestationCommit {
			continue
		}
		if n.originalEvidence != nil {
			found := false
			for _, prepared := range n.preparedEvidence {
				if prepared.Height == key.Height && prepared.View == key.View && commitDigestForEntry(prepared) == signedDigest {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("original commit lock at %d/%d lacks its complete certificate", key.Height, key.View)
			}
			continue
		}
		if n.highestPrepared == nil || n.highestPrepared.Height != key.Height {
			return fmt.Errorf("commit lock at height %d view %d lacks reconstructible prepared evidence", key.Height, key.View)
		}
		if n.highestPrepared.View == key.View && signedDigest != commitDigestForEntry(*n.highestPrepared) {
			return fmt.Errorf("commit lock at height %d view %d conflicts with highest prepared evidence", key.Height, key.View)
		}
	}
	// Reconstruct the local freeze from the durable timeout record.  A timeout
	// at the current height/view remains a fence until a valid higher view is
	// installed or the entry commits; restart must not silently clear it.
	n.viewChangeFrozen = n.hasDurableTimeoutForCurrentViewLocked()
	if n.viewChangeFrozen {
		for _, timeout := range n.timeoutVotes {
			if timeout.Height != n.log.Height() || timeout.View != n.currentView {
				continue
			}
			if timeout.PreparedDigestHex == "" {
				if n.highestPrepared != nil && n.highestPrepared.Height == n.log.Height() {
					return fmt.Errorf("timeout-vote state omits the locally durable prepared lock at height %d", n.log.Height())
				}
				continue
			}
			if n.highestPrepared == nil || n.highestPrepared.Height != timeout.PreparedHeight {
				return fmt.Errorf("timeout-vote state carries prepared claim without local evidence at height %d", timeout.Height)
			}
			digest := digestForEntry(*n.highestPrepared)
			if timeout.PreparedView != n.highestPrepared.View || !bytes.Equal(digest[:], mustDecodeDigest(timeout.PreparedDigestHex)) {
				return fmt.Errorf("timeout-vote state prepared claim conflicts with local evidence at height %d", timeout.Height)
			}
		}
	}
	return nil
}

func (n *Node) snapshotStateLocked() NodeState {
	state := NodeState{
		FormatVersion:             gbcNodeStateFormatVersion,
		NodeID:                    n.config.NodeID,
		DeploymentVersion:         n.config.DeploymentVersion,
		Epoch:                     n.config.Epoch,
		CurrentView:               n.currentView,
		HighestTimeoutCertificate: cloneTimeoutCertificate(n.highestTC),
		HighestPrepared:           cloneEntryPointer(n.highestPrepared),
		CommittedEntries:          n.log.Entries(),
		PendingHistoricalPrefix:   clonePendingHistoricalPrefix(n.pendingHistoricalPrefix),
		RotationAuthoritySeeds:    cloneRotationAuthoritySeeds(n.rotationAuthoritySeeds),
		RotationAuthorityRecords:  cloneRotationAuthorityRecords(n.rotationAuthorityRecords),
		SignedEntries:             make([]SignedEntryRecord, 0, len(n.signedDigests)),
		TimeoutVotes:              append([]DurableTimeoutVote(nil), n.timeoutVotes...),
		CurrentCommitteeVersion:   committeeVersion(n.config),
	}
	if n.originalEvidence != nil {
		state.FormatVersion = gbcOriginalEvidenceStateVersion
		state.OriginalEvidenceBinding = bytes.Clone(n.originalEvidenceBinding)
		state.OriginalEntrySelection = cloneEntryPointer(n.originalEntrySelection)
		for _, prepared := range n.preparedEvidence {
			state.OriginalPreparedHistory = append(state.OriginalPreparedHistory, cloneEntry(prepared))
		}
		sort.Slice(state.OriginalPreparedHistory, func(i, j int) bool {
			a, b := state.OriginalPreparedHistory[i], state.OriginalPreparedHistory[j]
			if a.Height != b.Height {
				return a.Height < b.Height
			}
			if a.View != b.View {
				return a.View < b.View
			}
			x, y := digestForEntry(a), digestForEntry(b)
			return bytes.Compare(x[:], y[:]) < 0
		})
	}
	for _, committee := range n.committeeHistory {
		if persisted, err := persistedCommitteeFromConfig(committee); err == nil {
			state.Committees = append(state.Committees, persisted)
		}
	}
	keys := make([]voteRecordKey, 0, len(n.signedDigests))
	for key := range n.signedDigests {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Height != keys[j].Height {
			return keys[i].Height < keys[j].Height
		}
		if keys[i].View != keys[j].View {
			return keys[i].View < keys[j].View
		}
		return keys[i].Phase < keys[j].Phase
	})
	for _, key := range keys {
		digest := n.signedDigests[key]
		state.SignedEntries = append(state.SignedEntries, SignedEntryRecord{
			Height:    key.Height,
			View:      key.View,
			Phase:     key.Phase,
			DigestHex: hex.EncodeToString(digest[:]),
		})
	}
	return state
}

func sameDurableTimeoutVote(left, right DurableTimeoutVote) bool {
	return left.Height == right.Height && left.View == right.View &&
		left.DeploymentVersion == right.DeploymentVersion && left.Epoch == right.Epoch &&
		left.ConfigID == right.ConfigID && left.Lane == right.Lane &&
		left.PreparedHeight == right.PreparedHeight && left.PreparedView == right.PreparedView &&
		left.PreparedDigestHex == right.PreparedDigestHex && left.SignatureHex == right.SignatureHex
}

func (n *Node) hasDurableTimeoutForCurrentViewLocked() bool {
	if n == nil {
		return false
	}
	height := n.log.Height()
	for _, timeout := range n.timeoutVotes {
		if timeout.Height == height && timeout.View == n.currentView {
			return true
		}
	}
	return false
}

func mustDecodeDigest(encoded string) []byte {
	digest, err := hex.DecodeString(encoded)
	if err != nil {
		return nil
	}
	return digest
}

func (n *Node) persistStateLocked() error {
	if n.stateStore == nil {
		return nil
	}
	if n.persistenceErr != nil {
		return n.persistenceErr
	}
	if err := n.stateStore.Save(n.snapshotStateLocked()); err != nil {
		n.persistenceErr = fmt.Errorf("gbc: persist safety state: %w", err)
		return n.persistenceErr
	}
	return nil
}

// AppendRotationAuthoritySeed prepares no certificate data and publishes one
// independent verifier-owned authority seed through the node's durable state
// store. The seed must name the next local GBC entry; malformed, stale,
// duplicate, or conflicting seeds are rejected before any durable write.
func (n *Node) AppendRotationAuthoritySeed(seed RotationAuthoritySeedV1) error {
	if n == nil {
		return errors.New("gbc: nil node")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stateStore == nil {
		return errors.New("gbc: appending a rotation authority seed requires a durable state store")
	}
	if n.persistenceErr != nil {
		return n.persistenceErr
	}
	if err := seed.Validate(); err != nil {
		return err
	}
	nextHeight := n.log.Height()
	if seed.EntryHeight != nextHeight || seed.PredecessorHeight+1 != nextHeight {
		return fmt.Errorf("gbc: rotation authority seed is stale or not for next entry height %d", nextHeight)
	}
	if seed.OldCommitteeVersion != committeeVersion(n.config) {
		return fmt.Errorf("gbc: rotation authority seed names committee %d while %d is installed", seed.OldCommitteeVersion, committeeVersion(n.config))
	}
	state, err := appendRotationAuthoritySeed(n.snapshotStateLocked(), seed)
	if err != nil {
		return err
	}
	if err := n.stateStore.Save(state); err != nil {
		n.persistenceErr = fmt.Errorf("gbc: persist rotation authority seed: %w", err)
		return n.persistenceErr
	}
	n.rotationAuthoritySeeds = cloneRotationAuthoritySeeds(state.RotationAuthoritySeeds)
	return nil
}

// VerifyAndAppendCertifiedRotationAuthoritySeedV1 is the node-bound
// provisioning boundary.  Unlike AppendRotationAuthoritySeed, it requires the
// old-domain quorum certificate and verifies it with this node's registry
// before publishing the selector/context value to durable state.
func (n *Node) VerifyAndAppendCertifiedRotationAuthoritySeedV1(certified CertifiedRotationAuthoritySeedV1) error {
	if n == nil {
		return errors.New("gbc: nil node")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stateStore == nil {
		return errors.New("gbc: appending a certified rotation authority seed requires a durable state store")
	}
	if n.persistenceErr != nil {
		return n.persistenceErr
	}
	if err := certified.Validate(); err != nil {
		return err
	}
	if err := n.validateCertifiedRotationAuthoritySeedAuthorityLocked(certified); err != nil {
		return err
	}
	if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(n.stateStore, n.config.KeyRegistry, certified); err != nil {
		return err
	}
	state, err := n.stateStore.Load()
	if err != nil {
		n.persistenceErr = fmt.Errorf("gbc: reload certified rotation authority seed state: %w", err)
		return n.persistenceErr
	}
	if state == nil {
		n.persistenceErr = errors.New("gbc: certified rotation authority seed state disappeared after append")
		return n.persistenceErr
	}
	n.rotationAuthoritySeeds = cloneRotationAuthoritySeeds(state.RotationAuthoritySeeds)
	return nil
}

// validateCertifiedRotationAuthoritySeedAuthorityLocked binds the live
// provisioning boundary to the node's durable, currently installed GBC
// committee.  The certified seed is allowed to carry transition-specific
// state-sync data, but it cannot choose the predecessor committee that gives
// those bytes authority.  This check is read-only and runs before signature
// verification or the append, so a rejected candidate cannot rewrite a
// prefix, lock, committee history, or key-registry state.
func (n *Node) validateCertifiedRotationAuthoritySeedAuthorityLocked(certified CertifiedRotationAuthoritySeedV1) error {
	if n == nil || n.committee == nil {
		return errors.New("gbc: certified rotation authority seed has no installed current committee")
	}
	if n.stateStore == nil {
		return errors.New("gbc: certified rotation authority seed has no durable current committee state")
	}
	committee := cloneCommitteeConfig(*n.committee)
	if err := committee.Validate(); err != nil {
		return fmt.Errorf("gbc: installed GBC committee is invalid: %w", err)
	}
	if !isCanonicalIdentityList(committee.MemberIDs) {
		return errors.New("gbc: installed GBC committee member order is not canonical")
	}

	state, err := n.stateStore.Load()
	if err != nil {
		return fmt.Errorf("gbc: load durable current committee before certified seed append: %w", err)
	}
	if state == nil {
		return errors.New("gbc: durable current committee state is missing")
	}
	if err := validateRotationAuthoritySeeds(state.RotationAuthoritySeeds); err != nil {
		return fmt.Errorf("gbc: durable rotation authority seeds are invalid: %w", err)
	}
	if err := validateRotationAuthorityRecords(state.RotationAuthorityRecords); err != nil {
		return fmt.Errorf("gbc: durable rotation authority records are invalid: %w", err)
	}
	if state.CurrentCommitteeVersion != committee.Version || len(state.Committees) == 0 {
		return errors.New("gbc: durable current committee does not match the installed committee")
	}
	persistedCurrent, err := persistedCommitteeFromConfig(committee)
	if err != nil {
		return fmt.Errorf("gbc: encode installed current committee: %w", err)
	}
	if n.config.Committee == nil {
		return errors.New("gbc: node configuration has no current committee")
	}
	if !isCanonicalIdentityList(n.config.Committee.MemberIDs) || !isCanonicalIdentityList(n.config.MemberIDs) {
		return errors.New("gbc: node configuration committee member order is not canonical")
	}
	configuredCurrent, err := persistedCommitteeFromConfig(*n.config.Committee)
	if err != nil || !persistedCommitteesEqual(configuredCurrent, persistedCurrent) ||
		n.config.NumMembers != len(committee.MemberIDs) || len(n.config.MemberIDs) != len(committee.MemberIDs) {
		return errors.New("gbc: node configuration committee conflicts with the installed committee")
	}
	for index, identityID := range committee.MemberIDs {
		if n.config.MemberIDs[index] != identityID {
			return errors.New("gbc: node configuration member order is not the canonical installed committee")
		}
	}
	if !persistedCommitteesEqual(state.Committees[len(state.Committees)-1], persistedCurrent) {
		return errors.New("gbc: durable current committee conflicts with the installed committee")
	}

	// A stale node-state handle must not let this append overwrite a newer
	// committed prefix or no-double-vote/timeout lock.  Canonicalising both
	// snapshots makes nil and empty slices equivalent without weakening any
	// append-only history comparison.
	durableSnapshot := cloneNodeState(*state)
	localSnapshot := cloneNodeState(n.snapshotStateLocked())
	if !reflect.DeepEqual(durableSnapshot, localSnapshot) {
		return errors.New("gbc: durable GBC state is stale or conflicts with the installed node state")
	}

	seed := certified.Seed
	context := seed.Context
	if seed.OldCommitteeVersion != committee.Version || context.OldConfigID != committee.Version {
		return errors.New("gbc: certified rotation authority seed does not name the installed old committee")
	}
	if seed.NewCommitteeVersion != committee.Version+1 || context.NewConfigID != seed.NewCommitteeVersion {
		return errors.New("gbc: certified rotation authority seed does not name the immediate successor committee")
	}
	if context.ExpectedQuorum != committee.Quorum || committee.Quorum != committeeQuorum(len(committee.MemberIDs), committee.Faults) {
		return errors.New("gbc: certified rotation authority seed quorum conflicts with the installed committee")
	}
	if len(context.OldMembers) != len(committee.MemberIDs) {
		return errors.New("gbc: certified rotation authority seed old members do not match the installed committee")
	}
	for index, identityID := range committee.MemberIDs {
		if context.OldMembers[index] != identityID {
			return errors.New("gbc: certified rotation authority seed old members are not the canonical installed committee")
		}
	}

	oldDomain := gbcSigningDomain(n.config)
	if !context.OldDomain.Equal(oldDomain) {
		return errors.New("gbc: certified rotation authority seed old domain conflicts with the installed GBC domain")
	}
	expectedNewDomain := oldDomain
	expectedNewDomain.ConfigID = seed.NewCommitteeVersion
	if !context.NewDomain.Equal(expectedNewDomain) {
		return errors.New("gbc: certified rotation authority seed new domain is not the immediate GBC successor domain")
	}

	prefixHeight, prefixDigest, err := n.log.CommittedPrefix()
	if err != nil {
		return fmt.Errorf("gbc: read committed prefix before certified seed append: %w", err)
	}
	if seed.EntryHeight != prefixHeight+1 || seed.PredecessorHeight != prefixHeight || !bytes.Equal(seed.Context.PredecessorPrefixDigest, prefixDigest[:]) {
		return errors.New("gbc: certified rotation authority seed does not extend the installed committed prefix")
	}

	// A pre-existing certificate-bound authority for the same selector is an
	// independent durable source.  A new candidate may repeat its exact
	// context, but cannot replace that context with one manufactured from the
	// certificate under test.
	for _, record := range state.RotationAuthorityRecords {
		if record.EntryDigestHex != seed.EntryDigestHex || record.EntryHeight != seed.EntryHeight ||
			record.PredecessorHeight != seed.PredecessorHeight || record.PredecessorPrefixDigestHex != seed.PredecessorPrefixDigestHex ||
			record.OldCommitteeVersion != seed.OldCommitteeVersion || record.NewCommitteeVersion != seed.NewCommitteeVersion ||
			record.NewCommitteeDigestHex != seed.NewCommitteeDigestHex || record.TargetIdentity != seed.TargetIdentity {
			continue
		}
		if !sameStateSyncAuthorityContextV2(record.Context, context) {
			return errors.New("gbc: certified rotation authority seed conflicts with durable certificate-bound authority")
		}
	}
	return nil
}

// VerifyHistoricalCertifiedRotationAuthoritySeedV1 authenticates a certified
// seed during restart without authorizing a new append or changing key
// lifecycle state.  The durable store must already contain the exact raw seed;
// the supplied envelope is only replay evidence.
func (n *Node) VerifyHistoricalCertifiedRotationAuthoritySeedV1(certified CertifiedRotationAuthoritySeedV1) error {
	if n == nil {
		return errors.New("gbc: nil node")
	}
	if n.stateStore == nil {
		return errors.New("gbc: historical certified rotation authority seed requires a durable state store")
	}
	return VerifyHistoricalCertifiedRotationAuthoritySeedV1(n.stateStore, n.config.KeyRegistry, certified)
}

func (n *Node) recordSignedDigestLocked(key voteRecordKey, digest [32]byte) error {
	if n.persistenceErr != nil {
		return n.persistenceErr
	}
	if previous, ok := n.signedDigests[key]; ok {
		if previous != digest {
			return fmt.Errorf("gbc: refusing conflicting phase %d attestation at height %d view %d", key.Phase, key.Height, key.View)
		}
		return nil
	}
	if err := n.reserveOriginalControl("phase-reservation", struct {
		Node   uint64
		Domain types.SigningDomain
		Height uint64
		View   uint64
		Phase  AttestationPhase
	}{n.config.NodeID, gbcSigningDomain(n.config), key.Height, key.View, key.Phase}, digest); err != nil {
		return err
	}
	n.signedDigests[key] = digest
	if err := n.persistStateLocked(); err != nil {
		delete(n.signedDigests, key)
		return err
	}
	return nil
}

// recordTimeoutVoteLocked durably installs the local timeout/freeze barrier
// before the corresponding wire signature is released.  A failed durable
// write leaves the node fenced via persistenceErr; it never falls back to an
// in-memory-only timeout.
func (n *Node) recordTimeoutVoteLocked(tv *types.TimeoutVote, prepared *Entry) error {
	if n == nil || tv == nil {
		return errors.New("gbc: nil timeout vote")
	}
	if tv.MetadataHeight == 0 || tv.MetadataHeight != n.log.Height() || tv.View != n.currentView {
		return errors.New("gbc: timeout vote is not for the current metadata view")
	}
	record := DurableTimeoutVote{
		Height:            tv.MetadataHeight,
		View:              tv.View,
		DeploymentVersion: tv.DeploymentVersion,
		Epoch:             tv.Epoch,
		ConfigID:          tv.ConfigID,
		Lane:              tv.Lane,
	}
	if prepared != nil {
		if prepared.Height != tv.MetadataHeight || prepared.View > tv.View {
			return errors.New("gbc: timeout prepared claim does not match the timed-out view")
		}
		digest := digestForEntry(*prepared)
		record.PreparedHeight = prepared.Height
		record.PreparedView = prepared.View
		record.PreparedDigestHex = hex.EncodeToString(digest[:])
	}
	for _, existing := range n.timeoutVotes {
		if existing.Height == record.Height && existing.View == record.View && existing.DeploymentVersion == record.DeploymentVersion && existing.ConfigID == record.ConfigID && existing.Epoch == record.Epoch && existing.Lane == record.Lane {
			if !sameDurableTimeoutVote(existing, record) {
				return errors.New("gbc: conflicting timeout vote for the same signing domain")
			}
			n.viewChangeFrozen = true
			n.viewTimer = nil
			return nil
		}
	}
	previousFrozen := n.viewChangeFrozen
	if err := n.reserveOriginalControl("timeout-report-intent", struct {
		Node   uint64
		Domain types.SigningDomain
		Height uint64
		View   uint64
	}{n.config.NodeID, gbcSigningDomain(n.config), tv.MetadataHeight, tv.View}, struct {
		Vote     *types.TimeoutVote
		Prepared *Entry
	}{tv, prepared}); err != nil {
		return err
	}
	n.timeoutVotes = append(n.timeoutVotes, record)
	n.viewChangeFrozen = true
	if n.viewTimer != nil {
		n.viewTimer.Stop()
		n.viewTimer = nil
	}
	if err := n.persistStateLocked(); err != nil {
		n.timeoutVotes = n.timeoutVotes[:len(n.timeoutVotes)-1]
		n.viewChangeFrozen = previousFrozen
		return err
	}
	return nil
}

// persistTimeoutSignatureLocked seals the already durable timeout barrier
// with the deterministic signature that will be sent on the wire.  Keeping
// this as a second journal frame preserves the required ordering (barrier,
// sign, signature) while allowing restart recovery to distinguish a crash
// before broadcast from a malformed/tampered record.
func (n *Node) persistTimeoutSignatureLocked(tv *types.TimeoutVote) error {
	if n == nil || tv == nil {
		return errors.New("gbc: nil timeout vote")
	}
	if n.persistenceErr != nil {
		return n.persistenceErr
	}
	signatureHex := hex.EncodeToString(tv.Signature)
	if signatureHex == "" {
		return errors.New("gbc: timeout vote signature is empty")
	}
	for index := range n.timeoutVotes {
		record := &n.timeoutVotes[index]
		if record.Height != tv.MetadataHeight || record.View != tv.View ||
			record.DeploymentVersion != tv.DeploymentVersion || record.Epoch != tv.Epoch ||
			record.ConfigID != tv.ConfigID || record.Lane != tv.Lane {
			continue
		}
		if record.PreparedHeight != tv.PreparedHeight || record.PreparedView != tv.PreparedView {
			return errors.New("gbc: timeout signature does not match durable prepared claim")
		}
		if record.PreparedDigestHex != hex.EncodeToString(tv.PreparedDigest) {
			return errors.New("gbc: timeout signature does not match durable prepared digest")
		}
		if record.SignatureHex != "" && record.SignatureHex != signatureHex {
			return errors.New("gbc: refusing conflicting timeout signature")
		}
		if record.SignatureHex == signatureHex {
			return nil
		}
		previous := record.SignatureHex
		record.SignatureHex = signatureHex
		if err := n.persistStateLocked(); err != nil {
			record.SignatureHex = previous
			return err
		}
		return nil
	}
	return errors.New("gbc: timeout signature has no durable barrier")
}

// recordPreparedCommitLockLocked atomically persists the prepared certificate
// and this replica's commit-vote lock before the signature is emitted.  The
// previous implementation persisted the phase lock first and the prepared
// evidence in a second write, leaving a crash window in which restart could
// not report the locked value in a TimeoutVote.
func (n *Node) recordPreparedCommitLockLocked(prepared Entry) error {
	if n.persistenceErr != nil {
		return n.persistenceErr
	}
	if prepared.Height == 0 || prepared.Height != n.log.Height() {
		return errors.New("gbc: prepared lock height does not match the current metadata height")
	}
	if n.highestPrepared != nil && n.highestPrepared.Height == prepared.Height &&
		(n.highestPrepared.Type != prepared.Type || !bytes.Equal(n.highestPrepared.Payload, prepared.Payload)) {
		return fmt.Errorf("gbc: refusing conflicting prepared value at height %d", prepared.Height)
	}
	key := voteRecordKey{Height: prepared.Height, View: prepared.View, Phase: AttestationCommit}
	commitDigest := commitDigestForEntry(prepared)
	previousDigest, hadDigest := n.signedDigests[key]
	if hadDigest && previousDigest != commitDigest {
		return fmt.Errorf("gbc: refusing conflicting commit attestation at height %d view %d", prepared.Height, prepared.View)
	}
	previousPrepared := cloneEntryPointer(n.highestPrepared)
	prepareDigest := digestForEntry(prepared)
	previousEvidence, hadEvidence := n.preparedEvidence[prepareDigest]

	if err := n.reserveOriginalControl("phase-reservation", struct {
		Node   uint64
		Domain types.SigningDomain
		Height uint64
		View   uint64
		Phase  AttestationPhase
	}{n.config.NodeID, gbcSigningDomain(n.config), key.Height, key.View, key.Phase}, commitDigest); err != nil {
		return err
	}
	if err := n.retainOriginalControl("prepared-certificate", prepared); err != nil {
		return err
	}
	n.signedDigests[key] = commitDigest
	n.highestPrepared = cloneEntryPointer(&prepared)
	n.preparedEvidence[prepareDigest] = cloneEntry(prepared)
	if err := n.persistStateLocked(); err != nil {
		if hadDigest {
			n.signedDigests[key] = previousDigest
		} else {
			delete(n.signedDigests, key)
		}
		n.highestPrepared = previousPrepared
		if hadEvidence {
			n.preparedEvidence[prepareDigest] = previousEvidence
		} else {
			delete(n.preparedEvidence, prepareDigest)
		}
		return err
	}
	return nil
}

func (n *Node) applyCommittedEntryLocked(entry Entry) error {
	if n.persistenceErr != nil {
		return n.persistenceErr
	}
	if entry.Type == EntryMigrationV3 {
		if err := n.validateProposalSemanticsLocked(entry); err != nil {
			return err
		}
	}
	if signed, ok := n.signedDigests[voteRecordKey{Height: entry.Height, View: entry.View, Phase: AttestationCommit}]; ok && signed != commitDigestForEntry(entry) {
		return fmt.Errorf("gbc: committed entry conflicts with local commit lock at height %d", entry.Height)
	}
	if err := n.retainOriginalControl("committed-certificate", entry); err != nil {
		return err
	}
	var rotated *GBCCommitteeConfig
	var stagedSecurity *stagedCommitteeSecurity
	if entry.Type == EntryCommitteeRotation {
		if n.committee == nil {
			return errors.New("gbc: cannot rotate without an installed committee")
		}
		next, err := prepareCommitteeRotationWithVerifier(*n.committee, entry, n.config.VerifyFunc)
		if err != nil {
			return err
		}
		rotated = &next
		stagedSecurity, err = n.stageCertifiedCommitteeSecurityLockedLive(entry, next)
		if err != nil {
			return err
		}
	}
	// Write-ahead publication rule: a quorum-certified entry must be present in
	// the crash-recovery snapshot before it becomes visible through Log,
	// AwaitCommitted, OnCommit, or membership activation.  Production nodes
	// always have a state store; the nil-store compatibility constructor remains
	// finite-test-only and intentionally provides no crash guarantee.
	if n.stateStore != nil {
		durableState, err := n.committedStateSnapshotLocked(entry, rotated, stagedSecurity)
		if err != nil {
			return err
		}
		if err := n.stateStore.Save(durableState); err != nil {
			n.persistenceErr = fmt.Errorf("gbc: persist committed entry before publication: %w", err)
			return n.persistenceErr
		}
	}
	if err := n.log.PublishCommitted(entry); err != nil {
		n.persistenceErr = fmt.Errorf("gbc: publish durably committed entry: %w", err)
		return n.persistenceErr
	}
	if rotated != nil {
		if err := n.publishStagedCommitteeSecurityLocked(stagedSecurity); err != nil {
			n.persistenceErr = fmt.Errorf("gbc: publish certified successor security: %w", err)
			return n.persistenceErr
		}
		if stagedSecurity != nil {
			n.rotationAuthorityRecords = append(n.rotationAuthorityRecords, cloneRotationAuthorityRecords(stagedSecurity.authorityRecords)...)
		}
		if err := n.installCommitteeLocked(*rotated); err != nil {
			n.persistenceErr = fmt.Errorf("gbc: install certified successor committee: %w", err)
			return n.persistenceErr
		}
	}
	if n.highestPrepared != nil && n.highestPrepared.Height == entry.Height {
		n.highestPrepared = nil
	}
	if rotated == nil {
		// GBC views are scoped to one log height. A final commit starts the next
		// height at view zero and makes the prior timeout certificate irrelevant.
		n.currentView = 0
		n.highestTC = nil
		n.originalEntrySelection = nil
		n.viewChangeFrozen = false
		n.rebuildViewChangeManagerLocked()
	}
	return nil
}

// committedStateSnapshotLocked constructs the exact post-commit state without
// mutating any reader-visible structure. Saving this snapshot is the linear
// durability point; subsequent in-memory publication is idempotently
// reconstructible from the journal after a crash.
func (n *Node) committedStateSnapshotLocked(entry Entry, rotated *GBCCommitteeConfig, staged *stagedCommitteeSecurity) (NodeState, error) {
	state := n.snapshotStateLocked()
	if entry.Height != uint64(len(state.CommittedEntries))+1 {
		return NodeState{}, fmt.Errorf("gbc: committed entry height %d does not extend durable prefix %d", entry.Height, len(state.CommittedEntries))
	}
	state.CommittedEntries = append(state.CommittedEntries, cloneEntry(entry))
	if state.HighestPrepared != nil && state.HighestPrepared.Height == entry.Height {
		state.HighestPrepared = nil
	}
	state.CurrentView = 0
	state.HighestTimeoutCertificate = nil
	state.OriginalEntrySelection = nil
	if rotated != nil {
		persisted, err := persistedCommitteeFromConfig(*rotated)
		if err != nil {
			return NodeState{}, fmt.Errorf("gbc: encode durable successor committee: %w", err)
		}
		state.Committees = append(state.Committees, persisted)
		state.CurrentCommitteeVersion = rotated.Version
		if staged != nil {
			state.RotationAuthorityRecords = append(state.RotationAuthorityRecords, cloneRotationAuthorityRecords(staged.authorityRecords)...)
		}
	}
	return state, nil
}

func (n *Node) installCommitteeLocked(next GBCCommitteeConfig) error {
	if n.committee == nil || next.Version != n.committee.Version+1 {
		return errors.New("gbc: successor committee does not follow the installed committee")
	}
	oldMembers := append([]uint64(nil), n.config.MemberIDs...)
	oldDomain := gbcSigningDomain(n.config)
	newDomain := types.SigningDomain{DeploymentVersion: n.config.DeploymentVersion, ConfigID: next.Version, Epoch: n.config.Epoch, Lane: GBCLane}
	verifier := verifierForCommittee(next)
	if n.config.RequireCertifiedKeyLifecycle || n.config.KeyRegistry != nil {
		if n.config.KeyRegistry == nil {
			return errors.New("gbc: certified rotation lost its key registry")
		}
		if err := n.config.KeyRegistry.ActivateSuccessorDomain(oldDomain, newDomain, next.MemberIDs); err != nil {
			return fmt.Errorf("gbc: activate successor key domain: %w", err)
		}
		verifier = certifiedAttestationVerifier(n.config.KeyRegistry, newDomain)
	}
	if err := n.log.InstallCommitteeConfig(next, verifier); err != nil {
		return err
	}
	n.config.ConsensusSigner = n.pendingSuccessorSigner
	n.pendingSuccessorSigner = nil
	n.committeeHistory = append(n.committeeHistory, cloneCommitteeConfig(next))
	n.adoptCommitteeRuntimeLocked(next)
	n.currentView = 0
	n.highestTC = nil
	n.highestPrepared = nil
	n.originalEntrySelection = nil
	n.preparedEvidence = make(map[[32]byte]Entry)
	n.pending = make(map[uint64]*pendingEntry)
	n.orphanAttestations = make(map[uint64]map[uint64]Attestation)
	n.clearSyncStateLocked()
	n.viewChangeFrozen = false
	n.updateTransportCommitteeLocked(oldMembers, next.MemberIDs)
	n.rebuildViewChangeManagerLocked()
	return nil
}

func (n *Node) adoptCommitteeRuntimeLocked(committee GBCCommitteeConfig) {
	copyCommittee := cloneCommitteeConfig(committee)
	n.committee = &copyCommittee
	n.config.Committee = &copyCommittee
	n.config.MemberIDs = append([]uint64(nil), copyCommittee.MemberIDs...)
	n.config.NumMembers = len(copyCommittee.MemberIDs)
	n.config.PublicKeys = make(map[uint64]ed25519.PublicKey, len(copyCommittee.PublicKeys))
	for id, publicKey := range copyCommittee.PublicKeys {
		n.config.PublicKeys[id] = append(ed25519.PublicKey(nil), publicKey...)
	}
	if n.config.RequireCertifiedKeyLifecycle || n.config.KeyRegistry != nil {
		domain := types.SigningDomain{DeploymentVersion: n.config.DeploymentVersion, ConfigID: copyCommittee.Version, Epoch: n.config.Epoch, Lane: GBCLane}
		n.config.VerifyFunc = certifiedAttestationVerifier(n.config.KeyRegistry, domain)
		n.config.Observer = !containsIdentity(copyCommittee.MemberIDs, n.config.NodeID) || n.config.ConsensusSigner == nil || !n.config.KeyRegistry.CanVote(n.config.NodeID, domain)
	} else {
		n.config.VerifyFunc = verifierForCommittee(copyCommittee)
		n.config.Observer = !containsIdentity(copyCommittee.MemberIDs, n.config.NodeID)
	}
}

// prepareCertifiedCommitteeSecurityLocked validates and stages every
// successor-domain key before the rotation entry can advance the local log.
// The staged keys remain non-voting until installCommitteeLocked performs the
// single local domain activation.
func (n *Node) validateProposalSemanticsLocked(entry Entry) error {
	if entry.Type == EntryMigrationV3 {
		if n.originalEvidence == nil || n.config.MigrationRules == nil {
			return errors.New("gbc: migration evidence branch is not assembled")
		}
		if err := n.config.MigrationRules.ValidateMigrationControl(cloneEntry(entry), n.log.Entries()); err != nil {
			return err
		}
		return n.retainOriginalControl("validated-entry", entry)
	}
	if entry.Type != EntryCommitteeRotation {
		return nil
	}
	if n.committee == nil {
		return errors.New("gbc: cannot validate rotation without an installed committee")
	}
	_, next, err := DecodeCommitteeRotationRecord(entry.Payload, len(n.committee.PublicKeys) > 0)
	if err != nil {
		return err
	}
	if next.Version != n.committee.Version+1 {
		return errors.New("gbc: proposed rotation does not follow the installed committee")
	}
	_, err = n.stageCertifiedCommitteeSecurityLocked(entry, next)
	return err
}

func (n *Node) stageCertifiedCommitteeSecurityLocked(entry Entry, next GBCCommitteeConfig) (*stagedCommitteeSecurity, error) {
	return n.stageCertifiedCommitteeSecurityLockedLive(entry, next)
}

func (n *Node) stageCertifiedCommitteeSecurityLockedLive(entry Entry, next GBCCommitteeConfig) (*stagedCommitteeSecurity, error) {
	return n.stageCertifiedCommitteeSecurityLockedMode(entry, next, false)
}

func (n *Node) stageCertifiedCommitteeSecurityLockedHistorical(entry Entry, next GBCCommitteeConfig) (*stagedCommitteeSecurity, error) {
	return n.stageCertifiedCommitteeSecurityLockedMode(entry, next, true)
}

func (n *Node) stageCertifiedCommitteeSecurityLockedMode(entry Entry, next GBCCommitteeConfig, historical bool) (*stagedCommitteeSecurity, error) {
	if !n.config.RequireCertifiedKeyLifecycle && n.config.KeyRegistry == nil && n.config.ConsensusSigner == nil {
		return nil, nil
	}
	if n.config.KeyRegistry == nil || n.committee == nil {
		return nil, errors.New("gbc: certified rotation has no installed key registry/committee")
	}
	if isNilStateSyncAuthorityProvider(n.config.StateSyncAuthorityProvider) && !historical {
		return nil, errors.New("gbc: certified rotation has no state-sync authority provider")
	}
	record, _, err := DecodeCommitteeRotationRecord(entry.Payload, true)
	if err != nil {
		return nil, err
	}
	if err := record.validateCertifiedBundle(n.committee.Version); err != nil {
		return nil, err
	}
	prefixHeight, prefixDigest, err := n.log.CommittedPrefix()
	if err != nil {
		return nil, err
	}
	certifiedPrefixDigest, err := hex.DecodeString(record.PredecessorPrefixDigestHex)
	if err != nil || len(certifiedPrefixDigest) != len(prefixDigest) {
		return nil, errors.New("gbc: certified rotation has an invalid predecessor prefix digest")
	}
	if entry.Height != prefixHeight+1 || record.PredecessorHeight != prefixHeight || !bytes.Equal(certifiedPrefixDigest, prefixDigest[:]) {
		return nil, fmt.Errorf("gbc: rotation at height %d does not extend local committed prefix height %d", entry.Height, prefixHeight)
	}
	entryDigest := digestForEntry(entry)
	stagedRegistry, baseSnapshot, err := n.config.KeyRegistry.CloneWithSnapshot()
	if err != nil {
		return nil, fmt.Errorf("gbc: clone key registry for rotation: %w", err)
	}
	oldDomain := gbcSigningDomain(n.config)
	newDomain := types.SigningDomain{DeploymentVersion: n.config.DeploymentVersion, ConfigID: next.Version, Epoch: n.config.Epoch, Lane: GBCLane}
	stateSyncByIdentity := make(map[uint64]types.StateSyncCertificate, len(record.StateSyncCertificates))
	authorityContextByIdentity := make(map[uint64]types.StateSyncAuthorityContextV2, len(record.StateSyncCertificates))
	authorityRecords := make([]RotationAuthorityRecordV1, 0, len(record.StateSyncCertificates))
	seenAuthorityTargets := make(map[uint64]struct{}, len(record.StateSyncCertificates))
	for _, certificate := range record.StateSyncCertificates {
		v2, err := certificate.V2Certificate()
		if err != nil {
			return nil, fmt.Errorf("gbc: state-sync certificate is not explicit V2: %w", err)
		}
		statement := v2.Statement
		if _, duplicate := seenAuthorityTargets[statement.TargetIdentity]; duplicate {
			return nil, fmt.Errorf("gbc: duplicate state-sync authority target %d", statement.TargetIdentity)
		}
		seenAuthorityTargets[statement.TargetIdentity] = struct{}{}
		query := CommitteeRotationAuthorityQuery{
			EntryDigest: append([]byte(nil), entryDigest[:]...), EntryHeight: entry.Height,
			PredecessorHeight: prefixHeight, PredecessorPrefixDigest: append([]byte(nil), prefixDigest[:]...),
			OldCommitteeVersion: n.committee.Version, NewCommitteeVersion: next.Version,
			NewCommitteeDigest: append([]byte(nil), next.GenesisDigest...), TargetIdentity: statement.TargetIdentity,
		}
		var context types.StateSyncAuthorityContextV2
		if historical {
			context, err = n.authorityContextFromDurableRecord(entry, v2, query)
		} else {
			context, err = n.config.StateSyncAuthorityProvider.ResolveStateSyncAuthorityContext(cloneCommitteeRotationAuthorityQuery(query))
		}
		if err != nil {
			return nil, fmt.Errorf("gbc: resolve state-sync authority for target %d: %w", statement.TargetIdentity, err)
		}
		context = cloneStateSyncAuthorityContext(context)
		if err := validateCommitteeRotationAuthorityContext(query, context, *n.committee, next, oldDomain, newDomain); err != nil {
			return nil, fmt.Errorf("gbc: invalid state-sync authority for target %d: %w", statement.TargetIdentity, err)
		}
		expectedStatement, statementErr := context.CanonicalStatement()
		if statementErr != nil || v2.Quorum != context.ExpectedQuorum || !types.EqualStateSyncStatementV2(statement, expectedStatement) {
			return nil, fmt.Errorf("gbc: state-sync certificate for %d does not match durable authority statement", statement.TargetIdentity)
		}
		// The predecessor quorum can be checked before successor keys are staged.
		// The target acknowledgement and durable receipt are checked with the
		// complete authority-aware verifier below, after the cloned registry has
		// the successor's certified keys.
		if historical {
			if !stagedRegistry.VerifyHistoricalStateSyncWitnessQuorumV2(statement, v2.Signatures, context.OldMembers, context.ExpectedQuorum) {
				return nil, fmt.Errorf("gbc: historical state-sync certificate for %d lacks the old-committee quorum", statement.TargetIdentity)
			}
		} else if !stagedRegistry.VerifyStateSyncWitnessQuorumV2(statement, v2.Signatures, context.OldMembers, context.ExpectedQuorum) {
			return nil, fmt.Errorf("gbc: state-sync certificate for %d lacks the old-committee quorum", statement.TargetIdentity)
		}
		stateSyncByIdentity[statement.TargetIdentity] = certificate
		authorityContextByIdentity[statement.TargetIdentity] = context
		newRecord, recordErr := newRotationAuthorityRecordV1(entry, context, next.GenesisDigest, v2)
		if recordErr != nil {
			return nil, fmt.Errorf("gbc: construct rotation authority for target %d: %w", statement.TargetIdentity, recordErr)
		}
		if historical {
			if durableRecord, found := n.rotationAuthorityRecord(entry.Height, statement.TargetIdentity); !found {
				return nil, fmt.Errorf("gbc: durable rotation authority for target %d is missing", statement.TargetIdentity)
			} else if err := durableRecord.ValidateFor(entry, v2); err != nil {
				return nil, fmt.Errorf("gbc: durable rotation authority for target %d is invalid: %w", statement.TargetIdentity, err)
			} else if !rotationAuthorityRecordsEqual(durableRecord, newRecord) {
				return nil, fmt.Errorf("gbc: durable rotation authority for target %d differs from reconstructed context", statement.TargetIdentity)
			}
		}
		authorityRecords = append(authorityRecords, newRecord)
	}
	if len(seenAuthorityTargets) != len(next.MemberIDs) {
		return nil, errors.New("gbc: certified rotation authority does not cover every successor target")
	}
	recoveryByIdentity := make(map[uint64]types.RecoveryCertificate, len(record.RecoveryCertificates))
	for _, recovery := range record.RecoveryCertificates {
		recoveryByIdentity[recovery.IdentityID] = recovery
	}
	normalKeys := make([]types.EpochKeyCertificate, 0, len(record.EpochKeyCertificates))
	for _, epochKey := range record.EpochKeyCertificates {
		if epochKey.OldDomain != oldDomain || epochKey.NewDomain != newDomain {
			return nil, fmt.Errorf("gbc: epoch key for %d is bound to another domain", epochKey.IdentityID)
		}
		stateSync := stateSyncByIdentity[epochKey.IdentityID]
		stateSyncDigest := types.StateSyncCertificateDigest(stateSync)
		if !bytes.Equal(stateSyncDigest[:], epochKey.StateSyncDigest) {
			return nil, fmt.Errorf("gbc: epoch key for %d lost its state-sync binding", epochKey.IdentityID)
		}
		if len(epochKey.RecoveryDigest) == 0 {
			normalKeys = append(normalKeys, epochKey)
			continue
		}
		recovery, ok := recoveryByIdentity[epochKey.IdentityID]
		if !ok {
			return nil, fmt.Errorf("gbc: recovered key for %d has no recovery certificate", epochKey.IdentityID)
		}
		if err := stagedRegistry.AdvanceRecoveryAndInstall(recovery, epochKey); err != nil {
			return nil, fmt.Errorf("gbc: install recovered key for %d: %w", epochKey.IdentityID, err)
		}
	}
	if len(normalKeys) > 0 {
		if err := stagedRegistry.InstallSuccessorKeys(normalKeys); err != nil {
			return nil, fmt.Errorf("gbc: stage successor key batch: %w", err)
		}
	}
	for identityID, certificate := range stateSyncByIdentity {
		v2, err := certificate.V2Certificate()
		if err != nil {
			return nil, fmt.Errorf("gbc: state-sync certificate for %d is not explicit V2: %w", identityID, err)
		}
		context := authorityContextByIdentity[identityID]
		if historical {
			if !stagedRegistry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(v2, context) {
				return nil, fmt.Errorf("gbc: historical state-sync certificate for %d lacks a valid target acknowledgement or receipt", identityID)
			}
		} else {
			// The old-domain witness quorum was authenticated above while every
			// predecessor key was still InstalledVoting.  A recovered member is
			// deliberately moved to StateSynced before the successor batch is
			// published, so rerunning the combined live verifier here would
			// incorrectly reject its already-authenticated witness shares.  The
			// remaining checks are the successor acknowledgement and durable
			// receipt, both of which are valid against staged RekeyCertified keys;
			// the canonical statement/context equality was also checked before any
			// lifecycle mutation.
			if types.ValidateStateSyncCertificateV2Shape(v2) != nil ||
				!stagedRegistry.VerifyStateSyncTargetAcknowledgementV2(v2.Statement, v2.TargetAcknowledgement) ||
				!stagedRegistry.VerifyStateSyncReceiptV2(v2.Statement, v2.Receipt) {
				return nil, fmt.Errorf("gbc: state-sync certificate for %d lacks a valid target acknowledgement or receipt", identityID)
			}
		}
	}
	var successorSigner ebcrypto.ConsensusSigner
	if containsIdentity(next.MemberIDs, n.config.NodeID) {
		if n.config.RequireCertifiedKeyLifecycle && n.config.SuccessorSignerProvider == nil {
			return nil, errors.New("gbc: certified rotation lacks a successor signer provider")
		}
		publicKey, state, ok := stagedRegistry.ResolvePublicKey(n.config.NodeID, newDomain)
		if !ok || state != types.KeyStateRekeyCertified {
			return nil, errors.New("gbc: local successor member lacks a certified key")
		}
		if n.config.SuccessorSignerProvider != nil {
			signer, signerErr := n.config.SuccessorSignerProvider.SignerFor(n.config.NodeID, newDomain, publicKey)
			if signerErr != nil {
				return nil, fmt.Errorf("gbc: obtain successor signer: %w", signerErr)
			}
			if signer == nil || signer.IdentityID() != n.config.NodeID || signer.Domain() != newDomain || !bytes.Equal(signer.PublicKey(), publicKey) {
				return nil, errors.New("gbc: successor signer provider returned mismatched authority")
			}
			successorSigner = signer
		}
	}
	return &stagedCommitteeSecurity{registry: stagedRegistry, baseSnapshot: baseSnapshot, signer: successorSigner, authorityRecords: authorityRecords}, nil
}

func isNilStateSyncAuthorityProvider(provider CommitteeRotationStateSyncAuthorityProvider) bool {
	if provider == nil {
		return true
	}
	value := reflect.ValueOf(provider)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func cloneCommitteeRotationAuthorityQuery(query CommitteeRotationAuthorityQuery) CommitteeRotationAuthorityQuery {
	query.EntryDigest = append([]byte(nil), query.EntryDigest...)
	query.PredecessorPrefixDigest = append([]byte(nil), query.PredecessorPrefixDigest...)
	query.NewCommitteeDigest = append([]byte(nil), query.NewCommitteeDigest...)
	return query
}

func validateCommitteeRotationAuthorityContext(query CommitteeRotationAuthorityQuery, context types.StateSyncAuthorityContextV2, old GBCCommitteeConfig, next GBCCommitteeConfig, oldDomain, newDomain types.SigningDomain) error {
	if len(query.EntryDigest) != sha256.Size || len(query.PredecessorPrefixDigest) != sha256.Size || len(query.NewCommitteeDigest) != sha256.Size {
		return errors.New("authority query contains an invalid digest")
	}
	if query.EntryHeight == 0 || query.EntryHeight != query.PredecessorHeight+1 || query.OldCommitteeVersion != old.Version || query.NewCommitteeVersion != next.Version || !bytes.Equal(query.NewCommitteeDigest, next.GenesisDigest) {
		return errors.New("authority query does not select this consecutive committee rotation")
	}
	if err := context.Validate(); err != nil {
		return err
	}
	// TransitionDigest is the reconfiguration transition authority resolved by
	// the provider.  It is intentionally distinct from NewCommitteeDigest,
	// which identifies the successor GBC membership and is not a transition
	// digest.
	if context.TransitionVersion != next.Version || context.OldConfigID != old.Version || context.NewConfigID != next.Version ||
		context.OldDomain != oldDomain || context.NewDomain != newDomain ||
		context.CommittedHeight != query.PredecessorHeight || !bytes.Equal(context.PredecessorPrefixDigest, query.PredecessorPrefixDigest) ||
		context.TargetIdentity != query.TargetIdentity || context.ExpectedQuorum != old.Quorum ||
		!sameIdentitySet(context.OldMembers, old.MemberIDs) || !containsIdentity(next.MemberIDs, context.TargetIdentity) {
		return errors.New("authority context does not bind the durable committee rotation")
	}
	return nil
}

func sameIdentitySet(left, right []uint64) bool {
	if len(left) != len(right) {
		return false
	}
	seen := make(map[uint64]struct{}, len(left))
	for _, identityID := range left {
		if _, duplicate := seen[identityID]; duplicate {
			return false
		}
		seen[identityID] = struct{}{}
	}
	for _, identityID := range right {
		if _, present := seen[identityID]; !present {
			return false
		}
	}
	return true
}

func (n *Node) authorityContextFromDurableRecord(entry Entry, certificate types.StateSyncCertificateV2, query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
	record, ok := n.rotationAuthorityRecord(query.EntryHeight, query.TargetIdentity)
	if !ok {
		return types.StateSyncAuthorityContextV2{}, errors.New("durable rotation authority record is missing")
	}
	if err := record.ValidateFor(entry, certificate); err != nil {
		return types.StateSyncAuthorityContextV2{}, err
	}
	if record.EntryHeight != query.EntryHeight || record.EntryDigestHex != hex.EncodeToString(query.EntryDigest) ||
		record.PredecessorHeight != query.PredecessorHeight || record.PredecessorPrefixDigestHex != hex.EncodeToString(query.PredecessorPrefixDigest) ||
		record.OldCommitteeVersion != query.OldCommitteeVersion || record.NewCommitteeVersion != query.NewCommitteeVersion ||
		record.NewCommitteeDigestHex != hex.EncodeToString(query.NewCommitteeDigest) || record.TargetIdentity != query.TargetIdentity {
		return types.StateSyncAuthorityContextV2{}, errors.New("durable rotation authority selector does not match replay query")
	}
	return cloneStateSyncAuthorityContext(record.Context), nil
}

func (n *Node) rotationAuthorityRecord(entryHeight, targetIdentity uint64) (RotationAuthorityRecordV1, bool) {
	if n == nil {
		return RotationAuthorityRecordV1{}, false
	}
	for _, record := range n.rotationAuthorityRecords {
		if record.EntryHeight == entryHeight && record.TargetIdentity == targetIdentity {
			return cloneRotationAuthorityRecord(record), true
		}
	}
	return RotationAuthorityRecordV1{}, false
}

func validateRotationAuthorityRecords(records []RotationAuthorityRecordV1) error {
	seen := make(map[string]struct{}, len(records))
	for _, record := range records {
		if err := record.Validate(); err != nil {
			return err
		}
		key := fmt.Sprintf("%d/%d", record.EntryHeight, record.TargetIdentity)
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("gbc: duplicate durable rotation authority record %s", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateRotationAuthorityRecordHistory(entries []Entry, records []RotationAuthorityRecordV1, pending ...*PendingHistoricalPrefixV1) error {
	if len(records) == 0 {
		return nil
	}
	var pendingPrefix *PendingHistoricalPrefixV1
	if len(pending) > 0 {
		pendingPrefix = pending[0]
	}
	entriesByHeight := make(map[uint64]Entry, len(entries))
	for _, entry := range entries {
		entriesByHeight[entry.Height] = entry
	}
	for _, record := range records {
		entry, ok := entriesByHeight[record.EntryHeight]
		if !ok || entry.Type != EntryCommitteeRotation {
			if pendingPrefix == nil || record.EntryHeight != pendingPrefix.EntryHeight {
				return fmt.Errorf("gbc: rotation authority record at height %d has no committed rotation entry", record.EntryHeight)
			}
			entry = pendingPrefix.RotationEntry
		}
		entryDigest := digestForEntry(entry)
		if record.EntryDigestHex != hex.EncodeToString(entryDigest[:]) {
			return fmt.Errorf("gbc: rotation authority record at height %d is bound to another entry", record.EntryHeight)
		}
		rotation, _, err := DecodeCommitteeRotationRecord(entry.Payload, false)
		if err != nil {
			return fmt.Errorf("gbc: decode committed rotation at height %d for authority record: %w", record.EntryHeight, err)
		}
		if rotation.TargetVersion != record.NewCommitteeVersion || rotation.TargetDigestHex != record.NewCommitteeDigestHex {
			return fmt.Errorf("gbc: rotation authority record at height %d names another successor committee", record.EntryHeight)
		}
		if pendingPrefix != nil && record.EntryHeight == pendingPrefix.EntryHeight && record.EntryDigestHex != pendingPrefix.EntryDigestHex {
			return fmt.Errorf("gbc: rotation authority record at height %d disagrees with pending rotation", record.EntryHeight)
		}
		targetFound := false
		for _, certificate := range rotation.StateSyncCertificates {
			v2, err := certificate.V2Certificate()
			if err != nil {
				return fmt.Errorf("gbc: rotation authority record at height %d has an invalid state-sync certificate: %w", record.EntryHeight, err)
			}
			if v2.Statement.TargetIdentity == record.TargetIdentity {
				targetFound = true
				break
			}
		}
		if !targetFound {
			return fmt.Errorf("gbc: rotation authority record at height %d has no target %d certificate", record.EntryHeight, record.TargetIdentity)
		}
	}
	return nil
}

func rotationAuthorityRecordsEqual(left, right RotationAuthorityRecordV1) bool {
	return reflect.DeepEqual(cloneRotationAuthorityRecord(left), cloneRotationAuthorityRecord(right))
}

func (n *Node) publishStagedCommitteeSecurityLocked(staged *stagedCommitteeSecurity) error {
	if staged == nil {
		return nil
	}
	if n.config.KeyRegistry == nil || staged.registry == nil {
		return errors.New("gbc: staged committee security lost its key registry")
	}
	if err := n.config.KeyRegistry.CompareAndReplace(staged.baseSnapshot, staged.registry); err != nil {
		return err
	}
	n.pendingSuccessorSigner = staged.signer
	return nil
}

func (n *Node) rebuildViewChangeManagerLocked() {
	old := n.viewChange
	if old != nil {
		old.Stop()
	}
	n.viewChange = nil
	if n.committee != nil {
		n.viewChange = NewCommitteeViewChangeManager(n.config.NodeID, *n.committee, n.config.ViewChangeTimeout, n.log.Height, n.verifyTimeoutVote)
		n.viewChange.OnTCFormed(n.handleLocalTimeoutCertificate)
		if n.started {
			n.viewChange.Start()
		}
	}
}

type committeePeerUpdater interface {
	AddPeer(uint64)
	RemovePeer(uint64)
}

func (n *Node) updateTransportCommitteeLocked(oldMembers, newMembers []uint64) {
	updater, ok := n.transport.(committeePeerUpdater)
	if !ok {
		return
	}
	for _, id := range oldMembers {
		if !containsIdentity(newMembers, id) {
			updater.RemovePeer(id)
		}
	}
	for _, id := range newMembers {
		if !containsIdentity(oldMembers, id) {
			updater.AddPeer(id)
		}
	}
}

// PersistenceError exposes the fail-closed reason for health checks and fault
// campaigns. A non-nil value means this process will not emit further votes.
func (n *Node) PersistenceError() error {
	if n == nil {
		return errors.New("gbc: nil node")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.persistenceErr
}

func persistedCommitteeFromConfig(cfg GBCCommitteeConfig) (PersistedCommittee, error) {
	if err := cfg.Validate(); err != nil {
		return PersistedCommittee{}, err
	}
	persisted := PersistedCommittee{
		Version:          cfg.Version,
		MemberIDs:        append([]uint64(nil), cfg.MemberIDs...),
		Faults:           cfg.Faults,
		Quorum:           cfg.Quorum,
		GenesisDigestHex: hex.EncodeToString(cfg.GenesisDigest),
		PublicKeys:       make([]CommitteePublicKeyRecord, 0, len(cfg.PublicKeys)),
	}
	sort.Slice(persisted.MemberIDs, func(i, j int) bool { return persisted.MemberIDs[i] < persisted.MemberIDs[j] })
	for id, publicKey := range cfg.PublicKeys {
		if len(publicKey) != ed25519.PublicKeySize {
			return PersistedCommittee{}, fmt.Errorf("committee member %d has invalid public key", id)
		}
		persisted.PublicKeys = append(persisted.PublicKeys, CommitteePublicKeyRecord{NodeID: id, PublicKeyHex: hex.EncodeToString(publicKey)})
	}
	sort.Slice(persisted.PublicKeys, func(i, j int) bool { return persisted.PublicKeys[i].NodeID < persisted.PublicKeys[j].NodeID })
	return persisted, nil
}

func committeeConfigFromPersisted(persisted PersistedCommittee) (GBCCommitteeConfig, error) {
	digest, err := hex.DecodeString(persisted.GenesisDigestHex)
	if err != nil {
		return GBCCommitteeConfig{}, fmt.Errorf("decode committee digest: %w", err)
	}
	committee, err := NewCommitteeConfig(persisted.Version, persisted.MemberIDs, persisted.Faults, digest)
	if err != nil {
		return GBCCommitteeConfig{}, err
	}
	if committee.Quorum != persisted.Quorum {
		return GBCCommitteeConfig{}, fmt.Errorf("persisted quorum %d does not match n-f quorum %d", persisted.Quorum, committee.Quorum)
	}
	if len(persisted.PublicKeys) > 0 {
		keys := make(map[uint64][]byte, len(persisted.PublicKeys))
		for _, record := range persisted.PublicKeys {
			if _, duplicate := keys[record.NodeID]; duplicate {
				return GBCCommitteeConfig{}, fmt.Errorf("duplicate persisted public key for member %d", record.NodeID)
			}
			publicKey, err := hex.DecodeString(record.PublicKeyHex)
			if err != nil || len(publicKey) != ed25519.PublicKeySize {
				return GBCCommitteeConfig{}, fmt.Errorf("invalid persisted public key for member %d", record.NodeID)
			}
			keys[record.NodeID] = publicKey
		}
		if err := committee.SetPublicKeys(keys); err != nil {
			return GBCCommitteeConfig{}, err
		}
	}
	return committee, nil
}

func verifierForCommittee(committee GBCCommitteeConfig) AttestationVerifier {
	if len(committee.PublicKeys) == 0 {
		return defaultVerifyFunc
	}
	keys := make(map[uint64]ed25519.PublicKey, len(committee.PublicKeys))
	for id, publicKey := range committee.PublicKeys {
		keys[id] = append(ed25519.PublicKey(nil), publicKey...)
	}
	return ed25519VerifyFunc(keys)
}

func cloneCommitteeConfig(committee GBCCommitteeConfig) GBCCommitteeConfig {
	copyCommittee := committee
	copyCommittee.MemberIDs = append([]uint64(nil), committee.MemberIDs...)
	copyCommittee.GenesisDigest = append([]byte(nil), committee.GenesisDigest...)
	if len(committee.PublicKeys) > 0 {
		copyCommittee.PublicKeys = make(map[uint64][]byte, len(committee.PublicKeys))
		for id, publicKey := range committee.PublicKeys {
			copyCommittee.PublicKeys[id] = append([]byte(nil), publicKey...)
		}
	}
	return copyCommittee
}

func containsIdentity(identities []uint64, target uint64) bool {
	for _, identity := range identities {
		if identity == target {
			return true
		}
	}
	return false
}

func persistedCommitteesEqual(a, b PersistedCommittee) bool {
	if a.Version != b.Version || a.Faults != b.Faults || a.Quorum != b.Quorum || a.GenesisDigestHex != b.GenesisDigestHex || len(a.MemberIDs) != len(b.MemberIDs) || len(a.PublicKeys) != len(b.PublicKeys) {
		return false
	}
	for i := range a.MemberIDs {
		if a.MemberIDs[i] != b.MemberIDs[i] {
			return false
		}
	}
	for i := range a.PublicKeys {
		if a.PublicKeys[i] != b.PublicKeys[i] {
			return false
		}
	}
	return true
}

func sameEntry(a, b Entry) bool {
	return a.Height == b.Height && a.View == b.View && a.DeploymentVersion == b.DeploymentVersion && a.Epoch == b.Epoch && a.Type == b.Type && a.CommitteeVersion == b.CommitteeVersion && a.Lane == b.Lane && bytes.Equal(a.Payload, b.Payload)
}
