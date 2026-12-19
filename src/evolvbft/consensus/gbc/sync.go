package gbc

import (
	"bytes"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type pendingSyncRequest struct {
	peer      uint64
	request   SyncRequest
	createdAt time.Time
}

type syncRateWindow struct {
	startedAt time.Time
	count     int
}

func cloneSyncRequest(request SyncRequest) SyncRequest {
	request.RequestID = append([]byte(nil), request.RequestID...)
	request.PrefixDigest = append([]byte(nil), request.PrefixDigest...)
	request.Signature = append([]byte(nil), request.Signature...)
	return request
}

func cloneSyncResponse(response SyncResponse) SyncResponse {
	response.RequestID = append([]byte(nil), response.RequestID...)
	response.ResponseID = append([]byte(nil), response.ResponseID...)
	response.PrefixDigest = append([]byte(nil), response.PrefixDigest...)
	response.EntriesDigest = append([]byte(nil), response.EntriesDigest...)
	response.Signature = append([]byte(nil), response.Signature...)
	entries := make([]Entry, len(response.Entries))
	for i := range response.Entries {
		entries[i] = cloneEntry(response.Entries[i])
	}
	response.Entries = entries
	return response
}

// cloneSyncLogLocked makes a private log image for sync-batch preflight. The
// caller already holds the node lock; the log's own read lock still protects
// concurrent readers that use Node.Log directly.
func cloneSyncLogLocked(log *Log) *Log {
	if log == nil {
		return nil
	}
	log.mu.RLock()
	defer log.mu.RUnlock()
	copyLog := &Log{
		entries:          make(map[uint64]Entry, len(log.entries)),
		latestByType:     make(map[EntryType]Entry, len(log.latestByType)),
		nextHeight:       log.nextHeight,
		numMembers:       log.numMembers,
		quorum:           log.quorum,
		quorumExplicit:   log.quorumExplicit,
		members:          cloneMemberSet(log.members),
		verifier:         log.verifier,
		committeeBound:   log.committeeBound,
		committeeVersion: log.committeeVersion,
		committeeLane:    log.committeeLane,
		prefixDigests:    make(map[uint64][32]byte, len(log.prefixDigests)),
	}
	for height, entry := range log.entries {
		copyLog.entries[height] = cloneEntry(entry)
	}
	for entryType, entry := range log.latestByType {
		copyLog.latestByType[entryType] = cloneEntry(entry)
	}
	for height, digest := range log.prefixDigests {
		copyLog.prefixDigests[height] = digest
	}
	if len(log.committeeHistory) > 0 {
		copyLog.committeeHistory = make(map[uint64]logCommitteeBinding, len(log.committeeHistory))
		for version, binding := range log.committeeHistory {
			binding.members = cloneMemberSet(binding.members)
			copyLog.committeeHistory[version] = binding
		}
	}
	return copyLog
}

func cloneSyncPendingLocked(pending map[uint64]*pendingEntry) map[uint64]*pendingEntry {
	copyPending := make(map[uint64]*pendingEntry, len(pending))
	for height, item := range pending {
		if item == nil {
			copyPending[height] = nil
			continue
		}
		copyItem := *item
		copyItem.entry = cloneEntry(item.entry)
		copyItem.attestations = make(map[uint64]Attestation, len(item.attestations))
		for signerID, attestation := range item.attestations {
			copyItem.attestations[signerID] = Attestation{SignerID: attestation.SignerID, Phase: attestation.Phase, Signature: append([]byte(nil), attestation.Signature...)}
		}
		copyItem.commitAttestations = make(map[uint64]Attestation, len(item.commitAttestations))
		for signerID, attestation := range item.commitAttestations {
			copyItem.commitAttestations[signerID] = Attestation{SignerID: attestation.SignerID, Phase: attestation.Phase, Signature: append([]byte(nil), attestation.Signature...)}
		}
		copyPending[height] = &copyItem
	}
	return copyPending
}

func cloneSyncOrphansLocked(orphan map[uint64]map[uint64]Attestation) map[uint64]map[uint64]Attestation {
	copyOrphans := make(map[uint64]map[uint64]Attestation, len(orphan))
	for height, attestations := range orphan {
		copyAttestationsBySigner := make(map[uint64]Attestation, len(attestations))
		for signerID, attestation := range attestations {
			copyAttestationsBySigner[signerID] = Attestation{SignerID: attestation.SignerID, Phase: attestation.Phase, Signature: append([]byte(nil), attestation.Signature...)}
		}
		copyOrphans[height] = copyAttestationsBySigner
	}
	return copyOrphans
}

// newSyncApplyShadowLocked creates an isolated Node image on which the whole
// batch is applied without touching the live log, lifecycle registry, timers,
// transport peers, or state checkpoint. Verified original certificates may be
// retained in the append-only evidence journal; they confer no application or
// installation effect. The returned registry snapshot is used to
// publish any staged committee rotation only after the final durable snapshot
// has been accepted.
func newSyncApplyShadowLocked(n *Node) (*Node, *ebcrypto.KeyRegistry, ebcrypto.KeyRegistrySnapshot, *ebcrypto.KeyRegistry, error) {
	config := n.config
	config.MemberIDs = append([]uint64(nil), n.config.MemberIDs...)
	if len(n.config.PublicKeys) > 0 {
		config.PublicKeys = make(map[uint64]ed25519.PublicKey, len(n.config.PublicKeys))
		for identity, publicKey := range n.config.PublicKeys {
			config.PublicKeys[identity] = append(ed25519.PublicKey(nil), publicKey...)
		}
	}
	var committee *GBCCommitteeConfig
	if n.committee != nil {
		copyCommittee := cloneCommitteeConfig(*n.committee)
		committee = &copyCommittee
	}
	config.Committee = committee

	var liveRegistry, originalRegistryClone *ebcrypto.KeyRegistry
	var registrySnapshot ebcrypto.KeyRegistrySnapshot
	if n.config.KeyRegistry != nil {
		liveRegistry = n.config.KeyRegistry
		var err error
		originalRegistryClone, registrySnapshot, err = liveRegistry.CloneWithSnapshot()
		if err != nil {
			return nil, nil, ebcrypto.KeyRegistrySnapshot{}, nil, err
		}
		config.KeyRegistry, _, err = liveRegistry.CloneWithSnapshot()
		if err != nil {
			return nil, nil, ebcrypto.KeyRegistrySnapshot{}, nil, err
		}
		config.VerifyFunc = certifiedAttestationVerifier(config.KeyRegistry, gbcSigningDomain(config))
	}
	copyCommitteeHistory := make([]GBCCommitteeConfig, len(n.committeeHistory))
	for index, history := range n.committeeHistory {
		copyCommitteeHistory[index] = cloneCommitteeConfig(history)
	}
	copySignedDigests := make(map[voteRecordKey][32]byte, len(n.signedDigests))
	for key, digest := range n.signedDigests {
		copySignedDigests[key] = digest
	}
	copyPreparedEvidence := make(map[[32]byte]Entry, len(n.preparedEvidence))
	for digest, entry := range n.preparedEvidence {
		copyPreparedEvidence[digest] = cloneEntry(entry)
	}
	copySync := make(map[string]pendingSyncRequest, len(n.pendingSync))
	for key, request := range n.pendingSync {
		copySync[key] = pendingSyncRequest{peer: request.peer, request: cloneSyncRequest(request.request), createdAt: request.createdAt}
	}
	copySyncByPeer := make(map[uint64]string, len(n.pendingSyncByPeer))
	for peer, key := range n.pendingSyncByPeer {
		copySyncByPeer[peer] = key
	}
	copyRate := make(map[uint64]syncRateWindow, len(n.syncRateByRequester))
	for peer, window := range n.syncRateByRequester {
		copyRate[peer] = window
	}
	shadow := &Node{
		config:                  config,
		log:                     cloneSyncLogLocked(n.log),
		committee:               committee,
		committeeHistory:        copyCommitteeHistory,
		currentView:             n.currentView,
		originalEvidence:        n.originalEvidence,
		originalEvidenceBinding: bytes.Clone(n.originalEvidenceBinding),
		originalEntrySelection:  cloneEntryPointer(n.originalEntrySelection),
		viewChangeFrozen:        n.viewChangeFrozen,
		stateStore:              nil,
		signedDigests:           copySignedDigests,
		timeoutVotes:            append([]DurableTimeoutVote(nil), n.timeoutVotes...),
		highestPrepared:         cloneEntryPointer(n.highestPrepared),
		highestTC:               cloneTimeoutCertificate(n.highestTC),
		preparedEvidence:        copyPreparedEvidence,
		pendingSuccessorSigner:  n.pendingSuccessorSigner,
		pendingHistoricalPrefix: clonePendingHistoricalPrefix(n.pendingHistoricalPrefix),
		pendingSync:             copySync,
		pendingSyncByPeer:       copySyncByPeer,
		syncRateByRequester:     copyRate,
		pending:                 cloneSyncPendingLocked(n.pending),
		orphanAttestations:      cloneSyncOrphansLocked(n.orphanAttestations),
		stopCh:                  make(chan struct{}),
	}
	if shadow.log != nil && (config.KeyRegistry != nil || config.RequireCertifiedKeyLifecycle) {
		shadow.log.SetVerifier(certifiedAttestationVerifier(config.KeyRegistry, gbcSigningDomain(config)))
	}
	return shadow, liveRegistry, registrySnapshot, originalRegistryClone, nil
}

func (n *Node) adoptSyncLogLocked(staged *Log) error {
	if n.adoptLogFrom != nil {
		return n.adoptLogFrom(staged)
	}
	return n.log.adoptFrom(staged)
}

// applySyncBatchLocked applies a verified response as one transaction. A
// private preflight first derives the post-batch state, then one durable Save
// linearizes the complete batch before the live in-memory image is published.
// Thus a later apply failure cannot leave an earlier entry visible or durable.
func (n *Node) applySyncBatchLocked(entries []Entry) error {
	shadow, liveRegistry, registrySnapshot, originalRegistry, err := newSyncApplyShadowLocked(n)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := shadow.applyCommittedEntryLocked(entry); err != nil {
			return err
		}
	}
	finalState := shadow.snapshotStateLocked()
	var stagedRegistrySnapshot ebcrypto.KeyRegistrySnapshot
	registryPublished := false
	if liveRegistry != nil && shadow.config.KeyRegistry != nil {
		stagedRegistrySnapshot, err = shadow.config.KeyRegistry.Snapshot()
		if err != nil {
			return fmt.Errorf("gbc: snapshot staged sync registry: %w", err)
		}
	}
	if n.stateStore != nil {
		if err := n.stateStore.Save(finalState); err != nil {
			n.persistenceErr = fmt.Errorf("gbc: persist sync batch before publication: %w", err)
			return n.persistenceErr
		}
	}
	if liveRegistry != nil && shadow.config.KeyRegistry != nil {
		if err := liveRegistry.CompareAndReplace(registrySnapshot, shadow.config.KeyRegistry); err != nil {
			n.persistenceErr = fmt.Errorf("gbc: publish staged sync registry after durable save: %w", err)
			return n.persistenceErr
		}
		registryPublished = true
	}

	oldMembers := append([]uint64(nil), n.config.MemberIDs...)
	if n.log == nil {
		n.log = shadow.log
	} else if err := n.adoptSyncLogLocked(shadow.log); err != nil {
		if registryPublished {
			if rollbackErr := liveRegistry.CompareAndReplace(stagedRegistrySnapshot, originalRegistry); rollbackErr != nil {
				n.persistenceErr = fmt.Errorf("gbc: publish synchronized log image failed and registry rollback failed: %w", errors.Join(err, rollbackErr))
				return n.persistenceErr
			}
		}
		n.persistenceErr = fmt.Errorf("gbc: publish synchronized log image: %w", err)
		return n.persistenceErr
	}
	n.config = shadow.config
	n.config.KeyRegistry = liveRegistry
	n.committee = shadow.committee
	n.config.Committee = n.committee
	n.committeeHistory = shadow.committeeHistory
	n.currentView = shadow.currentView
	n.viewChangeFrozen = shadow.viewChangeFrozen
	n.signedDigests = shadow.signedDigests
	n.timeoutVotes = shadow.timeoutVotes
	n.highestPrepared = shadow.highestPrepared
	n.originalEntrySelection = shadow.originalEntrySelection
	n.highestTC = shadow.highestTC
	n.preparedEvidence = shadow.preparedEvidence
	n.persistenceErr = shadow.persistenceErr
	n.pendingSuccessorSigner = shadow.pendingSuccessorSigner
	n.pendingHistoricalPrefix = clonePendingHistoricalPrefix(shadow.pendingHistoricalPrefix)
	n.pendingSync = shadow.pendingSync
	n.pendingSyncByPeer = shadow.pendingSyncByPeer
	n.syncRateByRequester = shadow.syncRateByRequester
	n.pending = shadow.pending
	n.orphanAttestations = shadow.orphanAttestations
	if liveRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		n.config.VerifyFunc = certifiedAttestationVerifier(liveRegistry, gbcSigningDomain(n.config))
	}
	if n.log != nil {
		n.log.SetVerifier(n.config.VerifyFunc)
	}
	n.rebuildViewChangeManagerLocked()
	n.updateTransportCommitteeLocked(oldMembers, n.config.MemberIDs)
	return nil
}

// committeeForVersionLocked resolves the identity set that authenticated a
// particular GBC signing domain.  The current committee is only one element
// of that history: a response for an in-flight request may legitimately be
// signed in a predecessor domain after the local node has already installed a
// successor committee.  Looking only at n.config.MemberIDs would therefore
// turn a valid historical response from a removed predecessor member into an
// unauthenticated response.
func (n *Node) committeeForVersionLocked(version uint64) (GBCCommitteeConfig, bool) {
	if n == nil {
		return GBCCommitteeConfig{}, false
	}
	for index := len(n.committeeHistory) - 1; index >= 0; index-- {
		if n.committeeHistory[index].Version == version {
			return cloneCommitteeConfig(n.committeeHistory[index]), true
		}
	}
	if n.committee != nil && n.committee.Version == version {
		return cloneCommitteeConfig(*n.committee), true
	}
	return GBCCommitteeConfig{}, false
}

func (n *Node) isHistoricalCommitteeMemberLocked(identityID, version uint64) bool {
	committee, ok := n.committeeForVersionLocked(version)
	return ok && containsIdentity(committee.MemberIDs, identityID)
}

// validateSyncDomainPairLocked separates the domain whose committed history is
// being transferred from the domain whose currently-live key authenticates the
// transport envelope.  Ordinary sync uses one current domain for both.  A
// historical sync is narrower: it may carry only the immediate predecessor
// domain and must be authenticated by the installed current successor domain.
// This prevents a HistoricalOnly predecessor key from being used to create a
// new request/response while still allowing successor members to exchange a
// predecessor prefix after rotation.
func (n *Node) validateSyncDomainPairLocked(dataDomain, authenticationDomain types.SigningDomain) (historical bool, ok bool) {
	if n == nil || dataDomain.Validate() != nil || authenticationDomain.Validate() != nil {
		return false, false
	}
	current := gbcSigningDomain(n.config)
	if current.Validate() != nil || !authenticationDomain.Equal(current) {
		return false, false
	}
	if dataDomain.DeploymentVersion != current.DeploymentVersion || dataDomain.Epoch != current.Epoch || dataDomain.Lane != current.Lane {
		return false, false
	}
	if dataDomain.Equal(authenticationDomain) {
		return false, true
	}
	if n.committee == nil || dataDomain.ConfigID == ^uint64(0) || dataDomain.ConfigID+1 != authenticationDomain.ConfigID {
		return false, false
	}
	if _, exists := n.committeeForVersionLocked(dataDomain.ConfigID); !exists {
		return false, false
	}
	return true, true
}

func (n *Node) signSyncRequestLocked(request *SyncRequest) bool {
	if request == nil {
		return false
	}
	_, domainOK := n.validateSyncDomainPairLocked(request.Domain, request.AuthenticationDomain)
	if !domainOK || request.RequesterID != n.config.NodeID {
		return false
	}
	payload, err := syncRequestSigningBytes(*request)
	if err != nil {
		return false
	}
	if n.config.ConsensusSigner != nil || n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		signer := n.config.ConsensusSigner
		registry := n.config.KeyRegistry
		if signer == nil || registry == nil || signer.IdentityID() != n.config.NodeID || !signer.Domain().Equal(request.AuthenticationDomain) {
			return false
		}
		publicKey, _, ok := registry.ResolvePublicKey(n.config.NodeID, request.AuthenticationDomain)
		if !ok || !bytes.Equal(publicKey, signer.PublicKey()) {
			return false
		}
		// The authentication domain names the currently live authorization set.
		// The carried data domain is intentionally not consulted for voting
		// permission: predecessor keys may be HistoricalOnly after rotation.
		if !n.isHistoricalCommitteeMemberLocked(n.config.NodeID, request.AuthenticationDomain.ConfigID) || !registry.CanVote(n.config.NodeID, request.AuthenticationDomain) {
			return false
		}
		signature, signErr := signer.Sign(types.SigningPurposeGBCSync, payload)
		if signErr != nil || signature.SignerID != n.config.NodeID || !signature.Domain.Equal(request.AuthenticationDomain) || signature.Purpose != types.SigningPurposeGBCSync {
			return false
		}
		request.Signature = append([]byte(nil), signature.Signature...)
		return true
	}
	if n.committee != nil && !n.isHistoricalCommitteeMemberLocked(n.config.NodeID, request.AuthenticationDomain.ConfigID) {
		return false
	}
	if n.config.SignFunc == nil {
		return false
	}
	digest := sha256.Sum256(payload)
	request.Signature = append([]byte(nil), n.config.SignFunc(digest)...)
	return len(request.Signature) > 0
}

func (n *Node) verifySyncRequestLocked(senderID uint64, request SyncRequest, _ []byte) bool {
	if request.RequesterID != senderID || request.TargetID != n.config.NodeID {
		return false
	}
	if _, domainOK := n.validateSyncDomainPairLocked(request.Domain, request.AuthenticationDomain); !domainOK {
		return false
	}
	// Recompute the signed transcript at the verification boundary instead of
	// trusting a caller-provided payload. The handler currently supplies the
	// canonical bytes, but keeping that assumption here would let any future
	// call site authenticate a request without binding its ID, prefix digest,
	// endpoint identities, range, or historical signing domain.
	payload, err := syncRequestSigningBytes(request)
	if err != nil {
		return false
	}
	if n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		if request.Domain.Validate() != nil || n.config.KeyRegistry == nil {
			return false
		}
		// The sender must belong to the live authentication committee.  For a
		// historical request this is the successor committee, not the
		// predecessor committee named by the carried data domain.
		if !n.isHistoricalCommitteeMemberLocked(senderID, request.AuthenticationDomain.ConfigID) {
			return false
		}
		return n.config.KeyRegistry.VerifyVoting(request.AuthenticationDomain, types.SigningPurposeGBCSync, payload, types.DomainSignature{
			SignerID:  senderID,
			Domain:    request.AuthenticationDomain,
			Purpose:   types.SigningPurposeGBCSync,
			Signature: append([]byte(nil), request.Signature...),
		})
	}
	if n.committee != nil && !n.isHistoricalCommitteeMemberLocked(senderID, request.AuthenticationDomain.ConfigID) {
		return false
	}
	if n.config.VerifyFunc == nil {
		return false
	}
	digest := sha256.Sum256(payload)
	return n.config.VerifyFunc(senderID, AttestationPrepare, digest, request.Signature)
}

func (n *Node) signSyncResponseLocked(response *SyncResponse) bool {
	if response == nil {
		return false
	}
	if response.ResponderID != n.config.NodeID || response.CommitteeVersion != response.Domain.ConfigID {
		return false
	}
	if _, domainOK := n.validateSyncDomainPairLocked(response.Domain, response.AuthenticationDomain); !domainOK {
		return false
	}
	if n.committee != nil && !n.isHistoricalCommitteeMemberLocked(response.ResponderID, response.AuthenticationDomain.ConfigID) {
		return false
	}
	payload, err := syncResponseSigningBytes(*response)
	if err != nil {
		return false
	}
	if n.config.ConsensusSigner != nil || n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		signer := n.config.ConsensusSigner
		registry := n.config.KeyRegistry
		if signer == nil || registry == nil || signer.IdentityID() != response.ResponderID || !signer.Domain().Equal(response.AuthenticationDomain) {
			return false
		}
		publicKey, _, ok := registry.ResolvePublicKey(response.ResponderID, response.AuthenticationDomain)
		if !ok || !bytes.Equal(publicKey, signer.PublicKey()) || !registry.CanVote(response.ResponderID, response.AuthenticationDomain) {
			return false
		}
		signature, signErr := signer.Sign(types.SigningPurposeGBCSyncResponse, payload)
		if signErr != nil || signature.SignerID != response.ResponderID || !signature.Domain.Equal(response.AuthenticationDomain) || signature.Purpose != types.SigningPurposeGBCSyncResponse {
			return false
		}
		response.Signature = append([]byte(nil), signature.Signature...)
		return len(response.Signature) > 0
	}
	if n.config.SignFunc == nil {
		return false
	}
	digest := sha256.Sum256(payload)
	response.Signature = append([]byte(nil), n.config.SignFunc(digest)...)
	return len(response.Signature) > 0
}

func (n *Node) verifySyncResponseLocked(senderID uint64, response SyncResponse, pending pendingSyncRequest, _ []byte) bool {
	if response.ResponderID != senderID || response.TargetID != n.config.NodeID || response.CommitteeVersion != response.Domain.ConfigID {
		return false
	}
	if _, domainOK := n.validateSyncDomainPairLocked(response.Domain, response.AuthenticationDomain); !domainOK {
		return false
	}
	if n.committee != nil && !n.isHistoricalCommitteeMemberLocked(response.ResponderID, response.AuthenticationDomain.ConfigID) {
		return false
	}
	if !syncResponseMatchesRequest(response, pending.request) {
		return false
	}
	// Recompute the transcript here as well.  Authentication must cover the
	// actual response fields, not merely whatever byte slice a caller happened
	// to pass to this internal verifier.  This is especially important for an
	// old-domain response: RequestID, prefix digest, domain/version, and both
	// endpoint identities must remain inside the signature boundary.
	payload, err := syncResponseSigningBytes(response)
	if err != nil {
		return false
	}
	if n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		if response.Domain.Validate() != nil || n.config.KeyRegistry == nil {
			return false
		}
		return n.config.KeyRegistry.VerifyVoting(response.AuthenticationDomain, types.SigningPurposeGBCSyncResponse, payload, types.DomainSignature{
			SignerID:  response.ResponderID,
			Domain:    response.AuthenticationDomain,
			Purpose:   types.SigningPurposeGBCSyncResponse,
			Signature: append([]byte(nil), response.Signature...),
		})
	}
	if n.config.VerifyFunc == nil {
		return false
	}
	digest := sha256.Sum256(payload)
	return n.config.VerifyFunc(response.ResponderID, AttestationPrepare, digest, response.Signature)
}

// validateHistoricalSyncBatchLocked applies the additional authorization
// boundary required when a response is signed in the immediate predecessor
// domain after this node has installed its successor.  Response authentication
// alone is not enough: an old-domain key can verify durable history, but it
// cannot authorize arbitrary entries in the successor's live prefix.
func (n *Node) validateHistoricalSyncBatchLocked(response SyncResponse) error {
	if n == nil || n.committee == nil || n.log == nil {
		return fmt.Errorf("gbc: historical sync has no installed successor committee or log")
	}
	current := cloneCommitteeConfig(*n.committee)
	if current.Version == 0 || response.CommitteeVersion == ^uint64(0) || response.CommitteeVersion+1 != current.Version {
		return fmt.Errorf("gbc: historical sync committee %d is not the immediate predecessor of installed committee %d", response.CommitteeVersion, current.Version)
	}
	if err := current.Validate(); err != nil {
		return fmt.Errorf("gbc: installed successor committee is invalid: %w", err)
	}
	if len(n.committeeHistory) < 2 {
		return errors.New("gbc: historical sync has no complete committee history")
	}

	oldIndex := -1
	seenVersions := make(map[uint64]struct{}, len(n.committeeHistory))
	for index, committee := range n.committeeHistory {
		if err := committee.Validate(); err != nil {
			return fmt.Errorf("gbc: historical committee history entry %d is invalid: %w", index, err)
		}
		if _, duplicate := seenVersions[committee.Version]; duplicate {
			return fmt.Errorf("gbc: historical committee history repeats version %d", committee.Version)
		}
		seenVersions[committee.Version] = struct{}{}
		if index > 0 {
			previous := n.committeeHistory[index-1].Version
			if previous == ^uint64(0) || committee.Version != previous+1 {
				return fmt.Errorf("gbc: historical committee history is not contiguous at version %d", committee.Version)
			}
		}
		if committee.Version == response.CommitteeVersion {
			oldIndex = index
		}
	}
	if oldIndex != len(n.committeeHistory)-2 {
		return errors.New("gbc: historical sync committee is not the final predecessor in local history")
	}
	if n.committeeHistory[len(n.committeeHistory)-1].Version != current.Version || !sameGBCCommitteeConfig(n.committeeHistory[len(n.committeeHistory)-1], current) {
		return errors.New("gbc: historical committee history does not match the installed successor")
	}
	old := cloneCommitteeConfig(n.committeeHistory[oldIndex])
	if old.Version != response.Domain.ConfigID {
		return errors.New("gbc: historical sync response domain does not match its predecessor committee")
	}
	oldDomain := types.SigningDomain{
		DeploymentVersion: n.config.DeploymentVersion,
		ConfigID:          old.Version,
		Epoch:             n.config.Epoch,
		Lane:              GBCLane,
	}
	if !response.Domain.Equal(oldDomain) {
		return errors.New("gbc: historical sync response uses the wrong predecessor signing domain")
	}

	// The log must carry exactly the same identity/quorum bindings as the node
	// history.  A manually inserted old map entry or a current-only verifier is
	// not sufficient to authorize historical publication.
	n.log.mu.RLock()
	if !n.log.committeeBound || n.log.committeeVersion != current.Version || n.log.committeeLane != GBCLane || len(n.log.committeeHistory) != len(n.committeeHistory) {
		n.log.mu.RUnlock()
		return errors.New("gbc: historical sync log binding does not match the installed committee history")
	}
	for _, committee := range n.committeeHistory {
		binding, exists := n.log.committeeHistory[committee.Version]
		if !exists || !logBindingMatchesCommittee(binding, committee) {
			n.log.mu.RUnlock()
			return fmt.Errorf("gbc: historical sync log binding for committee %d is incomplete or mismatched", committee.Version)
		}
	}
	n.log.mu.RUnlock()

	baseHeight := n.log.Height()
	if baseHeight == 0 || response.FromHeight != baseHeight || response.PrefixHeight == ^uint64(0) || response.PrefixHeight+1 != baseHeight {
		return fmt.Errorf("gbc: historical sync response does not extend the local next height %d", baseHeight)
	}
	prefixDigest, ok := n.log.PrefixDigest(response.PrefixHeight)
	if !ok || !bytes.Equal(prefixDigest[:], response.PrefixDigest) {
		return errors.New("gbc: historical sync response prefix does not match the local committed prefix")
	}

	boundaryHeight, boundaryDigest, hasBoundary, err := n.historicalSyncBoundaryLocked(old.Version, current.Version)
	if err != nil {
		return err
	}
	pending := n.pendingHistoricalPrefix
	pendingRotation := pending != nil
	if !pendingRotation && !hasBoundary {
		// Without a durable predecessor boundary, the local committed prefix is
		// the only admissible evidence that historical catch-up is still filling
		// predecessor data.  Once any successor-domain entry (or a rotation
		// entry) is already present, accepting another predecessor entry would
		// create a mixed-domain append-only log: height continuity alone does not
		// establish that the predecessor domain still owns the tail.
		for _, existing := range n.log.Entries() {
			if existing.Type == EntryCommitteeRotation ||
				existing.DeploymentVersion != oldDomain.DeploymentVersion ||
				existing.Epoch != oldDomain.Epoch ||
				existing.CommitteeVersion != old.Version ||
				existing.Lane != GBCLane {
				return errors.New("gbc: historical sync cannot append predecessor data after a non-predecessor local log entry without a durable boundary")
			}
		}
	}
	if pendingRotation {
		if err := pending.Validate(); err != nil {
			return fmt.Errorf("gbc: pending historical rotation is invalid: %w", err)
		}
		if pending.OldCommitteeVersion != old.Version || pending.NewCommitteeVersion != current.Version {
			return fmt.Errorf("gbc: pending historical rotation %d->%d does not match response predecessor %d or installed successor %d", pending.OldCommitteeVersion, pending.NewCommitteeVersion, old.Version, current.Version)
		}
		if response.PrefixHeight > pending.PredecessorHeight {
			return fmt.Errorf("gbc: historical sync response prefix %d is beyond pending predecessor boundary %d", response.PrefixHeight, pending.PredecessorHeight)
		}
		if response.TargetHeight > pending.EntryHeight {
			return fmt.Errorf("gbc: historical sync response exceeds pending rotation boundary %d", pending.EntryHeight)
		}
		if response.PrefixHeight >= pending.EntryHeight {
			return errors.New("gbc: historical sync response starts at or beyond pending rotation boundary")
		}
	} else if hasBoundary {
		if response.FromHeight > boundaryHeight || response.TargetHeight > boundaryHeight {
			return fmt.Errorf("gbc: historical sync response exceeds predecessor committed boundary %d", boundaryHeight)
		}
		if localBoundary, exists := n.log.PrefixDigest(boundaryHeight); exists && !bytes.Equal(localBoundary[:], boundaryDigest) {
			return errors.New("gbc: historical sync durable predecessor boundary conflicts with the local prefix")
		}
	}

	expectedHeight := baseHeight
	for index, entry := range response.Entries {
		if expectedHeight == ^uint64(0) {
			return errors.New("gbc: historical sync response height overflows")
		}
		if entry.Height != expectedHeight || entry.Height > response.TargetHeight {
			return fmt.Errorf("gbc: historical sync entry %d is not contiguous from height %d", index, expectedHeight)
		}
		if entry.DeploymentVersion != oldDomain.DeploymentVersion || entry.Epoch != oldDomain.Epoch || entry.CommitteeVersion != old.Version || entry.Lane != GBCLane {
			return fmt.Errorf("gbc: historical sync entry at height %d is outside the predecessor domain", entry.Height)
		}
		if entry.Type == EntryCommitteeRotation {
			if !pendingRotation || entry.Height != pending.EntryHeight || index != len(response.Entries)-1 || !sameEntry(entry, pending.RotationEntry) {
				return fmt.Errorf("gbc: historical sync response contains an unauthorized committee rotation at height %d", entry.Height)
			}
			rotation, target, rotationErr := DecodeCommitteeRotationRecord(entry.Payload, false)
			if rotationErr != nil || rotation.TargetVersion != current.Version || rotation.TargetDigestHex != pending.NewCommitteeDigestHex || target.Version != current.Version || !bytes.Equal(target.GenesisDigest, current.GenesisDigest) {
				return fmt.Errorf("gbc: historical sync response rotation at height %d does not match pending successor", entry.Height)
			}
		} else if pendingRotation && entry.Height >= pending.EntryHeight {
			return fmt.Errorf("gbc: historical sync response contains an entry beyond the pending rotation boundary at height %d", entry.Height)
		}
		if signed, exists := n.signedDigests[voteRecordKey{Height: entry.Height, View: entry.View, Phase: AttestationPrepare}]; exists && signed != digestForEntry(entry) {
			return fmt.Errorf("gbc: historical sync entry at height %d conflicts with a local prepare lock", entry.Height)
		}
		if signed, exists := n.signedDigests[voteRecordKey{Height: entry.Height, View: entry.View, Phase: AttestationCommit}]; exists && signed != commitDigestForEntry(entry) {
			return fmt.Errorf("gbc: historical sync entry at height %d conflicts with a local commit lock", entry.Height)
		}
		if n.highestPrepared != nil && n.highestPrepared.Height == entry.Height && !sameEntry(*n.highestPrepared, entry) {
			return fmt.Errorf("gbc: historical sync entry at height %d conflicts with local prepared evidence", entry.Height)
		}
		if err := n.log.VerifyEntry(entry, true); err != nil {
			return fmt.Errorf("gbc: verify historical sync entry at height %d: %w", entry.Height, err)
		}
		expectedHeight++
	}
	return nil
}

func sameGBCCommitteeConfig(left, right GBCCommitteeConfig) bool {
	if left.Version != right.Version || left.Faults != right.Faults || left.Quorum != right.Quorum || !bytes.Equal(left.GenesisDigest, right.GenesisDigest) || !sameIdentitySet(left.MemberIDs, right.MemberIDs) || len(left.PublicKeys) != len(right.PublicKeys) {
		return false
	}
	for identityID, leftKey := range left.PublicKeys {
		rightKey, ok := right.PublicKeys[identityID]
		if !ok || !bytes.Equal(leftKey, rightKey) {
			return false
		}
	}
	return true
}

func logBindingMatchesCommittee(binding logCommitteeBinding, committee GBCCommitteeConfig) bool {
	if binding.numMembers != len(committee.MemberIDs) || binding.quorum != committee.Quorum || binding.lane != GBCLane || len(binding.members) != len(committee.MemberIDs) {
		return false
	}
	for _, identityID := range committee.MemberIDs {
		if _, ok := binding.members[identityID]; !ok {
			return false
		}
	}
	return binding.verifier != nil
}

// historicalSyncBoundaryLocked returns the predecessor prefix boundary from
// durable rotation authority.  Without such a record a finite in-memory
// compatibility fixture may still exercise historical catch-up; a production
// record, when present, is authoritative and caps the response strictly before
// the successor rotation entry.
func (n *Node) historicalSyncBoundaryLocked(oldVersion, newVersion uint64) (uint64, []byte, bool, error) {
	var boundaryHeight uint64
	var boundaryDigest []byte
	found := false
	accept := func(height uint64, digestHex string, validate func() error) error {
		if validate != nil {
			if err := validate(); err != nil {
				return err
			}
		}
		digest, err := hex.DecodeString(digestHex)
		if err != nil || len(digest) != sha256.Size {
			return errors.New("gbc: historical sync durable rotation boundary has an invalid prefix digest")
		}
		if !found {
			boundaryHeight = height
			boundaryDigest = append([]byte(nil), digest...)
			found = true
			return nil
		}
		if boundaryHeight != height || !bytes.Equal(boundaryDigest, digest) {
			return errors.New("gbc: historical sync durable rotation records disagree on predecessor boundary")
		}
		return nil
	}
	for _, record := range n.rotationAuthorityRecords {
		if record.OldCommitteeVersion != oldVersion || record.NewCommitteeVersion != newVersion {
			continue
		}
		if record.EntryHeight == ^uint64(0) || record.EntryHeight != record.PredecessorHeight+1 {
			return 0, nil, false, errors.New("gbc: historical sync durable rotation record has a non-consecutive predecessor boundary")
		}
		if err := accept(record.PredecessorHeight, record.PredecessorPrefixDigestHex, record.Validate); err != nil {
			return 0, nil, false, fmt.Errorf("gbc: historical sync durable rotation boundary is invalid: %w", err)
		}
	}
	for _, seed := range n.rotationAuthoritySeeds {
		if seed.OldCommitteeVersion != oldVersion || seed.NewCommitteeVersion != newVersion {
			continue
		}
		if seed.EntryHeight == ^uint64(0) || seed.EntryHeight != seed.PredecessorHeight+1 {
			return 0, nil, false, errors.New("gbc: historical sync durable rotation seed has a non-consecutive predecessor boundary")
		}
		if err := accept(seed.PredecessorHeight, seed.PredecessorPrefixDigestHex, seed.Validate); err != nil {
			return 0, nil, false, fmt.Errorf("gbc: historical sync durable rotation seed boundary is invalid: %w", err)
		}
	}
	return boundaryHeight, boundaryDigest, found, nil
}

// appendHistoricalSyncBatchLocked stages and durably publishes only the log
// prefix.  Historical entries are already committed under the predecessor
// committee and must not re-run live proposal, voting, rotation, or activation
// transitions after a successor is installed.
func (n *Node) appendHistoricalSyncBatchLocked(response SyncResponse) error {
	staged := cloneSyncLogLocked(n.log)
	if staged == nil {
		return errors.New("gbc: historical sync has no log image")
	}
	entries := response.Entries
	var rotation *Entry
	if n.pendingHistoricalPrefix != nil && n.pendingHistoricalPrefix.OldCommitteeVersion == response.CommitteeVersion && n.pendingHistoricalPrefix.NewCommitteeVersion == n.committee.Version {
		for index := range entries {
			if entries[index].Type != EntryCommitteeRotation {
				continue
			}
			if index != len(entries)-1 || !sameEntry(entries[index], n.pendingHistoricalPrefix.RotationEntry) {
				return errors.New("gbc: historical sync rotation does not match the pending boundary")
			}
			candidate := cloneEntry(entries[index])
			rotation = &candidate
			entries = entries[:index]
			break
		}
	}
	if len(entries) > 0 {
		if err := staged.appendHistoricalCommittedBatch(response.CommitteeVersion, response.PrefixHeight, response.PrefixDigest, entries); err != nil {
			return err
		}
	}
	if rotation != nil {
		if err := staged.appendHistoricalCommittedRotation(response.CommitteeVersion, *rotation); err != nil {
			return err
		}
	}
	finalState := n.snapshotStateLocked()
	finalState.CommittedEntries = staged.Entries()
	if rotation != nil {
		finalState.PendingHistoricalPrefix = nil
	}
	if n.stateStore != nil {
		if err := n.stateStore.Save(finalState); err != nil {
			n.persistenceErr = fmt.Errorf("gbc: persist historical sync batch before publication: %w", err)
			return n.persistenceErr
		}
	}
	if err := n.adoptSyncLogLocked(staged); err != nil {
		n.persistenceErr = fmt.Errorf("gbc: publish historical sync batch: %w", err)
		return n.persistenceErr
	}
	if rotation != nil {
		n.pendingHistoricalPrefix = nil
	}
	return nil
}

func (n *Node) allowSyncRequestLocked(requesterID uint64, now time.Time) bool {
	window := n.syncRateByRequester[requesterID]
	if window.startedAt.IsZero() || now.Sub(window.startedAt) >= time.Second || now.Before(window.startedAt) {
		window = syncRateWindow{startedAt: now}
	}
	if window.count >= n.config.SyncRequestsPerSecond {
		n.syncRateByRequester[requesterID] = window
		return false
	}
	window.count++
	n.syncRateByRequester[requesterID] = window
	return true
}

// buildSyncRequestLocked constructs and records one authenticated outstanding
// request. The caller must release n.mu before sending the returned message.
func (n *Node) buildSyncRequestLocked(peer, targetHeight uint64) (Message, bool) {
	fromHeight := n.log.Height()
	if fromHeight == 0 {
		return Message{}, false
	}
	domain := gbcSigningDomain(n.config)
	if pending := n.pendingHistoricalPrefix; pending != nil {
		// A successor-installed node may still have to fill the predecessor
		// prefix.  Keep the request in the pending transition's old domain and
		// never let a follow-up cross the exact rotation boundary.  Certified
		// nodes additionally need a signer that is still authorized for this
		// historical request; signSyncRequestLocked enforces that boundary.
		if err := pending.Validate(); err != nil || n.committee == nil ||
			pending.OldCommitteeVersion+1 != pending.NewCommitteeVersion ||
			pending.NewCommitteeVersion != n.committee.Version ||
			fromHeight > pending.EntryHeight {
			return Message{}, false
		}
		domain = pending.PredecessorDomain
		if targetHeight > pending.EntryHeight {
			targetHeight = pending.EntryHeight
		}
	}
	if targetHeight < fromHeight {
		return Message{}, false
	}
	if existingKey, exists := n.pendingSyncByPeer[peer]; exists {
		existing := n.pendingSync[existingKey]
		if time.Since(existing.createdAt) < n.config.SyncRequestTimeout {
			return Message{}, false
		}
		delete(n.pendingSync, existingKey)
		delete(n.pendingSyncByPeer, peer)
	}
	prefixHeight := fromHeight - 1
	prefixDigest, ok := n.log.PrefixDigest(prefixHeight)
	if !ok {
		return Message{}, false
	}
	requestID := make([]byte, 32)
	if _, err := crand.Read(requestID); err != nil {
		return Message{}, false
	}
	request := SyncRequest{
		RequestID:            requestID,
		RequesterID:          n.config.NodeID,
		TargetID:             peer,
		FromHeight:           fromHeight,
		PrefixHeight:         prefixHeight,
		TargetHeight:         targetHeight,
		PrefixDigest:         prefixDigest[:],
		Domain:               domain,
		AuthenticationDomain: gbcSigningDomain(n.config),
	}
	if !n.signSyncRequestLocked(&request) {
		return Message{}, false
	}
	key := hex.EncodeToString(request.RequestID)
	n.pendingSync[key] = pendingSyncRequest{peer: peer, request: cloneSyncRequest(request), createdAt: time.Now()}
	n.pendingSyncByPeer[peer] = key
	requestCopy := cloneSyncRequest(request)
	return Message{Type: MsgSyncReq, SenderID: n.config.NodeID, SyncRequest: &requestCopy}, true
}

func (n *Node) handleSyncReq(msg Message) {
	remotePeerID, remoteOK := requireAuthenticatedRemotePeer(msg)
	if msg.SyncRequest == nil || msg.SenderID != msg.SyncRequest.RequesterID || !remoteOK || remotePeerID != msg.SenderID {
		return
	}
	request := cloneSyncRequest(*msg.SyncRequest)
	payload, err := syncRequestSigningBytes(request)
	if err != nil {
		return
	}

	n.mu.Lock()
	if !n.verifySyncRequestLocked(msg.SenderID, request, payload) || !n.allowSyncRequestLocked(msg.SenderID, time.Now()) {
		n.mu.Unlock()
		return
	}
	prefixDigest, ok := n.log.PrefixDigest(request.PrefixHeight)
	if !ok || !bytes.Equal(prefixDigest[:], request.PrefixDigest) {
		n.mu.Unlock()
		return
	}
	localHeight := n.log.Height()
	if localHeight == 0 || request.FromHeight >= localHeight {
		n.mu.Unlock()
		return
	}
	targetHeight := request.TargetHeight
	if committedHeight := localHeight - 1; targetHeight > committedHeight {
		targetHeight = committedHeight
	}
	entries := make([]Entry, 0, n.config.SyncMaxEntries)
	encodedBytes := 1024 // envelope and correlation fields
	for height := request.FromHeight; height <= targetHeight && len(entries) < n.config.SyncMaxEntries; height++ {
		entry, exists := n.log.Retrieve(height)
		if !exists || n.log.VerifyEntry(entry, true) != nil {
			break
		}
		encoded, encodeErr := json.Marshal(entry)
		if encodeErr != nil || encodedBytes+len(encoded) > n.config.SyncMaxBytes {
			break
		}
		encodedBytes += len(encoded)
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		n.mu.Unlock()
		return
	}
	response := SyncResponse{
		RequestID:            append([]byte(nil), request.RequestID...),
		ResponseID:           make([]byte, 32),
		ResponderID:          n.config.NodeID,
		TargetID:             request.RequesterID,
		CommitteeVersion:     request.Domain.ConfigID,
		Domain:               request.Domain,
		AuthenticationDomain: request.AuthenticationDomain,
		FromHeight:           request.FromHeight,
		PrefixHeight:         request.PrefixHeight,
		TargetHeight:         request.TargetHeight,
		PrefixDigest:         append([]byte(nil), request.PrefixDigest...),
		Entries:              entries,
	}
	if _, err := crand.Read(response.ResponseID); err != nil {
		n.mu.Unlock()
		return
	}
	entriesDigest, digestErr := syncEntriesDigest(response.Entries)
	if digestErr != nil {
		n.mu.Unlock()
		return
	}
	response.EntriesDigest = append([]byte(nil), entriesDigest[:]...)
	if !n.signSyncResponseLocked(&response) {
		n.mu.Unlock()
		return
	}
	responseCopy := cloneSyncResponse(response)
	n.mu.Unlock()
	_ = n.transport.Send(msg.SenderID, Message{Type: MsgSyncResp, SenderID: n.config.NodeID, SyncResponse: &responseCopy})
}

func (n *Node) handleSyncResp(msg Message) {
	remotePeerID, remoteOK := requireAuthenticatedRemotePeer(msg)
	if msg.SyncResponse == nil || !remoteOK || remotePeerID != msg.SenderID || len(msg.SyncResponse.RequestID) != 32 || len(msg.SyncResponse.ResponseID) != 32 || len(msg.SyncResponse.PrefixDigest) != 32 || len(msg.SyncResponse.EntriesDigest) != 32 || len(msg.SyncResponse.Signature) == 0 {
		return
	}
	response := cloneSyncResponse(*msg.SyncResponse)
	if len(response.Entries) == 0 || len(response.Entries) > n.config.SyncMaxEntries {
		return
	}
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > n.config.SyncMaxBytes {
		return
	}

	var followUp Message
	var sendFollowUp bool
	var liveCommitCallback func(Entry)
	var historicalReplayCallback func(HistoricalReplayNotice)
	var liveCommitNotices []Entry
	var historicalReplayNotices []HistoricalReplayNotice
	n.mu.Lock()
	if n.persistenceErr != nil {
		n.mu.Unlock()
		return
	}
	key := hex.EncodeToString(response.RequestID)
	pending, ok := n.pendingSync[key]
	if !ok || pending.peer != msg.SenderID || !syncResponseMatchesRequest(response, pending.request) {
		n.mu.Unlock()
		return
	}
	payload, payloadErr := syncResponseSigningBytes(response)
	if payloadErr != nil || !n.verifySyncResponseLocked(msg.SenderID, response, pending, payload) {
		n.mu.Unlock()
		return
	}
	prefixDigest, prefixOK := n.log.PrefixDigest(response.PrefixHeight)
	if !prefixOK || !bytes.Equal(prefixDigest[:], response.PrefixDigest) {
		n.mu.Unlock()
		return
	}
	baseHeight := n.log.Height()
	historicalResponse := response.Domain.ConfigID != response.AuthenticationDomain.ConfigID
	// Ordinary/current-domain synchronization is never a substitute for the
	// predecessor-domain catch-up required by a pending historical hand-off.
	// Keep the correlated request live so the only admissible progress remains
	// the authenticated historical response path below.
	if n.pendingHistoricalPrefix != nil && !historicalResponse {
		n.mu.Unlock()
		return
	}
	if historicalResponse {
		if err := n.validateHistoricalSyncBatchLocked(response); err != nil {
			n.mu.Unlock()
			return
		}
		if err := n.appendHistoricalSyncBatchLocked(response); err != nil {
			n.mu.Unlock()
			return
		}
	} else {
		expectedHeight := response.FromHeight
		for index, entry := range response.Entries {
			if entry.Height != expectedHeight || entry.Height > response.TargetHeight || entry.Height != baseHeight+uint64(index) || !n.validCommitteeEntry(entry) || n.log.VerifyEntry(entry, true) != nil {
				n.mu.Unlock()
				return
			}
			// Migration phases depend on earlier entries in this same batch.
			// Their shared validator runs against the staged sequential prefix
			// in applyCommittedEntryLocked, before the one final durable Save.
			if entry.Type != EntryMigrationV3 {
				if err := n.validateProposalSemanticsLocked(entry); err != nil {
					n.mu.Unlock()
					return
				}
			}
			expectedHeight++
		}
		// Every entry in the batch has been authenticated and verified before any
		// state is consumed. The transactional apply additionally preflights the
		// entire state transition and persists one final snapshot, so an apply-stage
		// failure cannot publish only a strict prefix of this batch.
		if err := n.applySyncBatchLocked(response.Entries); err != nil {
			n.mu.Unlock()
			return
		}
	}
	delete(n.pendingSync, key)
	if n.pendingSyncByPeer[pending.peer] == key {
		delete(n.pendingSyncByPeer, pending.peer)
	}
	for _, entry := range response.Entries {
		if historicalResponse {
			if n.onHistoricalReplay != nil {
				historicalReplayNotices = append(historicalReplayNotices, HistoricalReplayNotice{
					Entry:                       cloneEntry(entry),
					PrefixHeight:                response.PrefixHeight,
					PrefixDigest:                append([]byte(nil), response.PrefixDigest...),
					PredecessorCommitteeVersion: response.Domain.ConfigID,
					SuccessorCommitteeVersion:   response.AuthenticationDomain.ConfigID,
				})
			}
		} else if n.onCommit != nil {
			liveCommitNotices = append(liveCommitNotices, cloneEntry(entry))
		}
		delete(n.pending, entry.Height)
		delete(n.orphanAttestations, entry.Height)
	}
	if len(n.pending) == 0 {
		n.viewChangeFrozen = false
		n.resetViewTimerLocked()
	}
	if historicalResponse && n.pendingHistoricalPrefix != nil && n.log.Height() <= n.pendingHistoricalPrefix.EntryHeight {
		followUp, sendFollowUp = n.buildSyncRequestLocked(msg.SenderID, n.pendingHistoricalPrefix.EntryHeight)
	} else if !historicalResponse && n.log.Height() <= response.TargetHeight {
		followUp, sendFollowUp = n.buildSyncRequestLocked(msg.SenderID, response.TargetHeight)
	}
	liveCommitCallback = n.onCommit
	historicalReplayCallback = n.onHistoricalReplay
	n.mu.Unlock()
	if liveCommitCallback != nil {
		for _, entry := range liveCommitNotices {
			liveCommitCallback(entry)
		}
	}
	if historicalReplayCallback != nil {
		for _, notice := range historicalReplayNotices {
			historicalReplayCallback(notice)
		}
	}
	if sendFollowUp {
		_ = n.transport.Send(msg.SenderID, followUp)
	}
}

func (n *Node) clearSyncStateLocked() {
	n.pendingSync = make(map[string]pendingSyncRequest)
	n.pendingSyncByPeer = make(map[uint64]string)
	n.syncRateByRequester = make(map[uint64]syncRateWindow)
}
