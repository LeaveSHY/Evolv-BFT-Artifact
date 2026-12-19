package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	"evolvbft/evolvbft/types"
)

// newR1BPendingSuccessorNode creates the smallest valid legacy hand-off
// fixture.  The predecessor and successor are deliberately disjoint; the
// pending record is the only reason the successor is not yet allowed to vote.
func newR1BPendingSuccessorNode(t *testing.T) (*Node, GBCCommitteeConfig, GBCCommitteeConfig, *PendingHistoricalPrefixV1, types.SigningDomain, types.SigningDomain) {
	node, _, oldCommittee, nextCommittee, pending, oldDomain, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	return node, oldCommittee, nextCommittee, pending, oldDomain, nextDomain
}

// newR1BRestoredPendingSuccessorNode reaches the pending boundary through the
// same durable restore path used by production nodes.  The state store is the
// finite in-memory store used by package tests, but the pending selector is
// decoded and installed by NewNodeWithStateStore rather than by assigning the
// private Node field in the fixture.
func newR1BRestoredPendingSuccessorNode(t *testing.T) (*Node, *MemoryNodeStateStore, GBCCommitteeConfig, GBCCommitteeConfig, *PendingHistoricalPrefixV1, types.SigningDomain, types.SigningDomain) {
	t.Helper()
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, []uint64{4, 5, 6, 7}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 17, ConfigID: oldCommittee.Version, Epoch: 4, Lane: GBCLane}
	nextDomain := types.SigningDomain{DeploymentVersion: 17, ConfigID: nextCommittee.Version, Epoch: 4, Lane: GBCLane}
	prefixEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 1, EntryPolicyUpdate, "r1b-restored-prefix")
	rotationRecord, err := NewCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	rotationPayload, err := rotationRecord.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rotationEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 2, EntryCommitteeRotation, string(rotationPayload))
	prefixHeight, prefixDigest, err := CommittedPrefixDigest([]Entry{prefixEntry})
	if err != nil {
		t.Fatal(err)
	}
	entryDigest := digestForEntry(rotationEntry)
	pending := &PendingHistoricalPrefixV1{
		FormatVersion:              pendingHistoricalPrefixV1Version,
		RotationEntry:              rotationEntry,
		EntryDigestHex:             hex.EncodeToString(entryDigest[:]),
		EntryHeight:                rotationEntry.Height,
		PredecessorHeight:          prefixHeight,
		PredecessorPrefixDigestHex: hex.EncodeToString(prefixDigest[:]),
		OldCommitteeVersion:        oldCommittee.Version,
		NewCommitteeVersion:        nextCommittee.Version,
		NewCommitteeDigestHex:      hex.EncodeToString(nextCommittee.GenesisDigest),
		PredecessorDomain:          oldDomain,
		SuccessorDomain:            nextDomain,
	}
	if err := pending.Validate(); err != nil {
		t.Fatalf("pending hand-off fixture: %v", err)
	}
	persistedOld, err := persistedCommitteeFromConfig(oldCommittee)
	if err != nil {
		t.Fatal(err)
	}
	persistedNext, err := persistedCommitteeFromConfig(nextCommittee)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{
		FormatVersion: gbcNodeStateFormatVersion, NodeID: 4,
		DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		CurrentCommitteeVersion: nextCommittee.Version,
		Committees:              []PersistedCommittee{persistedOld, persistedNext},
		PendingHistoricalPrefix: pending,
	}); err != nil {
		t.Fatal(err)
	}
	transports := NewChannelTransportSet(8, 32)
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 4, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		Committee: &oldCommittee,
	}, transports[4], store)
	if err != nil {
		t.Fatalf("restore pending historical successor: %v", err)
	}
	t.Cleanup(func() { _ = node.transport.Close() })
	node.mu.Lock()
	if node.pendingHistoricalPrefix == nil || node.committee == nil || node.committee.Version != nextCommittee.Version || node.log.Height() != 1 {
		node.mu.Unlock()
		t.Fatalf("restore did not reach pending successor boundary: pending=%+v committee=%+v height=%d", node.pendingHistoricalPrefix, node.committee, node.log.Height())
	}
	node.mu.Unlock()
	return node, store, oldCommittee, nextCommittee, pending, oldDomain, nextDomain
}

func TestR1BPendingHistoricalPrefixRejectsCurrentDomainCommittedCertificate(t *testing.T) {
	node, store, _, nextCommittee, pending, _, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	entry := legacyHistoricalEntryForTest(t, nextCommittee, nextDomain, 1, EntryCheckpoint, "successor-current-domain")
	before, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	commits := 0
	node.OnCommit(func(Entry) { commits++ })
	node.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 5, Entry: entry}))
	after, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if node.Log().Height() != 1 || commits != 0 {
		t.Fatalf("pending historical boundary accepted current-domain committed certificate: height=%d callbacks=%d", node.Log().Height(), commits)
	}
	if before == nil || after == nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("current-domain committed certificate changed durable state: before=%+v after=%+v", before, after)
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	if !samePendingHistoricalPrefix(node.pendingHistoricalPrefix, pending) || len(node.pending) != 0 {
		t.Fatalf("current-domain committed certificate changed pending boundary: pending=%+v entries=%d", node.pendingHistoricalPrefix, len(node.pending))
	}
}

func TestR1BPendingPreparedCommitVoteDoesNotWriteAttestations(t *testing.T) {
	node, _, _, nextCommittee, pending, _, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	prepared := Entry{
		Height: 1, View: 0, DeploymentVersion: nextDomain.DeploymentVersion, Epoch: nextDomain.Epoch,
		Type: EntryCheckpoint, Payload: []byte("prepared-successor-value"),
		CommitteeVersion: nextCommittee.Version, Lane: GBCLane,
	}
	pe := &pendingEntry{
		entry: prepared, attestations: make(map[uint64]Attestation),
		commitAttestations: make(map[uint64]Attestation), prepared: true,
		committed: make(chan Entry, 1),
	}
	node.mu.Lock()
	node.pending[prepared.Height] = pe
	node.mu.Unlock()
	digest := commitDigestForEntry(prepared)
	node.handleCommitVote(authenticatedGBCMessage(Message{
		Type: MsgCommitVote, SenderID: 5, Entry: prepared,
		Attestation: Attestation{SignerID: 5, Phase: AttestationCommit, Signature: pseudoSignature(5, digest)},
	}))
	node.mu.Lock()
	defer node.mu.Unlock()
	if !samePendingHistoricalPrefix(node.pendingHistoricalPrefix, pending) || len(pe.commitAttestations) != 0 {
		t.Fatalf("pending prepared commit vote mutated state: pending=%+v commit_attestations=%d", node.pendingHistoricalPrefix, len(pe.commitAttestations))
	}
}

func TestR1BPendingHistoricalPrefixRejectsOrdinarySyncResponse(t *testing.T) {
	node, _, _, nextCommittee, pending, _, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	entry := legacyHistoricalEntryForTest(t, nextCommittee, nextDomain, 1, EntryCheckpoint, "ordinary-sync-bypass")
	node.mu.Lock()
	prefixDigest, ok := node.log.PrefixDigest(0)
	if !ok {
		node.mu.Unlock()
		t.Fatal("restored successor has no genesis prefix digest")
	}
	request := SyncRequest{
		RequestID: bytes.Repeat([]byte{0xb1}, 32), RequesterID: node.config.NodeID, TargetID: 5,
		FromHeight: 1, PrefixHeight: 0, TargetHeight: 1, PrefixDigest: append([]byte(nil), prefixDigest[:]...),
		Domain: nextDomain, AuthenticationDomain: nextDomain,
	}
	if !node.signSyncRequestLocked(&request) {
		node.mu.Unlock()
		t.Fatal("could not create ordinary authenticated request for stale response")
	}
	requestKey := hex.EncodeToString(request.RequestID)
	node.pendingSync[requestKey] = pendingSyncRequest{peer: 5, request: cloneSyncRequest(request)}
	node.pendingSyncByPeer[5] = requestKey
	node.mu.Unlock()

	response := SyncResponse{
		RequestID: append([]byte(nil), request.RequestID...), ResponseID: bytes.Repeat([]byte{0xb2}, 32),
		ResponderID: 5, TargetID: node.config.NodeID, CommitteeVersion: nextCommittee.Version,
		Domain: nextDomain, AuthenticationDomain: nextDomain, FromHeight: 1, PrefixHeight: 0,
		TargetHeight: 1, PrefixDigest: append([]byte(nil), request.PrefixDigest...), Entries: []Entry{entry},
	}
	entriesDigest, err := syncEntriesDigest(response.Entries)
	if err != nil {
		t.Fatal(err)
	}
	response.EntriesDigest = append([]byte(nil), entriesDigest[:]...)
	payload, err := syncResponseSigningBytes(response)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(payload)
	response.Signature = defaultSignFunc(response.ResponderID)(payloadDigest)
	node.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: 5, SyncResponse: &response}))

	node.mu.Lock()
	defer node.mu.Unlock()
	if node.log.Height() != 1 || !samePendingHistoricalPrefix(node.pendingHistoricalPrefix, pending) {
		t.Fatalf("ordinary sync response bypassed pending historical boundary: height=%d pending=%+v", node.log.Height(), node.pendingHistoricalPrefix)
	}
	if _, exists := node.pendingSync[requestKey]; !exists || node.pendingSyncByPeer[5] != requestKey {
		t.Fatalf("ordinary sync response consumed pending correlation while historical prefix was pending: pending=%d byPeer=%d", len(node.pendingSync), len(node.pendingSyncByPeer))
	}
}

func TestR1BPendingHistoricalPrefixBlocksProposalsAndPrepareIngress(t *testing.T) {
	node, _, nextCommittee, _, _, nextDomain := newR1BPendingSuccessorNode(t)

	if _, err := node.Propose(EntryPolicyUpdate, []byte("must-wait-for-old-prefix")); err == nil {
		t.Fatal("successor proposed while its predecessor prefix was pending")
	}

	entry := Entry{
		Height: 1, DeploymentVersion: nextDomain.DeploymentVersion, Epoch: nextDomain.Epoch,
		Type: EntryPolicyUpdate, Payload: []byte("remote-successor-proposal"),
		CommitteeVersion: nextCommittee.Version, Lane: GBCLane,
	}
	digest := digestForEntry(entry)
	entry.Attestations = []Attestation{{
		SignerID: 5, Phase: AttestationPrepare, Signature: pseudoSignature(5, digest),
	}}
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 5, Entry: entry}))

	node.mu.Lock()
	defer node.mu.Unlock()
	if node.log.Height() != 1 || len(node.pending) != 0 || len(node.signedDigests) != 0 {
		t.Fatalf("pending historical prefix did not freeze prepare ingress: height=%d pending=%d locks=%d", node.log.Height(), len(node.pending), len(node.signedDigests))
	}
}

func TestR1BCertifiedDisjointSuccessorHistoricalBatchPersistsExactPrefix(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	node := fixture.node
	before := node.Log().Entries()
	if len(before) != 0 || node.Log().Height() != 1 {
		t.Fatalf("unexpected successor starting prefix: entries=%d height=%d", len(before), node.Log().Height())
	}

	response := cloneSyncResponse(fixture.response)
	node.handleSyncResp(authenticatedGBCMessage(Message{
		Type: MsgSyncResp, SenderID: response.ResponderID, SyncResponse: &response,
	}))

	if got := node.Log().Height(); got != 3 {
		t.Fatalf("certified disjoint-successor catch-up height=%d, want 3", got)
	}
	entries := node.Log().Entries()
	if len(entries) != 2 || !sameEntry(entries[0], response.Entries[0]) || !sameEntry(entries[1], response.Entries[1]) {
		t.Fatalf("historical prefix differs from the certified response: %+v", entries)
	}
	if node.Log().NumMembers() != len(fixture.newMembers.MemberIDs) {
		t.Fatalf("successor runtime committee size changed during historical catch-up: %d", node.Log().NumMembers())
	}

	state, err := fixture.node.stateStore.Load()
	if err != nil {
		t.Fatalf("load durable historical prefix: %v", err)
	}
	if state == nil || len(state.CommittedEntries) != 2 || len(state.Committees) != 2 || state.CurrentCommitteeVersion != fixture.newMembers.Version {
		t.Fatalf("durable historical hand-off is incomplete: %+v", state)
	}
	for i, entry := range state.CommittedEntries {
		if !sameEntry(entry, response.Entries[i]) {
			t.Fatalf("durable entry %d differs from the certified response: %+v", i, entry)
		}
	}
	prefixHeight, prefixDigest, err := CommittedPrefixDigest(state.CommittedEntries)
	if err != nil {
		t.Fatal(err)
	}
	if prefixHeight != 2 {
		t.Fatalf("durable prefix height=%d, want 2", prefixHeight)
	}
	if localDigest, ok := node.Log().PrefixDigest(prefixHeight); !ok || !bytes.Equal(localDigest[:], prefixDigest[:]) {
		t.Fatalf("live and durable prefix digest diverged: live=%x durable=%x", localDigest, prefixDigest)
	}
}

func TestR1BLogViewRejectsEveryPublicMutation(t *testing.T) {
	node, _, nextCommittee, _, _, _ := newR1BPendingSuccessorNode(t)
	view := node.Log()
	if view == nil {
		t.Fatal("Node.Log returned a nil view")
	}

	view.SetNumMembers(99)
	view.SetQuorum(1)
	view.SetMembers([]uint64{99})
	view.SetVerifier(func(uint64, AttestationPhase, [32]byte, []byte) bool { return true })
	candidate := cloneCommitteeConfig(nextCommittee)
	candidate.Version++
	if err := view.InstallCommitteeConfig(candidate, defaultVerifyFunc); !errors.Is(err, errReadOnlyLog) {
		t.Fatalf("read-only InstallCommitteeConfig error=%v, want %v", err, errReadOnlyLog)
	}
	if err := view.Publish(Entry{Height: 1, Type: EntryPolicyUpdate, Payload: []byte("forbidden")}); !errors.Is(err, errReadOnlyLog) {
		t.Fatalf("read-only Publish error=%v, want %v", err, errReadOnlyLog)
	}
	if err := view.PublishCommitted(Entry{Height: 1, Type: EntryPolicyUpdate, Payload: []byte("forbidden")}); !errors.Is(err, errReadOnlyLog) {
		t.Fatalf("read-only PublishCommitted error=%v, want %v", err, errReadOnlyLog)
	}
	if _, err := view.Attest(1, Attestation{SignerID: 5, Phase: AttestationPrepare, Signature: []byte("forbidden")}); !errors.Is(err, errReadOnlyLog) {
		t.Fatalf("read-only Attest error=%v, want %v", err, errReadOnlyLog)
	}

	node.mu.Lock()
	defer node.mu.Unlock()
	if node.log.Height() != 1 || node.log.NumMembers() != len(nextCommittee.MemberIDs) || node.log.Quorum() != nextCommittee.Quorum {
		t.Fatalf("read-only mutators changed live log: height=%d members=%d quorum=%d", node.log.Height(), node.log.NumMembers(), node.log.Quorum())
	}
	if node.committee == nil || node.committee.Version != nextCommittee.Version || len(node.committeeHistory) != 2 {
		t.Fatalf("read-only mutators changed live committee state: committee=%+v history=%d", node.committee, len(node.committeeHistory))
	}
}
