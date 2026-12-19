package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func TestW2HistoricalSyncDoesNotInvokeLiveCommitCallback(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	commits := 0
	fixture.node.OnCommit(func(Entry) { commits++ })

	fixture.node.handleSyncResp(Message{
		Type: MsgSyncResp, SenderID: fixture.response.ResponderID,
		RemotePeerID: fixture.response.ResponderID, RemotePeerAuthenticated: true,
		SyncResponse: &fixture.response,
	})

	if commits != 0 {
		t.Fatalf("historical replay invoked live commit callback %d times", commits)
	}
}

func TestW2HistoricalSyncUsesReplayNotification(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	var replay []HistoricalReplayNotice
	fixture.node.OnHistoricalReplay(func(notice HistoricalReplayNotice) {
		replay = append(replay, notice)
	})
	fixture.node.OnCommit(func(Entry) {
		t.Fatal("historical replay reached the live commit callback")
	})

	fixture.node.handleSyncResp(Message{
		Type: MsgSyncResp, SenderID: fixture.response.ResponderID,
		RemotePeerID: fixture.response.ResponderID, RemotePeerAuthenticated: true,
		SyncResponse: &fixture.response,
	})

	if len(replay) != len(fixture.response.Entries) {
		t.Fatalf("historical replay emitted %d notices, want %d", len(replay), len(fixture.response.Entries))
	}
	for index, notice := range replay {
		if !sameEntry(notice.Entry, fixture.response.Entries[index]) {
			t.Fatalf("replay notice %d changed entry: got=%+v want=%+v", index, notice.Entry, fixture.response.Entries[index])
		}
		if notice.PrefixHeight != fixture.response.PrefixHeight || !bytes.Equal(notice.PrefixDigest, fixture.response.PrefixDigest) {
			t.Fatalf("replay notice %d lost prefix binding: %+v", index, notice)
		}
		if notice.PredecessorCommitteeVersion != fixture.response.Domain.ConfigID || notice.SuccessorCommitteeVersion != fixture.response.AuthenticationDomain.ConfigID {
			t.Fatalf("replay notice %d lost committee binding: %+v", index, notice)
		}
	}
}

func TestW2OrdinarySyncStillInvokesLiveCommitOncePerEntry(t *testing.T) {
	_, requester, _, _, _, response, _ := prepareSyncPair(t)
	var commits []Entry
	requester.OnCommit(func(entry Entry) { commits = append(commits, entry) })

	requester.handleSyncResp(response)

	if len(commits) != len(response.SyncResponse.Entries) {
		t.Fatalf("ordinary sync invoked OnCommit %d times, want %d", len(commits), len(response.SyncResponse.Entries))
	}
	for index, entry := range commits {
		if !sameEntry(entry, response.SyncResponse.Entries[index]) {
			t.Fatalf("ordinary callback %d changed entry: got=%+v want=%+v", index, entry, response.SyncResponse.Entries[index])
		}
	}
}

func TestW2HistoricalReplayCallbackCanReenterNode(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	callbackDone := make(chan struct{})
	var once sync.Once
	fixture.node.OnHistoricalReplay(func(HistoricalReplayNotice) {
		// These APIs acquire n.mu. Calling them from a callback must not deadlock
		// if notification dispatch occurs after the sync transaction unlocks it.
		fixture.node.OnCommit(nil)
		_ = fixture.node.CurrentView()
		once.Do(func() { close(callbackDone) })
	})

	handled := make(chan struct{})
	go func() {
		fixture.node.handleSyncResp(Message{
			Type: MsgSyncResp, SenderID: fixture.response.ResponderID,
			RemotePeerID: fixture.response.ResponderID, RemotePeerAuthenticated: true,
			SyncResponse: &fixture.response,
		})
		close(handled)
	}()
	select {
	case <-callbackDone:
	case <-time.After(time.Second):
		t.Fatal("historical replay callback did not reenter the node")
	}
	select {
	case <-handled:
	case <-time.After(time.Second):
		t.Fatal("historical sync response deadlocked while dispatching callback")
	}
}

func TestW2HistoricalRotationUsesReplayNotificationNotLiveCommit(t *testing.T) {
	node, _, oldCommittee, _, pending, oldDomain, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	prefixEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 1, EntryPolicyUpdate, "w2-prefix")

	node.mu.Lock()
	requestMessage, ok := node.buildSyncRequestLocked(5, pending.EntryHeight)
	node.mu.Unlock()
	if !ok || requestMessage.SyncRequest == nil {
		t.Fatal("could not create pending historical sync request")
	}
	request := *requestMessage.SyncRequest
	response := SyncResponse{
		RequestID:  append([]byte(nil), request.RequestID...),
		ResponseID: bytes.Repeat([]byte{0xd2}, 32), ResponderID: 5, TargetID: node.config.NodeID,
		CommitteeVersion: oldDomain.ConfigID, Domain: oldDomain, AuthenticationDomain: nextDomain,
		FromHeight: request.FromHeight, PrefixHeight: request.PrefixHeight, TargetHeight: pending.EntryHeight,
		PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Entries:      []Entry{prefixEntry, pending.RotationEntry},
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
	response.Signature = defaultSignFunc(response.ResponderID)(sha256Digest(payload))

	var commits []Entry
	var replay []HistoricalReplayNotice
	node.OnCommit(func(entry Entry) { commits = append(commits, entry) })
	node.OnHistoricalReplay(func(notice HistoricalReplayNotice) { replay = append(replay, notice) })
	node.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: 5, SyncResponse: &response}))

	if len(commits) != 0 {
		t.Fatalf("historical rotation replay invoked live commit callback %d times", len(commits))
	}
	if len(replay) != len(response.Entries) {
		t.Fatalf("historical rotation replay emitted %d notices, want %d", len(replay), len(response.Entries))
	}
	if replay[len(replay)-1].Entry.Type != EntryCommitteeRotation || !sameEntry(replay[len(replay)-1].Entry, pending.RotationEntry) {
		t.Fatalf("rotation notice did not carry the exact pending rotation: %+v", replay[len(replay)-1])
	}
}

func sha256Digest(payload []byte) [32]byte {
	// Kept local to the test so the pseudo-signature transcript mirrors the
	// compatibility signer without coupling the assertion to a private helper.
	return sha256.Sum256(payload)
}

func TestW2PendingHistoricalPrefixBlocksProposalTimeoutAndNewView(t *testing.T) {
	node, _, nextCommittee, pending, _, nextDomain := newR1BPendingSuccessorNode(t)
	if _, err := node.Propose(EntryPolicyUpdate, []byte("must-remain-frozen")); err == nil {
		t.Fatal("proposal was accepted while historical prefix was pending")
	}

	node.mu.Lock()
	beforeTimeouts := len(node.timeoutVotes)
	node.mu.Unlock()
	node.emitTimeoutVote()
	node.handleTimeoutVoteMessage(authenticatedGBCMessage(Message{
		Type: MsgTimeoutVote, SenderID: 4, TimeoutVote: &types.TimeoutVote{
			MetadataHeight: 1, View: 0, DeploymentVersion: nextDomain.DeploymentVersion,
			Epoch: nextDomain.Epoch, ConfigID: nextCommittee.Version, Lane: GBCLane, VoterID: 4,
		},
	}))
	node.mu.Lock()
	afterTimeouts := len(node.timeoutVotes)
	node.mu.Unlock()
	if afterTimeouts != beforeTimeouts || node.viewChange.AcceptedVotes(0) != 0 {
		t.Fatalf("timeout path advanced while historical prefix was pending: durable=%d->%d accepted=%d", beforeTimeouts, afterTimeouts, node.viewChange.AcceptedVotes(0))
	}

	tc := timeoutCertificateForTest(t, nextCommittee, 1, nextDomain.Epoch, 0, nil, 4, 5, 6)
	tc.DeploymentVersion = nextDomain.DeploymentVersion
	for voterID, vote := range tc.TimeoutVotes {
		vote.DeploymentVersion = nextDomain.DeploymentVersion
		vote.Signature = testTimeoutSignature(&vote)
		tc.TimeoutVotes[voterID] = vote
		tc.Signatures[voterID] = append([]byte(nil), vote.Signature...)
	}
	node.handleNewView(newViewMessageForTest(tc, nil))
	if node.CurrentView() != 0 {
		t.Fatalf("NewView advanced current view while historical prefix was pending: %d", node.CurrentView())
	}
	if node.PersistenceError() != nil {
		t.Fatalf("pending-prefix rejection unexpectedly fenced node: %v", node.PersistenceError())
	}
	if pending == nil {
		t.Fatal("test fixture did not install pending historical prefix")
	}
}

func TestW2SyncAdoptionFailureFencesProcessAndRestartUsesDurableSnapshot(t *testing.T) {
	node, store, oldCommittee, _, pending, oldDomain, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	prefixEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 1, EntryPolicyUpdate, "w2-adoption-prefix")

	node.mu.Lock()
	requestMessage, ok := node.buildSyncRequestLocked(5, pending.EntryHeight)
	if !ok || requestMessage.SyncRequest == nil {
		node.mu.Unlock()
		t.Fatal("could not create pending historical sync request")
	}
	adoptCalls := 0
	node.adoptLogFrom = func(*Log) error {
		adoptCalls++
		return errors.New("forced log adoption failure")
	}
	node.mu.Unlock()
	request := *requestMessage.SyncRequest
	response := SyncResponse{
		RequestID:  append([]byte(nil), request.RequestID...),
		ResponseID: bytes.Repeat([]byte{0xe2}, 32), ResponderID: 5, TargetID: node.config.NodeID,
		CommitteeVersion: oldDomain.ConfigID, Domain: oldDomain, AuthenticationDomain: nextDomain,
		FromHeight: request.FromHeight, PrefixHeight: request.PrefixHeight, TargetHeight: pending.EntryHeight,
		PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Entries:      []Entry{prefixEntry, pending.RotationEntry},
	}
	resignW2Response(t, &response)

	node.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: 5, SyncResponse: &response}))
	if got := node.Log().Height(); got != 1 {
		t.Fatalf("failed log adoption changed live height to %d", got)
	}
	if node.PersistenceError() == nil {
		t.Fatal("failed log adoption did not fence the process")
	}
	node.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: 5, SyncResponse: &response}))
	if adoptCalls != 1 {
		t.Fatalf("persistence-failed process continued sync publication attempts: adopt calls=%d", adoptCalls)
	}
	node.mu.Lock()
	if !samePendingHistoricalPrefix(node.pendingHistoricalPrefix, pending) {
		node.mu.Unlock()
		t.Fatal("failed log adoption changed the live pending boundary")
	}
	key := hex.EncodeToString(response.RequestID)
	if _, exists := node.pendingSync[key]; !exists || node.pendingSyncByPeer[response.ResponderID] != key {
		node.mu.Unlock()
		t.Fatal("failed log adoption consumed the live sync correlation")
	}
	node.mu.Unlock()

	durable, err := store.Load()
	if err != nil || durable == nil {
		t.Fatalf("load durable post-save snapshot: state=%+v err=%v", durable, err)
	}
	if len(durable.CommittedEntries) != 2 || durable.PendingHistoricalPrefix != nil {
		t.Fatalf("durable snapshot did not retain the complete adopted batch: %+v", durable)
	}

	transports := NewChannelTransportSet(8, 16)
	restarted, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 4, Observer: true, DeploymentVersion: oldDomain.DeploymentVersion,
		Epoch: oldDomain.Epoch, Committee: &oldCommittee,
	}, transports[4], store)
	if err != nil {
		t.Fatalf("restart did not adopt the durable snapshot: %v", err)
	}
	if restarted.Log().Height() != 3 || restarted.PersistenceError() != nil {
		t.Fatalf("restart did not recover the durable historical image: height=%d error=%v", restarted.Log().Height(), restarted.PersistenceError())
	}
	if committee, ok := restarted.CommitteeConfig(); !ok || committee.Version != nextDomain.ConfigID {
		t.Fatalf("restart did not recover the successor committee: %+v", committee)
	}
}

func resignW2Response(t *testing.T, response *SyncResponse) {
	t.Helper()
	entriesDigest, err := syncEntriesDigest(response.Entries)
	if err != nil {
		t.Fatal(err)
	}
	response.EntriesDigest = append([]byte(nil), entriesDigest[:]...)
	payload, err := syncResponseSigningBytes(*response)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	response.Signature = defaultSignFunc(response.ResponderID)(digest)
}

func TestW2HistoricalRotationMustBeFinalEntry(t *testing.T) {
	node, _, oldCommittee, _, pending, oldDomain, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	prefix := []Entry{
		legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 1, EntryPolicyUpdate, "w2-prefix-1"),
		legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 2, EntryPolicyUpdate, "w2-prefix-2"),
		legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 3, EntryPolicyUpdate, "w2-prefix-3"),
	}
	rotation := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 4, EntryCommitteeRotation, string(pending.RotationEntry.Payload))
	trailing := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 5, EntryPolicyUpdate, "w2-after-rotation")
	prefixHeight, prefixDigest, err := CommittedPrefixDigest(prefix)
	if err != nil {
		t.Fatal(err)
	}
	badPending := clonePendingHistoricalPrefix(pending)
	badPending.RotationEntry = rotation
	rotationDigest := digestForEntry(rotation)
	badPending.EntryDigestHex = hex.EncodeToString(rotationDigest[:])
	badPending.EntryHeight = rotation.Height
	badPending.PredecessorHeight = prefixHeight
	badPending.PredecessorPrefixDigestHex = hex.EncodeToString(prefixDigest[:])
	if err := badPending.Validate(); err != nil {
		t.Fatalf("bad-pending test selector: %v", err)
	}
	node.mu.Lock()
	node.pendingHistoricalPrefix = badPending
	requestMessage, ok := node.buildSyncRequestLocked(5, badPending.EntryHeight)
	node.mu.Unlock()
	if !ok || requestMessage.SyncRequest == nil {
		t.Fatal("could not create pending historical sync request")
	}
	request := *requestMessage.SyncRequest
	entries := append([]Entry(nil), prefix...)
	entries = append(entries, rotation, trailing)
	response := SyncResponse{
		RequestID:  append([]byte(nil), request.RequestID...),
		ResponseID: bytes.Repeat([]byte{0xf2}, 32), ResponderID: 5, TargetID: node.config.NodeID,
		CommitteeVersion: oldDomain.ConfigID, Domain: oldDomain, AuthenticationDomain: nextDomain,
		FromHeight: request.FromHeight, PrefixHeight: request.PrefixHeight, TargetHeight: badPending.EntryHeight,
		PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Entries:      entries,
	}
	resignW2Response(t, &response)
	node.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: 5, SyncResponse: &response}))

	if node.Log().Height() != 1 {
		t.Fatalf("non-final rotation response changed the live log: height=%d", node.Log().Height())
	}
	node.mu.Lock()
	defer node.mu.Unlock()
	key := hex.EncodeToString(response.RequestID)
	if _, exists := node.pendingSync[key]; !exists || node.pendingSyncByPeer[response.ResponderID] != key {
		t.Fatal("non-final rotation response consumed the pending correlation")
	}
	if !samePendingHistoricalPrefix(node.pendingHistoricalPrefix, badPending) {
		t.Fatal("non-final rotation response changed the pending boundary")
	}
}

func TestW2ExactHistoricalPrefixAndRotationPersistAndReplayIdempotently(t *testing.T) {
	node, store, oldCommittee, _, pending, oldDomain, nextDomain := newR1BRestoredPendingSuccessorNode(t)
	prefixEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 1, EntryPolicyUpdate, "w2-idempotent-prefix")
	node.mu.Lock()
	requestMessage, ok := node.buildSyncRequestLocked(5, pending.EntryHeight)
	node.mu.Unlock()
	if !ok || requestMessage.SyncRequest == nil {
		t.Fatal("could not create pending historical sync request")
	}
	request := *requestMessage.SyncRequest
	response := SyncResponse{
		RequestID:  append([]byte(nil), request.RequestID...),
		ResponseID: bytes.Repeat([]byte{0xa2}, 32), ResponderID: 5, TargetID: node.config.NodeID,
		CommitteeVersion: oldDomain.ConfigID, Domain: oldDomain, AuthenticationDomain: nextDomain,
		FromHeight: request.FromHeight, PrefixHeight: request.PrefixHeight, TargetHeight: pending.EntryHeight,
		PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Entries:      []Entry{prefixEntry, pending.RotationEntry},
	}
	resignW2Response(t, &response)
	node.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: 5, SyncResponse: &response}))
	if node.Log().Height() != 3 {
		t.Fatalf("exact historical prefix/rotation did not publish: height=%d", node.Log().Height())
	}
	node.mu.Lock()
	if node.pendingHistoricalPrefix != nil || len(node.pendingSync) != 0 || len(node.pendingSyncByPeer) != 0 {
		node.mu.Unlock()
		t.Fatal("successful historical hand-off left pending state")
	}
	node.mu.Unlock()

	restartTransport := NewChannelTransportSet(8, 16)
	restarted, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 4, Observer: true, DeploymentVersion: oldDomain.DeploymentVersion,
		Epoch: oldDomain.Epoch, Committee: &oldCommittee,
	}, restartTransport[4], store)
	if err != nil {
		t.Fatalf("restart rejected exact historical snapshot: %v", err)
	}
	if restarted.Log().Height() != 3 {
		t.Fatalf("restart changed exact historical prefix height: %d", restarted.Log().Height())
	}
	if committee, ok := restarted.CommitteeConfig(); !ok || committee.Version != nextDomain.ConfigID {
		t.Fatalf("restart lost successor committee: %+v", committee)
	}
	restarted.handleSyncResp(authenticatedGBCMessage(Message{Type: MsgSyncResp, SenderID: 5, SyncResponse: &response}))
	if restarted.Log().Height() != 3 {
		t.Fatalf("replayed completed response changed the restarted log: %d", restarted.Log().Height())
	}
}
