package gbc

import (
	"encoding/json"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

// peerMismatchMessage models the shortest transport-provenance attack: the
// authenticated session belongs to B, while the wire envelope claims A. The
// contents are otherwise valid for the GBC handler under test.
func peerMismatchMessage(msg Message) Message {
	msg.SenderID = 1
	msg.RemotePeerID = 2
	msg.RemotePeerAuthenticated = true
	return msg
}

func authenticatedGBCMessage(msg Message) Message {
	msg.RemotePeerID = msg.SenderID
	msg.RemotePeerAuthenticated = true
	return msg
}

func newPeerBindingTestNode(t *testing.T) (*Node, GBCCommitteeConfig) {
	t.Helper()
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(4, 64)
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee, Epoch: 7}, transports[0])
	t.Cleanup(func() { _ = node.transport.Close() })
	return node, committee
}

func peerBindingProposal(committee GBCCommitteeConfig) Entry {
	entry := Entry{
		Height:           1,
		View:             0,
		Type:             EntryPolicyUpdate,
		Payload:          []byte("peer-binding-proposal"),
		CommitteeVersion: committee.Version,
		Lane:             GBCLane,
	}
	digest := digestForEntry(entry)
	entry.Attestations = []Attestation{{
		SignerID:  1,
		Phase:     AttestationPrepare,
		Signature: pseudoSignature(1, digest),
	}}
	return entry
}

func TestAuthenticatedRemotePeerMustMatchWireSenderForStateChangingMessages(t *testing.T) {
	t.Run("propose", func(t *testing.T) {
		node, committee := newPeerBindingTestNode(t)
		node.handlePropose(peerMismatchMessage(Message{Type: MsgPropose, Entry: peerBindingProposal(committee)}))
		assertPeerBindingStateUnchanged(t, node, 1, 0, 0, 0, 0, 0)
	})

	t.Run("attest", func(t *testing.T) {
		node, committee := newPeerBindingTestNode(t)
		entry := peerBindingProposal(committee)
		node.pending[1] = &pendingEntry{
			entry:              Entry{Height: 1, View: 0, Type: entry.Type, Payload: append([]byte(nil), entry.Payload...), CommitteeVersion: committee.Version, Lane: GBCLane},
			attestations:       map[uint64]Attestation{0: {SignerID: 0, Phase: AttestationPrepare}},
			commitAttestations: make(map[uint64]Attestation),
			committed:          make(chan Entry, 1),
		}
		voteDigest := digestForEntry(node.pending[1].entry)
		node.handleAttest(peerMismatchMessage(Message{
			Type:  MsgAttest,
			Entry: Entry{Height: 1, View: 0, CommitteeVersion: committee.Version, Lane: GBCLane},
			Attestation: Attestation{
				SignerID:  1,
				Phase:     AttestationPrepare,
				Signature: pseudoSignature(1, voteDigest),
			},
		}))
		assertPeerBindingStateUnchanged(t, node, 1, 0, 1, 0, 0, 0)
	})

	t.Run("committed", func(t *testing.T) {
		node, committee := newPeerBindingTestNode(t)
		entry := preparedEntryForTest(t, committee, 0, "peer-binding-committed", 0, 1, 2)
		commitDigest := commitDigestForEntry(entry)
		for _, signerID := range []uint64{0, 1, 2} {
			entry.CommitAttestations = append(entry.CommitAttestations, Attestation{
				SignerID:  signerID,
				Phase:     AttestationCommit,
				Signature: pseudoSignature(signerID, commitDigest),
			})
		}
		node.handleCommitted(peerMismatchMessage(Message{Type: MsgCommitted, Entry: entry}))
		assertPeerBindingStateUnchanged(t, node, 1, 0, 0, 0, 0, 0)
	})

	t.Run("prepare-certificate", func(t *testing.T) {
		node, committee := newPeerBindingTestNode(t)
		prepared := preparedEntryForTest(t, committee, 0, "peer-binding-prepare-cert", 0, 1, 2)
		node.handlePrepareCertificate(peerMismatchMessage(Message{Type: MsgPrepareCert, Prepared: &prepared}))
		assertPeerBindingStateUnchanged(t, node, 1, 0, 0, 0, 0, 0)
	})

	t.Run("commit-vote", func(t *testing.T) {
		node, committee := newPeerBindingTestNode(t)
		prepared := preparedEntryForTest(t, committee, 0, "peer-binding-commit-vote", 0, 1, 2)
		node.pending[1] = &pendingEntry{
			entry:              prepared,
			attestations:       make(map[uint64]Attestation),
			commitAttestations: map[uint64]Attestation{0: {SignerID: 0, Phase: AttestationCommit}},
			prepared:           true,
			committed:          make(chan Entry, 1),
		}
		commitDigest := commitDigestForEntry(prepared)
		node.handleCommitVote(peerMismatchMessage(Message{
			Type:  MsgCommitVote,
			Entry: Entry{Height: 1, View: 0, CommitteeVersion: committee.Version, Lane: GBCLane},
			Attestation: Attestation{
				SignerID:  1,
				Phase:     AttestationCommit,
				Signature: pseudoSignature(1, commitDigest),
			},
		}))
		assertPeerBindingStateUnchanged(t, node, 1, 0, 1, 0, 0, 0)
	})

	t.Run("timeout-vote", func(t *testing.T) {
		node, committee := newPeerBindingTestNode(t)
		vote := types.TimeoutVote{MetadataHeight: 1, View: 0, Epoch: 7, ConfigID: committee.Version, Lane: GBCLane, VoterID: 1}
		vote.Signature = testTimeoutSignature(&vote)
		node.handleTimeoutVoteMessage(peerMismatchMessage(Message{Type: MsgTimeoutVote, TimeoutVote: &vote}))
		assertPeerBindingStateUnchanged(t, node, 1, 0, 0, 0, 0, 0)
		if got := node.viewChange.AcceptedVotes(0); got != 0 {
			t.Fatalf("mismatched timeout vote entered view-change aggregation: %d", got)
		}
	})

	t.Run("new-view", func(t *testing.T) {
		node, committee := newPeerBindingTestNode(t)
		tc := timeoutCertificateForTest(t, committee, 1, 7, 0, nil, 0, 1, 2)
		node.handleNewView(peerMismatchMessage(Message{Type: MsgNewView, TimeoutCert: tc}))
		assertPeerBindingStateUnchanged(t, node, 1, 0, 0, 0, 0, 0)
	})
}

func TestAuthenticatedOutsiderCannotRelayCommittedEntryOverP2P(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	const outsiderID uint64 = 99
	network := &mockAuthenticatedP2PNetwork{mockP2PNetwork: newMockP2PNetwork(committee.MemberIDs)}
	transport, err := NewP2PTransport(P2PTransportConfig{
		NodeID: 0, PeerIDs: committee.MemberIDs, Network: network, Topic: "test-outsider-commit", InboxBuffer: 8,
	})
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	store := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, transport, store)
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	committed := make(chan Entry, 1)
	node.OnCommit(func(entry Entry) { committed <- entry })
	node.Start()
	defer node.Stop()

	beforeHeight := node.Height()
	beforePrefixHeight, beforePrefix, err := node.Log().CommittedPrefix()
	if err != nil {
		t.Fatalf("read initial committed prefix: %v", err)
	}
	beforeState, err := store.Load()
	if err != nil || beforeState == nil {
		t.Fatalf("read initial node state: state=%+v err=%v", beforeState, err)
	}

	entry := preparedEntryForTest(t, committee, 0, "authenticated-outsider-relay", 0, 1, 2)
	commitDigest := commitDigestForEntry(entry)
	for _, signerID := range []uint64{0, 1, 2} {
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{
			SignerID: signerID, Phase: AttestationCommit, Signature: pseudoSignature(signerID, commitDigest),
		})
	}
	wire, err := json.Marshal(WireMessage{Type: MsgCommitted, SenderID: outsiderID, TargetID: 0, Entry: entryToWire(entry)})
	if err != nil {
		t.Fatalf("marshal outsider committed frame: %v", err)
	}
	network.authenticated <- AuthenticatedP2PMessage{PeerID: outsiderID, Data: wire}

	// Ensure the authenticated P2P reader consumed the injected frame, then
	// give the Node loop a bounded opportunity to process it. Under the bug,
	// the commit callback fires and the committed prefix/state advance.
	if !waitFor(t, time.Second, func() bool { return len(network.authenticated) == 0 }) {
		t.Fatal("authenticated P2P reader did not consume outsider frame")
	}
	select {
	case got := <-committed:
		t.Fatalf("authenticated outsider advanced committed state: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}

	if got := node.Height(); got != beforeHeight {
		t.Fatalf("outsider relay advanced log height: got %d want %d", got, beforeHeight)
	}
	if _, ok := node.Log().Retrieve(entry.Height); ok {
		t.Fatal("outsider relay published an entry into the committed log")
	}
	afterPrefixHeight, afterPrefix, err := node.Log().CommittedPrefix()
	if err != nil {
		t.Fatalf("read final committed prefix: %v", err)
	}
	if afterPrefixHeight != beforePrefixHeight || afterPrefix != beforePrefix {
		t.Fatalf("outsider relay changed committed prefix: before=%d/%x after=%d/%x", beforePrefixHeight, beforePrefix, afterPrefixHeight, afterPrefix)
	}
	afterState, err := store.Load()
	if err != nil || afterState == nil {
		t.Fatalf("read final node state: state=%+v err=%v", afterState, err)
	}
	if len(afterState.CommittedEntries) != len(beforeState.CommittedEntries) {
		t.Fatalf("outsider relay changed durable committed state: before=%d after=%d", len(beforeState.CommittedEntries), len(afterState.CommittedEntries))
	}
	if afterState.CurrentView != beforeState.CurrentView {
		t.Fatalf("outsider relay changed durable view: before=%d after=%d", beforeState.CurrentView, afterState.CurrentView)
	}
}

func TestUnauthenticatedLegacyStateChangingMessageFailsClosed(t *testing.T) {
	node, committee := newPeerBindingTestNode(t)
	message := Message{Type: MsgPropose, SenderID: 1, RemotePeerID: 1, Entry: peerBindingProposal(committee)}
	node.handlePropose(message)
	assertPeerBindingStateUnchanged(t, node, 1, 0, 0, 0, 0, 0)
}

func assertPeerBindingStateUnchanged(t *testing.T, node *Node, wantHeight, wantView uint64, wantPending, wantSigned, wantTimeouts, wantAttestations int) {
	t.Helper()
	if got := node.Height(); got != wantHeight {
		t.Fatalf("log height changed: got %d want %d", got, wantHeight)
	}
	if got := node.CurrentView(); got != wantView {
		t.Fatalf("current view changed: got %d want %d", got, wantView)
	}
	if got := len(node.pending); got != wantPending {
		t.Fatalf("pending changed: got %d want %d", got, wantPending)
	}
	if got := len(node.signedDigests); got != wantSigned {
		t.Fatalf("signed digests changed: got %d want %d", got, wantSigned)
	}
	if got := len(node.timeoutVotes); got != wantTimeouts {
		t.Fatalf("timeout votes changed: got %d want %d", got, wantTimeouts)
	}
	if node.highestPrepared != nil {
		t.Fatal("highest prepared changed")
	}
	if wantAttestations != 0 {
		if got := len(node.pending[1].attestations); got != wantAttestations {
			t.Fatalf("pending attestations changed: got %d want %d", got, wantAttestations)
		}
	}
}
