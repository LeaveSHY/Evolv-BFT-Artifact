package gbc

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

// mockP2PNetwork is an in-memory implementation of P2PNetwork for testing.
type mockP2PNetwork struct {
	mu          sync.Mutex
	subscribers map[string][]chan []byte
	directMsgs  map[uint64]chan []byte
}

type failingDirectP2PNetwork struct {
	*mockP2PNetwork
	publishCalls int
}

func (m *failingDirectP2PNetwork) SendDirect(uint64, []byte) error {
	return errors.New("direct path unavailable")
}

func (m *failingDirectP2PNetwork) PublishToTopic(topic string, data []byte) error {
	m.publishCalls++
	return m.mockP2PNetwork.PublishToTopic(topic, data)
}

type mockAuthenticatedP2PNetwork struct {
	*mockP2PNetwork
	authenticated chan AuthenticatedP2PMessage
}

func (m *mockAuthenticatedP2PNetwork) SubscribeToTopicWithPeer(string, int) (<-chan AuthenticatedP2PMessage, error) {
	m.authenticated = make(chan AuthenticatedP2PMessage, 16)
	return m.authenticated, nil
}

func newMockP2PNetwork(peerIDs []uint64) *mockP2PNetwork {
	direct := make(map[uint64]chan []byte, len(peerIDs))
	for _, id := range peerIDs {
		direct[id] = make(chan []byte, 256)
	}
	return &mockP2PNetwork{
		subscribers: make(map[string][]chan []byte),
		directMsgs:  direct,
	}
}

func (m *mockP2PNetwork) PublishToTopic(topic string, data []byte) error {
	m.mu.Lock()
	subs := m.subscribers[topic]
	m.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- append([]byte(nil), data...):
		default:
		}
	}
	return nil
}

func (m *mockP2PNetwork) SubscribeToTopic(topic string, bufSize int) (<-chan []byte, error) {
	ch := make(chan []byte, bufSize)
	m.mu.Lock()
	m.subscribers[topic] = append(m.subscribers[topic], ch)
	m.mu.Unlock()
	return ch, nil
}

func (m *mockP2PNetwork) SendDirect(peerID uint64, data []byte) error {
	m.mu.Lock()
	ch, ok := m.directMsgs[peerID]
	m.mu.Unlock()
	if !ok {
		return nil // swallow for unknown peers
	}
	select {
	case ch <- append([]byte(nil), data...):
	default:
	}
	return nil
}

func TestP2PTransport_BroadcastAndReceive(t *testing.T) {
	peers := []uint64{0, 1, 2}
	net := newMockP2PNetwork(peers)

	// Create 3 transports
	transports := make([]*P2PTransport, 3)
	for i := uint64(0); i < 3; i++ {
		tr, err := NewP2PTransport(P2PTransportConfig{
			NodeID:      i,
			PeerIDs:     peers,
			Network:     net,
			Topic:       "test-gbc",
			InboxBuffer: 64,
		})
		if err != nil {
			t.Fatalf("create transport %d: %v", i, err)
		}
		defer tr.Close()
		transports[i] = tr
	}

	// Node 0 broadcasts a proposal
	entry := Entry{Height: 1, Type: EntryQC, Payload: []byte("test-payload")}
	err := transports[0].Broadcast(Message{
		Type:     MsgPropose,
		SenderID: 0,
		Entry:    entry,
	})
	if err != nil {
		t.Fatalf("broadcast: %v", err)
	}

	// Node 1 and 2 should receive it
	for _, nodeID := range []int{1, 2} {
		select {
		case msg := <-transports[nodeID].inbox:
			if msg.Type != MsgPropose {
				t.Fatalf("node %d: expected MsgPropose, got %d", nodeID, msg.Type)
			}
			if msg.SenderID != 0 {
				t.Fatalf("node %d: expected sender 0, got %d", nodeID, msg.SenderID)
			}
			if msg.Entry.Height != 1 {
				t.Fatalf("node %d: expected height 1, got %d", nodeID, msg.Entry.Height)
			}
		case <-time.After(time.Second):
			t.Fatalf("node %d: timeout waiting for broadcast", nodeID)
		}
	}

	// Node 0 should NOT receive its own broadcast
	select {
	case <-transports[0].inbox:
		t.Fatal("node 0 received its own broadcast")
	case <-time.After(100 * time.Millisecond):
		// Good - no self-delivery
	}
}

func TestP2PTransport_DirectSend(t *testing.T) {
	peers := []uint64{1, 2, 3}
	net := newMockP2PNetwork(peers)

	transports := make(map[uint64]*P2PTransport)
	for _, id := range peers {
		tr, err := NewP2PTransport(P2PTransportConfig{
			NodeID: id, PeerIDs: peers, Network: net, Topic: "test-gbc-direct", InboxBuffer: 64,
		})
		if err != nil {
			t.Fatalf("create transport %d: %v", id, err)
		}
		defer tr.Close()
		transports[id] = tr
	}

	// Node 2 sends attestation directly to node 1 (via topic with TargetID)
	att := Attestation{SignerID: 2, Signature: []byte("sig-2")}

	wire := WireMessage{
		Type:        MsgAttest,
		SenderID:    2,
		TargetID:    1,
		Attestation: &att,
		Entry:       &WireEntry{Height: 5},
	}
	data, _ := json.Marshal(wire)

	// Deliver through topic
	net.PublishToTopic("test-gbc-direct", data)

	// Node 1 should receive it
	select {
	case msg := <-transports[1].inbox:
		if msg.Type != MsgAttest {
			t.Fatalf("expected MsgAttest, got %d", msg.Type)
		}
		if msg.Attestation.SignerID != 2 {
			t.Fatalf("expected signer 2, got %d", msg.Attestation.SignerID)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for directed message")
	}

	// Node 3 should NOT receive it (targeted at node 1)
	select {
	case <-transports[3].inbox:
		t.Fatal("node 3 received message targeted at node 1")
	case <-time.After(100 * time.Millisecond):
		// Good
	}
}

func TestP2PTransportDoesNotFallbackDirectedSendToPubSub(t *testing.T) {
	network := &failingDirectP2PNetwork{mockP2PNetwork: newMockP2PNetwork([]uint64{0, 1})}
	transport, err := NewP2PTransport(P2PTransportConfig{NodeID: 0, PeerIDs: []uint64{0, 1}, Network: network, Topic: "test-no-fallback", InboxBuffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	if err := transport.Send(1, Message{Type: MsgSyncResp, SenderID: 0}); err == nil {
		t.Fatal("direct send failure was hidden")
	}
	if network.publishCalls != 0 {
		t.Fatalf("direct send failure fell back to pub/sub %d time(s)", network.publishCalls)
	}
}

func TestP2PTransportCarriesAuthenticatedRemotePeerIdentity(t *testing.T) {
	network := &mockAuthenticatedP2PNetwork{mockP2PNetwork: newMockP2PNetwork([]uint64{0, 1})}
	transport, err := NewP2PTransport(P2PTransportConfig{NodeID: 0, PeerIDs: []uint64{0, 1}, Network: network, Topic: "test-auth-peer", InboxBuffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	wire, err := json.Marshal(WireMessage{Type: MsgSyncResp, SenderID: 1, TargetID: 0})
	if err != nil {
		t.Fatal(err)
	}
	network.authenticated <- AuthenticatedP2PMessage{PeerID: 1, Data: wire}
	select {
	case message := <-transport.inbox:
		if !message.RemotePeerAuthenticated || message.RemotePeerID != 1 || message.SenderID != 1 {
			t.Fatalf("authenticated peer metadata was lost: %+v", message)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for authenticated peer message")
	}
}

func TestP2PTransportRejectsAuthenticatedSenderPeerMismatchAtIngress(t *testing.T) {
	network := &mockAuthenticatedP2PNetwork{mockP2PNetwork: newMockP2PNetwork([]uint64{0, 1, 2})}
	transport, err := NewP2PTransport(P2PTransportConfig{NodeID: 0, PeerIDs: []uint64{0, 1, 2}, Network: network, Topic: "test-auth-peer-mismatch", InboxBuffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	wire, err := json.Marshal(WireMessage{Type: MsgPropose, SenderID: 1, TargetID: 0})
	if err != nil {
		t.Fatal(err)
	}
	network.authenticated <- AuthenticatedP2PMessage{PeerID: 2, Data: wire}
	select {
	case message := <-transport.inbox:
		t.Fatalf("authenticated sender/peer mismatch reached transport inbox: %+v", message)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestP2PTransport_ViewChangeWireRoundTrip(t *testing.T) {
	peers := []uint64{1, 2}
	net := newMockP2PNetwork(peers)
	transports := make(map[uint64]*P2PTransport)
	for _, id := range peers {
		tr, err := NewP2PTransport(P2PTransportConfig{
			NodeID: id, PeerIDs: peers, Network: net, Topic: "test-gbc-view-change", InboxBuffer: 64,
		})
		if err != nil {
			t.Fatalf("create transport %d: %v", id, err)
		}
		defer tr.Close()
		transports[id] = tr
	}

	prepared := Entry{Height: 5, View: 2, Type: EntryPolicyUpdate, Payload: []byte("prepared"), CommitteeVersion: 7, Lane: GBCLane}
	preparedDigest := digestForEntry(prepared)
	vote := &types.TimeoutVote{MetadataHeight: 5, View: 3, Epoch: 2, ConfigID: 7, Lane: GBCLane, VoterID: 1, PreparedHeight: 5, PreparedView: 2, PreparedDigest: preparedDigest[:], Signature: []byte("vote")}
	if err := transports[1].Broadcast(Message{Type: MsgTimeoutVote, SenderID: 1, TimeoutVote: vote, Prepared: &prepared}); err != nil {
		t.Fatalf("broadcast timeout vote: %v", err)
	}
	select {
	case got := <-transports[2].inbox:
		if got.Type != MsgTimeoutVote || got.TimeoutVote == nil || got.TimeoutVote.MetadataHeight != 5 || got.TimeoutVote.ConfigID != 7 || got.TimeoutVote.Lane != GBCLane || got.Prepared == nil || got.Prepared.View != 2 || !bytes.Equal(got.TimeoutVote.PreparedDigest, preparedDigest[:]) {
			t.Fatalf("unexpected timeout vote after wire round-trip: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout vote did not cross the production wire envelope")
	}

	tc := &types.TimeoutCertificate{MetadataHeight: 5, View: 3, Epoch: 2, ConfigID: 7, Lane: GBCLane, Signatures: map[uint64][]byte{1: []byte("s1"), 2: []byte("s2")}, TimeoutVotes: map[uint64]types.TimeoutVote{1: *vote, 2: {MetadataHeight: 5, View: 3, Epoch: 2, ConfigID: 7, Lane: GBCLane, VoterID: 2, Signature: []byte("s2")}}, NumVoters: 2}
	if err := transports[1].Broadcast(Message{Type: MsgNewView, SenderID: 1, TimeoutCert: tc, Prepared: &prepared}); err != nil {
		t.Fatalf("broadcast new view: %v", err)
	}
	select {
	case got := <-transports[2].inbox:
		if got.Type != MsgNewView || got.TimeoutCert == nil || got.TimeoutCert.MetadataHeight != 5 || got.TimeoutCert.View != 3 || len(got.TimeoutCert.Signatures) != 2 || len(got.TimeoutCert.TimeoutVotes) != 2 || got.Prepared == nil || got.Prepared.View != 2 {
			t.Fatalf("unexpected NewView after wire round-trip: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("NewView did not cross the production wire envelope")
	}
}

func TestP2PTransport_Close(t *testing.T) {
	net := newMockP2PNetwork([]uint64{0, 1})
	tr, err := NewP2PTransport(P2PTransportConfig{
		NodeID: 0, PeerIDs: []uint64{0, 1}, Network: net, Topic: "test-close", InboxBuffer: 64,
	})
	if err != nil {
		t.Fatal(err)
	}

	tr.Close()

	// Operations after close should fail
	err = tr.Broadcast(Message{Type: MsgPropose})
	if err == nil {
		t.Fatal("expected error after close")
	}

	_, err = tr.Receive()
	if err == nil {
		t.Fatal("expected error on receive after close")
	}
}

func TestP2PTransport_PeerManagement(t *testing.T) {
	net := newMockP2PNetwork([]uint64{0, 1, 2})
	tr, err := NewP2PTransport(P2PTransportConfig{
		NodeID: 0, PeerIDs: []uint64{0, 1}, Network: net, Topic: "test-peers", InboxBuffer: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	if tr.PeerCount() != 1 {
		t.Fatalf("expected 1 peer, got %d", tr.PeerCount())
	}

	tr.AddPeer(2)
	if tr.PeerCount() != 2 {
		t.Fatalf("expected 2 peers after add, got %d", tr.PeerCount())
	}

	tr.RemovePeer(1)
	if tr.PeerCount() != 1 {
		t.Fatalf("expected 1 peer after remove, got %d", tr.PeerCount())
	}

	// Adding self should be no-op
	tr.AddPeer(0)
	if tr.PeerCount() != 1 {
		t.Fatalf("expected 1 peer after self-add, got %d", tr.PeerCount())
	}
}
