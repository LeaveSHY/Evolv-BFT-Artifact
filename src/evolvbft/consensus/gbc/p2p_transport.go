package gbc

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"evolvbft/evolvbft/types"
)

// P2PTransport implements the Transport interface using a generic pub/sub network.
// It bridges the GBC protocol to a real network layer (libp2p, TCP, gRPC, etc.)
// for production multi-machine deployments.
//
// Architecture:
//   - Uses a dedicated GBC topic for broadcast (Propose, Committed, SyncResp)
//   - Uses point-to-point messaging for directed sends (Attest, SyncReq)
//   - Messages are JSON-serialized with type-length-value framing
//
// This replaces ChannelTransport for production deployments with m_GBC members
// running on separate physical machines.
type P2PTransport struct {
	mu              sync.Mutex
	nodeID          uint64
	peers           map[uint64]struct{} // known GBC peer IDs
	network         P2PNetwork          // underlying network abstraction
	topic           string              // pub/sub topic for GBC broadcasts
	inbox           chan Message        // buffered incoming messages
	closed          chan struct{}
	ctx             context.Context
	cancel          context.CancelFunc
	maxMessageBytes int
}

// P2PNetwork is the minimal interface required from the underlying network layer.
// Both libp2p and gRPC implementations can satisfy this interface.
type P2PNetwork interface {
	// PublishToTopic broadcasts data on a named topic.
	PublishToTopic(topic string, data []byte) error

	// SubscribeToTopic subscribes to a named topic and returns a channel of messages.
	SubscribeToTopic(topic string, bufSize int) (<-chan []byte, error)

	// SendDirect sends data directly to a specific peer by ID.
	SendDirect(peerID uint64, data []byte) error
}

// AuthenticatedP2PMessage is delivered by a network adapter that can expose
// the authenticated remote peer identity attached to an inbound frame. The
// peer ID is transport metadata; it is never decoded from the GBC JSON wire
// envelope.
type AuthenticatedP2PMessage struct {
	PeerID uint64
	Data   []byte
}

// AuthenticatedP2PNetwork is the narrow adapter required for production GBC
// authentication. A legacy P2PNetwork may still carry raw pub/sub frames,
// but those frames are marked unauthenticated and are rejected by all
// state-changing handlers. Deployments must implement this interface from
// their TLS/libp2p session identity or equivalent.
type AuthenticatedP2PNetwork interface {
	P2PNetwork
	SubscribeToTopicWithPeer(topic string, bufSize int) (<-chan AuthenticatedP2PMessage, error)
}

// P2PTransportConfig configures the P2P transport.
type P2PTransportConfig struct {
	NodeID          uint64
	PeerIDs         []uint64 // IDs of all GBC committee members (including self)
	Network         P2PNetwork
	Topic           string // GBC topic name (default: "gbc-protocol")
	InboxBuffer     int    // incoming message buffer size (default: 1024)
	MaxMessageBytes int    // hard inbound/outbound wire cap (default: 2 MiB)
}

// WireMessage is the JSON-serialized envelope for GBC messages on the wire.
type WireMessage struct {
	Type         MsgType                   `json:"type"`
	SenderID     uint64                    `json:"sender_id"`
	TargetID     uint64                    `json:"target_id,omitempty"` // 0 = broadcast
	Entry        *WireEntry                `json:"entry,omitempty"`
	Attestation  *Attestation              `json:"attestation,omitempty"`
	SyncRequest  *SyncRequest              `json:"sync_request,omitempty"`
	SyncResponse *SyncResponse             `json:"sync_response,omitempty"`
	TimeoutVote  *types.TimeoutVote        `json:"timeout_vote,omitempty"`
	TimeoutCert  *types.TimeoutCertificate `json:"timeout_certificate,omitempty"`
	Prepared     *WireEntry                `json:"prepared_entry,omitempty"`
}

// WireEntry is the JSON-serializable form of an Entry.
type WireEntry struct {
	Height             uint64        `json:"height"`
	View               uint64        `json:"view"`
	DeploymentVersion  uint64        `json:"deployment_version,omitempty"`
	Epoch              uint64        `json:"epoch,omitempty"`
	Type               EntryType     `json:"type"`
	Payload            []byte        `json:"payload"`
	Attestations       []Attestation `json:"attestations,omitempty"`
	CommitAttestations []Attestation `json:"commit_attestations,omitempty"`
	CommitteeVersion   uint64        `json:"committee_version,omitempty"`
	Lane               uint64        `json:"lane,omitempty"`
}

func entryToWire(e Entry) *WireEntry {
	return &WireEntry{
		Height:             e.Height,
		View:               e.View,
		DeploymentVersion:  e.DeploymentVersion,
		Epoch:              e.Epoch,
		Type:               e.Type,
		Payload:            e.Payload,
		Attestations:       e.Attestations,
		CommitAttestations: e.CommitAttestations,
		CommitteeVersion:   e.CommitteeVersion,
		Lane:               e.Lane,
	}
}

func wireToEntry(w *WireEntry) Entry {
	if w == nil {
		return Entry{}
	}
	return Entry{
		Height:             w.Height,
		View:               w.View,
		DeploymentVersion:  w.DeploymentVersion,
		Epoch:              w.Epoch,
		Type:               w.Type,
		Payload:            w.Payload,
		Attestations:       w.Attestations,
		CommitAttestations: w.CommitAttestations,
		CommitteeVersion:   w.CommitteeVersion,
		Lane:               w.Lane,
	}
}

func wireEntriesToEntries(wires []WireEntry) []Entry {
	if len(wires) == 0 {
		return nil
	}
	entries := make([]Entry, len(wires))
	for i, w := range wires {
		entries[i] = wireToEntry(&w)
	}
	return entries
}

func entriesToWireEntries(entries []Entry) []WireEntry {
	if len(entries) == 0 {
		return nil
	}
	wires := make([]WireEntry, len(entries))
	for i, e := range entries {
		wires[i] = *entryToWire(e)
	}
	return wires
}

// NewP2PTransport creates a production-ready GBC transport over a P2P network.
func NewP2PTransport(cfg P2PTransportConfig) (*P2PTransport, error) {
	if cfg.Network == nil {
		return nil, fmt.Errorf("gbc: P2PNetwork is required")
	}
	if cfg.Topic == "" {
		cfg.Topic = "gbc-protocol"
	}
	if cfg.InboxBuffer <= 0 {
		cfg.InboxBuffer = 1024
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = 2 << 20
	}

	ctx, cancel := context.WithCancel(context.Background())

	peers := make(map[uint64]struct{}, len(cfg.PeerIDs))
	for _, id := range cfg.PeerIDs {
		if id != cfg.NodeID {
			peers[id] = struct{}{}
		}
	}

	t := &P2PTransport{
		nodeID:          cfg.NodeID,
		peers:           peers,
		network:         cfg.Network,
		topic:           cfg.Topic,
		inbox:           make(chan Message, cfg.InboxBuffer),
		closed:          make(chan struct{}),
		ctx:             ctx,
		cancel:          cancel,
		maxMessageBytes: cfg.MaxMessageBytes,
	}

	// Prefer an authenticated subscription when the adapter provides one. The
	// legacy subscription is retained for non-sync messages only; it cannot
	// establish the remote identity required by G1 sync responses.
	if authenticatedNetwork, ok := cfg.Network.(AuthenticatedP2PNetwork); ok {
		sub, subscribeErr := authenticatedNetwork.SubscribeToTopicWithPeer(cfg.Topic, cfg.InboxBuffer)
		if subscribeErr != nil {
			cancel()
			return nil, fmt.Errorf("gbc: subscribe to authenticated topic %q: %w", cfg.Topic, subscribeErr)
		}
		go t.receiveAuthenticatedLoop(sub)
	} else {
		sub, subscribeErr := cfg.Network.SubscribeToTopic(cfg.Topic, cfg.InboxBuffer)
		if subscribeErr != nil {
			cancel()
			return nil, fmt.Errorf("gbc: subscribe to topic %q: %w", cfg.Topic, subscribeErr)
		}
		go t.receiveLoop(sub)
	}

	return t, nil
}

func (t *P2PTransport) receiveLoop(sub <-chan []byte) {
	for {
		select {
		case <-t.closed:
			return
		case data, ok := <-sub:
			if !ok {
				return
			}
			if !t.enqueueWireMessage(data, 0, false) {
				continue
			}
		}
	}
}

func (t *P2PTransport) receiveAuthenticatedLoop(sub <-chan AuthenticatedP2PMessage) {
	for {
		select {
		case <-t.closed:
			return
		case inbound, ok := <-sub:
			if !ok {
				return
			}
			t.enqueueWireMessage(inbound.Data, inbound.PeerID, true)
		}
	}
}

func (t *P2PTransport) enqueueWireMessage(data []byte, remotePeerID uint64, authenticated bool) bool {
	if len(data) == 0 || len(data) > t.maxMessageBytes {
		return false
	}
	var wire WireMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		return false // skip malformed messages
	}
	// Skip our own broadcasts. The authenticated adapter is authoritative for
	// the remote identity, while the legacy path can only use the claim for this
	// non-sync self-delivery filter.
	if wire.SenderID == t.nodeID {
		return false
	}
	if wire.TargetID != 0 && wire.TargetID != t.nodeID {
		return false
	}
	// Once the adapter supplies an authenticated session identity, the wire
	// sender is no longer an independent authority claim. Reject the frame at
	// ingress so no downstream handler can observe or accidentally consume a
	// sender/peer mismatch, including non-state-changing messages.
	if authenticated && remotePeerID != wire.SenderID {
		return false
	}

	msg := t.wireToMessage(wire, remotePeerID, authenticated)
	select {
	case t.inbox <- msg:
		return true
	case <-t.closed:
		return false
	default:
		// Drop if inbox full (backpressure)
		return false
	}
}

func (t *P2PTransport) wireToMessage(wire WireMessage, remotePeerID uint64, authenticated bool) Message {
	msg := Message{
		Type:                    wire.Type,
		SenderID:                wire.SenderID,
		RemotePeerID:            remotePeerID,
		RemotePeerAuthenticated: authenticated,
	}
	if wire.Entry != nil {
		msg.Entry = wireToEntry(wire.Entry)
	}
	if wire.Attestation != nil {
		msg.Attestation = *wire.Attestation
	}
	if wire.SyncRequest != nil {
		request := cloneSyncRequest(*wire.SyncRequest)
		msg.SyncRequest = &request
	}
	if wire.SyncResponse != nil {
		response := cloneSyncResponse(*wire.SyncResponse)
		msg.SyncResponse = &response
	}
	if wire.TimeoutVote != nil {
		vote := *wire.TimeoutVote
		msg.TimeoutVote = &vote
	}
	if wire.TimeoutCert != nil {
		msg.TimeoutCert = cloneTimeoutCertificate(wire.TimeoutCert)
	}
	if wire.Prepared != nil {
		prepared := wireToEntry(wire.Prepared)
		msg.Prepared = &prepared
	}
	return msg
}

// Send delivers a message to a specific GBC committee member.
func (t *P2PTransport) Send(to uint64, msg Message) error {
	select {
	case <-t.closed:
		return fmt.Errorf("gbc: transport closed")
	default:
	}

	wire := WireMessage{
		Type:     msg.Type,
		SenderID: t.nodeID,
		TargetID: to,
	}
	t.fillWire(&wire, msg)

	data, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("gbc: marshal message: %w", err)
	}
	if len(data) > t.maxMessageBytes {
		return fmt.Errorf("gbc: outbound message exceeds %d-byte limit", t.maxMessageBytes)
	}

	// Directed messages must stay on the authenticated point-to-point path. A
	// pub/sub fallback would erase the network-level sender identity and permit
	// a claimed sender to be relayed by an arbitrary subscriber.
	if err := t.network.SendDirect(to, data); err != nil {
		return fmt.Errorf("gbc: authenticated direct send to peer %d failed: %w", to, err)
	}
	return nil
}

// Broadcast sends a message to all GBC committee members except self.
func (t *P2PTransport) Broadcast(msg Message) error {
	select {
	case <-t.closed:
		return fmt.Errorf("gbc: transport closed")
	default:
	}

	wire := WireMessage{
		Type:     msg.Type,
		SenderID: t.nodeID,
		TargetID: 0, // broadcast
	}
	t.fillWire(&wire, msg)

	data, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("gbc: marshal broadcast: %w", err)
	}
	if len(data) > t.maxMessageBytes {
		return fmt.Errorf("gbc: outbound broadcast exceeds %d-byte limit", t.maxMessageBytes)
	}

	return t.network.PublishToTopic(t.topic, data)
}

// Receive returns the next inbound message. Blocks until available or closed.
func (t *P2PTransport) Receive() (Message, error) {
	select {
	case msg := <-t.inbox:
		return msg, nil
	case <-t.closed:
		return Message{}, fmt.Errorf("gbc: transport closed")
	}
}

// ReceiveTimeout returns the next message or times out.
func (t *P2PTransport) ReceiveTimeout(timeout time.Duration) (Message, error) {
	select {
	case msg := <-t.inbox:
		return msg, nil
	case <-time.After(timeout):
		return Message{}, fmt.Errorf("gbc: receive timeout after %s", timeout)
	case <-t.closed:
		return Message{}, fmt.Errorf("gbc: transport closed")
	}
}

// Close shuts down the transport.
func (t *P2PTransport) Close() error {
	select {
	case <-t.closed:
		return nil
	default:
		close(t.closed)
		t.cancel()
		return nil
	}
}

// PeerCount returns the number of known GBC peers.
func (t *P2PTransport) PeerCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.peers)
}

// AddPeer registers a new GBC committee peer.
func (t *P2PTransport) AddPeer(peerID uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if peerID != t.nodeID {
		t.peers[peerID] = struct{}{}
	}
}

// RemovePeer unregisters a GBC committee peer.
func (t *P2PTransport) RemovePeer(peerID uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.peers, peerID)
}

func (t *P2PTransport) fillWire(wire *WireMessage, msg Message) {
	switch msg.Type {
	case MsgPropose:
		wire.Entry = entryToWire(msg.Entry)
		if msg.TimeoutCert != nil {
			wire.TimeoutCert = cloneTimeoutCertificate(msg.TimeoutCert)
		}
		if msg.Prepared != nil {
			wire.Prepared = entryToWire(*msg.Prepared)
		}
	case MsgCommitted:
		wire.Entry = entryToWire(msg.Entry)
	case MsgAttest:
		att := msg.Attestation
		wire.Attestation = &att
		wire.Entry = &WireEntry{
			Height:            msg.Entry.Height,
			View:              msg.Entry.View,
			DeploymentVersion: msg.Entry.DeploymentVersion,
			Epoch:             msg.Entry.Epoch,
			CommitteeVersion:  msg.Entry.CommitteeVersion,
			Lane:              msg.Entry.Lane,
		}
	case MsgSyncReq:
		if msg.SyncRequest != nil {
			request := cloneSyncRequest(*msg.SyncRequest)
			wire.SyncRequest = &request
		}
	case MsgSyncResp:
		if msg.SyncResponse != nil {
			response := cloneSyncResponse(*msg.SyncResponse)
			wire.SyncResponse = &response
		}
	case MsgTimeoutVote:
		if msg.TimeoutVote != nil {
			vote := *msg.TimeoutVote
			wire.TimeoutVote = &vote
		}
		if msg.Prepared != nil {
			wire.Prepared = entryToWire(*msg.Prepared)
		}
	case MsgNewView:
		if msg.TimeoutCert != nil {
			wire.TimeoutCert = cloneTimeoutCertificate(msg.TimeoutCert)
		}
		if msg.Prepared != nil {
			wire.Prepared = entryToWire(*msg.Prepared)
		}
	case MsgPrepareCert:
		if msg.Prepared != nil {
			wire.Prepared = entryToWire(*msg.Prepared)
		}
	case MsgCommitVote:
		att := msg.Attestation
		wire.Attestation = &att
		wire.Entry = &WireEntry{
			Height:            msg.Entry.Height,
			View:              msg.Entry.View,
			DeploymentVersion: msg.Entry.DeploymentVersion,
			Epoch:             msg.Entry.Epoch,
			CommitteeVersion:  msg.Entry.CommitteeVersion,
			Lane:              msg.Entry.Lane,
		}
	}
}
