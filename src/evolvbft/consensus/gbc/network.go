package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"evolvbft/evolvbft/types"
)

const (
	gbcSyncRequestProtocol  = "evolvbft/gbc-sync-request/v1"
	gbcSyncResponseProtocol = "evolvbft/gbc-sync-response/v2"
)

// SyncRequest authenticates a bounded catch-up request. PrefixHeight and
// PrefixDigest identify the exact local history from which the requester wants
// to continue; TargetHeight is inclusive. A response is untrusted transport
// data: each returned entry still needs its own GBC quorum certificate.
type SyncRequest struct {
	RequestID    []byte              `json:"request_id"`
	RequesterID  uint64              `json:"requester_id"`
	TargetID     uint64              `json:"target_id"`
	FromHeight   uint64              `json:"from_height"`
	PrefixHeight uint64              `json:"prefix_height"`
	TargetHeight uint64              `json:"target_height"`
	PrefixDigest []byte              `json:"prefix_digest"`
	// Domain identifies the history carried by the request.  It is not
	// necessarily the domain of the key that authenticates the request: a
	// successor may need to request a predecessor prefix after its old key has
	// been fenced to HistoricalOnly.
	Domain               types.SigningDomain `json:"domain"`
	AuthenticationDomain types.SigningDomain `json:"authentication_domain"`
	Signature            []byte              `json:"signature"`
}

// SyncResponse v2 is an authenticated, bounded catch-up batch. The response
// signature covers the request/response correlation, both endpoint identities,
// the carried data domain, the authentication domain, the range and prefix,
// and a canonical digest of every returned entry. The entry quorum certificates
// remain independently necessary, but an unauthenticated or substituted batch
// cannot be consumed. For a historical batch, the data domain is the immediate
// predecessor while the authentication domain is the installed successor.
type SyncResponse struct {
	RequestID            []byte              `json:"request_id"`
	ResponseID           []byte              `json:"response_id"`
	ResponderID          uint64              `json:"responder_id"`
	TargetID             uint64              `json:"target_id"`
	CommitteeVersion     uint64              `json:"committee_version"`
	Domain               types.SigningDomain `json:"domain"`
	AuthenticationDomain types.SigningDomain `json:"authentication_domain"`
	FromHeight           uint64              `json:"from_height"`
	PrefixHeight         uint64              `json:"prefix_height"`
	TargetHeight         uint64              `json:"target_height"`
	PrefixDigest         []byte              `json:"prefix_digest"`
	EntriesDigest        []byte              `json:"entries_digest"`
	Entries              []Entry             `json:"entries"`
	Signature            []byte              `json:"signature"`
}

type syncRequestPayload struct {
	Protocol     string              `json:"protocol"`
	RequestID    []byte              `json:"request_id"`
	RequesterID  uint64              `json:"requester_id"`
	TargetID     uint64              `json:"target_id"`
	FromHeight   uint64              `json:"from_height"`
	PrefixHeight uint64              `json:"prefix_height"`
	TargetHeight uint64              `json:"target_height"`
	PrefixDigest []byte              `json:"prefix_digest"`
	Domain               types.SigningDomain `json:"domain"`
	AuthenticationDomain types.SigningDomain `json:"authentication_domain"`
}

type syncResponsePayload struct {
	Protocol         string              `json:"protocol"`
	RequestID        []byte              `json:"request_id"`
	ResponseID       []byte              `json:"response_id"`
	ResponderID      uint64              `json:"responder_id"`
	TargetID         uint64              `json:"target_id"`
	CommitteeVersion uint64              `json:"committee_version"`
	Domain               types.SigningDomain `json:"domain"`
	AuthenticationDomain types.SigningDomain `json:"authentication_domain"`
	FromHeight           uint64              `json:"from_height"`
	PrefixHeight         uint64              `json:"prefix_height"`
	TargetHeight         uint64              `json:"target_height"`
	PrefixDigest         []byte              `json:"prefix_digest"`
	EntriesDigest        []byte              `json:"entries_digest"`
}

func syncRequestSigningBytes(request SyncRequest) ([]byte, error) {
	if len(request.RequestID) != 32 || len(request.PrefixDigest) != 32 {
		return nil, errors.New("gbc: sync request has an invalid identifier or prefix digest")
	}
	if err := request.Domain.Validate(); err != nil {
		return nil, fmt.Errorf("gbc: sync request has an invalid data domain: %w", err)
	}
	if err := request.AuthenticationDomain.Validate(); err != nil {
		return nil, fmt.Errorf("gbc: sync request has an invalid authentication domain: %w", err)
	}
	if request.FromHeight == 0 || request.PrefixHeight+1 != request.FromHeight || request.TargetHeight < request.FromHeight {
		return nil, errors.New("gbc: sync request has an invalid height interval")
	}
	return json.Marshal(syncRequestPayload{
		Protocol:     gbcSyncRequestProtocol,
		RequestID:    append([]byte(nil), request.RequestID...),
		RequesterID:  request.RequesterID,
		TargetID:     request.TargetID,
		FromHeight:   request.FromHeight,
		PrefixHeight: request.PrefixHeight,
		TargetHeight: request.TargetHeight,
		PrefixDigest: append([]byte(nil), request.PrefixDigest...),
		Domain:               request.Domain,
		AuthenticationDomain: request.AuthenticationDomain,
	})
}

func syncEntriesDigest(entries []Entry) ([32]byte, error) {
	// Encode each entry independently with a fixed-width length prefix. A
	// length prefix makes the ordered batch transcript unambiguous even when
	// adjacent JSON encodings can otherwise be concatenated in more than one
	// way. encoding/json is deterministic for Entry's fixed struct fields, while
	// the explicit framing is the protocol-level canonicalization boundary.
	transcript := bytes.NewBuffer(nil)
	var length [8]byte
	for _, entry := range entries {
		encoded, err := json.Marshal(entry)
		if err != nil {
			return [32]byte{}, err
		}
		binary.BigEndian.PutUint64(length[:], uint64(len(encoded)))
		_, _ = transcript.Write(length[:])
		_, _ = transcript.Write(encoded)
	}
	return sha256.Sum256(transcript.Bytes()), nil
}

func syncResponseSigningBytes(response SyncResponse) ([]byte, error) {
	if len(response.RequestID) != 32 || len(response.ResponseID) != 32 || len(response.PrefixDigest) != 32 || len(response.EntriesDigest) != 32 {
		return nil, errors.New("gbc: sync response has an invalid identifier or digest")
	}
	if err := response.Domain.Validate(); err != nil {
		return nil, fmt.Errorf("gbc: sync response has an invalid data domain: %w", err)
	}
	if err := response.AuthenticationDomain.Validate(); err != nil {
		return nil, fmt.Errorf("gbc: sync response has an invalid authentication domain: %w", err)
	}
	if response.FromHeight == 0 || response.PrefixHeight+1 != response.FromHeight || response.TargetHeight < response.FromHeight {
		return nil, errors.New("gbc: sync response has an invalid height interval")
	}
	entriesDigest, err := syncEntriesDigest(response.Entries)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(entriesDigest[:], response.EntriesDigest) {
		return nil, errors.New("gbc: sync response entries digest does not match entries")
	}
	return json.Marshal(syncResponsePayload{
		Protocol:         gbcSyncResponseProtocol,
		RequestID:        append([]byte(nil), response.RequestID...),
		ResponseID:       append([]byte(nil), response.ResponseID...),
		ResponderID:      response.ResponderID,
		TargetID:         response.TargetID,
		CommitteeVersion: response.CommitteeVersion,
		Domain:               response.Domain,
		AuthenticationDomain: response.AuthenticationDomain,
		FromHeight:           response.FromHeight,
		PrefixHeight:         response.PrefixHeight,
		TargetHeight:         response.TargetHeight,
		PrefixDigest:         append([]byte(nil), response.PrefixDigest...),
		EntriesDigest:        append([]byte(nil), response.EntriesDigest...),
	})
}

func syncResponseMatchesRequest(response SyncResponse, request SyncRequest) bool {
	return bytes.Equal(response.RequestID, request.RequestID) &&
		response.TargetID == request.RequesterID &&
		response.CommitteeVersion == request.Domain.ConfigID &&
		response.Domain.Equal(request.Domain) &&
		response.AuthenticationDomain.Equal(request.AuthenticationDomain) &&
		response.FromHeight == request.FromHeight &&
		response.PrefixHeight == request.PrefixHeight &&
		response.TargetHeight == request.TargetHeight &&
		bytes.Equal(response.PrefixDigest, request.PrefixDigest)
}

// ═══════════════════════════════════════════════════════════════════════════════
// GBC Network Transport Layer
//
// Provides the transport abstraction for distributing GBC entries among
// m instance primaries. The protocol runs the entry messages plus explicit
// timeout/NewView messages for the independently certified GBC committee:
//   Propose   - proposer broadcasts a new entry to all primaries
//   Attest    - each primary signs and returns an attestation
//   Committed - proposer broadcasts the entry with quorum attestations
//   TimeoutVote - member broadcasts a signed timeout vote
//   NewView   - member broadcasts a verified timeout certificate
//
// This corresponds to Section III-C of the paper: "The GBC maintains a
// replicated, append-only log among the m instance primaries."
// ═══════════════════════════════════════════════════════════════════════════════

// MsgType identifies the GBC network message class.
type MsgType uint8

const (
	MsgPropose     MsgType = 1 // proposer → all: new entry without quorum
	MsgAttest      MsgType = 2 // follower → proposer: attestation for entry
	MsgCommitted   MsgType = 3 // proposer → all: entry with quorum attestations
	MsgSyncReq     MsgType = 4 // lagging node → any: request entries after height
	MsgSyncResp    MsgType = 5 // any → requester: batch of committed entries
	MsgTimeoutVote MsgType = 6 // member → all: signed timeout vote
	MsgNewView     MsgType = 7 // member → all: verified timeout certificate
	MsgPrepareCert MsgType = 8 // member → all: view-bound prepare certificate
	MsgCommitVote  MsgType = 9 // member → all: phase-separated commit vote
)

// Message is the wire format for independent GBC committee communication.
type Message struct {
	Type     MsgType
	SenderID uint64
	// RemotePeerID is supplied by the transport, not by the wire payload. It
	// identifies the authenticated network peer that delivered this message.
	// RemotePeerAuthenticated is false for legacy transports that expose only
	// raw pub/sub bytes; all inbound state-changing handlers reject such
	// messages.
	RemotePeerID            uint64
	RemotePeerAuthenticated bool
	Entry                   Entry       // for Propose/Committed
	Attestation             Attestation // for Attest
	SyncRequest             *SyncRequest
	SyncResponse            *SyncResponse
	TimeoutVote             *types.TimeoutVote
	TimeoutCert             *types.TimeoutCertificate
	Prepared                *Entry
}

// requireAuthenticatedRemotePeer enforces the transport provenance boundary
// for every inbound state-changing message. SenderID is a wire claim; the
// remote peer ID comes from the authenticated network session. A valid
// signature from A must not make a frame delivered by B acceptable as A's
// message, and legacy transports without session identity fail closed.
func requireAuthenticatedRemotePeer(msg Message) (uint64, bool) {
	if !msg.RemotePeerAuthenticated || msg.RemotePeerID != msg.SenderID {
		return 0, false
	}
	return msg.RemotePeerID, true
}

// Transport is the interface for sending and receiving GBC messages
// among the m instance primaries.
//
// Implementations:
//   - ChannelTransport (in-memory, for testing)
//   - future: TCP/gRPC transport for deployment
type Transport interface {
	// Send delivers a message to a specific primary.
	Send(to uint64, msg Message) error

	// Broadcast sends a message to all primaries except the sender.
	Broadcast(msg Message) error

	// Receive returns the next inbound message for this node.
	// Blocks until a message is available or the transport is closed.
	Receive() (Message, error)

	// Close shuts down the transport.
	Close() error
}

// ChannelTransport is an in-memory transport using Go channels.
// Used for testing and simulation without real networking.
type ChannelTransport struct {
	nodeID uint64
	peers  map[uint64]chan Message
	inbox  chan Message
	closed chan struct{}
}

// NewChannelTransportSet creates a connected set of in-memory transports
// for numNodes GBC committee members (IDs 0..numNodes-1).
func NewChannelTransportSet(numNodes int, bufferSize int) []*ChannelTransport {
	if bufferSize <= 0 {
		bufferSize = 256
	}

	// Create shared inbox channels
	inboxes := make(map[uint64]chan Message, numNodes)
	for i := 0; i < numNodes; i++ {
		inboxes[uint64(i)] = make(chan Message, bufferSize)
	}

	transports := make([]*ChannelTransport, numNodes)
	for i := 0; i < numNodes; i++ {
		transports[i] = &ChannelTransport{
			nodeID: uint64(i),
			peers:  inboxes,
			inbox:  inboxes[uint64(i)],
			closed: make(chan struct{}),
		}
	}
	return transports
}

func (t *ChannelTransport) Send(to uint64, msg Message) error {
	select {
	case <-t.closed:
		return fmt.Errorf("gbc: transport closed")
	default:
	}

	ch, ok := t.peers[to]
	if !ok {
		return fmt.Errorf("gbc: unknown peer %d", to)
	}

	select {
	case ch <- t.markRemote(msg):
		return nil
	case <-t.closed:
		return fmt.Errorf("gbc: transport closed")
	}
}

func (t *ChannelTransport) Broadcast(msg Message) error {
	select {
	case <-t.closed:
		return fmt.Errorf("gbc: transport closed")
	default:
	}

	for id, ch := range t.peers {
		if id == t.nodeID {
			continue
		}
		select {
		case ch <- t.markRemote(msg):
		case <-t.closed:
			return fmt.Errorf("gbc: transport closed during broadcast")
		}
	}
	return nil
}

func (t *ChannelTransport) markRemote(msg Message) Message {
	msg.RemotePeerID = t.nodeID
	msg.RemotePeerAuthenticated = true
	return msg
}

func (t *ChannelTransport) Receive() (Message, error) {
	select {
	case msg := <-t.inbox:
		return msg, nil
	case <-t.closed:
		return Message{}, fmt.Errorf("gbc: transport closed")
	}
}

func (t *ChannelTransport) Close() error {
	select {
	case <-t.closed:
		return nil // already closed
	default:
		close(t.closed)
		return nil
	}
}
