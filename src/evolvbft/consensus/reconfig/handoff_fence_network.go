package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

const (
	handoffFenceWireProtocol = "evolvbft/handoff-fence-wire/v1"
	handoffFenceWireRequest  = "request"
	handoffFenceWireVote     = "vote"
	maxHandoffFenceWireBytes = 1 << 20
)

type HandoffFencePublishFunc func([]byte) error

type NetworkHandoffFenceAuthorityConfig struct {
	LocalIdentity  uint64
	SignerProvider ebcrypto.ConsensusSignerProvider
	Publish        HandoffFencePublishFunc
	Inbound        <-chan []byte
	Timeout        time.Duration
}

type handoffFenceWireMessage struct {
	Protocol        string                      `json:"protocol"`
	Type            string                      `json:"type"`
	Statement       types.HandoffFenceStatement `json:"statement"`
	StatementDigest []byte                      `json:"statement_digest"`
	Signature       *types.DomainSignature      `json:"signature,omitempty"`
}

type handoffFenceSession struct {
	statement  types.HandoffFenceStatement
	oldMembers map[uint64]struct{}
	quorum     int
	registry   *ebcrypto.KeyRegistry
	votes      map[uint64]types.DomainSignature
	notify     chan struct{}
}

// NetworkHandoffFenceAuthority uses the existing authenticated deployment
// transport only as dissemination. Authority remains local and ordered: a
// request received before this node's coordinator authorizes the exact
// statement is ignored and can never remotely force the node to stop voting.
type NetworkHandoffFenceAuthority struct {
	mu             sync.Mutex
	localIdentity  uint64
	signerProvider ebcrypto.ConsensusSignerProvider
	publish        HandoffFencePublishFunc
	inbound        <-chan []byte
	timeout        time.Duration
	sessions       map[[32]byte]*handoffFenceSession
	domainFence    map[types.SigningDomain][32]byte
	stop           chan struct{}
	done           chan struct{}
	closeOnce      sync.Once
}

func NewNetworkHandoffFenceAuthority(config NetworkHandoffFenceAuthorityConfig) (*NetworkHandoffFenceAuthority, error) {
	if config.SignerProvider == nil || config.Publish == nil || config.Inbound == nil {
		return nil, errors.New("reconfig: network handoff fence authority lacks signer or transport")
	}
	if config.Timeout <= 0 {
		return nil, errors.New("reconfig: network handoff fence authority has no bounded wait")
	}
	authority := &NetworkHandoffFenceAuthority{
		localIdentity: config.LocalIdentity, signerProvider: config.SignerProvider,
		publish: config.Publish, inbound: config.Inbound, timeout: config.Timeout,
		sessions:    make(map[[32]byte]*handoffFenceSession),
		domainFence: make(map[types.SigningDomain][32]byte),
		stop:        make(chan struct{}), done: make(chan struct{}),
	}
	go authority.run()
	return authority, nil
}

func (a *NetworkHandoffFenceAuthority) Close() {
	if a == nil {
		return
	}
	a.closeOnce.Do(func() { close(a.stop) })
	<-a.done
}

func (a *NetworkHandoffFenceAuthority) run() {
	defer close(a.done)
	for {
		select {
		case <-a.stop:
			return
		case payload, ok := <-a.inbound:
			if !ok {
				return
			}
			a.handleWireMessage(payload)
		}
	}
}

func decodeHandoffFenceWireMessage(payload []byte) (handoffFenceWireMessage, error) {
	if len(payload) == 0 || len(payload) > maxHandoffFenceWireBytes {
		return handoffFenceWireMessage{}, errors.New("reconfig: handoff fence wire message has invalid size")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var message handoffFenceWireMessage
	if err := decoder.Decode(&message); err != nil {
		return handoffFenceWireMessage{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return handoffFenceWireMessage{}, errors.New("reconfig: handoff fence wire message has trailing data")
	}
	if message.Protocol != handoffFenceWireProtocol || (message.Type != handoffFenceWireRequest && message.Type != handoffFenceWireVote) || types.ValidateHandoffFenceStatement(message.Statement) != nil {
		return handoffFenceWireMessage{}, errors.New("reconfig: malformed handoff fence wire message")
	}
	digest := types.HandoffFenceStatementDigest(message.Statement)
	if len(message.StatementDigest) != sha256.Size || !bytes.Equal(message.StatementDigest, digest[:]) {
		return handoffFenceWireMessage{}, errors.New("reconfig: handoff fence wire digest mismatch")
	}
	if message.Type == handoffFenceWireRequest && message.Signature != nil {
		return handoffFenceWireMessage{}, errors.New("reconfig: handoff fence request unexpectedly carries a vote")
	}
	if message.Type == handoffFenceWireVote && message.Signature == nil {
		return handoffFenceWireMessage{}, errors.New("reconfig: handoff fence vote has no signature")
	}
	return message, nil
}

func encodeHandoffFenceWireMessage(messageType string, statement types.HandoffFenceStatement, signature *types.DomainSignature) ([]byte, error) {
	digest := types.HandoffFenceStatementDigest(statement)
	if digest == ([32]byte{}) {
		return nil, errors.New("reconfig: cannot encode malformed handoff fence statement")
	}
	message := handoffFenceWireMessage{
		Protocol: handoffFenceWireProtocol, Type: messageType,
		Statement: cloneHandoffFenceStatement(statement), StatementDigest: digest[:],
	}
	if signature != nil {
		copySignature := *signature
		copySignature.Signature = append([]byte(nil), signature.Signature...)
		message.Signature = &copySignature
	}
	return json.Marshal(message)
}

func (a *NetworkHandoffFenceAuthority) handleWireMessage(payload []byte) {
	message, err := decodeHandoffFenceWireMessage(payload)
	if err != nil {
		// This topic also carries ordinary reconfiguration notifications; an
		// unrelated envelope is ignored rather than interpreted as authority.
		return
	}
	digest := types.HandoffFenceStatementDigest(message.Statement)
	a.mu.Lock()
	session := a.sessions[digest]
	a.mu.Unlock()
	if session == nil {
		// An early or conflicting remote request cannot create local authority.
		return
	}
	if message.Type == handoffFenceWireRequest {
		// Re-signing is deterministic and CompareAndFence is idempotent. Always
		// resend so a peer that authorized later can recover a previously early
		// or dropped share.
		_ = a.signAndPublish(digest)
		return
	}
	if message.Signature != nil {
		a.recordVote(digest, *message.Signature)
	}
}

func (a *NetworkHandoffFenceAuthority) Certify(statement types.HandoffFenceStatement, oldMembers []uint64, expectedQuorum int, registry *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error) {
	if a == nil || registry == nil || expectedQuorum <= 0 || expectedQuorum > len(oldMembers) || types.ValidateHandoffFenceStatement(statement) != nil {
		return HandoffFenceCertificate{}, errors.New("reconfig: invalid network handoff fence request")
	}
	members := setOf(oldMembers)
	if len(members) != len(oldMembers) {
		return HandoffFenceCertificate{}, errors.New("reconfig: handoff fence old membership contains duplicates")
	}
	digest := types.HandoffFenceStatementDigest(statement)
	a.mu.Lock()
	if existingDigest, exists := a.domainFence[statement.OldDomain]; exists && existingDigest != digest {
		a.mu.Unlock()
		return HandoffFenceCertificate{}, errors.New("reconfig: conflicting handoff statement for an authorized old domain")
	}
	session := a.sessions[digest]
	if session == nil {
		session = &handoffFenceSession{
			statement: cloneHandoffFenceStatement(statement), oldMembers: members,
			quorum: expectedQuorum, registry: registry, votes: make(map[uint64]types.DomainSignature),
			notify: make(chan struct{}, 1),
		}
		a.sessions[digest] = session
		a.domainFence[statement.OldDomain] = digest
	} else {
		if session.quorum != expectedQuorum || len(session.oldMembers) != len(members) {
			a.mu.Unlock()
			return HandoffFenceCertificate{}, errors.New("reconfig: handoff statement was reauthorized with different membership state")
		}
		for identity := range members {
			if _, ok := session.oldMembers[identity]; !ok {
				a.mu.Unlock()
				return HandoffFenceCertificate{}, errors.New("reconfig: handoff retry replaced an old member")
			}
		}
		if session.registry != registry {
			original, originalErr := session.registry.Snapshot()
			retried, retryErr := registry.Snapshot()
			if originalErr != nil || retryErr != nil || !keyRegistrySnapshotsEqual(original, retried) {
				a.mu.Unlock()
				return HandoffFenceCertificate{}, errors.New("reconfig: handoff retry changed authentication state")
			}
		}
	}
	a.mu.Unlock()

	if err := a.signAndPublish(digest); err != nil {
		if _, localMember := members[a.localIdentity]; localMember {
			return HandoffFenceCertificate{}, err
		}
	}
	requestBytes, err := encodeHandoffFenceWireMessage(handoffFenceWireRequest, statement, nil)
	if err != nil {
		return HandoffFenceCertificate{}, err
	}
	if err := a.publish(requestBytes); err != nil {
		return HandoffFenceCertificate{}, fmt.Errorf("reconfig: publish handoff fence request: %w", err)
	}

	timer := time.NewTimer(a.timeout)
	defer timer.Stop()
	for {
		if certificate, ok := a.completedCertificate(digest); ok {
			return certificate, nil
		}
		select {
		case <-session.notify:
		case <-timer.C:
			return HandoffFenceCertificate{}, errors.New("reconfig: handoff fence quorum timed out; predecessor remains fenced")
		case <-a.stop:
			return HandoffFenceCertificate{}, errors.New("reconfig: handoff fence authority stopped")
		}
	}
}

func (a *NetworkHandoffFenceAuthority) signAndPublish(digest [32]byte) error {
	a.mu.Lock()
	session := a.sessions[digest]
	a.mu.Unlock()
	if session == nil {
		return errors.New("reconfig: handoff statement is not locally authorized")
	}
	if _, member := session.oldMembers[a.localIdentity]; !member {
		return nil
	}
	publicKey, _, exists := session.registry.ResolvePublicKey(a.localIdentity, session.statement.OldDomain)
	if !exists || len(publicKey) != ed25519.PublicKeySize {
		return errors.New("reconfig: local old-domain key is unavailable")
	}
	signer, err := a.signerProvider.SignerFor(a.localIdentity, session.statement.OldDomain, publicKey)
	if err != nil {
		return fmt.Errorf("reconfig: resolve old-domain handoff signer: %w", err)
	}
	fenceSigner, ok := signer.(ebcrypto.HandoffFenceSigner)
	if !ok {
		return errors.New("reconfig: old-domain signer does not implement durable handoff fencing")
	}
	signature, err := fenceSigner.FenceAndSign(session.statement)
	if err != nil {
		return fmt.Errorf("reconfig: durable handoff signing: %w", err)
	}
	if !a.recordVote(digest, signature) {
		return errors.New("reconfig: local handoff share failed verification")
	}
	voteBytes, err := encodeHandoffFenceWireMessage(handoffFenceWireVote, session.statement, &signature)
	if err != nil {
		return err
	}
	if err := a.publish(voteBytes); err != nil {
		return fmt.Errorf("reconfig: publish handoff fence vote: %w", err)
	}
	return nil
}

func (a *NetworkHandoffFenceAuthority) recordVote(digest [32]byte, signature types.DomainSignature) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	session := a.sessions[digest]
	if session == nil {
		return false
	}
	if _, member := session.oldMembers[signature.SignerID]; !member || !validHandoffFenceShare(session.registry, session.statement, signature) {
		return false
	}
	if existing, duplicate := session.votes[signature.SignerID]; duplicate {
		return existing.Domain == signature.Domain && existing.Purpose == signature.Purpose && bytes.Equal(existing.Signature, signature.Signature)
	}
	copySignature := signature
	copySignature.Signature = append([]byte(nil), signature.Signature...)
	session.votes[signature.SignerID] = copySignature
	select {
	case session.notify <- struct{}{}:
	default:
	}
	return true
}

func (a *NetworkHandoffFenceAuthority) completedCertificate(digest [32]byte) (HandoffFenceCertificate, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	session := a.sessions[digest]
	if session == nil || len(session.votes) < session.quorum {
		return HandoffFenceCertificate{}, false
	}
	signerIDs := make([]uint64, 0, len(session.votes))
	for identityID := range session.votes {
		signerIDs = append(signerIDs, identityID)
	}
	sort.Slice(signerIDs, func(i, j int) bool { return signerIDs[i] < signerIDs[j] })
	certificate := HandoffFenceCertificate{Statement: cloneHandoffFenceStatement(session.statement), Quorum: session.quorum}
	for _, identityID := range signerIDs {
		certificate.Signatures = append(certificate.Signatures, session.votes[identityID])
	}
	if !VerifyHandoffFenceCertificate(session.registry, certificate, mapKeys(session.oldMembers), session.quorum) {
		return HandoffFenceCertificate{}, false
	}
	return cloneHandoffFenceCertificate(certificate), true
}
