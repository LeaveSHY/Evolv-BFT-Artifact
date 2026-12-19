package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/network/libp2p"
	"evolvbft/evolvbft/types"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
)

const (
	runtimeGBCProtocolID      = "/evolvbft/gbc/1.0.0"
	runtimeGBCMaxMessageBytes = 2 << 20
	runtimeGBCReadTimeout     = 5 * time.Second
)

type gbcPubSubAdapter struct {
	network *libp2p.P2PNetwork

	mu            sync.Mutex
	authenticated chan gbc.AuthenticatedP2PMessage
}

var _ gbc.AuthenticatedP2PNetwork = (*gbcPubSubAdapter)(nil)

func (a *gbcPubSubAdapter) PublishToTopic(topic string, data []byte) error {
	return a.network.PublishTopic(topic, data)
}

func (a *gbcPubSubAdapter) SubscribeToTopic(topic string, bufSize int) (<-chan []byte, error) {
	return a.network.SubscribeTopic(topic, bufSize)
}

// SubscribeToTopicWithPeer preserves the libp2p transport identity instead of
// falling back to the legacy byte-only subscription. The network owns the
// native subscription and returns both the original publisher and forwarding
// hop, so this adapter never calls PubSub.Join or creates a second subscription.
func (a *gbcPubSubAdapter) SubscribeToTopicWithPeer(topic string, bufSize int) (<-chan gbc.AuthenticatedP2PMessage, error) {
	if a == nil || a.network == nil {
		return nil, errors.New("GBC authenticated subscription requires a network")
	}
	if bufSize <= 0 {
		bufSize = 256
	}
	// Reserve the adapter before asking the network for a native subscription.
	// Otherwise a concurrent or cross-topic second call could create a network
	// subscription and only then discover that this adapter already has an
	// authenticated output, leaking the native resource.
	a.mu.Lock()
	if a.authenticated != nil {
		a.mu.Unlock()
		return nil, errors.New("GBC authenticated subscription is already installed")
	}
	native, err := a.network.SubscribeTopicWithPeer(topic, bufSize)
	if err != nil {
		a.mu.Unlock()
		return nil, fmt.Errorf("subscribe GBC authenticated topic %q: %w", topic, err)
	}
	out := make(chan gbc.AuthenticatedP2PMessage, bufSize)
	a.authenticated = out
	a.mu.Unlock()

	// Directed GBC messages use a dedicated protocol, so this handler does not
	// replace the generic data-plane stream handler installed by main.go.
	a.network.SetStreamHandler(runtimeGBCProtocolID, a.handleDirectStream)
	go a.readAuthenticatedSubscription(native, out)
	return out, nil
}

func (a *gbcPubSubAdapter) readAuthenticatedSubscription(sub <-chan libp2p.PeerAwareMessage, out chan gbc.AuthenticatedP2PMessage) {
	defer a.closeAuthenticatedOutput(out)
	for {
		message, ok := <-sub
		if !ok || a.network == nil || a.network.Host == nil {
			return
		}
		// Author is the original publisher. ReceivedFrom is only the immediate
		// forwarding hop; using it as the sender would drop valid relayed
		// broadcasts and would attribute a frame to the wrong identity.
		author := message.Author
		hop := message.ReceivedFrom
		if author == "" || hop == "" || author == a.network.Host.ID() || hop == a.network.Host.ID() {
			continue
		}
		nodeID, ok := a.network.ResolveNodeID(author)
		if !ok {
			// The original publisher is not an explicit runtime identity.
			continue
		}
		if _, ok := a.network.ResolveNodeID(hop); !ok {
			// The forwarding hop must also be a known authenticated runtime peer.
			// This check does not require author == hop, because GossipSub relays
			// legitimately deliver a publisher's frame through another peer.
			continue
		}
		inbound := gbc.AuthenticatedP2PMessage{
			PeerID: nodeID,
			Data:   append([]byte(nil), message.Data...),
		}
		a.sendAuthenticated(out, inbound)
	}
}

func (a *gbcPubSubAdapter) sendAuthenticated(out chan gbc.AuthenticatedP2PMessage, message gbc.AuthenticatedP2PMessage) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authenticated != out {
		return
	}
	select {
	case out <- message:
	default:
		// Match the bounded network queues: overload drops rather than blocking
		// a GossipSub subscription goroutine.
	}
}

func (a *gbcPubSubAdapter) closeAuthenticatedOutput(out chan gbc.AuthenticatedP2PMessage) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authenticated == out {
		a.authenticated = nil
		close(out)
	}
}

func (a *gbcPubSubAdapter) handleDirectStream(stream libp2pnetwork.Stream) {
	if a == nil || a.network == nil || a.network.Host == nil || stream == nil {
		return
	}
	defer stream.Close()
	conn := stream.Conn()
	if conn == nil {
		return
	}
	// Authenticate the remote connection before reading attacker-controlled
	// bytes. Unknown peers cannot use this handler as an unbounded read sink.
	nodeID, ok := a.network.ResolveNodeID(conn.RemotePeer())
	if !ok {
		return
	}
	if err := stream.SetReadDeadline(time.Now().Add(runtimeGBCReadTimeout)); err != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(stream, runtimeGBCMaxMessageBytes+1))
	if err != nil || len(data) == 0 || len(data) > runtimeGBCMaxMessageBytes {
		return
	}
	a.mu.Lock()
	out := a.authenticated
	a.mu.Unlock()
	if out == nil {
		return
	}
	a.sendAuthenticated(out, gbc.AuthenticatedP2PMessage{PeerID: nodeID, Data: append([]byte(nil), data...)})
}

func (a *gbcPubSubAdapter) SendDirect(peerID uint64, data []byte) error {
	if a == nil || a.network == nil {
		return errors.New("GBC direct send requires a network")
	}
	if len(data) == 0 || len(data) > runtimeGBCMaxMessageBytes {
		return fmt.Errorf("GBC direct message must contain 1..%d bytes", runtimeGBCMaxMessageBytes)
	}
	return a.network.SendToNode(peerID, runtimeGBCProtocolID, data)
}

type gbcRuntimeKeyMaterial struct {
	PublicKeys                      map[uint64]ed25519.PublicKey
	PrivateKey                      ed25519.PrivateKey
	SignerProvider                  crypto.ConsensusSignerProvider
	StateSyncAuthorityProvider      gbc.CommitteeRotationStateSyncAuthorityProvider
	CertifiedRotationAuthoritySeeds []gbc.CertifiedRotationAuthoritySeedV1
	// RotationAuthoritySeeds is retained only for package-local compatibility
	// tests. Production wiring must use CertifiedRotationAuthoritySeeds so the
	// type boundary itself cannot accept a raw operator seed.
	RotationAuthoritySeeds []gbc.RotationAuthoritySeedV1
	RequireExternalSigner  bool
}

// installRuntimeRotationAuthoritySeedsWithStore is the production startup
// path.  It compares the operator bundle with the complete durable state
// before calling the node append API, so a restart can replay the same bundle
// without turning an already-installed seed into a startup failure.
func installRuntimeRotationAuthoritySeedsWithStore(node *gbc.Node, store gbc.NodeStateStore, seeds []gbc.RotationAuthoritySeedV1) error {
	if len(seeds) == 0 {
		return nil
	}
	if node == nil {
		return errors.New("GBC runtime cannot install authority seeds on a nil node")
	}
	certified := make([]gbc.CertifiedRotationAuthoritySeedV1, len(seeds))
	for index, seed := range seeds {
		cert, err := seed.CertifiedEnvelope()
		if err != nil {
			return fmt.Errorf("GBC runtime authority seed %d lacks certified provenance: %w", index, err)
		}
		certified[index] = cert
	}
	return installRuntimeCertifiedRotationAuthoritySeedsWithStore(node, store, certified)
}

// installRuntimeCertifiedRotationAuthoritySeedsWithStore is the production
// authority boundary. The caller must supply an explicitly decoded and
// old-domain-certified envelope; no private provenance token or raw seed is
// accepted at this API boundary.
func installRuntimeCertifiedRotationAuthoritySeedsWithStore(node *gbc.Node, store gbc.NodeStateStore, certifiedSeeds []gbc.CertifiedRotationAuthoritySeedV1) error {
	if len(certifiedSeeds) == 0 {
		return nil
	}
	if node == nil {
		return errors.New("GBC runtime cannot install authority seeds on a nil node")
	}
	if err := validateRuntimeCertifiedRotationAuthoritySeedBundle(certifiedSeeds); err != nil {
		return err
	}
	if store == nil {
		return errors.New("GBC runtime certified authority seed installation requires the durable state store")
	}
	state, err := store.Load()
	if err != nil {
		return fmt.Errorf("GBC runtime load durable state before authority seed replay: %w", err)
	}
	if state == nil {
		return errors.New("GBC runtime cannot install authority seeds without initialized durable state")
	}
	if err := validateRuntimeDurableRotationAuthoritySeeds(state.RotationAuthoritySeeds); err != nil {
		return err
	}
	nextHeight := uint64(len(state.CommittedEntries)) + 1
	for index, certified := range certifiedSeeds {
		seed := certified.Seed
		selector := runtimeRotationAuthoritySeedSelectorKey(seed)
		persisted, err := runtimePersistedRotationAuthoritySeed(state.RotationAuthoritySeeds, seed)
		if err != nil {
			return fmt.Errorf("GBC runtime authority seed %d selector %s: %w", index, selector, err)
		}
		if persisted {
			if seed.EntryHeight > nextHeight {
				return fmt.Errorf("GBC runtime authority seed %d is ahead of durable next entry height %d", index, nextHeight)
			}
			if seed.EntryHeight < nextHeight {
				consumed, consumedErr := runtimeRotationAuthoritySeedConsumed(state, seed)
				if consumedErr != nil {
					return fmt.Errorf("GBC runtime authority seed %d consumed-state proof: %w", index, consumedErr)
				}
				if !consumed {
					return fmt.Errorf("GBC runtime authority seed %d is stale without an exact committed rotation proof", index)
				}
			}
			if err := node.VerifyHistoricalCertifiedRotationAuthoritySeedV1(certified); err != nil {
				return fmt.Errorf("GBC runtime authority seed %d historical replay verification: %w", index, err)
			}
			continue
		}
		if seed.EntryHeight != nextHeight {
			return fmt.Errorf("GBC runtime authority seed %d is not for durable next entry height %d", index, nextHeight)
		}
		if err := node.VerifyAndAppendCertifiedRotationAuthoritySeedV1(certified); err != nil {
			return fmt.Errorf("GBC runtime authority seed for entry %d target %d: %w", seed.EntryHeight, seed.TargetIdentity, err)
		}
		state, err = store.Load()
		if err != nil {
			return fmt.Errorf("GBC runtime reload durable state after authority seed %d: %w", index, err)
		}
		if state == nil {
			return errors.New("GBC runtime durable state disappeared after authority seed installation")
		}
		nextHeight = uint64(len(state.CommittedEntries)) + 1
	}
	return nil
}

func validateRuntimeRotationAuthoritySeedBundle(seeds []gbc.RotationAuthoritySeedV1) error {
	seen := make(map[string]gbc.RotationAuthoritySeedV1, len(seeds))
	seenSlots := make(map[string]string, len(seeds))
	for index, seed := range seeds {
		if _, err := seed.CertifiedEnvelope(); err != nil {
			return fmt.Errorf("GBC runtime authority seed %d is invalid: %w", index, err)
		}
		selector := runtimeRotationAuthoritySeedSelectorKey(seed)
		slot := fmt.Sprintf("%d/%d", seed.EntryHeight, seed.TargetIdentity)
		if previousSelector, exists := seenSlots[slot]; exists && previousSelector != selector {
			return fmt.Errorf("GBC runtime authority seed %d conflicts with an alternative selector for slot %s", index, slot)
		}
		if previous, exists := seen[selector]; exists {
			if runtimeRotationAuthoritySeedDigestsEqual(previous, seed) {
				return fmt.Errorf("GBC runtime authority seed %d duplicates selector %s", index, selector)
			}
			return fmt.Errorf("GBC runtime authority seed %d conflicts with selector %s", index, selector)
		}
		seen[selector] = seed
		seenSlots[slot] = selector
	}
	return nil
}

func validateRuntimeCertifiedRotationAuthoritySeedBundle(seeds []gbc.CertifiedRotationAuthoritySeedV1) error {
	seen := make(map[string]gbc.RotationAuthoritySeedV1, len(seeds))
	seenSlots := make(map[string]string, len(seeds))
	for index, certified := range seeds {
		if err := certified.Validate(); err != nil {
			return fmt.Errorf("GBC runtime certified authority seed %d is invalid: %w", index, err)
		}
		seed := certified.Seed
		selector := runtimeRotationAuthoritySeedSelectorKey(seed)
		slot := fmt.Sprintf("%d/%d", seed.EntryHeight, seed.TargetIdentity)
		if previousSelector, exists := seenSlots[slot]; exists && previousSelector != selector {
			return fmt.Errorf("GBC runtime certified authority seed %d conflicts with an alternative selector for slot %s", index, slot)
		}
		if previous, exists := seen[selector]; exists {
			if runtimeRotationAuthoritySeedDigestsEqual(previous, seed) {
				return fmt.Errorf("GBC runtime certified authority seed %d duplicates selector %s", index, selector)
			}
			return fmt.Errorf("GBC runtime certified authority seed %d conflicts with selector %s", index, selector)
		}
		seen[selector] = seed
		seenSlots[slot] = selector
	}
	return nil
}

func validateRuntimeDurableRotationAuthoritySeeds(seeds []gbc.RotationAuthoritySeedV1) error {
	seen := make(map[string]struct{}, len(seeds))
	seenSlots := make(map[string]string, len(seeds))
	for index, seed := range seeds {
		if err := seed.Validate(); err != nil {
			return fmt.Errorf("GBC durable authority seed %d is invalid: %w", index, err)
		}
		selector := runtimeRotationAuthoritySeedSelectorKey(seed)
		slot := fmt.Sprintf("%d/%d", seed.EntryHeight, seed.TargetIdentity)
		if previousSelector, exists := seenSlots[slot]; exists && previousSelector != selector {
			return fmt.Errorf("GBC durable authority seed %d conflicts with an alternative selector for slot %s", index, slot)
		}
		if _, exists := seen[selector]; exists {
			return fmt.Errorf("GBC durable authority seed %d duplicates selector %s", index, selector)
		}
		seen[selector] = struct{}{}
		seenSlots[slot] = selector
	}
	return nil
}

func runtimePersistedRotationAuthoritySeed(seeds []gbc.RotationAuthoritySeedV1, candidate gbc.RotationAuthoritySeedV1) (bool, error) {
	selector := runtimeRotationAuthoritySeedSelectorKey(candidate)
	for _, persisted := range seeds {
		persistedSelector := runtimeRotationAuthoritySeedSelectorKey(persisted)
		if persisted.EntryHeight != candidate.EntryHeight || persisted.TargetIdentity != candidate.TargetIdentity {
			continue
		}
		if persistedSelector != selector {
			return false, errors.New("conflicts with an alternative durable seed for the same height and target")
		}
		if !runtimeRotationAuthoritySeedDigestsEqual(persisted, candidate) {
			return false, errors.New("conflicts with a different durable seed for the same selector")
		}
		return true, nil
	}
	return false, nil
}

func runtimeRotationAuthoritySeedConsumed(state *gbc.NodeState, seed gbc.RotationAuthoritySeedV1) (bool, error) {
	if state == nil || seed.EntryHeight == 0 || seed.EntryHeight > uint64(len(state.CommittedEntries)) {
		return false, nil
	}
	entryIndex := seed.EntryHeight - 1
	entry := state.CommittedEntries[int(entryIndex)]
	if entry.Height != seed.EntryHeight || entry.Type != gbc.EntryCommitteeRotation ||
		entry.CommitteeVersion != seed.OldCommitteeVersion || entry.Lane != gbc.GBCLane ||
		entry.DeploymentVersion != seed.Context.OldDomain.DeploymentVersion || entry.Epoch != seed.Context.OldDomain.Epoch {
		return false, nil
	}
	_, predecessorPrefix, err := gbc.CommittedPrefixDigest(state.CommittedEntries[:int(entryIndex)])
	if err != nil {
		return false, fmt.Errorf("compute committed predecessor prefix: %w", err)
	}
	expectedPrefix, err := hex.DecodeString(seed.PredecessorPrefixDigestHex)
	if err != nil || len(expectedPrefix) != sha256.Size || !bytes.Equal(expectedPrefix, predecessorPrefix[:]) {
		return false, nil
	}
	entryDigest, err := runtimeCommittedEntryDigest(entry)
	if err != nil {
		return false, fmt.Errorf("compute committed rotation digest: %w", err)
	}
	expectedEntryDigest, err := hex.DecodeString(seed.EntryDigestHex)
	if err != nil || len(expectedEntryDigest) != sha256.Size || !bytes.Equal(expectedEntryDigest, entryDigest[:]) {
		return false, nil
	}
	rotation, _, err := gbc.DecodeCommitteeRotationRecord(entry.Payload, false)
	if err != nil {
		return false, fmt.Errorf("decode committed rotation proof: %w", err)
	}
	if rotation.TargetVersion != seed.NewCommitteeVersion || !strings.EqualFold(rotation.TargetDigestHex, seed.NewCommitteeDigestHex) {
		return false, nil
	}
	targetMember := false
	for _, memberID := range rotation.MemberIDs {
		if memberID == seed.TargetIdentity {
			targetMember = true
			break
		}
	}
	if !targetMember {
		return false, nil
	}
	if rotation.PredecessorPrefixDigestHex != "" {
		rotationPrefix, decodeErr := hex.DecodeString(rotation.PredecessorPrefixDigestHex)
		if decodeErr != nil || len(rotationPrefix) != sha256.Size || rotation.PredecessorHeight != seed.PredecessorHeight || !bytes.Equal(rotationPrefix, expectedPrefix) {
			return false, nil
		}
	}
	return true, nil
}

func runtimeCommittedEntryDigest(entry gbc.Entry) ([32]byte, error) {
	if entry.DeploymentVersion == 0 {
		return gbc.EntryDigestBoundView(entry.Height, entry.View, entry.Type, entry.Payload, entry.CommitteeVersion, entry.Lane), nil
	}
	return gbc.EntryDigestForDomain(entry.Height, entry.View, entry.Type, entry.Payload, types.SigningDomain{
		DeploymentVersion: entry.DeploymentVersion,
		ConfigID:          entry.CommitteeVersion,
		Epoch:             entry.Epoch,
		Lane:              entry.Lane,
	})
}

// loadRuntimeCertifiedRotationAuthoritySeeds reads an operator-provisioned
// JSON array of CertifiedRotationAuthoritySeedV1 envelopes. A missing path is
// treated as an empty bundle only for the optional runtime hook; when a file is
// present every element is strictly decoded and validated before any node
// state is touched.
func loadRuntimeCertifiedRotationAuthoritySeeds(path string) ([]gbc.CertifiedRotationAuthoritySeedV1, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read runtime authority seed bundle: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var certifiedBundle *[]json.RawMessage
	if err := decoder.Decode(&certifiedBundle); err != nil {
		return nil, fmt.Errorf("decode runtime authority seed bundle: %w", err)
	}
	if certifiedBundle == nil {
		return nil, errors.New("runtime authority seed bundle must be a JSON array")
	}
	seeds := make([]gbc.CertifiedRotationAuthoritySeedV1, 0, len(*certifiedBundle))
	for index, raw := range *certifiedBundle {
		certified, err := gbc.DecodeCertifiedRotationAuthoritySeedV1(raw)
		if err != nil {
			return nil, fmt.Errorf("decode runtime certified authority seed %d: %w", index, err)
		}
		seeds = append(seeds, certified)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("runtime authority seed bundle has trailing JSON")
		}
		return nil, fmt.Errorf("decode trailing runtime authority seed bundle data: %w", err)
	}
	if err := validateRuntimeCertifiedRotationAuthoritySeedBundle(seeds); err != nil {
		return nil, err
	}
	return seeds, nil
}

// loadRuntimeRotationAuthoritySeeds is retained as a package-local
// compatibility adapter for existing test fixtures. It is not used by the
// production main path; it converts already-decoded certified envelopes into
// raw-shaped values carrying only the unexported provenance token.
func loadRuntimeRotationAuthoritySeeds(path string) ([]gbc.RotationAuthoritySeedV1, error) {
	certified, err := loadRuntimeCertifiedRotationAuthoritySeeds(path)
	if err != nil {
		return nil, err
	}
	seeds := make([]gbc.RotationAuthoritySeedV1, 0, len(certified))
	for index, envelope := range certified {
		seed, err := envelope.RuntimeSeed()
		if err != nil {
			return nil, fmt.Errorf("prepare runtime certified authority seed %d: %w", index, err)
		}
		seeds = append(seeds, seed)
	}
	if err := validateRuntimeRotationAuthoritySeedBundle(seeds); err != nil {
		return nil, err
	}
	return seeds, nil
}

// runtimeRotationAuthoritySeedSelectorKey identifies the exact candidate
// rotation without including its verifier-owned context.  Keeping the
// context out of this key is intentional: a bundle containing two valid
// contexts for one selector is a conflict and must fail before installation.
func runtimeRotationAuthoritySeedSelectorKey(seed gbc.RotationAuthoritySeedV1) string {
	return fmt.Sprintf("%s/%d/%d/%s/%d/%d/%s/%d",
		strings.ToLower(seed.EntryDigestHex), seed.EntryHeight, seed.PredecessorHeight,
		strings.ToLower(seed.PredecessorPrefixDigestHex), seed.OldCommitteeVersion,
		seed.NewCommitteeVersion, strings.ToLower(seed.NewCommitteeDigestHex), seed.TargetIdentity)
}

func runtimeRotationAuthoritySeedDigestsEqual(left, right gbc.RotationAuthoritySeedV1) bool {
	return strings.EqualFold(left.ContextDigestHex, right.ContextDigestHex) &&
		strings.EqualFold(left.SeedDigestHex, right.SeedDigestHex) &&
		strings.EqualFold(left.ChecksumHex, right.ChecksumHex)
}

// runtimeStateSyncAuthorityProvider keeps the expected StateSync V2 tuple
// rooted in durable GBC authority records.  A caller-supplied provider is
// accepted only when it has already crossed that authority boundary; the
// default never derives context from a certificate under verification.
func runtimeStateSyncAuthorityProvider(store gbc.NodeStateStore, supplied gbc.CommitteeRotationStateSyncAuthorityProvider) (gbc.CommitteeRotationStateSyncAuthorityProvider, error) {
	if supplied != nil {
		return supplied, nil
	}
	provider := gbc.NewDurableStateSyncAuthorityProvider(store)
	if provider == nil {
		return nil, errors.New("GBC runtime requires a durable StateSync authority store")
	}
	return provider, nil
}

func newRuntimeGBCNode(nodeID uint64, privateKey ed25519.PrivateKey, validators map[uint64]*types.Validator, committee gbc.GBCCommitteeConfig, deploymentVersion uint64, deploymentEpoch uint64, statePath string, network *libp2p.P2PNetwork, baseTopic string, inboxBuffer int) (*gbc.Node, error) {
	return newRuntimeGBCNodeWithKeyMaterial(nodeID, privateKey, validators, committee, deploymentVersion, deploymentEpoch, statePath, network, baseTopic, inboxBuffer, gbcRuntimeKeyMaterial{})
}

func newRuntimeGBCNodeWithKeyMaterial(nodeID uint64, privateKey ed25519.PrivateKey, validators map[uint64]*types.Validator, committee gbc.GBCCommitteeConfig, deploymentVersion uint64, deploymentEpoch uint64, statePath string, network *libp2p.P2PNetwork, baseTopic string, inboxBuffer int, material gbcRuntimeKeyMaterial) (*gbc.Node, error) {
	if network == nil {
		return nil, fmt.Errorf("network is nil")
	}
	if err := committee.Validate(); err != nil {
		return nil, fmt.Errorf("invalid explicit GBC committee: %w", err)
	}
	if local, ok := validators[nodeID]; !ok || local == nil || len(local.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("runtime node %d is absent or has invalid public key", nodeID)
	}
	// The runtime validator registry may contain the complete data-plane
	// population.  GBC transport membership is the explicit genesis/rotation
	// committee only; it is never inferred from active validators or pipeline
	// leaders.
	peerIDs := append([]uint64(nil), committee.MemberIDs...)
	sort.Slice(peerIDs, func(i, j int) bool { return peerIDs[i] < peerIDs[j] })
	publicKeys := make(map[uint64]ed25519.PublicKey, len(peerIDs))
	for _, id := range peerIDs {
		if material.PublicKeys != nil {
			key, ok := material.PublicKeys[id]
			if !ok || len(key) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("explicit GBC member %d lacks its domain key", id)
			}
			publicKeys[id] = append(ed25519.PublicKey(nil), key...)
			continue
		}
		validator, ok := validators[id]
		if !ok {
			return nil, fmt.Errorf("explicit GBC member %d is absent from runtime validators", id)
		}
		if validator == nil || len(validator.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("validator %d has invalid public key", id)
		}
		publicKeys[id] = append(ed25519.PublicKey(nil), validator.PublicKey...)
	}
	if len(material.PrivateKey) > 0 {
		privateKey = append(ed25519.PrivateKey(nil), material.PrivateKey...)
	}
	transport, err := gbc.NewP2PTransport(gbc.P2PTransportConfig{
		NodeID:      nodeID,
		PeerIDs:     peerIDs,
		Network:     &gbcPubSubAdapter{network: network},
		Topic:       baseTopic + ".gbc",
		InboxBuffer: inboxBuffer,
	})
	if err != nil {
		return nil, err
	}
	isMember := false
	for _, id := range committee.MemberIDs {
		if id == nodeID {
			isMember = true
			break
		}
	}
	if deploymentVersion == 0 || deploymentEpoch == 0 {
		return nil, fmt.Errorf("deployment version/epoch is zero")
	}
	domain := types.SigningDomain{
		DeploymentVersion: deploymentVersion,
		ConfigID:          committee.Version,
		Epoch:             deploymentEpoch,
		Lane:              gbc.GBCLane,
	}
	registry := crypto.NewKeyRegistry(nil)
	for id, publicKey := range publicKeys {
		if err := registry.InstallGenesis(id, domain, publicKey); err != nil {
			return nil, fmt.Errorf("install GBC domain key %d: %w", id, err)
		}
	}
	var signer crypto.ConsensusSigner
	if isMember {
		registeredKey, _, ok := registry.ResolvePublicKey(nodeID, domain)
		if !ok {
			return nil, fmt.Errorf("GBC identity %d lacks a registered domain key", nodeID)
		}
		if material.SignerProvider != nil {
			localSigner, signerErr := material.SignerProvider.SignerFor(nodeID, domain, registeredKey)
			if signerErr != nil {
				return nil, fmt.Errorf("construct GBC consensus signer from provider: %w", signerErr)
			}
			if localSigner == nil || localSigner.IdentityID() != nodeID || localSigner.Domain() != domain || !bytes.Equal(localSigner.PublicKey(), registeredKey) {
				return nil, fmt.Errorf("GBC signer provider returned a mismatched signer for identity %d", nodeID)
			}
			signer = localSigner
		} else {
			if material.RequireExternalSigner {
				return nil, fmt.Errorf("certified GBC identity %d lacks an external signer provider", nodeID)
			}
			localSigner, signerErr := crypto.NewEd25519ConsensusSigner(nodeID, domain, privateKey)
			if signerErr != nil {
				return nil, fmt.Errorf("construct GBC consensus signer: %w", signerErr)
			}
			if !ed25519.PublicKey(registeredKey).Equal(localSigner.PublicKey()) {
				return nil, fmt.Errorf("embedded experiment key does not match GBC identity %d", nodeID)
			}
			signer = localSigner
		}
	}
	statePath = strings.TrimSpace(statePath)
	if statePath == "" {
		statePath = filepath.Join("data", "gbc", fmt.Sprintf("node-%d.state.jsonl", nodeID))
	}
	stateStore, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		return nil, err
	}
	authorityProvider, err := runtimeStateSyncAuthorityProvider(stateStore, material.StateSyncAuthorityProvider)
	if err != nil {
		return nil, err
	}
	node, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{
		NodeID:                       nodeID,
		NumMembers:                   len(peerIDs),
		MemberIDs:                    peerIDs,
		Observer:                     !isMember,
		DeploymentVersion:            deploymentVersion,
		ConsensusSigner:              signer,
		SuccessorSignerProvider:      material.SignerProvider,
		KeyRegistry:                  registry,
		RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider:   authorityProvider,
		Committee:                    &committee,
		Epoch:                        deploymentEpoch,
		// Production GBC uses an explicit committee timeout.  The Node keeps a
		// conservative freeze barrier when an entry is partially published, so
		// this is a view-change signal rather than a permission to rewrite log
		// history.
		ViewChangeTimeout: 5 * time.Second,
	}, transport, stateStore)
	if err != nil {
		return nil, err
	}
	if len(material.CertifiedRotationAuthoritySeeds) > 0 && len(material.RotationAuthoritySeeds) > 0 {
		return nil, errors.New("GBC runtime received both certified and raw authority seed bundles")
	}
	if len(material.CertifiedRotationAuthoritySeeds) > 0 {
		if err := installRuntimeCertifiedRotationAuthoritySeedsWithStore(node, stateStore, material.CertifiedRotationAuthoritySeeds); err != nil {
			return nil, err
		}
	} else if len(material.RotationAuthoritySeeds) > 0 {
		if material.RequireExternalSigner {
			return nil, errors.New("certified GBC runtime refuses a raw authority seed bundle")
		}
		if err := installRuntimeRotationAuthoritySeedsWithStore(node, stateStore, material.RotationAuthoritySeeds); err != nil {
			return nil, err
		}
	}
	return node, nil
}

func currentGBCPrimaries(committee gbc.GBCCommitteeConfig, validators map[uint64]*types.Validator) (map[uint64]*types.Validator, error) {
	// The committee is selected once by the genesis/rotation certificate. It is
	// not rebuilt from active data-plane validators or pipeline leaders.
	if err := committee.Validate(); err != nil {
		return nil, err
	}
	primaries := make(map[uint64]*types.Validator, len(committee.MemberIDs))
	for _, id := range committee.MemberIDs {
		validator, ok := validators[id]
		if !ok || validator == nil || len(validator.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("explicit GBC member %d is absent or has invalid public key", id)
		}
		copyValidator := *validator
		// GBC membership is an independent identity set. A data-plane leave or
		// temporary IsActive bit cannot silently rewrite the committee.
		copyValidator.IsActive = true
		primaries[id] = &copyValidator
	}
	return primaries, nil
}

func genesisGBCCommittee(manifest *bootstrap.GenesisManifest) (gbc.GBCCommitteeConfig, error) {
	record, err := manifest.BuildGBCCommittee()
	if err != nil {
		return gbc.GBCCommitteeConfig{}, err
	}
	digest, err := hex.DecodeString(record.GenesisDigestHex)
	if err != nil {
		return gbc.GBCCommitteeConfig{}, fmt.Errorf("decode GBC genesis digest: %w", err)
	}
	committee, err := gbc.NewCommitteeConfig(record.Version, record.MemberIDs, record.Faults, digest)
	if err != nil {
		return gbc.GBCCommitteeConfig{}, err
	}
	return committee, nil
}

// bindGBCPublicKeys closes the certificate provenance boundary at runtime.
// The manifest fixes the committee identities and digest; the validator
// registry supplies the corresponding Ed25519 public keys used to re-check
// every commit certificate consumed by activation.
func bindGBCPublicKeys(committee *gbc.GBCCommitteeConfig, validators map[uint64]*types.Validator) error {
	if committee == nil {
		return errors.New("nil GBC committee")
	}
	keys := make(map[uint64]ed25519.PublicKey, len(committee.MemberIDs))
	for _, id := range committee.MemberIDs {
		validator, ok := validators[id]
		if !ok || validator == nil || len(validator.PublicKey) != ed25519.PublicKeySize {
			return fmt.Errorf("GBC committee member %d has no valid runtime public key", id)
		}
		keys[id] = append(ed25519.PublicKey(nil), validator.PublicKey...)
	}
	return bindGBCPublicKeysFromMap(committee, keys)
}

func bindGBCPublicKeysFromMap(committee *gbc.GBCCommitteeConfig, keys map[uint64]ed25519.PublicKey) error {
	if committee == nil {
		return errors.New("nil GBC committee")
	}
	bound := make(map[uint64][]byte, len(keys))
	for _, id := range committee.MemberIDs {
		key, ok := keys[id]
		if !ok || len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("GBC committee member %d has no domain-bound public key", id)
		}
		bound[id] = append([]byte(nil), key...)
	}
	return committee.SetPublicKeys(bound)
}

func isGBCMember(nodeID uint64, members []uint64) bool {
	for _, id := range members {
		if id == nodeID {
			return true
		}
	}
	return false
}

// buildDeploymentFaultLedger constructs the authority-bearing identity ledger
// from the same genesis validator and independent GBC records used by runtime
// bootstrap. Every data-plane instance starts with the same identity set in
// this prototype; the ledger still records each logical pipeline separately so
// overlap accounting remains explicit and cannot be replaced by a count.
func buildDeploymentFaultLedger(manifest *bootstrap.GenesisManifest, validators map[uint64]*types.Validator, instances uint64, committee gbc.GBCCommitteeConfig) (adaptive.DeploymentFaultLedger, error) {
	if manifest == nil {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("cannot build deployment ledger without a genesis manifest")
	}
	if len(validators) == 0 {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("cannot build deployment ledger without validators")
	}
	if instances == 0 {
		instances = 1
	}
	ids := sortedValidatorIDs(validators)
	for _, id := range ids {
		validator := validators[id]
		if validator == nil || len(validator.PublicKey) != ed25519.PublicKeySize {
			return adaptive.DeploymentFaultLedger{}, fmt.Errorf("validator %d lacks an authenticated public key", id)
		}
	}
	if err := committee.Validate(); err != nil {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("invalid deployment GBC committee: %w", err)
	}
	certificate, err := manifest.BuildDeploymentFaultCertificate()
	if err != nil {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("verify deployment fault certificate: %w", err)
	}
	if certificate.ConfigVersion != 1 {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("deployment fault certificate config version %d does not bind genesis config 1", certificate.ConfigVersion)
	}
	if !uint64SlicesEqual(ids, certificate.GlobalIdentities) {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("runtime validator identities do not match the signed deployment certificate")
	}
	if certificate.GBCBudget != committee.Faults || !uint64SlicesEqual(certificate.GBCIdentities, committee.MemberIDs) {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("runtime GBC committee does not match the signed deployment certificate")
	}
	if len(certificate.Pipelines) != int(instances) {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("signed deployment certificate has %d pipelines, runtime requested %d", len(certificate.Pipelines), instances)
	}
	pipelines := make([]adaptive.PipelineIdentityRecord, 0, len(certificate.Pipelines))
	for expectedInstanceID, pipeline := range certificate.Pipelines {
		if pipeline.InstanceID != uint64(expectedInstanceID) {
			return adaptive.DeploymentFaultLedger{}, fmt.Errorf("signed pipeline records are not contiguous at instance %d", expectedInstanceID)
		}
		pipelines = append(pipelines, adaptive.PipelineIdentityRecord{
			InstanceID: pipeline.InstanceID,
			Members:    append([]uint64(nil), pipeline.MemberIDs...),
			Budget: adaptive.CertifiedFaultBudget{
				Value:           pipeline.Budget.Value,
				Version:         pipeline.Budget.Version,
				ProvenByzantine: append([]uint64(nil), pipeline.Budget.ProvenByzantine...),
			},
		})
	}
	authorityKeys, err := manifest.BuildDeploymentAuthorityKeys()
	if err != nil {
		return adaptive.DeploymentFaultLedger{}, err
	}
	digest, err := hex.DecodeString(certificate.CanonicalDigestHex)
	if err != nil {
		return adaptive.DeploymentFaultLedger{}, fmt.Errorf("decode verified deployment certificate digest: %w", err)
	}
	ledger, err := adaptive.NewDeploymentFaultLedger(
		pipelines,
		certificate.GlobalBudget,
		certificate.GBCIdentities,
		certificate.GBCBudget,
		certificate.ApplicationBudget,
		adaptive.DeploymentFaultAuthority{
			DeploymentVersion: certificate.DeploymentVersion,
			ConfigVersion:     certificate.ConfigVersion,
			IssuerKeyID:       certificate.IssuerKeyID,
			CanonicalDigest:   digest,
			PublicKeys:        authorityKeys,
		},
	)
	if err != nil {
		return adaptive.DeploymentFaultLedger{}, err
	}
	return ledger, nil
}

func sortedValidatorIDs(validators map[uint64]*types.Validator) []uint64 {
	ids := make([]uint64, 0, len(validators))
	for id := range validators {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}
