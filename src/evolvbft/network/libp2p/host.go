// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package libp2p

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	pubsub "github.com/libp2p/go-libp2p-pubsub"
	"github.com/libp2p/go-libp2p/core/control"
	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	libp2pmetrics "github.com/libp2p/go-libp2p/core/metrics"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	ma "github.com/multiformats/go-multiaddr"

	"evolvbft/evolvbft/types"
)

const (
	defaultPubSubMaxMessageSize = 1 << 20
	defaultReplayTTL            = 30 * time.Second
	defaultRateLimitWindow      = time.Second
	// At 1000 nodes a leader receives up to ~1000 vote messages per view.
	// Each node also gossips proposals/metadata. 1000/window prevents
	// false-positive rate limiting while still capping abuse.
	defaultRateLimitPerWindow = 1000

	// Connection manager limits for 1000-node scale.
	// LowWater=200: keep at least 200 connections alive.
	// HighWater=800: aggressively prune beyond 800 to control FD usage.
	// Grace=30s: newly-opened connections get 30s before being eligible for pruning.
	connMgrLowWater  = 200
	connMgrHighWater = 800
	connMgrGrace     = 30 * time.Second

	// Reconnection parameters
	reconnectBaseDelay = 1 * time.Second
	reconnectMaxDelay  = 30 * time.Second
	reconnectInterval  = 10 * time.Second
)

type TopicValidationPolicy struct {
	ExpectedInstance   *uint64
	EpochProvider      func() uint64
	KeyProvider        func(senderID uint64) (types.PublicKey, bool)
	VerifyMessage      func(*types.Message) bool
	MaxMessageBytes    int
	ReplayTTL          time.Duration
	RateLimitPerWindow int
	RateLimitWindow    time.Duration
}

// PeerAwareMessage preserves both identities exposed by GossipSub. Author is
// the original publisher encoded in the signed pubsub message, while
// ReceivedFrom is the peer that forwarded the message to this node. A relay
// therefore does not appear to be the publisher merely because it delivered
// the frame locally.
type PeerAwareMessage struct {
	Data         []byte
	Author       peer.ID
	ReceivedFrom peer.ID
}

type senderWindow struct {
	start time.Time
	count int
}

// ConnectionStats holds connection-level statistics
type ConnectionStats struct {
	NumConnections int `json:"num_connections"`
	NumStreams     int `json:"num_streams"`
	EstimatedFDs   int `json:"estimated_fds"`
	ConnectedPeers int `json:"connected_peers"`
	KnownPeers     int `json:"known_peers"`
	ConnMgrLow     int `json:"connmgr_low"`
	ConnMgrHigh    int `json:"connmgr_high"`
}

// ResourceMetrics holds resource usage metrics
type ResourceMetrics struct {
	GoroutineCount int     `json:"goroutine_count"`
	HeapAllocMB    float64 `json:"heap_alloc_mb"`
	HeapSysMB      float64 `json:"heap_sys_mb"`
	NumConnections int     `json:"num_connections"`
	NumStreams     int     `json:"num_streams"`
	NumTopics      int     `json:"num_topics"`
	NumPeers       int     `json:"num_peers"`
}

// NetworkStats holds network-level statistics
type NetworkStats struct {
	ConnectedPeers    int    `json:"connected_peers"`
	KnownPeers        int    `json:"known_peers"`
	TotalBytesSent    uint64 `json:"total_bytes_sent"`
	TotalBytesRecv    uint64 `json:"total_bytes_recv"`
	ReconnectAttempts uint64 `json:"reconnect_attempts"`
	ReconnectSuccess  uint64 `json:"reconnect_success"`
	// The legacy totals above count application publication/delivery calls.
	// These separate totals come from libp2p's connection/stream reporter,
	// including peer replication and protocol traffic. They are not NIC stats.
	// Reporter snapshots refresh asynchronously, approximately once per second.
	Libp2pAccountingAvailable bool  `json:"libp2p_accounting_available"`
	Libp2pTotalBytesSent      int64 `json:"libp2p_total_bytes_sent"`
	Libp2pTotalBytesRecv      int64 `json:"libp2p_total_bytes_recv"`
}

// PropagationMetrics tracks message propagation timing
type PropagationMetrics struct {
	mu       sync.Mutex
	samples  []float64
	maxStore int
}

// P2PNetwork represents the libp2p network layer
type P2PNetwork struct {
	ctx    context.Context
	cancel context.CancelFunc
	Host   host.Host
	DHT    *dht.IpfsDHT
	PubSub *pubsub.PubSub

	consensusTopic *pubsub.Topic
	mempoolTopic   *pubsub.Topic

	consensusSub *pubsub.Subscription
	mempoolSub   *pubsub.Subscription

	// Channels for upper layers
	ConsensusChan chan []byte
	MempoolChan   chan []byte

	topics map[string]*pubsub.Topic
	subs   map[string]*pubsub.Subscription
	chans  map[string]chan []byte

	// authenticatedSubs and authenticatedChans hold identity-carrying
	// subscriptions used by protocol adapters that must distinguish the
	// original publisher from the GossipSub forwarding hop. They are tracked
	// separately so their native subscriptions can be cancelled on Close.
	authenticatedSubs  map[string]*pubsub.Subscription
	authenticatedChans map[string]chan PeerAwareMessage

	topicPolicies       map[string]TopicValidationPolicy
	validatorsInstalled map[string]struct{}
	seenDigests         map[string]map[string]time.Time
	senderWindows       map[string]map[uint64]*senderWindow
	validatorStats      map[string]uint64

	// Phase 7: NodeID → peer.AddrInfo address book (replaces old map[uint64]string)
	addressBook map[uint64]peer.AddrInfo
	peerIDMap   map[peer.ID]uint64 // reverse: PeerID → NodeID

	// Phase 7: Reconnection & resource tracking
	reconnectAttempts atomic.Uint64
	reconnectSuccess  atomic.Uint64
	totalBytesSent    atomic.Uint64
	totalBytesRecv    atomic.Uint64
	propagation       *PropagationMetrics
	bandwidth         *libp2pmetrics.BandwidthCounter

	mu sync.Mutex
}

// gossipSubParams returns optimized GossipSub parameters for 1000-node scale.
//
// Rationale for 1000 nodes:
//   - D=8: Higher mesh degree for reliable propagation (log₂(1000)≈10).
//     With D=8, message propagation takes ~4 hops to reach all nodes.
//   - Dlo=5, Dhi=16: Wider range absorbs churn in large networks without
//     excessive GRAFT/PRUNE traffic.
//   - Dlazy=8: More lazy gossip peers accelerates metadata dissemination
//     so nodes discover missing messages faster via IHAVE/IWANT.
//   - HeartbeatInterval=500ms: Faster heartbeat detects mesh disruptions
//     sooner, critical when any of 1000 nodes may churn.
//   - HistoryLength=6, HistoryGossip=4: Deeper history helps catching up
//     across multiple heartbeat intervals.
//   - Dscore=5: More score-tracked peers improves Sybil resistance at scale.
func gossipSubParams() pubsub.GossipSubParams {
	params := pubsub.DefaultGossipSubParams()
	params.D = 8
	params.Dlo = 5
	params.Dhi = 16
	params.Dscore = 5
	params.Dlazy = 8
	params.HeartbeatInterval = 500 * time.Millisecond
	params.HistoryLength = 6
	params.HistoryGossip = 4
	return params
}

// NewP2PNetwork creates a new libp2p network with connection management and optimized GossipSub
func NewP2PNetwork(ctx context.Context, port int, privKey []byte) (*P2PNetwork, error) {
	return newP2PNetwork(ctx, port, privKey, publicHost)
}

// NewInProcessNetwork runs the actual host and PubSub code without listening
// addresses, NAT service or discovery. It is for controlled handler checks,
// not socket-delivery tests or production deployments.
func NewInProcessNetwork(ctx context.Context) (*P2PNetwork, error) {
	return newP2PNetwork(ctx, 0, nil, inProcessHost)
}

// NewLoopbackNetwork uses the manifest identity and explicit local peers only.
func NewLoopbackNetwork(ctx context.Context, port int, privKey []byte) (*P2PNetwork, error) {
	return newP2PNetwork(ctx, port, privKey, loopbackHost)
}

type hostMode uint8

const (
	publicHost hostMode = iota
	inProcessHost
	loopbackHost
)

// Reject non-local dials even if a peer advertises additional addresses.
type loopbackGate struct{}

func (loopbackGate) InterceptPeerDial(peer.ID) bool { return true }
func (loopbackGate) InterceptAddrDial(_ peer.ID, addr ma.Multiaddr) bool {
	return strings.HasPrefix(addr.String(), "/ip4/127.0.0.1/tcp/")
}
func (g loopbackGate) InterceptAccept(c network.ConnMultiaddrs) bool {
	return g.InterceptAddrDial("", c.RemoteMultiaddr())
}
func (g loopbackGate) InterceptSecured(_ network.Direction, _ peer.ID, c network.ConnMultiaddrs) bool {
	return g.InterceptAccept(c)
}
func (g loopbackGate) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	return g.InterceptAccept(c), 0
}

func newP2PNetwork(ctx context.Context, port int, privKey []byte, mode hostMode) (*P2PNetwork, error) {
	childCtx, cancel := context.WithCancel(ctx)

	// Phase 7: Connection manager for FD control
	cmgr, err := connmgr.NewConnManager(
		connMgrLowWater,
		connMgrHighWater,
		connmgr.WithGracePeriod(connMgrGrace),
	)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create connection manager: %w", err)
	}

	opts := []libp2p.Option{libp2p.ConnectionManager(cmgr)}
	switch mode {
	case publicHost:
		opts = append(opts, libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/0.0.0.0/tcp/%d", port)), libp2p.EnableNATService())
	case loopbackHost:
		opts = append(opts, libp2p.ListenAddrStrings(fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", port)),
			libp2p.DisableRelay(), libp2p.ConnectionGater(loopbackGate{}))
	case inProcessHost:
		opts = append(opts, libp2p.NoListenAddrs, libp2p.DisableRelay())
	}
	bandwidth := libp2pmetrics.NewBandwidthCounter()
	opts = append(opts, libp2p.BandwidthReporter(bandwidth))
	if len(privKey) > 0 {
		hostPrivKey, err := libp2pcrypto.UnmarshalEd25519PrivateKey(privKey)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("failed to decode libp2p identity key: %w", err)
		}
		opts = append(opts, libp2p.Identity(hostPrivKey))
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		cancel()
		return nil, err
	}

	log.Printf("P2P Node started. PeerID: %s, Addrs: %v", h.ID(), h.Addrs())

	// Setup DHT
	var dhtOpts []dht.Option
	if mode != publicHost {
		dhtOpts = append(dhtOpts, dht.DisableAutoRefresh(), dht.BootstrapPeers())
	}
	kademliaDHT, err := dht.New(childCtx, h, dhtOpts...)
	if err != nil {
		cancel()
		_ = h.Close()
		return nil, err
	}

	if mode == publicHost {
		err = kademliaDHT.Bootstrap(childCtx)
	}
	if err != nil {
		cancel()
		_ = kademliaDHT.Close()
		_ = h.Close()
		return nil, err
	}

	// Phase 7: GossipSub with optimized mesh degree D=8 for 1000-node scale
	ps, err := pubsub.NewGossipSub(childCtx, h,
		pubsub.WithGossipSubParams(gossipSubParams()),
		pubsub.WithMaxMessageSize(defaultPubSubMaxMessageSize),
	)
	if err != nil {
		cancel()
		_ = kademliaDHT.Close()
		_ = h.Close()
		return nil, err
	}

	n := &P2PNetwork{
		ctx:                 childCtx,
		cancel:              cancel,
		Host:                h,
		DHT:                 kademliaDHT,
		PubSub:              ps,
		ConsensusChan:       make(chan []byte, 8192),  // Larger buffer for 1000-node vote/proposal flood
		MempoolChan:         make(chan []byte, 16384), // Larger buffer for 1000-node tx dissemination
		topics:              make(map[string]*pubsub.Topic),
		subs:                make(map[string]*pubsub.Subscription),
		chans:               make(map[string]chan []byte),
		authenticatedSubs:   make(map[string]*pubsub.Subscription),
		authenticatedChans:  make(map[string]chan PeerAwareMessage),
		topicPolicies:       make(map[string]TopicValidationPolicy),
		validatorsInstalled: make(map[string]struct{}),
		seenDigests:         make(map[string]map[string]time.Time),
		senderWindows:       make(map[string]map[uint64]*senderWindow),
		validatorStats:      make(map[string]uint64),
		addressBook:         make(map[uint64]peer.AddrInfo),
		peerIDMap:           make(map[peer.ID]uint64),
		propagation:         newPropagationMetrics(10000),
		bandwidth:           bandwidth,
	}

	// Only public nodes discover peers on the local network.
	if port > 0 && mode == publicHost {
		if err := n.setupDiscovery(); err != nil {
			cancel()
			_ = kademliaDHT.Close()
			_ = h.Close()
			return nil, err
		}
	}

	return n, nil
}

// setupDiscovery sets up mDNS discovery
func (n *P2PNetwork) setupDiscovery() error {
	s := mdns.NewMdnsService(n.Host, "evolvbft-discovery", n)
	return s.Start()
}

// HandlePeerFound is called when mDNS discovers a peer
func (n *P2PNetwork) HandlePeerFound(pi peer.AddrInfo) {
	if err := n.Host.Connect(n.ctx, pi); err != nil {
		log.Printf("mDNS: failed to connect to discovered peer %s: %v", pi.ID, err)
	}
}

func InstanceConsensusTopic(base string, instance uint64) string {
	root := strings.TrimSuffix(strings.TrimSpace(base), "/")
	if root == "" {
		root = "evolvbft-consensus"
	}
	return fmt.Sprintf("%s/instance/%d", root, instance)
}

func GlobalTopic(base string) string {
	root := strings.TrimSuffix(strings.TrimSpace(base), "/")
	if root == "" {
		root = "evolvbft-consensus"
	}
	return root + "/global"
}

func ReconfigTopic(base string) string {
	root := strings.TrimSuffix(strings.TrimSpace(base), "/")
	if root == "" {
		root = "evolvbft-consensus"
	}
	return root + "/reconfig"
}

func (n *P2PNetwork) RegisterTopicPolicy(topicName string, policy TopicValidationPolicy) error {
	normalized := policy
	if normalized.MaxMessageBytes <= 0 {
		normalized.MaxMessageBytes = defaultPubSubMaxMessageSize
	}
	if normalized.ReplayTTL <= 0 {
		normalized.ReplayTTL = defaultReplayTTL
	}
	if normalized.RateLimitPerWindow <= 0 {
		normalized.RateLimitPerWindow = defaultRateLimitPerWindow
	}
	if normalized.RateLimitWindow <= 0 {
		normalized.RateLimitWindow = defaultRateLimitWindow
	}
	n.mu.Lock()
	n.topicPolicies[topicName] = normalized
	n.mu.Unlock()
	return n.ensureTopicValidator(topicName)
}

func (n *P2PNetwork) GetPubSubValidatorStats() map[string]uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make(map[string]uint64, len(n.validatorStats))
	for k, v := range n.validatorStats {
		out[k] = v
	}
	return out
}

func (n *P2PNetwork) PublishGlobal(base string, data []byte) error {
	return n.PublishTopic(GlobalTopic(base), data)
}

func (n *P2PNetwork) PublishReconfig(base string, data []byte) error {
	return n.PublishTopic(ReconfigTopic(base), data)
}

func (n *P2PNetwork) SubscribeGlobal(base string, buf int) (chan []byte, error) {
	return n.SubscribeTopic(GlobalTopic(base), buf)
}

func (n *P2PNetwork) SubscribeReconfig(base string, buf int) (chan []byte, error) {
	return n.SubscribeTopic(ReconfigTopic(base), buf)
}

func (n *P2PNetwork) ensureTopicValidator(topicName string) error {
	n.mu.Lock()
	_, hasPolicy := n.topicPolicies[topicName]
	if !hasPolicy {
		n.mu.Unlock()
		return nil
	}
	if _, exists := n.validatorsInstalled[topicName]; exists {
		n.mu.Unlock()
		return nil
	}
	n.mu.Unlock()

	err := n.PubSub.RegisterTopicValidator(topicName, func(ctx context.Context, from peer.ID, msg *pubsub.Message) pubsub.ValidationResult {
		_ = ctx
		local := from == n.Host.ID() && msg.GetFrom() == n.Host.ID()
		if n.validatePubSubMessage(topicName, msg.Data, local) {
			return pubsub.ValidationAccept
		}
		return pubsub.ValidationReject
	})
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.validatorsInstalled[topicName] = struct{}{}
	n.mu.Unlock()
	return nil
}

func (n *P2PNetwork) validatePubSubMessage(topicName string, data []byte, local bool) bool {
	n.mu.Lock()
	policy, ok := n.topicPolicies[topicName]
	n.mu.Unlock()
	if !ok {
		return true
	}
	if policy.MaxMessageBytes > 0 && len(data) > policy.MaxMessageBytes {
		n.incValidatorStat("pubsub_reject_size")
		return false
	}
	msg, err := types.DecodeMessage(data)
	if err != nil {
		n.incValidatorStat("pubsub_reject_decode")
		return false
	}
	if msg == nil {
		n.incValidatorStat("pubsub_reject_nil")
		return false
	}
	expectedInstance, hasInstance := instanceFromTopic(topicName)
	if policy.ExpectedInstance != nil {
		expectedInstance = *policy.ExpectedInstance
		hasInstance = true
	}
	if hasInstance && msg.Instance != expectedInstance {
		n.incValidatorStat("pubsub_reject_instance")
		return false
	}
	if policy.EpochProvider != nil {
		currentEpoch := policy.EpochProvider()
		if msg.Epoch < currentEpoch || msg.Epoch > currentEpoch+1 {
			n.incValidatorStat("pubsub_reject_epoch")
			return false
		}
	}
	if policy.VerifyMessage != nil && !policy.VerifyMessage(msg) {
		n.incValidatorStat("pubsub_reject_signature")
		return false
	}
	if policy.KeyProvider != nil {
		pubKey, exists := policy.KeyProvider(msg.SenderID)
		if !exists || !msg.VerifySignature(pubKey) {
			n.incValidatorStat("pubsub_reject_signature")
			return false
		}
	}
	now := time.Now()
	if n.isRateLimited(topicName, msg.SenderID, now, policy) {
		n.incValidatorStat("pubsub_rate_limited")
		return false
	}
	// GossipSub validates outbound publications too. A retained new-view
	// notification is deliberately re-sent byte-for-byte. Deduplicate it on
	// receipt, after the normal domain, signature and rate checks on both ends.
	localRetry := local && msg.Type == types.MsgNewView && policy.VerifyMessage != nil
	if !localRetry && n.isReplay(topicName, data, now, policy.ReplayTTL) {
		n.incValidatorStat("pubsub_replay")
		return false
	}
	return true
}

func (n *P2PNetwork) isRateLimited(topicName string, senderID uint64, now time.Time, policy TopicValidationPolicy) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.senderWindows[topicName] == nil {
		n.senderWindows[topicName] = make(map[uint64]*senderWindow)
	}
	win, ok := n.senderWindows[topicName][senderID]
	if !ok {
		n.senderWindows[topicName][senderID] = &senderWindow{start: now, count: 1}
		return false
	}
	if now.Sub(win.start) >= policy.RateLimitWindow {
		win.start = now
		win.count = 1
		return false
	}
	win.count++
	return win.count > policy.RateLimitPerWindow
}

func (n *P2PNetwork) isReplay(topicName string, data []byte, now time.Time, ttl time.Duration) bool {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seenDigests[topicName] == nil {
		n.seenDigests[topicName] = make(map[string]time.Time)
	}
	for k, ts := range n.seenDigests[topicName] {
		if now.Sub(ts) > ttl {
			delete(n.seenDigests[topicName], k)
		}
	}
	if _, exists := n.seenDigests[topicName][digest]; exists {
		return true
	}
	n.seenDigests[topicName][digest] = now
	return false
}

func (n *P2PNetwork) incValidatorStat(reason string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.validatorStats[reason]++
}

func instanceFromTopic(topic string) (uint64, bool) {
	parts := strings.Split(strings.Trim(topic, "/"), "/")
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] != "instance" {
			continue
		}
		var id uint64
		_, err := fmt.Sscanf(parts[i+1], "%d", &id)
		if err == nil {
			return id, true
		}
	}
	return 0, false
}

// JoinConsensusTopic joins the consensus gossip topic
func (n *P2PNetwork) JoinConsensusTopic() error {
	topicName := InstanceConsensusTopic("evolvbft-consensus", 0)
	ch, err := n.SubscribeTopic(topicName, 4096)
	if err != nil {
		return err
	}
	n.ConsensusChan = ch
	n.mu.Lock()
	n.consensusTopic = n.topics[topicName]
	n.consensusSub = n.subs[topicName]
	n.mu.Unlock()
	return nil
}

// JoinMempoolTopic joins the mempool gossip topic
func (n *P2PNetwork) JoinMempoolTopic() error {
	ch, err := n.SubscribeTopic("evolvbft-mempool", 8192)
	if err != nil {
		return err
	}
	n.MempoolChan = ch
	n.mu.Lock()
	n.mempoolTopic = n.topics["evolvbft-mempool"]
	n.mempoolSub = n.subs["evolvbft-mempool"]
	n.mu.Unlock()
	return nil
}

func (n *P2PNetwork) readSubscription(sub *pubsub.Subscription, ch chan []byte) {
	for {
		msg, err := sub.Next(n.ctx)
		if err != nil {
			return
		}
		if msg.ReceivedFrom == n.Host.ID() {
			continue
		}
		n.totalBytesRecv.Add(uint64(len(msg.Data)))
		select {
		case ch <- msg.Data:
		default:
			n.incValidatorStat("inbound_queue_drop")
		}
	}
}

func (n *P2PNetwork) PublishTopic(topicName string, data []byte) error {
	if err := n.ensureTopicValidator(topicName); err != nil {
		return err
	}
	n.mu.Lock()
	topic := n.topics[topicName]
	n.mu.Unlock()
	if topic == nil {
		var err error
		topic, err = n.PubSub.Join(topicName)
		if err != nil {
			return err
		}
		n.mu.Lock()
		n.topics[topicName] = topic
		n.mu.Unlock()
	}
	n.totalBytesSent.Add(uint64(len(data)))
	pubCtx, pubCancel := context.WithTimeout(n.ctx, 3*time.Second)
	err := topic.Publish(pubCtx, data)
	pubCancel()
	return err
}

func (n *P2PNetwork) SubscribeTopic(topicName string, buf int) (chan []byte, error) {
	if err := n.ensureTopicValidator(topicName); err != nil {
		return nil, err
	}
	n.mu.Lock()
	if ch, ok := n.chans[topicName]; ok {
		n.mu.Unlock()
		return ch, nil
	}
	n.mu.Unlock()

	topic, err := n.PubSub.Join(topicName)
	if err != nil {
		return nil, err
	}
	sub, err := topic.Subscribe()
	if err != nil {
		return nil, err
	}
	if buf <= 0 {
		buf = 256
	}
	ch := make(chan []byte, buf)

	n.mu.Lock()
	n.topics[topicName] = topic
	n.subs[topicName] = sub
	n.chans[topicName] = ch
	n.mu.Unlock()

	go n.readSubscription(sub, ch)
	return ch, nil
}

// SubscribeTopicWithPeer subscribes to a topic while retaining the original
// publisher and the forwarding hop from the native GossipSub message. The
// topic handle is created under n.mu and reused on subsequent calls; callers
// must not call PubSub.Join themselves because the libp2p API rejects a second
// Join for the same topic.
func (n *P2PNetwork) SubscribeTopicWithPeer(topicName string, buf int) (<-chan PeerAwareMessage, error) {
	if n == nil || n.PubSub == nil || n.Host == nil {
		return nil, fmt.Errorf("peer-aware subscription requires an initialized network")
	}
	if err := n.ensureTopicValidator(topicName); err != nil {
		return nil, err
	}
	if buf <= 0 {
		buf = 256
	}

	// Serialize topic creation and peer-aware subscription registration. This
	// also closes the race where two startup goroutines both call Join before
	// either one has recorded the handle in n.topics.
	n.mu.Lock()
	if ch, ok := n.authenticatedChans[topicName]; ok {
		n.mu.Unlock()
		return ch, nil
	}
	if _, legacy := n.subs[topicName]; legacy {
		n.mu.Unlock()
		return nil, fmt.Errorf("topic %q already has a legacy subscription", topicName)
	}
	topic := n.topics[topicName]
	createdTopic := false
	if topic == nil {
		var err error
		topic, err = n.PubSub.Join(topicName)
		if err != nil {
			n.mu.Unlock()
			return nil, err
		}
		createdTopic = true
	}
	sub, err := topic.Subscribe(pubsub.WithBufferSize(buf))
	if err != nil {
		if createdTopic {
			// Join created a native topic handle that is not visible to any
			// concurrent publisher while n.mu is held. Close it before releasing
			// the lock so a failed startup cannot leak a topic registration.
			_ = topic.Close()
		}
		n.mu.Unlock()
		return nil, err
	}
	n.topics[topicName] = topic
	out := make(chan PeerAwareMessage, buf)
	n.authenticatedSubs[topicName] = sub
	n.authenticatedChans[topicName] = out
	n.mu.Unlock()

	go n.readPeerAwareSubscription(sub, out)
	return out, nil
}

func (n *P2PNetwork) readPeerAwareSubscription(sub *pubsub.Subscription, out chan PeerAwareMessage) {
	defer close(out)
	for {
		msg, err := sub.Next(n.ctx)
		if err != nil || msg == nil {
			return
		}
		// Local messages have our own host ID as the original author. Filtering
		// by author, rather than ReceivedFrom, keeps relayed messages from other
		// peers while still avoiding self-delivery.
		if msg.GetFrom() == n.Host.ID() {
			continue
		}
		inbound := PeerAwareMessage{
			Data:         append([]byte(nil), msg.Data...),
			Author:       msg.GetFrom(),
			ReceivedFrom: msg.ReceivedFrom,
		}
		select {
		case out <- inbound:
		case <-n.ctx.Done():
			return
		default:
			n.incValidatorStat("inbound_queue_drop")
		}
	}
}

// BroadcastConsensus broadcasts a message to the consensus topic
func (n *P2PNetwork) BroadcastConsensus(data []byte) error {
	if n.consensusTopic == nil {
		return fmt.Errorf("consensus topic not joined")
	}
	n.totalBytesSent.Add(uint64(len(data)))
	return n.consensusTopic.Publish(n.ctx, data)
}

// SetStreamHandler sets the handler for direct streams
func (n *P2PNetwork) SetStreamHandler(protocolID string, handler func(network.Stream)) {
	n.Host.SetStreamHandler(protocol.ID(protocolID), handler)
}

// SendDirect sends a message directly to a peer via stream
func (n *P2PNetwork) SendDirect(peerID peer.ID, protocolID string, data []byte) error {
	s, err := n.Host.NewStream(n.ctx, peerID, protocol.ID(protocolID))
	if err != nil {
		return err
	}
	defer s.Close()

	_, err = s.Write(data)
	if err == nil {
		n.totalBytesSent.Add(uint64(len(data)))
	}
	return err
}

// --- Phase 7: Address Book with NodeID → PeerID → Multiaddr ---

// SetNodeAddressBook sets the peer address book using peer.AddrInfo entries.
// This replaces the old map[uint64]string address book with proper NodeID→PeerID→Multiaddr routing.
func (n *P2PNetwork) SetNodeAddressBook(peers map[uint64]peer.AddrInfo) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.addressBook = make(map[uint64]peer.AddrInfo, len(peers))
	n.peerIDMap = make(map[peer.ID]uint64, len(peers))
	for id, info := range peers {
		n.addressBook[id] = info
		n.peerIDMap[info.ID] = id
	}
}

// SetNodeAddressBookLegacy accepts old-style map[uint64]string for backward compatibility.
// The string values are treated as "host:port" and converted to multiaddrs.
func (n *P2PNetwork) SetNodeAddressBookLegacy(peers map[uint64]string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.addressBook = make(map[uint64]peer.AddrInfo, len(peers))
	// Legacy entries cannot resolve PeerID, so they remain address-only placeholders
	for id, addr := range peers {
		// Store as empty AddrInfo — will need DHT to resolve PeerID
		_ = addr
		n.addressBook[id] = peer.AddrInfo{}
	}
}

// ResolvePeer looks up a peer's AddrInfo by NodeID
func (n *P2PNetwork) ResolvePeer(nodeID uint64) (peer.AddrInfo, bool) {
	n.mu.Lock()
	info, ok := n.addressBook[nodeID]
	n.mu.Unlock()
	if !ok {
		return peer.AddrInfo{}, false
	}
	if info.ID == "" {
		return peer.AddrInfo{}, false
	}
	return info, true
}

// ResolveNodeID looks up a NodeID from a PeerID
func (n *P2PNetwork) ResolveNodeID(peerID peer.ID) (uint64, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	nodeID, ok := n.peerIDMap[peerID]
	return nodeID, ok
}

// RegisterPeer registers or updates a peer in the address book
func (n *P2PNetwork) RegisterPeer(nodeID uint64, info peer.AddrInfo) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.addressBook[nodeID] = info
	if info.ID != "" {
		n.peerIDMap[info.ID] = nodeID
	}
}

// SendToNode sends data directly to a node identified by NodeID via stream protocol.
// This implements the NodeID→PeerID→Multiaddr routing chain for unicast delivery.
func (n *P2PNetwork) SendToNode(nodeID uint64, protocolID string, data []byte) error {
	info, ok := n.ResolvePeer(nodeID)
	if !ok {
		return fmt.Errorf("unknown node %d: not in address book or missing PeerID", nodeID)
	}

	// Ensure we're connected
	if n.Host.Network().Connectedness(info.ID) != network.Connected {
		if err := n.Host.Connect(n.ctx, info); err != nil {
			// Fallback: try DHT peer lookup
			dhtInfo, dhtErr := n.DHT.FindPeer(n.ctx, info.ID)
			if dhtErr != nil {
				return fmt.Errorf("failed to connect to node %d (peer %s): %w", nodeID, info.ID, err)
			}
			if connErr := n.Host.Connect(n.ctx, dhtInfo); connErr != nil {
				return fmt.Errorf("failed to connect to node %d via DHT: %w", nodeID, connErr)
			}
		}
	}

	s, err := n.Host.NewStream(n.ctx, info.ID, protocol.ID(protocolID))
	if err != nil {
		return fmt.Errorf("failed to open stream to node %d: %w", nodeID, err)
	}
	defer s.Close()

	writeDeadline := time.Now().Add(streamWriteTimeout)
	if ctxDeadline, ok := n.ctx.Deadline(); ok && ctxDeadline.Before(writeDeadline) {
		writeDeadline = ctxDeadline
	}
	if err := s.SetWriteDeadline(writeDeadline); err != nil {
		return fmt.Errorf("failed to set write deadline for node %d: %w", nodeID, err)
	}

	// A context can be cancelled before the bounded deadline expires. Advance
	// the stream deadline in that case so a blocked Write observes cancellation
	// promptly. Wait for the watcher after Write returns to avoid touching the
	// stream after the deferred Close.
	stopWriteWatch := make(chan struct{})
	writeWatchDone := make(chan struct{})
	go func() {
		defer close(writeWatchDone)
		select {
		case <-n.ctx.Done():
			_ = s.SetWriteDeadline(time.Now())
		case <-stopWriteWatch:
		}
	}()
	_, err = s.Write(data)
	close(stopWriteWatch)
	<-writeWatchDone
	if err == nil {
		n.totalBytesSent.Add(uint64(len(data)))
	}
	return err
}

// ConnectBootstrapPeers connects to all peers in the address book.
// This should be called after SetNodeAddressBook to establish initial connectivity.
func (n *P2PNetwork) ConnectBootstrapPeers() {
	n.mu.Lock()
	peers := make([]peer.AddrInfo, 0, len(n.addressBook))
	for _, info := range n.addressBook {
		if info.ID != "" && info.ID != n.Host.ID() {
			peers = append(peers, info)
		}
	}
	n.mu.Unlock()

	for _, pi := range peers {
		go func(info peer.AddrInfo) {
			if err := n.Host.Connect(n.ctx, info); err != nil {
				log.Printf("Bootstrap: failed to connect to %s: %v", info.ID, err)
			}
		}(pi)
	}
}

// --- Phase 7: Connection Monitor with Reconnection ---

// StartConnectionMonitor starts a background goroutine that monitors peer connectivity
// and attempts reconnection with exponential backoff on disconnection.
func (n *P2PNetwork) StartConnectionMonitor() {
	go n.connectionMonitorLoop()
}

func (n *P2PNetwork) connectionMonitorLoop() {
	ticker := time.NewTicker(reconnectInterval)
	defer ticker.Stop()

	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			n.checkAndReconnect()
		}
	}
}

func (n *P2PNetwork) checkAndReconnect() {
	n.mu.Lock()
	peers := make(map[uint64]peer.AddrInfo, len(n.addressBook))
	for id, info := range n.addressBook {
		peers[id] = info
	}
	n.mu.Unlock()

	for nodeID, info := range peers {
		if info.ID == "" || info.ID == n.Host.ID() {
			continue
		}
		if n.Host.Network().Connectedness(info.ID) == network.Connected {
			continue
		}

		// Attempt reconnection with exponential backoff
		go n.reconnectWithBackoff(nodeID, info)
	}
}

func (n *P2PNetwork) reconnectWithBackoff(nodeID uint64, info peer.AddrInfo) {
	delay := reconnectBaseDelay
	for attempt := 0; attempt < 5; attempt++ {
		n.reconnectAttempts.Add(1)

		select {
		case <-n.ctx.Done():
			return
		default:
		}

		if err := n.Host.Connect(n.ctx, info); err != nil {
			log.Printf("Reconnect: attempt %d to node %d (peer %s) failed: %v", attempt+1, nodeID, info.ID.String()[:8], err)
			select {
			case <-n.ctx.Done():
				return
			case <-time.After(delay):
			}
			delay *= 2
			if delay > reconnectMaxDelay {
				delay = reconnectMaxDelay
			}
			continue
		}

		n.reconnectSuccess.Add(1)
		log.Printf("Reconnect: successfully reconnected to node %d (peer %s)", nodeID, info.ID.String()[:8])
		return
	}
}

// --- Phase 7: Resource Metrics ---

// GetConnectionStats returns connection-level statistics including FD estimates
func (n *P2PNetwork) GetConnectionStats() ConnectionStats {
	conns := n.Host.Network().Conns()
	numStreams := 0
	for _, c := range conns {
		numStreams += len(c.GetStreams())
	}

	n.mu.Lock()
	knownPeers := len(n.addressBook)
	n.mu.Unlock()

	return ConnectionStats{
		NumConnections: len(conns),
		NumStreams:     numStreams,
		EstimatedFDs:   len(conns) + numStreams + 10, // base FDs for listeners etc
		ConnectedPeers: len(n.Host.Network().Peers()),
		KnownPeers:     knownPeers,
		ConnMgrLow:     connMgrLowWater,
		ConnMgrHigh:    connMgrHighWater,
	}
}

// GetResourceMetrics returns resource usage metrics including goroutines, memory, and network stats
func (n *P2PNetwork) GetResourceMetrics() ResourceMetrics {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	conns := n.Host.Network().Conns()
	numStreams := 0
	for _, c := range conns {
		numStreams += len(c.GetStreams())
	}

	n.mu.Lock()
	numTopics := len(n.topics)
	n.mu.Unlock()

	return ResourceMetrics{
		GoroutineCount: runtime.NumGoroutine(),
		HeapAllocMB:    float64(memStats.HeapAlloc) / (1024 * 1024),
		HeapSysMB:      float64(memStats.HeapSys) / (1024 * 1024),
		NumConnections: len(conns),
		NumStreams:     numStreams,
		NumTopics:      numTopics,
		NumPeers:       len(n.Host.Network().Peers()),
	}
}

// GetNetworkStats returns network-level statistics
func (n *P2PNetwork) GetNetworkStats() NetworkStats {
	n.mu.Lock()
	knownPeers := len(n.addressBook)
	n.mu.Unlock()

	stats := NetworkStats{
		ConnectedPeers:    len(n.Host.Network().Peers()),
		KnownPeers:        knownPeers,
		TotalBytesSent:    n.totalBytesSent.Load(),
		TotalBytesRecv:    n.totalBytesRecv.Load(),
		ReconnectAttempts: n.reconnectAttempts.Load(),
		ReconnectSuccess:  n.reconnectSuccess.Load(),
	}
	if n.bandwidth != nil {
		totals := n.bandwidth.GetBandwidthTotals()
		stats.Libp2pAccountingAvailable = true
		stats.Libp2pTotalBytesSent = totals.TotalOut
		stats.Libp2pTotalBytesRecv = totals.TotalIn
	}
	return stats
}

// --- Phase 7: Propagation Metrics ---

func newPropagationMetrics(maxStore int) *PropagationMetrics {
	return &PropagationMetrics{
		samples:  make([]float64, 0, maxStore),
		maxStore: maxStore,
	}
}

// RecordPropagation records a propagation delay sample in milliseconds
func (n *P2PNetwork) RecordPropagation(delayMs float64) {
	n.propagation.mu.Lock()
	defer n.propagation.mu.Unlock()
	if len(n.propagation.samples) >= n.propagation.maxStore {
		// Ring buffer: overwrite oldest
		copy(n.propagation.samples, n.propagation.samples[1:])
		n.propagation.samples[len(n.propagation.samples)-1] = delayMs
	} else {
		n.propagation.samples = append(n.propagation.samples, delayMs)
	}
}

// GetPropagationStats returns p50/p95/p99 propagation delay in milliseconds
func (n *P2PNetwork) GetPropagationStats() (p50, p95, p99 float64) {
	n.propagation.mu.Lock()
	defer n.propagation.mu.Unlock()

	count := len(n.propagation.samples)
	if count == 0 {
		return 0, 0, 0
	}

	// Copy and sort
	sorted := make([]float64, count)
	copy(sorted, n.propagation.samples)
	sortFloat64s(sorted)

	p50 = sorted[count*50/100]
	idx95 := count * 95 / 100
	if idx95 >= count {
		idx95 = count - 1
	}
	p95 = sorted[idx95]
	idx99 := count * 99 / 100
	if idx99 >= count {
		idx99 = count - 1
	}
	p99 = sorted[idx99]
	return
}

func sortFloat64s(a []float64) {
	// Simple insertion sort, sufficient for metrics sampling
	for i := 1; i < len(a); i++ {
		key := a[i]
		j := i - 1
		for j >= 0 && a[j] > key {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = key
	}
}

func (n *P2PNetwork) Close() error {
	if n.cancel != nil {
		n.cancel()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.consensusSub != nil {
		n.consensusSub.Cancel()
	}
	if n.mempoolSub != nil {
		n.mempoolSub.Cancel()
	}
	for _, sub := range n.subs {
		if sub != nil {
			sub.Cancel()
		}
	}
	for _, sub := range n.authenticatedSubs {
		if sub != nil {
			sub.Cancel()
		}
	}
	return n.Host.Close()
}
