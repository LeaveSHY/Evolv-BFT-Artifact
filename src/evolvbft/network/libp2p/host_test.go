package libp2p

import (
	"bytes"
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"evolvbft/evolvbft/types"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
)

func TestP2PNetworkPeerAwareSubscriptionUsesOneTopicAndCloses(t *testing.T) {
	network, err := NewInProcessNetwork(context.Background())
	if err != nil {
		t.Fatalf("create test libp2p network: %v", err)
	}
	t.Cleanup(func() { _ = network.Close() })
	if addresses := network.Host.Network().ListenAddresses(); len(addresses) != 0 {
		t.Fatalf("subscription test opened listening addresses: %v", addresses)
	}

	messages, err := network.SubscribeTopicWithPeer("test-peer-aware", 8)
	if err != nil {
		network.Close()
		t.Fatalf("peer-aware subscription: %v", err)
	}

	network.mu.Lock()
	topicCount := len(network.topics)
	legacySubscriptionCount := len(network.subs)
	peerSubscriptionCount := len(network.authenticatedSubs)
	network.mu.Unlock()
	if topicCount != 1 || legacySubscriptionCount != 0 || peerSubscriptionCount != 1 {
		network.Close()
		t.Fatalf("peer-aware subscription created duplicate/legacy resources: topics=%d legacy=%d peer=%d", topicCount, legacySubscriptionCount, peerSubscriptionCount)
	}

	if err := network.Close(); err != nil {
		t.Fatalf("close network: %v", err)
	}
	if err := network.Close(); err != nil {
		t.Fatalf("close network a second time: %v", err)
	}
	select {
	case _, ok := <-messages:
		if ok {
			t.Fatal("peer-aware message channel remained open after network close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peer-aware message channel did not close after network close")
	}
}

func TestP2PNetworkBandwidthTotalsSeparateApplicationAndTransport(t *testing.T) {
	network, err := NewInProcessNetwork(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = network.Close() })
	if len(network.Host.Network().ListenAddresses()) != 0 || network.bandwidth == nil {
		t.Fatal("bandwidth reporter missing or fixture opened listening addresses")
	}
	before := network.GetNetworkStats()
	// Feed the actual reporter to check accounting boundaries. This is an
	// instrumentation test; it does not measure live peer traffic or throughput.
	network.totalBytesSent.Add(111)
	network.totalBytesRecv.Add(111)
	network.bandwidth.LogSentMessage(111)
	network.bandwidth.LogSentMessage(111)
	network.bandwidth.LogRecvMessage(137)
	after := network.GetNetworkStats()
	// The reporter publishes snapshots on its one-second sweep, rather than
	// synchronously in LogSentMessage/LogRecvMessage.
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for after.Libp2pTotalBytesSent-before.Libp2pTotalBytesSent != 222 ||
		after.Libp2pTotalBytesRecv-before.Libp2pTotalBytesRecv != 137 {
		select {
		case <-tick.C:
			after = network.GetNetworkStats()
		case <-deadline.C:
			t.Fatalf("bandwidth snapshot did not include recorded bytes: before=%+v after=%+v", before, after)
		}
	}
	if !after.Libp2pAccountingAvailable || after.TotalBytesSent-before.TotalBytesSent != 111 ||
		after.TotalBytesRecv-before.TotalBytesRecv != 111 ||
		after.Libp2pTotalBytesSent-before.Libp2pTotalBytesSent != 222 ||
		after.Libp2pTotalBytesRecv-before.Libp2pTotalBytesRecv != 137 {
		t.Fatalf("application calls replaced transport accounting: before=%+v after=%+v", before, after)
	}
}

func TestP2PNetworkSendToNodeHonorsContextWriteDeadline(t *testing.T) {
	sender := newLoopbackTestNetwork(t)
	receiver := newLoopbackTestNetwork(t)
	hold := make(chan struct{})
	defer close(hold)
	defer sender.Close()
	defer receiver.Close()

	const (
		nodeID     = uint64(7)
		protocolID = "/evolvbft/test/unread-write"
	)
	accepted := make(chan struct{}, 1)
	receiver.Host.SetStreamHandler(protocol.ID(protocolID), func(stream libp2pnetwork.Stream) {
		select {
		case accepted <- struct{}{}:
		default:
		}
		<-hold
		_ = stream.Close()
	})

	remote := peer.AddrInfo{ID: receiver.Host.ID(), Addrs: receiver.Host.Addrs()}
	sender.SetNodeAddressBook(map[uint64]peer.AddrInfo{nodeID: remote})
	if err := sender.Host.Connect(context.Background(), remote); err != nil {
		t.Fatalf("connect sender to unread receiver: %v", err)
	}

	writeCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	// Send enough data to fill the stream's receive window when the remote
	// handler deliberately never reads. Without a write deadline, SendToNode
	// remains blocked after writeCtx expires.
	sender.ctx = writeCtx
	done := make(chan error, 1)
	go func() {
		done <- sender.SendToNode(nodeID, protocolID, bytes.Repeat([]byte{'x'}, 8<<20))
	}()

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("receiver did not accept the direct stream")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("SendToNode succeeded despite an unread remote stream")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SendToNode remained blocked after its context deadline")
	}
}

func TestRetainedNotificationStillChecksDomainAndInboundReplay(t *testing.T) {
	n, err := NewInProcessNetwork(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	topic := InstanceConsensusTopic("test", 0)
	verified := true
	if err := n.RegisterTopicPolicy(topic, TopicValidationPolicy{
		VerifyMessage: func(msg *types.Message) bool { return verified && msg.Lane == 0 },
	}); err != nil {
		t.Fatal(err)
	}
	wire, err := types.EncodeMessage(&types.Message{Type: types.MsgNewView})
	if err != nil {
		t.Fatal(err)
	}
	if !n.validatePubSubMessage(topic, wire, true) || !n.validatePubSubMessage(topic, wire, true) {
		t.Fatal("local notification could not be retransmitted")
	}
	if !n.validatePubSubMessage(topic, wire, false) || n.validatePubSubMessage(topic, wire, false) {
		t.Fatal("remote notification replay was not filtered")
	}
	verified = false
	if n.validatePubSubMessage(topic, wire, true) {
		t.Fatal("local retry bypassed verification")
	}
}

func TestUnicastVoteGoesOnlyToItsPipeline(t *testing.T) {
	first, second := make(chan []byte, 1), make(chan []byte, 1)
	n := &P2PNetwork{
		validatorStats: make(map[string]uint64),
		chans: map[string]chan []byte{
			InstanceConsensusTopic("", 0): first,
			InstanceConsensusTopic("", 1): second,
		},
	}
	wire, err := types.EncodeMessage(&types.Message{Type: types.MsgVote, Instance: 1, Lane: 1})
	if err != nil {
		t.Fatal(err)
	}
	n.routeVote(wire)
	if len(first) != 0 || len(second) != 1 || !bytes.Equal(<-second, wire) {
		t.Fatal("unicast vote was not routed to just the addressed pipeline")
	}
}

func TestLoopbackNetworkRejectsExternalDials(t *testing.T) {
	gate := loopbackGate{}
	if !gate.InterceptAddrDial("", ma.StringCast("/ip4/127.0.0.1/tcp/1234")) ||
		gate.InterceptAddrDial("", ma.StringCast("/ip4/192.0.2.1/tcp/1234")) {
		t.Fatal("loopback host must only dial local TCP addresses")
	}
}

// Exercise the same local-only transport as the multi-process runner.
func newLoopbackTestNetwork(t *testing.T) *P2PNetwork {
	t.Helper()
	network, err := NewLoopbackNetwork(context.Background(), 0, nil)
	if err != nil {
		t.Fatalf("create loopback network: %v", err)
	}
	t.Cleanup(func() { _ = network.Close() })
	addresses := network.Host.Network().ListenAddresses()
	if len(addresses) == 0 {
		t.Fatal("loopback fixture has no listening address")
	}
	for _, actual := range addresses {
		ip, err := actual.ValueForProtocol(ma.P_IP4)
		if err != nil || !net.ParseIP(ip).IsLoopback() {
			t.Fatalf("test opened a non-loopback listener: %s", actual)
		}
	}
	return network
}

// Catch accidental reuse of the production wildcard-listener constructor in
// tests, including imported aliases and function values, without opening it.
func TestTestFixturesAvoidProductionLibp2pConstructor(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test sources")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "../../.."))
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return err
		}
		aliases := make(map[string]bool)
		for _, imported := range file.Imports {
			name, err := strconv.Unquote(imported.Path.Value)
			if err != nil {
				return err
			}
			if name != "evolvbft/evolvbft/network/libp2p" {
				continue
			}
			alias := "libp2p"
			if imported.Name != nil {
				alias = imported.Name.Name
			}
			aliases[alias] = true
		}
		local := filepath.Dir(path) == filepath.Dir(source) && file.Name.Name == "libp2p"
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.SelectorExpr:
				if qualifier, ok := n.X.(*ast.Ident); ok && aliases[qualifier.Name] && n.Sel.Name == "NewP2PNetwork" {
					t.Errorf("%s: production listener in test; use an in-process or explicit loopback fixture", set.Position(n.Pos()))
				}
			case *ast.Ident:
				if (local || aliases["."]) && (n.Name == "NewP2PNetwork" || n.Name == "newP2PNetwork") {
					t.Errorf("%s: production listener in test; use an in-process or explicit loopback fixture", set.Position(n.Pos()))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
