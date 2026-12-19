package main

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/network/libp2p"
	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestRuntimeGBCAdapterPreservesAuthenticatedPeerIdentity(t *testing.T) {
	adapter := &gbcPubSubAdapter{}
	if _, ok := any(adapter).(gbc.AuthenticatedP2PNetwork); !ok {
		t.Fatal("runtime GBC adapter only exposes the legacy unauthenticated subscription; state-changing inbound frames would be dropped")
	}
}

func TestRuntimeGBCAdapterUsesSinglePeerAwareSubscription(t *testing.T) {
	network := newRuntimeGBCInProcessNetwork(t)

	adapter := &gbcPubSubAdapter{network: network}
	if _, err := adapter.SubscribeToTopicWithPeer("test-gbc-peer-aware", 8); err != nil {
		t.Fatalf("peer-aware subscription must reuse the topic handle created by the network: %v", err)
	}
	if _, err := adapter.SubscribeToTopicWithPeer("second-gbc-peer-aware", 8); err == nil {
		t.Fatal("adapter allowed a second authenticated subscription on another topic")
	}
	if topics := network.PubSub.GetTopics(); len(topics) != 1 || topics[0] != "test-gbc-peer-aware" {
		t.Fatalf("duplicate adapter call leaked a native topic subscription: topics=%v", topics)
	}

	select {
	case <-time.After(50 * time.Millisecond):
	}
}

func TestRuntimeGBCAdapterUsesPublisherIdentityAcrossRelayHop(t *testing.T) {
	network := newRuntimeGBCInProcessNetwork(t)

	author := peer.ID("publisher-peer")
	hop := peer.ID("relay-peer")
	network.RegisterPeer(17, peer.AddrInfo{ID: author})
	network.RegisterPeer(23, peer.AddrInfo{ID: hop})

	adapter := &gbcPubSubAdapter{network: network}
	source := make(chan libp2p.PeerAwareMessage, 1)
	out := make(chan gbc.AuthenticatedP2PMessage, 1)
	adapter.mu.Lock()
	adapter.authenticated = out
	adapter.mu.Unlock()
	go adapter.readAuthenticatedSubscription(source, out)
	source <- libp2p.PeerAwareMessage{
		Author:       author,
		ReceivedFrom: hop,
		Data:         []byte("relayed-gbc-frame"),
	}

	select {
	case message := <-out:
		if message.PeerID != 17 || string(message.Data) != "relayed-gbc-frame" {
			t.Fatalf("relay hop replaced original publisher identity: %+v", message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for relayed publisher frame")
	}
	close(source)
	select {
	case _, ok := <-out:
		if ok {
			t.Fatal("adapter output remained open after peer-aware source closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("adapter output did not close after peer-aware source closed")
	}
}

type directStreamTestConn struct {
	libp2pnetwork.Conn
	remote peer.ID
}

func (c *directStreamTestConn) RemotePeer() peer.ID {
	return c.remote
}

type directStreamTestReader struct {
	reader io.Reader
	reads  int
}

func (r *directStreamTestReader) Read(p []byte) (int, error) {
	r.reads++
	return r.reader.Read(p)
}

type directStreamTestStream struct {
	libp2pnetwork.Stream
	reader       *directStreamTestReader
	conn         libp2pnetwork.Conn
	readDeadline time.Time
	closed       bool
}

func (s *directStreamTestStream) Read(p []byte) (int, error) {
	return s.reader.Read(p)
}

func (s *directStreamTestStream) Conn() libp2pnetwork.Conn {
	return s.conn
}

func (s *directStreamTestStream) SetReadDeadline(deadline time.Time) error {
	s.readDeadline = deadline
	return nil
}

func (s *directStreamTestStream) Close() error {
	s.closed = true
	return nil
}

func TestRuntimeGBCAdapterDirectStreamAuthenticatesBeforeBoundedRead(t *testing.T) {
	network := newRuntimeGBCInProcessNetwork(t)

	adapter := &gbcPubSubAdapter{network: network}
	out := make(chan gbc.AuthenticatedP2PMessage, 1)
	adapter.mu.Lock()
	adapter.authenticated = out
	adapter.mu.Unlock()

	knownPeer := peer.ID("known-direct-peer")
	network.RegisterPeer(31, peer.AddrInfo{ID: knownPeer})
	reader := &directStreamTestReader{reader: bytes.NewReader([]byte("direct-gbc-frame"))}
	stream := &directStreamTestStream{
		reader: reader,
		conn:   &directStreamTestConn{remote: knownPeer},
	}
	adapter.handleDirectStream(stream)
	if stream.readDeadline.IsZero() {
		t.Fatal("direct stream handler did not install a read deadline")
	}
	if !stream.closed {
		t.Fatal("direct stream handler did not close the stream")
	}
	select {
	case message := <-out:
		if message.PeerID != 31 || string(message.Data) != "direct-gbc-frame" {
			t.Fatalf("direct stream identity/data mismatch: %+v", message)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for direct stream frame")
	}

	unknownReader := &directStreamTestReader{reader: bytes.NewReader([]byte("must-not-read"))}
	unknownStream := &directStreamTestStream{
		reader: unknownReader,
		conn:   &directStreamTestConn{remote: peer.ID("unknown-direct-peer")},
	}
	adapter.handleDirectStream(unknownStream)
	if unknownReader.reads != 0 {
		t.Fatalf("unknown direct peer was read before authentication: reads=%d", unknownReader.reads)
	}

	oversizedReader := &directStreamTestReader{reader: bytes.NewReader(bytes.Repeat([]byte{'x'}, runtimeGBCMaxMessageBytes+1))}
	oversizedStream := &directStreamTestStream{
		reader: oversizedReader,
		conn:   &directStreamTestConn{remote: knownPeer},
	}
	adapter.handleDirectStream(oversizedStream)
	select {
	case message := <-out:
		t.Fatalf("oversized direct frame reached adapter output: %+v", message)
	case <-time.After(50 * time.Millisecond):
	}
}

// These tests invoke the real subscription/handler code with controlled
// messages. They need neither a listening socket nor LAN discovery.
func newRuntimeGBCInProcessNetwork(t *testing.T) *libp2p.P2PNetwork {
	t.Helper()
	network, err := libp2p.NewInProcessNetwork(context.Background())
	if err != nil {
		t.Fatalf("create in-process libp2p network: %v", err)
	}
	t.Cleanup(func() { _ = network.Close() })
	if addresses := network.Host.Network().ListenAddresses(); len(addresses) != 0 {
		t.Fatalf("handler test opened listening addresses: %v", addresses)
	}
	return network
}
