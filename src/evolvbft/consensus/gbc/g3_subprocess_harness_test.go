package gbc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

const (
	g3WorkerEnv      = "EVOLVBFT_G3_WORKER"
	g3WorkerNodeEnv  = "EVOLVBFT_G3_WORKER_NODE"
	g3WorkerAddrEnv  = "EVOLVBFT_G3_WORKER_ADDR"
	g3WorkerStoreEnv = "EVOLVBFT_G3_WORKER_STORE"
)

// g3Envelope is the line-delimited localhost control/data protocol used only
// by this test harness. Data is the production P2PTransport JSON wire envelope
// (encoded by encoding/json as base64 inside this outer JSON frame).
type g3Envelope struct {
	Kind   string  `json:"kind"`
	NodeID uint64  `json:"node_id,omitempty"`
	To     uint64  `json:"to,omitempty"`
	PeerID uint64  `json:"peer_id,omitempty"`
	Op     string  `json:"op,omitempty"`
	Type   MsgType `json:"type,omitempty"`
	Data   []byte  `json:"data,omitempty"`
	Height uint64  `json:"height,omitempty"`
	Error  string  `json:"error,omitempty"`
}

type g3Frame struct {
	sequence uint64
	from     uint64
	to       uint64
	typ      MsgType
	data     []byte
	dropped  bool
}

type g3BrokerPeer struct {
	id      uint64
	conn    net.Conn
	writeMu sync.Mutex
}

func (p *g3BrokerPeer) send(envelope g3Envelope) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return json.NewEncoder(p.conn).Encode(envelope)
}

// g3Broker is a deterministic localhost relay. It owns the authenticated
// identity attached to every worker connection and therefore supplies the
// peer metadata consumed by P2PTransport's AuthenticatedP2PNetwork path.
type g3Broker struct {
	t         *testing.T
	listener  net.Listener
	addr      string
	memberIDs []uint64

	mu    sync.Mutex
	peers map[uint64]*g3BrokerPeer

	history []g3Frame
	seq     uint64
	events  chan g3Envelope

	dropType   MsgType
	dropRemain int
	dropped    int

	reorderType    MsgType
	reorderPending *g3Frame
	reordered      int

	equivocateFrom    uint64
	equivocatePayload []byte
	equivocatePending bool
	equivocations     int

	replays int
	spoofs  int
	stop    chan struct{}
	wg      sync.WaitGroup
}

func newG3Broker(t *testing.T, memberIDs []uint64) *g3Broker {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &g3Broker{
		t:         t,
		listener:  listener,
		addr:      listener.Addr().String(),
		memberIDs: append([]uint64(nil), memberIDs...),
		peers:     make(map[uint64]*g3BrokerPeer, len(memberIDs)),
		events:    make(chan g3Envelope, 256),
		stop:      make(chan struct{}),
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b
}

func (b *g3Broker) close() {
	select {
	case <-b.stop:
		return
	default:
		close(b.stop)
	}
	_ = b.listener.Close()
	b.mu.Lock()
	peers := make([]*g3BrokerPeer, 0, len(b.peers))
	for _, peer := range b.peers {
		peers = append(peers, peer)
	}
	b.mu.Unlock()
	for _, peer := range peers {
		_ = peer.conn.Close()
	}
	b.wg.Wait()
}

func (b *g3Broker) acceptLoop() {
	defer b.wg.Done()
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			select {
			case <-b.stop:
				return
			default:
			}
			continue
		}
		b.wg.Add(1)
		go b.serveConn(conn)
	}
}

func (b *g3Broker) serveConn(conn net.Conn) {
	defer b.wg.Done()
	decoder := json.NewDecoder(bufio.NewReader(conn))
	var hello g3Envelope
	if err := decoder.Decode(&hello); err != nil || hello.Kind != "hello" {
		_ = conn.Close()
		return
	}
	peer := &g3BrokerPeer{id: hello.NodeID, conn: conn}
	b.mu.Lock()
	previous := b.peers[peer.id]
	b.peers[peer.id] = peer
	b.mu.Unlock()
	if previous != nil {
		_ = previous.conn.Close()
	}
	defer func() {
		b.mu.Lock()
		if current := b.peers[peer.id]; current == peer {
			delete(b.peers, peer.id)
		}
		b.mu.Unlock()
		_ = conn.Close()
	}()

	for {
		var envelope g3Envelope
		if err := decoder.Decode(&envelope); err != nil {
			if !errors.Is(err, io.EOF) {
				return
			}
			return
		}
		switch envelope.Kind {
		case "publish":
			b.publish(peer.id, envelope.Data)
		case "send":
			b.admit(g3Frame{from: peer.id, to: envelope.To, data: append([]byte(nil), envelope.Data...), typ: g3WireType(envelope.Data)})
		case "event":
			if envelope.NodeID == peer.id {
				select {
				case b.events <- envelope:
				default:
					b.t.Fatalf("G3 event channel is full")
				}
			}
		}
	}
}

func g3WireType(data []byte) MsgType {
	var wire WireMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		return 0
	}
	return wire.Type
}

func (b *g3Broker) publish(from uint64, data []byte) {
	typ := g3WireType(data)
	b.mu.Lock()
	equivocate := b.equivocatePending && b.equivocateFrom == from && typ == MsgPropose
	if equivocate {
		b.equivocatePending = false
		b.equivocations++
	}
	equivocationPayload := append([]byte(nil), b.equivocatePayload...)
	b.mu.Unlock()

	for index, to := range b.memberIDs {
		if to == from {
			continue
		}
		frameData := append([]byte(nil), data...)
		if equivocate && index%2 == 1 {
			frameData = g3MutateProposalPayload(frameData, equivocationPayload)
		}
		b.admit(g3Frame{from: from, to: to, data: frameData, typ: typ})
	}
}

func g3MutateProposalPayload(data, payload []byte) []byte {
	var wire WireMessage
	if err := json.Unmarshal(data, &wire); err != nil || wire.Entry == nil {
		return append([]byte(nil), data...)
	}
	wire.Entry.Payload = append([]byte(nil), payload...)
	mutated, err := json.Marshal(wire)
	if err != nil {
		return append([]byte(nil), data...)
	}
	return mutated
}

func (b *g3Broker) admit(frame g3Frame) {
	b.mu.Lock()
	b.seq++
	frame.sequence = b.seq
	b.history = append(b.history, cloneG3Frame(frame))
	if b.dropRemain > 0 && frame.typ == b.dropType {
		b.dropRemain--
		frame.dropped = true
		b.dropped++
		b.mu.Unlock()
		return
	}
	if b.reorderType != 0 && frame.typ == b.reorderType {
		if b.reorderPending == nil {
			pending := cloneG3Frame(frame)
			b.reorderPending = &pending
			b.mu.Unlock()
			return
		}
		first := *b.reorderPending
		b.reorderPending = nil
		b.reordered++
		b.mu.Unlock()
		b.sendFrame(frame)
		b.sendFrame(first)
		return
	}
	b.mu.Unlock()
	b.sendFrame(frame)
}

func cloneG3Frame(frame g3Frame) g3Frame {
	frame.data = append([]byte(nil), frame.data...)
	return frame
}

func (b *g3Broker) sendFrame(frame g3Frame) {
	b.mu.Lock()
	peer := b.peers[frame.to]
	b.mu.Unlock()
	if peer == nil {
		return
	}
	_ = peer.send(g3Envelope{Kind: "frame", PeerID: frame.from, Data: append([]byte(nil), frame.data...)})
}

func (b *g3Broker) setDrop(typ MsgType, count int) {
	b.mu.Lock()
	b.dropType, b.dropRemain = typ, count
	b.mu.Unlock()
}

func (b *g3Broker) setReorder(typ MsgType) {
	b.mu.Lock()
	b.reorderType = typ
	b.reorderPending = nil
	b.mu.Unlock()
}

func (b *g3Broker) flushReorder() {
	b.mu.Lock()
	pending := b.reorderPending
	b.reorderPending = nil
	b.mu.Unlock()
	if pending != nil {
		b.sendFrame(*pending)
	}
}

func (b *g3Broker) setEquivocation(from uint64, payload []byte) {
	b.mu.Lock()
	b.equivocateFrom = from
	b.equivocatePayload = append([]byte(nil), payload...)
	b.equivocatePending = true
	b.mu.Unlock()
}

func (b *g3Broker) replayLast(typ MsgType, to uint64) bool {
	b.mu.Lock()
	var replay *g3Frame
	for index := len(b.history) - 1; index >= 0; index-- {
		candidate := b.history[index]
		if candidate.typ == typ && !candidate.dropped {
			candidate.to = to
			replay = &candidate
			break
		}
	}
	if replay != nil {
		b.replays++
	}
	b.mu.Unlock()
	if replay == nil {
		return false
	}
	b.sendFrame(*replay)
	return true
}

func (b *g3Broker) injectSpoof(transportPeer, claimedSender, to uint64) {
	wire, _ := json.Marshal(WireMessage{
		Type:     MsgPropose,
		SenderID: claimedSender,
		TargetID: to,
		Entry: &WireEntry{
			Height:            1,
			View:              0,
			DeploymentVersion: 7,
			Epoch:             9,
			Type:              EntryCheckpoint,
			Payload:           []byte("spoofed"),
			CommitteeVersion:  0,
			Lane:              GBCLane,
		},
	})
	b.mu.Lock()
	b.spoofs++
	b.mu.Unlock()
	b.sendFrame(g3Frame{from: transportPeer, to: to, typ: MsgPropose, data: wire})
}

func (b *g3Broker) sendControl(nodeID uint64, envelope g3Envelope) error {
	b.mu.Lock()
	peer := b.peers[nodeID]
	b.mu.Unlock()
	if peer == nil {
		return fmt.Errorf("G3 worker %d is not connected", nodeID)
	}
	envelope.Kind = "control"
	return peer.send(envelope)
}

func (b *g3Broker) waitEvent(nodeID uint64, op string, timeout time.Duration) (g3Envelope, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case event := <-b.events:
			if event.NodeID == nodeID && event.Op == op {
				return event, nil
			}
		case <-timer.C:
			return g3Envelope{}, fmt.Errorf("timed out waiting for worker %d event %q", nodeID, op)
		}
	}
}

type g3Worker struct {
	id     uint64
	cmd    *exec.Cmd
	stderr bytes.Buffer
}

func startG3Worker(t *testing.T, broker *g3Broker, nodeID uint64, storePath string) *g3Worker {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestG3SubprocessWorker$", "-test.v=false")
	cmd.Env = append(os.Environ(),
		g3WorkerEnv+"=1",
		g3WorkerNodeEnv+"="+strconv.FormatUint(nodeID, 10),
		g3WorkerAddrEnv+"="+broker.addr,
		g3WorkerStoreEnv+"="+storePath,
	)
	worker := &g3Worker{id: nodeID, cmd: cmd}
	cmd.Stderr = &worker.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start G3 worker %d: %v", nodeID, err)
	}
	if _, err := broker.waitEvent(nodeID, "ready", 5*time.Second); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("G3 worker %d did not become ready: %v; stderr=%s", nodeID, err, worker.stderr.String())
	}
	return worker
}

func (w *g3Worker) kill() {
	if w == nil || w.cmd == nil || w.cmd.ProcessState != nil {
		return
	}
	_ = w.cmd.Process.Kill()
	_ = w.cmd.Wait()
}

func (w *g3Worker) stop(broker *g3Broker) {
	if w == nil || w.cmd == nil || w.cmd.ProcessState != nil {
		return
	}
	_ = broker.sendControl(w.id, g3Envelope{Op: "shutdown"})
	_, _ = broker.waitEvent(w.id, "shutdown-result", 2*time.Second)
	done := make(chan struct{})
	go func() {
		_ = w.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		w.kill()
	}
}

func g3Command(broker *g3Broker, workerID uint64, op string, data []byte, height uint64) (g3Envelope, error) {
	if err := broker.sendControl(workerID, g3Envelope{Op: op, Data: append([]byte(nil), data...), Height: height}); err != nil {
		return g3Envelope{}, err
	}
	event, err := broker.waitEvent(workerID, op+"-result", 5*time.Second)
	if err != nil {
		return g3Envelope{}, err
	}
	if event.Error != "" {
		return event, errors.New(event.Error)
	}
	return event, nil
}

func g3WaitHeight(broker *g3Broker, workers map[uint64]*g3Worker, want uint64, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		all := true
		for id := range workers {
			event, err := g3Command(broker, id, "status", nil, 0)
			if err != nil {
				return fmt.Errorf("status worker %d: %w", id, err)
			}
			if event.Height < want {
				all = false
			}
		}
		if all {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("workers did not reach log height %d", want)
}

func stopG3Workers(broker *g3Broker, workers map[uint64]*g3Worker) {
	for _, worker := range workers {
		worker.stop(broker)
	}
}

func newG3Cluster(t *testing.T, broker *g3Broker, storeRoot string) map[uint64]*g3Worker {
	workers := make(map[uint64]*g3Worker, len(broker.memberIDs))
	for _, nodeID := range broker.memberIDs {
		path := filepath.Join(storeRoot, fmt.Sprintf("node-%d.wal", nodeID))
		workers[nodeID] = startG3Worker(t, broker, nodeID, path)
	}
	return workers
}

func TestG3LocalhostSubprocessFaultHarness(t *testing.T) {
	if os.Getenv("EVOLVBFT_G3_WORKER") == "1" {
		t.Skip("worker mode is exercised by the parent process")
	}
	memberIDs := []uint64{0, 1, 2, 3}
	broker := newG3Broker(t, memberIDs)
	defer broker.close()
	workers := newG3Cluster(t, broker, t.TempDir())
	defer stopG3Workers(broker, workers)

	if _, err := g3Command(broker, 1, "propose", []byte("localhost-baseline"), 0); err != nil {
		t.Fatalf("baseline proposal: %v", err)
	}
	if err := g3WaitHeight(broker, workers, 2, 5*time.Second); err != nil {
		t.Fatal(err)
	}

	broker.setDrop(MsgAttest, 1)
	broker.setReorder(MsgPropose)
	// The production proposer rotates by metadata height.  After the first
	// committed entry, node 2 is the proposer for height 2; sending this
	// command to node 1 would test an invalid caller choice rather than the
	// drop/reorder relay path.
	if _, err := g3Command(broker, 2, "propose", []byte("drop-and-reorder"), 0); err != nil {
		t.Fatalf("drop/reorder proposal: %v", err)
	}
	broker.flushReorder()
	if err := g3WaitHeight(broker, workers, 3, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	broker.mu.Lock()
	dropped, reordered := broker.dropped, broker.reordered
	broker.mu.Unlock()
	if dropped == 0 || reordered == 0 {
		t.Fatalf("fault relay did not exercise drop/reorder: dropped=%d reordered=%d", dropped, reordered)
	}

	if !broker.replayLast(MsgCommitted, 2) {
		t.Fatal("fault relay did not retain a committed frame for replay")
	}
	if _, err := g3Command(broker, 2, "status", nil, 0); err != nil {
		t.Fatalf("status after replay: %v", err)
	}
	workers[2].kill()
	workers[2] = startG3Worker(t, broker, 2, filepath.Join(t.TempDir(), "node-2-restarted.wal"))
	// Restarting with a new path would only prove process startup. Re-open the
	// original durable path below in the same cluster's second run.
	workers[2].kill()

	// The durable restart check uses an isolated cluster so the path is explicit
	// and the worker's FileNodeStateStore is the same before and after SIGKILL.
	broker2 := newG3Broker(t, memberIDs)
	defer broker2.close()
	storeRoot2 := t.TempDir()
	workers2 := newG3Cluster(t, broker2, storeRoot2)
	defer stopG3Workers(broker2, workers2)
	if _, err := g3Command(broker2, 1, "propose", []byte("durable-restart"), 0); err != nil {
		t.Fatalf("restart-cluster proposal: %v", err)
	}
	if err := g3WaitHeight(broker2, workers2, 2, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	workers2[2].kill()
	workers2[2] = startG3Worker(t, broker2, 2, filepath.Join(storeRoot2, "node-2.wal"))
	status, err := g3Command(broker2, 2, "status", nil, 0)
	if err != nil || status.Height != 2 {
		t.Fatalf("FileNodeStateStore restart lost committed prefix: height=%d err=%v", status.Height, err)
	}

	// A fresh cluster isolates equivocation from the already committed prefix.
	broker3 := newG3Broker(t, memberIDs)
	defer broker3.close()
	workers3 := newG3Cluster(t, broker3, t.TempDir())
	defer stopG3Workers(broker3, workers3)
	broker3.setEquivocation(1, []byte("equivocation-b"))
	if _, err := g3Command(broker3, 1, "raw-propose", []byte("equivocation-a"), 1); err != nil {
		t.Fatalf("equivocation proposal: %v", err)
	}
	broker3.injectSpoof(1, 2, 0)
	time.Sleep(250 * time.Millisecond)
	broker3.mu.Lock()
	equivocations, spoofs := broker3.equivocations, broker3.spoofs
	b3History := append([]g3Frame(nil), broker3.history...)
	broker3.mu.Unlock()
	if equivocations == 0 || spoofs == 0 || !g3HistoryHasDistinctProposalPayloads(b3History) {
		t.Fatalf("equivocation/spoof relay path was not exercised: equivocations=%d spoofs=%d", equivocations, spoofs)
	}
	for id := range workers3 {
		status, err := g3Command(broker3, id, "status", nil, 0)
		if err != nil {
			t.Fatalf("equivocation status worker %d: %v", id, err)
		}
		if status.Height != 1 {
			t.Fatalf("equivocation created a committed prefix at worker %d: next height=%d", id, status.Height)
		}
	}
}

func TestG3SubprocessWorker(t *testing.T) {
	if os.Getenv("EVOLVBFT_G3_WORKER") != "1" {
		t.Skip("subprocess worker entry point")
	}
	nodeID, err := strconv.ParseUint(os.Getenv(g3WorkerNodeEnv), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	storePath := os.Getenv(g3WorkerStoreEnv)
	if storePath == "" {
		t.Fatal("G3 worker store path is empty")
	}
	network, err := newG3TCPNetwork(nodeID, os.Getenv(g3WorkerAddrEnv))
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close()
	memberIDs := []uint64{0, 1, 2, 3}
	committee, err := NewGenesisCommitteeConfig(memberIDs, 1)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileNodeStateStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := NewP2PTransport(P2PTransportConfig{
		NodeID:      nodeID,
		PeerIDs:     memberIDs,
		Network:     network,
		InboxBuffer: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID:                       nodeID,
		DeploymentVersion:            7,
		Epoch:                        9,
		Committee:                    &committee,
		SignFunc:                     defaultSignFunc(nodeID),
		VerifyFunc:                   defaultVerifyFunc,
		SyncMaxEntries:               8,
		SyncMaxBytes:                 1 << 20,
		SyncRequestsPerSecond:        8,
		SyncRequestTimeout:           time.Second,
		RequireCertifiedKeyLifecycle: false,
	}, transport, store)
	if err != nil {
		t.Fatal(err)
	}
	node.Start()
	defer node.Stop()
	if err := network.send(g3Envelope{Kind: "event", NodeID: nodeID, Op: "ready"}); err != nil {
		t.Fatal(err)
	}
	for command := range network.controls {
		switch command.Op {
		case "propose":
			height, commandErr := node.Propose(EntryCheckpoint, command.Data)
			network.sendResult(nodeID, "propose-result", height, commandErr)
		case "raw-propose":
			entry := Entry{Height: command.Height, View: 0, DeploymentVersion: 7, Epoch: 9, Type: EntryCheckpoint, Payload: append([]byte(nil), command.Data...), CommitteeVersion: committee.Version, Lane: GBCLane}
			commandErr := transport.Broadcast(Message{Type: MsgPropose, SenderID: nodeID, Entry: entry})
			network.sendResult(nodeID, "raw-propose-result", command.Height, commandErr)
		case "status":
			network.sendResult(nodeID, "status-result", node.Log().Height(), nil)
		case "shutdown":
			network.sendResult(nodeID, "shutdown-result", node.Log().Height(), nil)
			return
		}
	}
}

// g3TCPNetwork is a test-only authenticated P2PNetwork adapter. P2PTransport
// remains production code: it serializes WireMessage JSON, while this adapter
// carries that JSON over one localhost TCP connection to the deterministic
// relay and restores the relay-owned peer identity on ingress.
type g3TCPNetwork struct {
	nodeID   uint64
	conn     net.Conn
	writeMu  sync.Mutex
	frameCh  chan AuthenticatedP2PMessage
	legacyCh chan []byte
	controls chan g3Envelope
	closed   chan struct{}
	once     sync.Once
}

func newG3TCPNetwork(nodeID uint64, address string) (*g3TCPNetwork, error) {
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return nil, err
	}
	network := &g3TCPNetwork{
		nodeID:   nodeID,
		conn:     conn,
		frameCh:  make(chan AuthenticatedP2PMessage, 256),
		legacyCh: make(chan []byte, 256),
		controls: make(chan g3Envelope, 64),
		closed:   make(chan struct{}),
	}
	go network.readLoop()
	if err := network.send(g3Envelope{Kind: "hello", NodeID: nodeID}); err != nil {
		network.Close()
		return nil, err
	}
	return network, nil
}

func (n *g3TCPNetwork) send(envelope g3Envelope) error {
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	return json.NewEncoder(n.conn).Encode(envelope)
}

func (n *g3TCPNetwork) sendResult(nodeID uint64, op string, height uint64, err error) {
	result := g3Envelope{Kind: "event", NodeID: nodeID, Op: op, Height: height}
	if err != nil {
		result.Error = err.Error()
	}
	_ = n.send(result)
}

func (n *g3TCPNetwork) readLoop() {
	decoder := json.NewDecoder(bufio.NewReader(n.conn))
	for {
		var envelope g3Envelope
		if err := decoder.Decode(&envelope); err != nil {
			break
		}
		switch envelope.Kind {
		case "frame":
			select {
			case n.frameCh <- AuthenticatedP2PMessage{PeerID: envelope.PeerID, Data: append([]byte(nil), envelope.Data...)}:
			case <-n.closed:
				return
			}
		case "control":
			select {
			case n.controls <- envelope:
			case <-n.closed:
				return
			}
		}
	}
	n.once.Do(func() {
		close(n.closed)
		close(n.frameCh)
		close(n.controls)
	})
}

func (n *g3TCPNetwork) PublishToTopic(_ string, data []byte) error {
	select {
	case <-n.closed:
		return errors.New("G3 TCP network is closed")
	default:
	}
	return n.send(g3Envelope{Kind: "publish", NodeID: n.nodeID, Data: append([]byte(nil), data...)})
}

func (n *g3TCPNetwork) SubscribeToTopic(_ string, _ int) (<-chan []byte, error) {
	return n.legacyCh, nil
}

func (n *g3TCPNetwork) SubscribeToTopicWithPeer(_ string, _ int) (<-chan AuthenticatedP2PMessage, error) {
	return n.frameCh, nil
}

func (n *g3TCPNetwork) SendDirect(peerID uint64, data []byte) error {
	select {
	case <-n.closed:
		return errors.New("G3 TCP network is closed")
	default:
	}
	return n.send(g3Envelope{Kind: "send", NodeID: n.nodeID, To: peerID, Data: append([]byte(nil), data...)})
}

func (n *g3TCPNetwork) Close() {
	n.once.Do(func() {
		close(n.closed)
		_ = n.conn.Close()
	})
}

func g3HistoryHasDistinctProposalPayloads(history []g3Frame) bool {
	var first []byte
	for _, frame := range history {
		if frame.typ != MsgPropose {
			continue
		}
		var wire WireMessage
		if err := json.Unmarshal(frame.data, &wire); err != nil || wire.Entry == nil {
			continue
		}
		if first == nil {
			first = append([]byte(nil), wire.Entry.Payload...)
			continue
		}
		if !bytes.Equal(first, wire.Entry.Payload) {
			return true
		}
	}
	return false
}
