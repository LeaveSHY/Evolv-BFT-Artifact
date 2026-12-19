package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/gbc"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

const (
	runtimeG3WorkerEnv      = "EVOLVBFT_RUNTIME_G3_WORKER"
	runtimeG3WorkerNodeEnv  = "EVOLVBFT_RUNTIME_G3_WORKER_NODE"
	runtimeG3WorkerAddrEnv  = "EVOLVBFT_RUNTIME_G3_WORKER_ADDR"
	runtimeG3WorkerStoreEnv = "EVOLVBFT_RUNTIME_G3_WORKER_STORE"
	runtimeG3WorkerSeedEnv  = "EVOLVBFT_RUNTIME_G3_WORKER_SEEDS"
	runtimeG3WorkerFailEnv  = "EVOLVBFT_RUNTIME_G3_WORKER_FAIL_PROVIDER"
)

// runtimeG3Envelope is a line-delimited localhost control protocol used only
// by this test. Data is the production P2PTransport JSON wire frame, while
// PeerID is transport-owned metadata supplied by the relay.
type runtimeG3Envelope struct {
	Kind             string `json:"kind"`
	NodeID           uint64 `json:"node_id,omitempty"`
	To               uint64 `json:"to,omitempty"`
	PeerID           uint64 `json:"peer_id,omitempty"`
	Op               string `json:"op,omitempty"`
	Data             []byte `json:"data,omitempty"`
	Height           uint64 `json:"height,omitempty"`
	CommitteeVersion uint64 `json:"committee_version,omitempty"`
	AuthoritySeeds   int    `json:"authority_seeds,omitempty"`
	AuthorityRecords int    `json:"authority_records,omitempty"`
	Member           bool   `json:"member,omitempty"`
	OldVoting        bool   `json:"old_voting,omitempty"`
	ViewChangeFrozen bool   `json:"view_change_frozen,omitempty"`
	DurableEqual     bool   `json:"durable_equal,omitempty"`
	ProviderFailed   bool   `json:"provider_failed,omitempty"`
	LastPayload      []byte `json:"last_payload,omitempty"`
	Error            string `json:"error,omitempty"`
}

type runtimeG3Frame struct {
	sequence uint64
	from     uint64
	to       uint64
	typ      gbc.MsgType
	data     []byte
	dropped  bool
}

type runtimeG3Peer struct {
	id      uint64
	conn    net.Conn
	writeMu sync.Mutex
}

func (p *runtimeG3Peer) send(envelope runtimeG3Envelope) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return json.NewEncoder(p.conn).Encode(envelope)
}

// runtimeG3Broker is a deterministic localhost relay. The connection's hello
// identity is the authenticated transport identity; a wire SenderID is never
// trusted by the relay or by the receiving P2PTransport.
type runtimeG3Broker struct {
	t        *testing.T
	listener net.Listener
	addr     string
	members  []uint64

	mu      sync.Mutex
	peers   map[uint64]*runtimeG3Peer
	events  chan runtimeG3Envelope
	history []runtimeG3Frame
	seq     uint64

	silence           map[uint64]bool
	dropType          gbc.MsgType
	dropRemain        int
	dropped           int
	delayType         gbc.MsgType
	delay             time.Duration
	delayed           int
	reorderType       gbc.MsgType
	reorderPending    *runtimeG3Frame
	reordered         int
	equivocateFrom    uint64
	equivocatePayload []byte
	equivocatePending bool
	equivocations     int
	replays           int
	spoofs            int
	stop              chan struct{}
	wg                sync.WaitGroup
}

func newRuntimeG3Broker(t *testing.T, members []uint64) *runtimeG3Broker {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &runtimeG3Broker{
		t: t, listener: listener, addr: listener.Addr().String(),
		members: append([]uint64(nil), members...), peers: make(map[uint64]*runtimeG3Peer),
		events: make(chan runtimeG3Envelope, 512), silence: make(map[uint64]bool),
		stop: make(chan struct{}),
	}
	b.wg.Add(1)
	go b.acceptLoop()
	return b
}

func (b *runtimeG3Broker) close() {
	select {
	case <-b.stop:
		return
	default:
		close(b.stop)
	}
	_ = b.listener.Close()
	b.mu.Lock()
	peers := make([]*runtimeG3Peer, 0, len(b.peers))
	for _, peer := range b.peers {
		peers = append(peers, peer)
	}
	b.mu.Unlock()
	for _, peer := range peers {
		_ = peer.conn.Close()
	}
	b.wg.Wait()
}

func (b *runtimeG3Broker) acceptLoop() {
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

func (b *runtimeG3Broker) serveConn(conn net.Conn) {
	defer b.wg.Done()
	decoder := json.NewDecoder(bufio.NewReader(conn))
	var hello runtimeG3Envelope
	if err := decoder.Decode(&hello); err != nil || hello.Kind != "hello" || !b.isMember(hello.NodeID) {
		_ = conn.Close()
		return
	}
	peer := &runtimeG3Peer{id: hello.NodeID, conn: conn}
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
		var envelope runtimeG3Envelope
		if err := decoder.Decode(&envelope); err != nil {
			return
		}
		switch envelope.Kind {
		case "publish":
			b.publish(peer.id, envelope.Data)
		case "send":
			b.admit(runtimeG3Frame{from: peer.id, to: envelope.To, data: append([]byte(nil), envelope.Data...), typ: runtimeG3WireType(envelope.Data)})
		case "event":
			if envelope.NodeID == peer.id {
				select {
				case b.events <- envelope:
				default:
					b.t.Fatalf("runtime G3 event channel is full")
				}
			}
		}
	}
}

func (b *runtimeG3Broker) isMember(id uint64) bool {
	for _, member := range b.members {
		if member == id {
			return true
		}
	}
	return false
}

func runtimeG3WireType(data []byte) gbc.MsgType {
	var wire gbc.WireMessage
	if err := json.Unmarshal(data, &wire); err != nil {
		return 0
	}
	return wire.Type
}

func (b *runtimeG3Broker) publish(from uint64, data []byte) {
	b.mu.Lock()
	equivocate := b.equivocatePending && b.equivocateFrom == from && runtimeG3WireType(data) == gbc.MsgPropose
	if equivocate {
		b.equivocatePending = false
		b.equivocations++
	}
	equivocationPayload := append([]byte(nil), b.equivocatePayload...)
	b.mu.Unlock()
	for index, to := range b.members {
		if to == from {
			continue
		}
		frameData := append([]byte(nil), data...)
		// Preserve the first recipient's original proposal and mutate every
		// other recipient.  With the proposer itself, this leaves only two
		// nodes on either branch of a four-member quorum.
		if equivocate && index != 0 {
			frameData = runtimeG3MutateProposalPayload(frameData, equivocationPayload)
		}
		b.admit(runtimeG3Frame{from: from, to: to, data: frameData, typ: runtimeG3WireType(frameData)})
	}
}

func runtimeG3MutateProposalPayload(data, payload []byte) []byte {
	var wire gbc.WireMessage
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

func (b *runtimeG3Broker) admit(frame runtimeG3Frame) {
	b.mu.Lock()
	b.seq++
	frame.sequence = b.seq
	b.history = append(b.history, runtimeG3CloneFrame(frame))
	if b.silence[frame.from] {
		b.mu.Unlock()
		return
	}
	if b.dropRemain > 0 && frame.typ == b.dropType {
		b.dropRemain--
		frame.dropped = true
		b.dropped++
		b.mu.Unlock()
		return
	}
	if b.reorderType != 0 && frame.typ == b.reorderType {
		if b.reorderPending == nil {
			pending := runtimeG3CloneFrame(frame)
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
	delay := time.Duration(0)
	if b.delayType != 0 && frame.typ == b.delayType {
		delay = b.delay
		b.delayed++
	}
	b.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	b.sendFrame(frame)
}

func runtimeG3CloneFrame(frame runtimeG3Frame) runtimeG3Frame {
	frame.data = append([]byte(nil), frame.data...)
	return frame
}

func (b *runtimeG3Broker) sendFrame(frame runtimeG3Frame) {
	b.mu.Lock()
	peer := b.peers[frame.to]
	b.mu.Unlock()
	if peer == nil {
		return
	}
	_ = peer.send(runtimeG3Envelope{Kind: "frame", PeerID: frame.from, Data: append([]byte(nil), frame.data...)})
}

func (b *runtimeG3Broker) setSilence(nodeID uint64, enabled bool) {
	b.mu.Lock()
	b.silence[nodeID] = enabled
	b.mu.Unlock()
}

func (b *runtimeG3Broker) setDrop(typ gbc.MsgType, count int) {
	b.mu.Lock()
	b.dropType, b.dropRemain = typ, count
	b.mu.Unlock()
}

func (b *runtimeG3Broker) setDelay(typ gbc.MsgType, delay time.Duration) {
	b.mu.Lock()
	b.delayType, b.delay = typ, delay
	b.mu.Unlock()
}

func (b *runtimeG3Broker) setReorder(typ gbc.MsgType) {
	b.mu.Lock()
	b.reorderType = typ
	b.reorderPending = nil
	b.mu.Unlock()
}

func (b *runtimeG3Broker) flushReorder() {
	b.mu.Lock()
	pending := b.reorderPending
	b.reorderPending = nil
	b.mu.Unlock()
	if pending != nil {
		b.sendFrame(*pending)
	}
}

func (b *runtimeG3Broker) clearFaults() {
	b.flushReorder()
	b.mu.Lock()
	b.silence = make(map[uint64]bool)
	b.dropType, b.dropRemain = 0, 0
	b.delayType, b.delay = 0, 0
	b.reorderType = 0
	b.mu.Unlock()
}

func (b *runtimeG3Broker) setEquivocation(from uint64, payload []byte) {
	b.mu.Lock()
	b.equivocateFrom, b.equivocatePayload, b.equivocatePending = from, append([]byte(nil), payload...), true
	b.mu.Unlock()
}

func (b *runtimeG3Broker) replayLast(typ gbc.MsgType, to uint64) bool {
	b.mu.Lock()
	var replay *runtimeG3Frame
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

func (b *runtimeG3Broker) injectSpoof(transportPeer, claimedSender, to uint64) {
	wire := gbc.WireMessage{
		Type: gbc.MsgPropose, SenderID: claimedSender, TargetID: to,
		Entry: &gbc.WireEntry{Height: 1, View: 0, DeploymentVersion: runtimeG3DeploymentVersion,
			Epoch: runtimeG3Epoch, Type: gbc.EntryCheckpoint, Payload: []byte("spoofed"),
			CommitteeVersion: 0, Lane: gbc.GBCLane},
	}
	data, _ := json.Marshal(wire)
	b.mu.Lock()
	b.spoofs++
	b.mu.Unlock()
	b.sendFrame(runtimeG3Frame{from: transportPeer, to: to, typ: gbc.MsgPropose, data: data})
}

func (b *runtimeG3Broker) sendControl(nodeID uint64, envelope runtimeG3Envelope) error {
	b.mu.Lock()
	peer := b.peers[nodeID]
	b.mu.Unlock()
	if peer == nil {
		return fmt.Errorf("runtime G3 worker %d is not connected", nodeID)
	}
	envelope.Kind = "control"
	return peer.send(envelope)
}

func (b *runtimeG3Broker) waitEvent(nodeID uint64, op string, timeout time.Duration) (runtimeG3Envelope, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case event := <-b.events:
			if event.NodeID == nodeID && event.Op == op {
				return event, nil
			}
		case <-timer.C:
			return runtimeG3Envelope{}, fmt.Errorf("timed out waiting for runtime G3 worker %d event %q", nodeID, op)
		}
	}
}

type runtimeG3Worker struct {
	id       uint64
	store    string
	cmd      *exec.Cmd
	stderr   bytes.Buffer
	waitDone chan struct{}
	waitOnce sync.Once
	killOnce sync.Once
}

func startRuntimeG3Worker(t *testing.T, broker *runtimeG3Broker, nodeID uint64, storePath, seedPath string) *runtimeG3Worker {
	return startRuntimeG3WorkerMode(t, broker, nodeID, storePath, seedPath, false)
}

func startRuntimeG3WorkerMode(t *testing.T, broker *runtimeG3Broker, nodeID uint64, storePath, seedPath string, failProvider bool) *runtimeG3Worker {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRuntimeG3CertifiedLocalhostSubprocessFaultHarness$", "-test.v=false")
	env := append(os.Environ(),
		runtimeG3WorkerEnv+"=1",
		runtimeG3WorkerNodeEnv+"="+strconv.FormatUint(nodeID, 10),
		runtimeG3WorkerAddrEnv+"="+broker.addr,
		runtimeG3WorkerStoreEnv+"="+storePath,
		runtimeG3WorkerSeedEnv+"="+seedPath,
	)
	if failProvider {
		env = append(env, runtimeG3WorkerFailEnv+"=1")
	}
	cmd.Env = env
	worker := &runtimeG3Worker{id: nodeID, store: storePath, cmd: cmd, waitDone: make(chan struct{})}
	cmd.Stderr = &worker.stderr
	cmd.Stdout = &worker.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start runtime G3 worker %d: %v", nodeID, err)
	}
	worker.startWaiter()
	if _, err := broker.waitEvent(nodeID, "ready", 8*time.Second); err != nil {
		worker.kill()
		t.Fatalf("runtime G3 worker %d did not become ready: %v; stderr=%s", nodeID, err, worker.stderr.String())
	}
	return worker
}

// startWaiter establishes the single owner of exec.Cmd.Wait.  The parent may
// concurrently request a graceful stop and a kill timeout, so those paths
// signal the process and wait on this channel instead of calling Wait again.
func (w *runtimeG3Worker) startWaiter() {
	if w == nil || w.cmd == nil || w.waitDone == nil {
		return
	}
	w.waitOnce.Do(func() {
		go func() {
			_ = w.cmd.Wait()
			close(w.waitDone)
		}()
	})
}

func (w *runtimeG3Worker) kill() {
	if w == nil || w.cmd == nil || w.waitDone == nil {
		return
	}
	w.killOnce.Do(func() {
		if w.cmd.Process != nil {
			_ = w.cmd.Process.Kill()
		}
	})
	<-w.waitDone
}

func (w *runtimeG3Worker) stop(broker *runtimeG3Broker) {
	if w == nil || w.cmd == nil || w.waitDone == nil {
		return
	}
	_ = broker.sendControl(w.id, runtimeG3Envelope{Op: "shutdown"})
	_, _ = broker.waitEvent(w.id, "shutdown-result", 3*time.Second)
	select {
	case <-w.waitDone:
	case <-time.After(3 * time.Second):
		w.kill()
	}
}

func runtimeG3Command(broker *runtimeG3Broker, workerID uint64, op string, data []byte) (runtimeG3Envelope, error) {
	if err := broker.sendControl(workerID, runtimeG3Envelope{Op: op, Data: append([]byte(nil), data...)}); err != nil {
		return runtimeG3Envelope{}, err
	}
	event, err := broker.waitEvent(workerID, op+"-result", 8*time.Second)
	if err != nil {
		return runtimeG3Envelope{}, err
	}
	if event.Error != "" {
		return event, errors.New(event.Error)
	}
	return event, nil
}

func runtimeG3WaitStatus(t *testing.T, broker *runtimeG3Broker, workers map[uint64]*runtimeG3Worker, height, committeeVersion uint64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		all := true
		for id := range workers {
			event, err := runtimeG3Command(broker, id, "status", nil)
			if err != nil {
				t.Fatalf("runtime G3 status worker %d: %v", id, err)
			}
			if event.Height != height || event.CommitteeVersion != committeeVersion {
				all = false
			}
		}
		if all {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("runtime G3 workers did not converge to height=%d committee=%d", height, committeeVersion)
}

func stopRuntimeG3Workers(broker *runtimeG3Broker, workers map[uint64]*runtimeG3Worker) {
	for _, worker := range workers {
		worker.stop(broker)
	}
}

// TestRuntimeG3CertifiedLocalhostSubprocessFaultHarness is both the parent and
// subprocess entry point for the certified localhost harness.  A worker is
// selected only through the private environment variable set by the parent;
// the production runtime APIs are otherwise exercised unchanged.
func TestRuntimeG3CertifiedLocalhostSubprocessFaultHarness(t *testing.T) {
	if os.Getenv(runtimeG3WorkerEnv) == "1" {
		runRuntimeG3Worker(t)
		return
	}

	fixture := runtimeG3RotationFixture(t)
	seedPath := filepath.Join(t.TempDir(), "certified-rotation-seeds.json")
	seedBytes, err := json.Marshal(fixture.certifiedSeeds)
	if err != nil {
		t.Fatalf("marshal certified authority seed bundle: %v", err)
	}
	if err := os.WriteFile(seedPath, seedBytes, 0o600); err != nil {
		t.Fatalf("write certified authority seed bundle: %v", err)
	}

	members := append([]uint64(nil), fixture.committee.MemberIDs...)
	broker := newRuntimeG3Broker(t, members)
	defer broker.close()
	storeRoot := t.TempDir()
	workers := make(map[uint64]*runtimeG3Worker, len(members))
	defer stopRuntimeG3Workers(broker, workers)
	for _, nodeID := range members {
		workers[nodeID] = startRuntimeG3Worker(t, broker, nodeID,
			filepath.Join(storeRoot, fmt.Sprintf("node-%d.state.jsonl", nodeID)), seedPath)
	}

	// Each worker has initialized a durable genesis state and has installed the
	// old-domain authority seeds before any candidate rotation is accepted.
	runtimeG3WaitStatus(t, broker, workers, 1, fixture.committee.Version, 8*time.Second)
	for _, nodeID := range members {
		status, statusErr := runtimeG3Command(broker, nodeID, "status", nil)
		if statusErr != nil {
			t.Fatalf("genesis status worker %d: %v", nodeID, statusErr)
		}
		if status.AuthoritySeeds != len(fixture.certifiedSeeds) || status.AuthorityRecords != 0 || !status.Member {
			t.Fatalf("worker %d did not initialize certified genesis state: %+v", nodeID, status)
		}
	}

	// The first metadata entry is a certified rotation.  Node 1 is the
	// canonical proposer for height 1 under the production round-robin rule.
	if _, err := runtimeG3Command(broker, 1, "rotate", nil); err != nil {
		t.Fatalf("certified rotation: %v", err)
	}
	runtimeG3WaitStatus(t, broker, workers, 2, fixture.nextCommittee.Version, 12*time.Second)
	for _, nodeID := range members {
		status, statusErr := runtimeG3Command(broker, nodeID, "status", nil)
		if statusErr != nil {
			t.Fatalf("post-rotation status worker %d: %v", nodeID, statusErr)
		}
		if status.AuthoritySeeds != len(fixture.certifiedSeeds) || status.AuthorityRecords != len(members) ||
			!status.Member || status.OldVoting {
			t.Fatalf("worker %d did not fence old voting key and persist rotation authority: %+v", nodeID, status)
		}
	}
	// Kill and reopen one member on the same durable path before exercising the
	// successor domain.  A fresh path would only test process startup; this
	// checks that the committed rotation and old-key fence are reconstructed.
	rotationStore := workers[2].store
	workers[2].kill()
	workers[2] = startRuntimeG3Worker(t, broker, 2, rotationStore, seedPath)
	restartedStatus, restartErr := runtimeG3Command(broker, 2, "status", nil)
	if restartErr != nil || restartedStatus.Height != 2 || restartedStatus.CommitteeVersion != fixture.nextCommittee.Version ||
		restartedStatus.OldVoting {
		t.Fatalf("worker 2 restart did not restore certified successor state: status=%+v err=%v", restartedStatus, restartErr)
	}

	// A successor-domain proposal proves that the process did not merely
	// install a committee record: the provider supplied the new signer and the
	// full committee accepted a new-domain entry.
	if _, err := runtimeG3Command(broker, 2, "propose", []byte("successor-domain-entry")); err != nil {
		t.Fatalf("successor-domain proposal: %v", err)
	}
	runtimeG3WaitStatus(t, broker, workers, 3, fixture.nextCommittee.Version, 10*time.Second)

	// Silence one non-proposer.  Three honest members still form the n-f
	// quorum, and no uncertified fallback path is allowed.
	broker.setSilence(2, true)
	if _, err := runtimeG3Command(broker, 3, "propose", []byte("silenced-peer")); err != nil {
		t.Fatalf("proposal with silenced peer: %v", err)
	}
	broker.clearFaults()
	runtimeG3WaitStatus(t, broker, workers, 4, fixture.nextCommittee.Version, 10*time.Second)

	// Delay, drop, and reorder are applied to production wire frames rather
	// than to in-process Message values.
	broker.setDelay(gbc.MsgAttest, 50*time.Millisecond)
	if _, err := runtimeG3Command(broker, 0, "propose", []byte("delayed-attestations")); err != nil {
		t.Fatalf("proposal with delayed attestations: %v", err)
	}
	broker.clearFaults()
	runtimeG3WaitStatus(t, broker, workers, 5, fixture.nextCommittee.Version, 10*time.Second)

	broker.setDrop(gbc.MsgAttest, 1)
	if _, err := runtimeG3Command(broker, 1, "propose", []byte("dropped-attestation")); err != nil {
		t.Fatalf("proposal with dropped attestation: %v", err)
	}
	broker.clearFaults()
	runtimeG3WaitStatus(t, broker, workers, 6, fixture.nextCommittee.Version, 10*time.Second)

	broker.setReorder(gbc.MsgPropose)
	if _, err := runtimeG3Command(broker, 2, "propose", []byte("reordered-proposal")); err != nil {
		t.Fatalf("proposal with reordered frames: %v", err)
	}
	broker.clearFaults()
	runtimeG3WaitStatus(t, broker, workers, 7, fixture.nextCommittee.Version, 10*time.Second)

	if !broker.replayLast(gbc.MsgCommitted, 2) {
		t.Fatal("relay did not retain a committed frame for replay")
	}
	time.Sleep(150 * time.Millisecond)
	runtimeG3WaitStatus(t, broker, workers, 7, fixture.nextCommittee.Version, 3*time.Second)

	// Inject a frame whose transport-owned peer is 1 while the wire claims
	// sender 2.  P2PTransport must reject it before the Node observes it.
	broker.injectSpoof(1, 2, 0)
	time.Sleep(150 * time.Millisecond)
	runtimeG3WaitStatus(t, broker, workers, 7, fixture.nextCommittee.Version, 3*time.Second)

	// Equivocate at the next height.  The relay gives the odd recipients a
	// different payload without re-signing it; no honest node may commit the
	// forged branch.  The proposer is intentionally last because the failed
	// proposal leaves a durable prepare fence at that height.
	broker.setEquivocation(3, []byte("equivocation-b"))
	if _, err := runtimeG3Command(broker, 3, "propose", []byte("equivocation-a")); err == nil {
		t.Fatal("equivocating proposal unexpectedly obtained a quorum commit")
	}
	time.Sleep(150 * time.Millisecond)
	for _, nodeID := range members {
		status, statusErr := runtimeG3Command(broker, nodeID, "status", nil)
		if statusErr != nil {
			t.Fatalf("equivocation status worker %d: %v", nodeID, statusErr)
		}
		if status.Height != 7 || status.LastPayload == nil || !bytes.Equal(status.LastPayload, []byte("reordered-proposal")) {
			t.Fatalf("equivocation changed worker %d committed prefix: %+v", nodeID, status)
		}
	}

	broker.mu.Lock()
	dropped, delayed, reordered, replays, equivocations, spoofs := broker.dropped, broker.delayed, broker.reordered, broker.replays, broker.equivocations, broker.spoofs
	broker.mu.Unlock()
	if dropped == 0 || delayed == 0 || reordered == 0 || replays == 0 || equivocations == 0 || spoofs == 0 {
		t.Fatalf("fault matrix was not exercised: drop=%d delay=%d reorder=%d replay=%d equivocation=%d spoof=%d", dropped, delayed, reordered, replays, equivocations, spoofs)
	}

	// A separate worker with a provider that refuses successor-domain signing
	// must fail before broadcasting or mutating its durable bytes.
	failureBroker := newRuntimeG3Broker(t, members)
	defer failureBroker.close()
	failureWorker := startRuntimeG3WorkerMode(t, failureBroker, 1,
		filepath.Join(t.TempDir(), "provider-failure.state.jsonl"), seedPath, true)
	defer failureWorker.stop(failureBroker)
	failure, failureErr := runtimeG3Command(failureBroker, 1, "provider-failure", nil)
	if failureErr == nil || !failure.ProviderFailed || !failure.DurableEqual {
		t.Fatalf("successor signer-provider failure did not fail closed without durable mutation: event=%+v err=%v", failure, failureErr)
	}
}

// runRuntimeG3Worker is the child-process entry point for the certified
// localhost harness.  The child deliberately constructs the same production
// P2PTransport/Node/FileNodeStateStore path used by the runtime; only the
// network adapter is test-owned so the parent can inject deterministic faults.
func runRuntimeG3Worker(t *testing.T) {
	t.Helper()
	nodeID, err := strconv.ParseUint(os.Getenv(runtimeG3WorkerNodeEnv), 10, 64)
	if err != nil {
		t.Fatalf("parse runtime G3 worker node id: %v", err)
	}
	storePath := os.Getenv(runtimeG3WorkerStoreEnv)
	if storePath == "" {
		t.Fatal("runtime G3 worker store path is empty")
	}
	seedPath := os.Getenv(runtimeG3WorkerSeedEnv)
	if seedPath == "" {
		t.Fatal("runtime G3 worker certified seed path is empty")
	}

	network, err := newRuntimeG3TCPNetwork(nodeID, os.Getenv(runtimeG3WorkerAddrEnv))
	if err != nil {
		t.Fatalf("connect runtime G3 worker network: %v", err)
	}
	defer network.Close()

	fixture := runtimeG3RotationFixture(t)
	certifiedSeeds, err := loadRuntimeCertifiedRotationAuthoritySeeds(seedPath)
	if err != nil {
		t.Fatalf("load runtime G3 certified authority seeds: %v", err)
	}
	if len(certifiedSeeds) != len(fixture.certifiedSeeds) {
		t.Fatalf("runtime G3 certified seed count=%d, want %d", len(certifiedSeeds), len(fixture.certifiedSeeds))
	}

	store, err := gbc.NewFileNodeStateStore(storePath)
	if err != nil {
		t.Fatalf("open runtime G3 durable state store: %v", err)
	}
	committee := fixture.committee
	authorityPublic, ok := fixture.authority.Public().(ed25519.PublicKey)
	if !ok || len(authorityPublic) != ed25519.PublicKeySize {
		t.Fatal("runtime G3 authority key has an invalid public key")
	}
	// The deployment authority is needed for epoch-key certificate validation;
	// committee member keys authenticate the old-domain witness quorum.
	registry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{
		"deployment-ca": append(ed25519.PublicKey(nil), authorityPublic...),
	})
	for identityID, publicKey := range committee.PublicKeys {
		if err := registry.InstallGenesis(identityID, fixture.oldDomain, ed25519.PublicKey(publicKey)); err != nil {
			t.Fatalf("install runtime G3 old-domain key %d: %v", identityID, err)
		}
	}
	oldKey, ok := fixture.oldPrivate[nodeID]
	if !ok {
		t.Fatalf("runtime G3 worker %d has no old-domain private key", nodeID)
	}
	oldSigner, err := ebcrypto.NewEd25519ConsensusSigner(nodeID, fixture.oldDomain, oldKey)
	if err != nil {
		t.Fatalf("construct runtime G3 old-domain signer: %v", err)
	}
	failProvider := os.Getenv(runtimeG3WorkerFailEnv) == "1"
	successorProvider := ebcrypto.ConsensusSignerProviderFunc(func(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
		if identityID != nodeID {
			return nil, fmt.Errorf("runtime G3 signer provider cannot serve identity %d", identityID)
		}
		if failProvider && domain.Equal(fixture.newDomain) {
			return nil, errors.New("runtime G3 successor signer provider failure")
		}
		var privateKey ed25519.PrivateKey
		switch {
		case domain.Equal(fixture.oldDomain):
			privateKey = fixture.oldPrivate[identityID]
		case domain.Equal(fixture.newDomain):
			privateKey = fixture.newPrivate[identityID]
		default:
			return nil, fmt.Errorf("runtime G3 signer provider does not recognize domain %+v", domain)
		}
		if len(privateKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("runtime G3 signer provider has no private key for identity %d", identityID)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, domain, privateKey)
		if signerErr != nil {
			return nil, signerErr
		}
		if !bytes.Equal(signer.PublicKey(), expectedPublicKey) {
			return nil, fmt.Errorf("runtime G3 signer provider key mismatch for identity %d", identityID)
		}
		return signer, nil
	})

	transport, err := gbc.NewP2PTransport(gbc.P2PTransportConfig{
		NodeID: nodeID, PeerIDs: append([]uint64(nil), committee.MemberIDs...),
		Network: network, InboxBuffer: 256,
	})
	if err != nil {
		t.Fatalf("construct runtime G3 P2P transport: %v", err)
	}
	node, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{
		NodeID:                       nodeID,
		NumMembers:                   len(committee.MemberIDs),
		MemberIDs:                    append([]uint64(nil), committee.MemberIDs...),
		DeploymentVersion:            runtimeG3DeploymentVersion,
		ConsensusSigner:              oldSigner,
		SuccessorSignerProvider:      successorProvider,
		KeyRegistry:                  registry,
		RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider:   gbc.NewDurableStateSyncAuthorityProvider(store),
		Committee:                    &committee,
		Epoch:                        runtimeG3Epoch,
		SyncMaxEntries:               16,
		SyncMaxBytes:                 1 << 20,
		SyncRequestsPerSecond:        16,
		SyncRequestTimeout:           time.Second,
	}, transport, store)
	if err != nil {
		t.Fatalf("construct runtime G3 certified node: %v", err)
	}
	// This is the production runtime installer boundary: the worker does not
	// convert the certified envelopes into raw seeds before appending them.
	if err := installRuntimeCertifiedRotationAuthoritySeedsWithStore(node, store, certifiedSeeds); err != nil {
		t.Fatalf("install runtime G3 certified authority seeds: %v", err)
	}

	node.Start()
	defer node.Stop()
	if err := network.send(runtimeG3Envelope{Kind: "event", NodeID: nodeID, Op: "ready"}); err != nil {
		t.Fatalf("announce runtime G3 worker readiness: %v", err)
	}

	for command := range network.controls {
		switch command.Op {
		case "status":
			runtimeG3WorkerStatus(network, node, store, registry, fixture, nodeID)
		case "propose":
			height, _, commandErr := node.ProposeAndWait(gbc.EntryCheckpoint, command.Data, 8*time.Second)
			runtimeG3WorkerResult(network, nodeID, "propose-result", height, commandErr)
		case "rotate":
			height, _, commandErr := node.ProposeCertifiedCommitteeRotation(
				fixture.nextCommittee.MemberIDs, fixture.nextCommittee.Faults, fixture.newPublic,
				fixture.epochKeys, nil, fixture.stateSync, 8*time.Second)
			runtimeG3WorkerResult(network, nodeID, "rotate-result", height, commandErr)
		case "provider-failure":
			before, readErr := os.ReadFile(storePath)
			_, _, commandErr := node.ProposeCertifiedCommitteeRotation(
				fixture.nextCommittee.MemberIDs, fixture.nextCommittee.Faults, fixture.newPublic,
				fixture.epochKeys, nil, fixture.stateSync, 3*time.Second)
			after, afterErr := os.ReadFile(storePath)
			result := runtimeG3Envelope{Kind: "event", NodeID: nodeID, Op: "provider-failure-result", ProviderFailed: commandErr != nil}
			result.DurableEqual = readErr == nil && afterErr == nil && bytes.Equal(before, after)
			if readErr != nil {
				result.Error = fmt.Sprintf("read durable state before provider failure: %v", readErr)
			} else if afterErr != nil {
				result.Error = fmt.Sprintf("read durable state after provider failure: %v", afterErr)
			} else if commandErr == nil {
				result.Error = "successor signer provider failure unexpectedly succeeded"
			} else {
				result.Error = commandErr.Error()
			}
			_ = network.send(result)
		case "shutdown":
			status := runtimeG3CurrentStatus(node, store, registry, fixture, nodeID)
			status.Kind, status.NodeID, status.Op = "event", nodeID, "shutdown-result"
			_ = network.send(status)
			return
		}
	}
}

func runtimeG3WorkerResult(network *runtimeG3TCPNetwork, nodeID uint64, op string, height uint64, err error) {
	result := runtimeG3Envelope{Kind: "event", NodeID: nodeID, Op: op, Height: height}
	if err != nil {
		result.Error = err.Error()
	}
	_ = network.send(result)
}

func runtimeG3WorkerStatus(network *runtimeG3TCPNetwork, node *gbc.Node, store gbc.NodeStateStore, registry *ebcrypto.KeyRegistry, fixture runtimeG3RotationFixtureData, nodeID uint64) {
	status := runtimeG3CurrentStatus(node, store, registry, fixture, nodeID)
	status.Kind, status.NodeID, status.Op = "event", nodeID, "status-result"
	_ = network.send(status)
}

func runtimeG3CurrentStatus(node *gbc.Node, store gbc.NodeStateStore, registry *ebcrypto.KeyRegistry, fixture runtimeG3RotationFixtureData, nodeID uint64) runtimeG3Envelope {
	status := runtimeG3Envelope{Height: node.Log().Height(), Member: node.IsCommitteeMember(), OldVoting: registry.CanVote(nodeID, fixture.oldDomain), ViewChangeFrozen: node.ViewChangeFrozen()}
	if committee, ok := node.CommitteeConfig(); ok {
		status.CommitteeVersion = committee.Version
	}
	if state, err := store.Load(); err != nil {
		status.Error = fmt.Sprintf("load runtime G3 durable state: %v", err)
	} else if state != nil {
		status.AuthoritySeeds = len(state.RotationAuthoritySeeds)
		status.AuthorityRecords = len(state.RotationAuthorityRecords)
	}
	entries := node.Log().Entries()
	if len(entries) > 0 {
		status.LastPayload = append([]byte(nil), entries[len(entries)-1].Payload...)
	}
	return status
}

// runtimeG3TCPNetwork is a test-only authenticated P2PNetwork adapter. The
// production P2PTransport still owns wire serialization and ingress checks;
// this adapter only carries frames to the deterministic parent relay.
type runtimeG3TCPNetwork struct {
	nodeID   uint64
	conn     net.Conn
	writeMu  sync.Mutex
	frameCh  chan gbc.AuthenticatedP2PMessage
	legacyCh chan []byte
	controls chan runtimeG3Envelope
	closed   chan struct{}
	once     sync.Once
}

var _ gbc.AuthenticatedP2PNetwork = (*runtimeG3TCPNetwork)(nil)

func newRuntimeG3TCPNetwork(nodeID uint64, address string) (*runtimeG3TCPNetwork, error) {
	if address == "" {
		return nil, errors.New("runtime G3 relay address is empty")
	}
	conn, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		return nil, err
	}
	network := &runtimeG3TCPNetwork{
		nodeID: nodeID, conn: conn,
		frameCh: make(chan gbc.AuthenticatedP2PMessage, 256), legacyCh: make(chan []byte, 256),
		controls: make(chan runtimeG3Envelope, 64), closed: make(chan struct{}),
	}
	go network.readLoop()
	if err := network.send(runtimeG3Envelope{Kind: "hello", NodeID: nodeID}); err != nil {
		network.Close()
		return nil, err
	}
	return network, nil
}

func (n *runtimeG3TCPNetwork) send(envelope runtimeG3Envelope) error {
	n.writeMu.Lock()
	defer n.writeMu.Unlock()
	return json.NewEncoder(n.conn).Encode(envelope)
}

func (n *runtimeG3TCPNetwork) readLoop() {
	decoder := json.NewDecoder(bufio.NewReader(n.conn))
	for {
		var envelope runtimeG3Envelope
		if err := decoder.Decode(&envelope); err != nil {
			break
		}
		switch envelope.Kind {
		case "frame":
			select {
			case n.frameCh <- gbc.AuthenticatedP2PMessage{PeerID: envelope.PeerID, Data: append([]byte(nil), envelope.Data...)}:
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

func (n *runtimeG3TCPNetwork) PublishToTopic(_ string, data []byte) error {
	select {
	case <-n.closed:
		return errors.New("runtime G3 TCP network is closed")
	default:
	}
	return n.send(runtimeG3Envelope{Kind: "publish", NodeID: n.nodeID, Data: append([]byte(nil), data...)})
}

func (n *runtimeG3TCPNetwork) SubscribeToTopic(_ string, _ int) (<-chan []byte, error) {
	return n.legacyCh, nil
}

func (n *runtimeG3TCPNetwork) SubscribeToTopicWithPeer(_ string, _ int) (<-chan gbc.AuthenticatedP2PMessage, error) {
	return n.frameCh, nil
}

func (n *runtimeG3TCPNetwork) SendDirect(peerID uint64, data []byte) error {
	select {
	case <-n.closed:
		return errors.New("runtime G3 TCP network is closed")
	default:
	}
	return n.send(runtimeG3Envelope{Kind: "send", NodeID: n.nodeID, To: peerID, Data: append([]byte(nil), data...)})
}

func (n *runtimeG3TCPNetwork) Close() {
	if n == nil {
		return
	}
	n.once.Do(func() {
		close(n.closed)
		_ = n.conn.Close()
	})
}

const (
	runtimeG3DeploymentVersion uint64 = 91
	runtimeG3Epoch             uint64 = 17
)

type runtimeG3RotationFixtureData struct {
	committee      gbc.GBCCommitteeConfig
	nextCommittee  gbc.GBCCommitteeConfig
	oldDomain      types.SigningDomain
	newDomain      types.SigningDomain
	oldPrivate     map[uint64]ed25519.PrivateKey
	newPrivate     map[uint64]ed25519.PrivateKey
	newPublic      map[uint64]ed25519.PublicKey
	authority      ed25519.PrivateKey
	certifiedSeeds []gbc.CertifiedRotationAuthoritySeedV1
	epochKeys      []types.EpochKeyCertificate
	stateSync      []types.StateSyncCertificate
}

func runtimeG3Digest(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return append([]byte(nil), digest[:]...)
}

func runtimeG3PrivateKey(label string, id uint64) ed25519.PrivateKey {
	digest := sha256.Sum256([]byte(fmt.Sprintf("runtime-g3/%s/%d", label, id)))
	return ed25519.NewKeyFromSeed(digest[:])
}

func runtimeG3AuthorityKey() ed25519.PrivateKey {
	digest := sha256.Sum256([]byte("runtime-g3/deployment-authority"))
	return ed25519.NewKeyFromSeed(digest[:])
}

func runtimeG3RotationFixture(t *testing.T) runtimeG3RotationFixtureData {
	t.Helper()
	members := []uint64{0, 1, 2, 3}
	committee, err := gbc.NewGenesisCommitteeConfig(members, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := gbc.NewCommitteeConfig(committee.Version+1, members, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: runtimeG3DeploymentVersion, ConfigID: committee.Version, Epoch: runtimeG3Epoch, Lane: gbc.GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: runtimeG3DeploymentVersion, ConfigID: nextCommittee.Version, Epoch: runtimeG3Epoch, Lane: gbc.GBCLane}
	oldPrivate := make(map[uint64]ed25519.PrivateKey, len(members))
	oldPublic := make(map[uint64][]byte, len(members))
	newPrivate := make(map[uint64]ed25519.PrivateKey, len(members))
	newPublic := make(map[uint64]ed25519.PublicKey, len(members))
	oldSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(members))
	newSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(members))
	for _, id := range members {
		oldKey := runtimeG3PrivateKey("old", id)
		oldPrivate[id] = oldKey
		oldPublic[id] = append([]byte(nil), oldKey.Public().(ed25519.PublicKey)...)
		oldSigner, signerErr := ebcrypto.NewEd25519ConsensusSigner(id, oldDomain, oldKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		oldSigners[id] = oldSigner

		newKey := runtimeG3PrivateKey("new", id)
		newPrivate[id] = newKey
		newPublic[id] = append(ed25519.PublicKey(nil), newKey.Public().(ed25519.PublicKey)...)
		newSigner, signerErr := ebcrypto.NewEd25519ConsensusSigner(id, newDomain, newKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		newSigners[id] = newSigner
	}
	if err := committee.SetPublicKeys(oldPublic); err != nil {
		t.Fatal(err)
	}
	_, predecessorPrefix, err := gbc.CommittedPrefixDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	stateRoot := runtimeG3Digest("state-root")
	snapshotDigest := runtimeG3Digest("snapshot-digest")
	committedBlockHash := runtimeG3Digest("committed-block")
	transitionDigest := runtimeG3Digest("transition-authority")
	qcDigest := runtimeG3Digest("authorization-qc")
	gbcDigest := runtimeG3Digest("gbc-anchor")
	authorityPrivate := runtimeG3AuthorityKey()
	stateSync := make([]types.StateSyncCertificate, 0, len(members))
	epochKeys := make([]types.EpochKeyCertificate, 0, len(members))
	contexts := make([]types.StateSyncAuthorityContextV2, 0, len(members))
	for _, target := range members {
		requestID := runtimeG3Digest(fmt.Sprintf("request-%d", target))
		context := types.StateSyncAuthorityContextV2{
			TransitionVersion: nextCommittee.Version, OldConfigID: committee.Version, NewConfigID: nextCommittee.Version,
			OldDomain: oldDomain, NewDomain: newDomain, TransitionDigest: append([]byte(nil), transitionDigest...),
			CommittedHeight: 0, CommittedBlockHash: append([]byte(nil), committedBlockHash...), StateRoot: append([]byte(nil), stateRoot...),
			SnapshotStart: 0, SnapshotEnd: 0, SnapshotDigest: append([]byte(nil), snapshotDigest...),
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefix[:]...), TargetIdentity: target,
			RequestID: append([]byte(nil), requestID...), OldMembers: append([]uint64(nil), members...), ExpectedQuorum: committee.Quorum,
		}
		statement, statementErr := context.CanonicalStatement()
		if statementErr != nil {
			t.Fatal(statementErr)
		}
		ackPayload, ackErr := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
		if ackErr != nil {
			t.Fatal(ackErr)
		}
		acknowledgement, ackErr := newSigners[target].Sign(types.SigningPurposeStateSyncAck, ackPayload)
		if ackErr != nil {
			t.Fatal(ackErr)
		}
		receipt, receiptErr := types.NewStateSyncReceiptV2(statement, acknowledgement, stateRoot, snapshotDigest, true)
		if receiptErr != nil {
			t.Fatal(receiptErr)
		}
		witnessPayload, witnessErr := types.StateSyncStatementV2SigningBytes(statement)
		if witnessErr != nil {
			t.Fatal(witnessErr)
		}
		witnesses := make([]types.DomainSignature, 0, committee.Quorum)
		for _, signerID := range members[:committee.Quorum] {
			signature, signErr := oldSigners[signerID].Sign(types.SigningPurposeStateSync, witnessPayload)
			if signErr != nil {
				t.Fatal(signErr)
			}
			witnesses = append(witnesses, signature)
		}
		certificate := types.StateSyncCertificate{V2: &types.StateSyncCertificateV2{
			Statement: statement, Quorum: committee.Quorum, TargetAcknowledgement: acknowledgement,
			Signatures: witnesses, Receipt: receipt,
		}}
		if err := types.ValidateStateSyncCertificateV2(certificate); err != nil {
			t.Fatal(err)
		}
		stateSync = append(stateSync, certificate)
		stateSyncDigest := types.StateSyncCertificateDigest(certificate)
		epochKey := types.EpochKeyCertificate{
			IdentityID: target, PublicKey: append([]byte(nil), newPublic[target]...), OldDomain: oldDomain, NewDomain: newDomain,
			RecoveryNonce: runtimeG3Digest(fmt.Sprintf("recovery-nonce-%d", target))[:16], StateSyncDigest: append([]byte(nil), stateSyncDigest[:]...),
			AuthorizationQCDigest: append([]byte(nil), qcDigest...), GBCDigest: append([]byte(nil), gbcDigest...), IssuerKeyID: "deployment-ca",
		}
		if err := types.SignEpochKeyCertificate(&epochKey, authorityPrivate); err != nil {
			t.Fatal(err)
		}
		epochKeys = append(epochKeys, epochKey)
		contexts = append(contexts, context)
	}
	record, err := gbc.NewCertifiedCommitteeRotationRecord(committee, members, 1, newPublic, 0, predecessorPrefix[:], epochKeys, nil, stateSync)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	entryDigest, err := gbc.EntryDigestForDomain(1, 0, gbc.EntryCommitteeRotation, payload, oldDomain)
	if err != nil {
		t.Fatal(err)
	}
	certifiedSeeds := make([]gbc.CertifiedRotationAuthoritySeedV1, 0, len(members))
	for index, target := range members {
		query := gbc.CommitteeRotationAuthorityQuery{
			EntryDigest: append([]byte(nil), entryDigest[:]...), EntryHeight: 1, PredecessorHeight: 0,
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefix[:]...), OldCommitteeVersion: committee.Version,
			NewCommitteeVersion: nextCommittee.Version, NewCommitteeDigest: append([]byte(nil), nextCommittee.GenesisDigest...), TargetIdentity: target,
		}
		seed, seedErr := gbc.PrepareRotationAuthoritySeedV1(query, contexts[index])
		if seedErr != nil {
			t.Fatal(seedErr)
		}
		seedBytes, seedErr := gbc.RotationAuthoritySeedV1SigningBytes(seed)
		if seedErr != nil {
			t.Fatal(seedErr)
		}
		seedSignatures := make([]types.DomainSignature, 0, committee.Quorum)
		for _, signerID := range members[:committee.Quorum] {
			signature, signErr := oldSigners[signerID].Sign(types.SigningPurposeRotationAuthoritySeed, seedBytes)
			if signErr != nil {
				t.Fatal(signErr)
			}
			seedSignatures = append(seedSignatures, signature)
		}
		certified, certErr := gbc.NewCertifiedRotationAuthoritySeedV1(seed, seedSignatures)
		if certErr != nil {
			t.Fatal(certErr)
		}
		certifiedSeeds = append(certifiedSeeds, certified)
	}
	return runtimeG3RotationFixtureData{
		committee: committee, nextCommittee: nextCommittee, oldDomain: oldDomain, newDomain: newDomain,
		oldPrivate: oldPrivate, newPrivate: newPrivate, newPublic: newPublic, authority: authorityPrivate,
		certifiedSeeds: certifiedSeeds, epochKeys: epochKeys, stateSync: stateSync,
	}
}
