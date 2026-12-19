package gbc

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"
)

// These test-only entry points are intentionally introduced before the
// fault-injection implementation.  The first run must fail for the missing
// harness behavior, not silently pass through the existing ChannelTransport
// tests.
func TestT4GBCFaultHarnessCoversReorderLossSilenceReplayAndRestart(t *testing.T) {
	for _, members := range []int{4, 5, 6, 7} {
		t.Run("members-"+itoaT4(members), func(t *testing.T) {
			h := newT4GBCFaultHarness(t, members)
			if err := h.runReorderLossSilenceReplayRestart(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestT4GBCFaultHarnessInvalidResponseRetainsPendingRequest(t *testing.T) {
	h := newT4GBCFaultHarness(t, 4)
	if err := h.runInvalidSyncResponse(); err != nil {
		t.Fatal(err)
	}
}

func TestT4GBCFaultHarnessRejectsSameHeightPayloadDigestConflict(t *testing.T) {
	for _, members := range []int{4, 7} {
		t.Run("members-"+itoaT4(members), func(t *testing.T) {
			h := newT4GBCFaultHarness(t, members)
			if err := h.runSameHeightConflict(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestT4GBCFaultHarnessBudgetAtMostFOnlyFreezes(t *testing.T) {
	for _, members := range []int{4, 5, 6, 7} {
		t.Run("members-"+itoaT4(members), func(t *testing.T) {
			h := newT4GBCFaultHarness(t, members)
			if err := h.runBudgetBoundFreeze(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestT4GBCFaultHarnessEquivocationCannotCreateConflictingCertificates(t *testing.T) {
	for _, members := range []int{4, 5, 6, 7} {
		t.Run("members-"+itoaT4(members), func(t *testing.T) {
			h := newT4GBCFaultHarness(t, members)
			if err := h.runEquivocation(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func itoaT4(value int) string {
	return strconv.Itoa(value)
}

// t4FaultFrame is a deterministic local wire frame.  It deliberately keeps
// the authenticated remote identity outside Message's signed payload, just as
// the production transport does.
type t4FaultFrame struct {
	sequence uint64
	from     uint64
	to       uint64
	message  Message
}

// t4FaultNetwork is a manual, single-threaded transport scheduler.  Faults
// are injected by changing queue admission or delivery order; no timing,
// goroutine scheduling, socket, or cloud dependency is involved.
type t4FaultNetwork struct {
	mu             sync.Mutex
	memberIDs      []uint64
	nodes          map[uint64]*Node
	frames         []t4FaultFrame
	history        []t4FaultFrame
	dropped        []t4FaultFrame
	nextSequence   uint64
	dropFrom       map[uint64]bool
	dropNextType   MsgType
	dropNextRemain int
}

type t4FaultTransport struct {
	network *t4FaultNetwork
	nodeID  uint64
	mu      sync.Mutex
	closed  bool
}

func (t *t4FaultTransport) Send(to uint64, msg Message) error {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return errors.New("t4 fault transport is closed")
	}
	msg.SenderID = t.nodeID
	t.network.enqueue(t.nodeID, to, msg)
	return nil
}

func (t *t4FaultTransport) Broadcast(msg Message) error {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return errors.New("t4 fault transport is closed")
	}
	msg.SenderID = t.nodeID
	for _, peerID := range t.network.memberIDs {
		if peerID != t.nodeID {
			t.network.enqueue(t.nodeID, peerID, msg)
		}
	}
	return nil
}

func (*t4FaultTransport) Receive() (Message, error) {
	return Message{}, errors.New("t4 fault transport is manually driven")
}

func (t *t4FaultTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	return nil
}

func (n *t4FaultNetwork) enqueue(from, to uint64, msg Message) {
	msg.RemotePeerID = from
	msg.RemotePeerAuthenticated = true
	frame := t4FaultFrame{from: from, to: to, message: cloneT4Message(msg)}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextSequence++
	frame.sequence = n.nextSequence
	n.history = append(n.history, cloneT4Frame(frame))
	if n.dropFrom[from] || (n.dropNextRemain > 0 && msg.Type == n.dropNextType) {
		if n.dropNextRemain > 0 && msg.Type == n.dropNextType {
			n.dropNextRemain--
		}
		n.dropped = append(n.dropped, cloneT4Frame(frame))
		return
	}
	n.frames = append(n.frames, frame)
}

func (n *t4FaultNetwork) inject(to, from uint64, msg Message) {
	msg.SenderID = from
	n.enqueue(from, to, msg)
}

func (n *t4FaultNetwork) popFrame(index int) (t4FaultFrame, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if index < 0 || index >= len(n.frames) {
		return t4FaultFrame{}, errors.New("t4 fault queue index is out of range")
	}
	frame := n.frames[index]
	n.frames = append(n.frames[:index], n.frames[index+1:]...)
	return frame, nil
}

func (n *t4FaultNetwork) deliver(index int) (t4FaultFrame, error) {
	frame, err := n.popFrame(index)
	if err != nil {
		return t4FaultFrame{}, err
	}
	n.mu.Lock()
	target := n.nodes[frame.to]
	n.mu.Unlock()
	if target == nil {
		return frame, fmt.Errorf("t4 fault target %d is not running", frame.to)
	}
	dispatchT4Message(target, frame.message)
	return frame, nil
}

func (n *t4FaultNetwork) deliverAllFIFO(maxFrames int) error {
	for step := 0; step < maxFrames; step++ {
		n.mu.Lock()
		pending := len(n.frames)
		n.mu.Unlock()
		if pending == 0 {
			return nil
		}
		if _, err := n.deliver(0); err != nil {
			return err
		}
	}
	return fmt.Errorf("t4 fault queue exceeded %d deterministic deliveries", maxFrames)
}

func (n *t4FaultNetwork) swapFirstTwo(kind MsgType) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	first := -1
	for index, frame := range n.frames {
		if frame.message.Type != kind {
			continue
		}
		if first < 0 {
			first = index
			continue
		}
		n.frames[first], n.frames[index] = n.frames[index], n.frames[first]
		return true
	}
	return false
}

func (n *t4FaultNetwork) clearFrames() {
	n.mu.Lock()
	n.frames = nil
	n.mu.Unlock()
}

func (n *t4FaultNetwork) historyHasEquivocation(sender uint64, height uint64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	var first []byte
	seen := false
	for _, frame := range n.history {
		if frame.from != sender || frame.message.Type != MsgPropose || frame.message.Entry.Height != height {
			continue
		}
		payload := append([]byte(nil), frame.message.Entry.Payload...)
		if !seen {
			first = payload
			seen = true
			continue
		}
		if !bytes.Equal(first, payload) {
			return true
		}
	}
	return false
}

func cloneT4Frame(frame t4FaultFrame) t4FaultFrame {
	frame.message = cloneT4Message(frame.message)
	return frame
}

func cloneT4Message(message Message) Message {
	copyMessage := message
	copyMessage.Entry = cloneEntry(message.Entry)
	copyMessage.Prepared = cloneEntryPointer(message.Prepared)
	if message.SyncRequest != nil {
		request := cloneSyncRequest(*message.SyncRequest)
		copyMessage.SyncRequest = &request
	}
	if message.SyncResponse != nil {
		response := cloneSyncResponse(*message.SyncResponse)
		copyMessage.SyncResponse = &response
	}
	if message.TimeoutVote != nil {
		vote := *message.TimeoutVote
		vote.PreparedDigest = append([]byte(nil), message.TimeoutVote.PreparedDigest...)
		vote.Signature = append([]byte(nil), message.TimeoutVote.Signature...)
		copyMessage.TimeoutVote = &vote
	}
	copyMessage.TimeoutCert = cloneTimeoutCertificate(message.TimeoutCert)
	copyMessage.Attestation.Signature = append([]byte(nil), message.Attestation.Signature...)
	return copyMessage
}

func dispatchT4Message(node *Node, message Message) {
	switch message.Type {
	case MsgPropose:
		node.handlePropose(message)
	case MsgAttest:
		node.handleAttest(message)
	case MsgCommitted:
		node.handleCommitted(message)
	case MsgSyncReq:
		node.handleSyncReq(message)
	case MsgSyncResp:
		node.handleSyncResp(message)
	case MsgTimeoutVote:
		node.handleTimeoutVoteMessage(message)
	case MsgNewView:
		node.handleNewView(message)
	case MsgPrepareCert:
		node.handlePrepareCertificate(message)
	case MsgCommitVote:
		node.handleCommitVote(message)
	}
}

type t4GBCFaultHarness struct {
	t         *testing.T
	members   int
	committee GBCCommitteeConfig
	network   *t4FaultNetwork
	nodes     map[uint64]*Node
	stores    map[uint64]*MemoryNodeStateStore
}

func newT4GBCFaultHarness(t *testing.T, members int) *t4GBCFaultHarness {
	t.Helper()
	memberIDs := make([]uint64, members)
	for id := range memberIDs {
		memberIDs[id] = uint64(id)
	}
	faults := (members - 1) / 3
	committee, err := NewGenesisCommitteeConfig(memberIDs, faults)
	if err != nil {
		t.Fatal(err)
	}
	harness := &t4GBCFaultHarness{
		t:         t,
		members:   members,
		committee: committee,
		network: &t4FaultNetwork{
			memberIDs: append([]uint64(nil), committee.MemberIDs...),
			nodes:     make(map[uint64]*Node, members),
			dropFrom:  make(map[uint64]bool),
		},
		nodes:  make(map[uint64]*Node, members),
		stores: make(map[uint64]*MemoryNodeStateStore, members),
	}
	for _, nodeID := range committee.MemberIDs {
		harness.stores[nodeID] = NewMemoryNodeStateStore()
		harness.restart(nodeID)
	}
	return harness
}

func (h *t4GBCFaultHarness) restart(nodeID uint64) {
	if old := h.nodes[nodeID]; old != nil && old.transport != nil {
		_ = old.transport.Close()
	}
	transport := &t4FaultTransport{network: h.network, nodeID: nodeID}
	config := NodeConfig{
		NodeID:                       nodeID,
		DeploymentVersion:            7,
		Epoch:                        9,
		Committee:                    &h.committee,
		SignFunc:                     defaultSignFunc(nodeID),
		VerifyFunc:                   defaultVerifyFunc,
		SyncMaxEntries:               8,
		SyncMaxBytes:                 1 << 20,
		SyncRequestsPerSecond:        8,
		SyncRequestTimeout:           1,
		RequireCertifiedKeyLifecycle: false,
	}
	node, err := NewNodeWithStateStore(config, transport, h.stores[nodeID])
	if err != nil {
		h.t.Fatalf("restart node %d: %v", nodeID, err)
	}
	h.nodes[nodeID] = node
	h.network.mu.Lock()
	h.network.nodes[nodeID] = node
	h.network.mu.Unlock()
}

func (h *t4GBCFaultHarness) fresh() *t4GBCFaultHarness {
	return newT4GBCFaultHarness(h.t, h.members)
}

func (h *t4GBCFaultHarness) runReorderLossSilenceReplayRestart() error {
	reordered := h.fresh()
	if _, err := reordered.proposeAndDrain("reordered", true); err != nil {
		return fmt.Errorf("reorder: %w", err)
	}

	loss := h.fresh()
	loss.network.dropNextType = MsgAttest
	loss.network.dropNextRemain = 1
	if _, err := loss.proposeAndDrain("loss", false); err != nil {
		return fmt.Errorf("loss: %w", err)
	}
	loss.network.mu.Lock()
	dropped := len(loss.network.dropped)
	loss.network.mu.Unlock()
	if dropped == 0 {
		return errors.New("loss scenario did not drop a deterministic frame")
	}

	silence := h.fresh()
	silence.network.dropFrom[1] = true
	if _, err := silence.nodes[1].Propose(EntryCheckpoint, []byte("silent-proposer")); err != nil {
		return fmt.Errorf("silence proposal: %w", err)
	}
	silence.nodes[1].emitTimeoutVote()
	if !silence.nodes[1].ViewChangeFrozen() {
		return errors.New("silenced proposer did not install the timeout freeze")
	}
	silence.network.mu.Lock()
	queued := len(silence.network.frames)
	silence.network.mu.Unlock()
	if queued != 0 {
		return fmt.Errorf("silence left %d queued frames", queued)
	}

	replay := h.fresh()
	committed, err := replay.proposeAndDrain("replay", false)
	if err != nil {
		return fmt.Errorf("replay setup: %w", err)
	}
	replay.network.inject(0, 1, Message{Type: MsgCommitted, Entry: committed})
	if _, err := replay.network.deliver(0); err != nil {
		return fmt.Errorf("replay delivery: %w", err)
	}
	if replay.nodes[0].Log().Height() != 2 {
		return fmt.Errorf("replay changed committed height to %d", replay.nodes[0].Log().Height())
	}
	replay.restart(2)
	restarted, ok := replay.nodes[2].Log().Retrieve(1)
	if !ok || !sameEntry(restarted, committed) {
		return errors.New("restart did not restore the committed GBC prefix")
	}
	return nil
}

func (h *t4GBCFaultHarness) proposeAndDrain(payload string, reorder bool) (Entry, error) {
	if _, err := h.nodes[1].Propose(EntryCheckpoint, []byte(payload)); err != nil {
		return Entry{}, err
	}
	if reorder && !h.network.swapFirstTwo(MsgPropose) {
		return Entry{}, errors.New("reorder scenario found fewer than two proposal frames")
	}
	if err := h.network.deliverAllFIFO(20000); err != nil {
		return Entry{}, err
	}
	for _, nodeID := range h.committee.MemberIDs {
		if got := h.nodes[nodeID].Log().Height(); got != 2 {
			return Entry{}, fmt.Errorf("node %d did not commit height one, next height=%d", nodeID, got)
		}
	}
	entry, ok := h.nodes[0].Log().Retrieve(1)
	if !ok {
		return Entry{}, errors.New("committed entry is missing from node zero")
	}
	return entry, nil
}

func (h *t4GBCFaultHarness) runInvalidSyncResponse() error {
	entry := h.certifiedEntry("sync-entry", h.committee.Quorum)
	if err := h.commitDirect(0, entry); err != nil {
		return fmt.Errorf("seed responder: %w", err)
	}
	h.nodes[1].mu.Lock()
	request, ok := h.nodes[1].buildSyncRequestLocked(0, 1)
	h.nodes[1].mu.Unlock()
	if !ok {
		return errors.New("lagging node did not create a pending sync request")
	}
	if err := h.nodes[1].transport.Send(0, request); err != nil {
		return err
	}
	if _, err := h.network.deliver(0); err != nil {
		return fmt.Errorf("deliver sync request: %w", err)
	}
	responseFrame, err := h.network.popFrame(0)
	if err != nil || responseFrame.message.SyncResponse == nil {
		return fmt.Errorf("responder did not produce a sync response: %w", err)
	}
	bad := cloneT4Message(responseFrame.message)
	bad.SyncResponse.TargetID = 99
	h.network.inject(responseFrame.to, responseFrame.from, bad)
	if _, err := h.network.deliver(0); err != nil {
		return fmt.Errorf("deliver invalid sync response: %w", err)
	}
	if got := t4PendingSyncCount(h.nodes[1]); got != 1 {
		return fmt.Errorf("invalid sync response consumed pending request: %d", got)
	}
	if got := h.nodes[1].Log().Height(); got != 1 {
		return fmt.Errorf("invalid sync response changed next height to %d", got)
	}
	h.network.inject(responseFrame.to, responseFrame.from, responseFrame.message)
	if _, err := h.network.deliver(0); err != nil {
		return fmt.Errorf("deliver valid sync response: %w", err)
	}
	if got := h.nodes[1].Log().Height(); got != 2 || t4PendingSyncCount(h.nodes[1]) != 0 {
		return fmt.Errorf("valid sync response did not advance and clear pending state: height=%d pending=%d", got, t4PendingSyncCount(h.nodes[1]))
	}
	return nil
}

func (h *t4GBCFaultHarness) runSameHeightConflict() error {
	first := h.certifiedEntry("same-height-a", h.committee.Quorum)
	second := h.certifiedEntry("same-height-b", h.committee.Quorum)
	h.network.inject(0, 1, Message{Type: MsgCommitted, Entry: first})
	if _, err := h.network.deliver(0); err != nil {
		return err
	}
	h.network.inject(0, 1, Message{Type: MsgCommitted, Entry: second})
	if _, err := h.network.deliver(0); err != nil {
		return err
	}
	stored, ok := h.nodes[0].Log().Retrieve(1)
	if !ok || !sameEntry(stored, first) {
		return errors.New("same-height payload digest conflict changed the committed prefix")
	}
	if h.nodes[0].Log().Height() != 2 {
		return fmt.Errorf("same-height conflict advanced next height to %d", h.nodes[0].Log().Height())
	}
	return nil
}

func (h *t4GBCFaultHarness) runBudgetBoundFreeze() error {
	h.nodes[0].emitTimeoutVote()
	if !h.nodes[0].ViewChangeFrozen() {
		return errors.New("timeout did not freeze the node before weak certificate injection")
	}
	h.network.clearFrames()
	weak := h.certifiedEntry("at-most-f", h.committee.Faults)
	h.network.inject(0, 1, Message{Type: MsgCommitted, Entry: weak})
	if _, err := h.network.deliver(0); err != nil {
		return err
	}
	if got := h.nodes[0].Log().Height(); got != 1 {
		return fmt.Errorf("weak certificate advanced next height to %d", got)
	}
	if entries := h.nodes[0].Log().Entries(); len(entries) != 0 {
		return fmt.Errorf("weak certificate created %d committed entries", len(entries))
	}
	return nil
}

func (h *t4GBCFaultHarness) runEquivocation() error {
	first := h.proposalEntry(1, "equivocation-a")
	second := h.proposalEntry(1, "equivocation-b")
	h.network.inject(0, 1, Message{Type: MsgPropose, Entry: first})
	h.network.inject(2, 1, Message{Type: MsgPropose, Entry: second})
	if err := h.network.deliverAllFIFO(20000); err != nil {
		return err
	}
	if !h.network.historyHasEquivocation(1, 1) {
		return errors.New("equivocation scenario did not deliver two payloads from one proposer")
	}
	for _, nodeID := range h.committee.MemberIDs {
		if got := h.nodes[nodeID].Log().Height(); got != 1 {
			return fmt.Errorf("equivocation produced a committed value at node %d, next height=%d", nodeID, got)
		}
	}
	return nil
}

func (h *t4GBCFaultHarness) certifiedEntry(payload string, signerCount int) Entry {
	if signerCount < 0 {
		signerCount = 0
	}
	if signerCount > len(h.committee.MemberIDs) {
		signerCount = len(h.committee.MemberIDs)
	}
	entry := Entry{
		Height:            1,
		View:              0,
		DeploymentVersion: 7,
		Epoch:             9,
		Type:              EntryCheckpoint,
		Payload:           []byte(payload),
		CommitteeVersion:  h.committee.Version,
		Lane:              GBCLane,
	}
	prepareDigest := digestForEntry(entry)
	for index := 0; index < signerCount; index++ {
		signerID := h.committee.MemberIDs[index]
		entry.Attestations = append(entry.Attestations, Attestation{
			SignerID:  signerID,
			Phase:     AttestationPrepare,
			Signature: defaultSignFunc(signerID)(prepareDigest),
		})
	}
	commitDigest := commitDigestForEntry(entry)
	for index := 0; index < signerCount; index++ {
		signerID := h.committee.MemberIDs[index]
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{
			SignerID:  signerID,
			Phase:     AttestationCommit,
			Signature: defaultSignFunc(signerID)(commitDigest),
		})
	}
	return entry
}

func (h *t4GBCFaultHarness) proposalEntry(sender uint64, payload string) Entry {
	entry := Entry{
		Height:            1,
		View:              0,
		DeploymentVersion: 7,
		Epoch:             9,
		Type:              EntryCheckpoint,
		Payload:           []byte(payload),
		CommitteeVersion:  h.committee.Version,
		Lane:              GBCLane,
	}
	digest := digestForEntry(entry)
	entry.Attestations = []Attestation{{
		SignerID:  sender,
		Phase:     AttestationPrepare,
		Signature: defaultSignFunc(sender)(digest),
	}}
	return entry
}

func (h *t4GBCFaultHarness) commitDirect(nodeID uint64, entry Entry) error {
	node := h.nodes[nodeID]
	node.mu.Lock()
	defer node.mu.Unlock()
	return node.applyCommittedEntryLocked(entry)
}

func t4PendingSyncCount(node *Node) int {
	node.mu.Lock()
	defer node.mu.Unlock()
	return len(node.pendingSync)
}
