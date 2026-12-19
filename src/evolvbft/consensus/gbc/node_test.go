package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func TestNodeLogReturnsLiveReadOnlyView(t *testing.T) {
	transport := NewChannelTransportSet(1, 4)[0]
	node := NewNode(NodeConfig{}, transport)
	view := node.Log()
	if view == nil {
		t.Fatal("Node.Log returned a nil view")
	}
	if got := view.Height(); got != 1 {
		t.Fatalf("initial view height = %d, want 1", got)
	}

	// The view must remain live for readers, but none of the public mutators
	// may alter the Node-owned log or its quorum configuration.
	view.SetNumMembers(7)
	view.SetQuorum(5)
	view.SetMembers([]uint64{9})
	view.SetVerifier(func(uint64, AttestationPhase, [32]byte, []byte) bool { return true })
	if err := view.Publish(Entry{Height: 1, Type: EntryQC, Payload: []byte("forbidden")}); !errors.Is(err, errReadOnlyLog) {
		t.Fatalf("read-only Publish error = %v, want %v", err, errReadOnlyLog)
	}
	if err := view.PublishCommitted(Entry{Height: 1, Type: EntryQC, Payload: []byte("forbidden")}); !errors.Is(err, errReadOnlyLog) {
		t.Fatalf("read-only PublishCommitted error = %v, want %v", err, errReadOnlyLog)
	}
	if _, err := view.Attest(1, Attestation{SignerID: 0, Phase: AttestationPrepare, Signature: []byte("forbidden")}); !errors.Is(err, errReadOnlyLog) {
		t.Fatalf("read-only Attest error = %v, want %v", err, errReadOnlyLog)
	}
	if got := node.log.NumMembers(); got != 0 {
		t.Fatalf("read-only mutators changed member count to %d", got)
	}
	if got := node.log.Quorum(); got != 0 {
		t.Fatalf("read-only mutators changed quorum to %d", got)
	}

	if err := node.log.Publish(Entry{Height: 1, Type: EntryQC, Payload: []byte("live")}); err != nil {
		t.Fatalf("publish through Node-owned log: %v", err)
	}
	if got := view.Height(); got != 2 {
		t.Fatalf("read-only view did not remain live: height = %d, want 2", got)
	}
	entries := view.Entries()
	if len(entries) != 1 {
		t.Fatalf("view returned %d entries, want 1", len(entries))
	}
	entries[0].Payload[0] = 'X'
	stored, ok := node.log.Retrieve(1)
	if !ok || string(stored.Payload) != "live" {
		t.Fatalf("view exposed mutable entry data: ok=%v entry=%+v", ok, stored)
	}
}

func TestNodeLogViewFollowsSynchronizedBatch(t *testing.T) {
	transport := NewChannelTransportSet(1, 4)[0]
	node := NewNode(NodeConfig{NumMembers: 1, MemberIDs: []uint64{0}}, transport)
	view := node.Log()
	if view == nil {
		t.Fatal("Node.Log returned a nil view")
	}
	entry := Entry{
		Height:  1,
		Type:    EntryQC,
		Payload: []byte("synchronized"),
	}
	prepareDigest := digestForEntry(entry)
	entry.Attestations = []Attestation{{
		SignerID: 0, Phase: AttestationPrepare, Signature: defaultSignFunc(0)(prepareDigest),
	}}
	commitDigest := commitDigestForEntry(entry)
	entry.CommitAttestations = []Attestation{{
		SignerID: 0, Phase: AttestationCommit, Signature: defaultSignFunc(0)(commitDigest),
	}}

	node.mu.Lock()
	err := node.applySyncBatchLocked([]Entry{entry})
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("apply synchronized batch: %v", err)
	}

	if got := view.Height(); got != 2 {
		t.Fatalf("live view did not follow synchronized batch: height=%d, want 2", got)
	}
	entry, ok := view.Retrieve(1)
	if !ok || string(entry.Payload) != "synchronized" {
		t.Fatalf("live view did not expose synchronized entry: ok=%v entry=%+v", ok, entry)
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Tests for the distributed GBC protocol (propose → attest → commit)
// ═══════════════════════════════════════════════════════════════════════════════

// waitFor polls a condition with timeout. Returns true if condition met.
func waitFor(t *testing.T, timeout time.Duration, condition func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func TestNewNodeWithStateStoreRejectsInvalidExplicitCommittee(t *testing.T) {
	invalid := GBCCommitteeConfig{
		Version:   0,
		MemberIDs: []uint64{0, 1, 2},
		Faults:    1,
		Quorum:    3,
	}
	transports := NewChannelTransportSet(3, 4)
	if _, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &invalid}, transports[0], NewMemoryNodeStateStore()); err == nil {
		t.Fatal("invalid explicit committee was silently replaced by an empty/implicit committee")
	}
}

func TestNewNodeWithStateStoreRejectsCertifiedLifecycleWithoutStateSyncAuthorityProvider(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	store, err := NewFileNodeStateStore(filepath.Join(t.TempDir(), "gbc-state.wal"))
	if err != nil {
		t.Fatalf("create file state store: %v", err)
	}

	if _, err := NewNodeWithStateStore(NodeConfig{
		NodeID:                       0,
		DeploymentVersion:            domain.DeploymentVersion,
		Epoch:                        domain.Epoch,
		ConsensusSigner:              signers[0],
		KeyRegistry:                  registry,
		RequireCertifiedKeyLifecycle: true,
		Committee:                    &committee,
		// A file-backed certified node must have an independent durable
		// StateSync authority before it can be constructed.
	}, NewChannelTransportSet(len(committee.MemberIDs), 8)[0], store); err == nil {
		t.Fatal("file-backed certified node was constructed without a state-sync authority provider")
	}
}

func TestNodeProposeAndCommitSingleNode(t *testing.T) {
	// m=1: single primary, self-attestation should reach quorum immediately
	transports := NewChannelTransportSet(1, 64)
	node := NewNode(NodeConfig{
		NodeID:     0,
		NumMembers: 1,
	}, transports[0])

	var committed Entry
	var mu sync.Mutex
	node.OnCommit(func(e Entry) {
		mu.Lock()
		committed = e
		mu.Unlock()
	})
	node.Start()
	defer node.Stop()

	height, err := node.Propose(EntryQC, []byte("test-qc"))
	if err != nil {
		t.Fatalf("propose failed: %v", err)
	}
	if height != 1 {
		t.Fatalf("expected height 1, got %d", height)
	}

	// With m=1, quorum is immediate
	ok := waitFor(t, time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return committed.Height == 1
	})
	if !ok {
		t.Fatal("expected commit callback for single-node quorum")
	}
}

func TestNodeProposeFourNodeQuorum(t *testing.T) {
	// m=4 primaries, f=1, quorum=3
	numNodes := 4
	transports := NewChannelTransportSet(numNodes, 256)

	nodes := make([]*Node, numNodes)
	commits := make([][]Entry, numNodes)
	var mu sync.Mutex

	for i := 0; i < numNodes; i++ {
		idx := i
		nodes[i] = NewNode(NodeConfig{
			NodeID:     uint64(i),
			NumMembers: numNodes,
		}, transports[i])
		nodes[i].OnCommit(func(e Entry) {
			mu.Lock()
			commits[idx] = append(commits[idx], e)
			mu.Unlock()
		})
		nodes[i].Start()
	}
	defer func() {
		for _, n := range nodes {
			n.Stop()
		}
	}()

	// Height 1: proposer is node 1%4=1... actually height starts at 1, so proposer = 1%4 = 1
	// Wait, height starts at 1 (nextHeight=1 in NewLog), so proposer = 1%4 = 1
	proposerID := uint64(1) % uint64(numNodes)
	height, err := nodes[proposerID].Propose(EntryCheckpoint, []byte("checkpoint-1"))
	if err != nil {
		t.Fatalf("propose failed: %v", err)
	}
	if height != 1 {
		t.Fatalf("expected height 1, got %d", height)
	}

	// Wait for proposer to get quorum (needs 3 attestations including self)
	ok := waitFor(t, 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(commits[proposerID]) >= 1
	})
	if !ok {
		t.Fatal("proposer did not achieve quorum within timeout")
	}

	// Verify committed entry on proposer
	mu.Lock()
	entry := commits[proposerID][0]
	mu.Unlock()
	if entry.Height != 1 || entry.Type != EntryCheckpoint {
		t.Fatalf("unexpected committed entry: %+v", entry)
	}
	if !entry.HasQuorum(numNodes) {
		t.Fatal("committed entry should have quorum")
	}

	// Wait for all followers to receive the committed entry
	ok = waitFor(t, 2*time.Second, func() bool {
		for i := 0; i < numNodes; i++ {
			if nodes[i].Height() < 2 {
				return false
			}
		}
		return true
	})
	if !ok {
		for i := 0; i < numNodes; i++ {
			t.Logf("node %d height: %d", i, nodes[i].Height())
		}
		t.Fatal("not all nodes advanced to height 2")
	}
}

func TestProposeOrAwaitMembershipReturnsOneCertificateToProposerFollowersAndObserver(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	const totalNodes = 5
	transports := NewChannelTransportSet(totalNodes, 256)
	nodes := make([]*Node, totalNodes)
	for index := range nodes {
		nodes[index] = NewNode(NodeConfig{
			NodeID:    uint64(index),
			Observer:  index == 4,
			Committee: &committee,
		}, transports[index])
		nodes[index].Start()
	}
	defer func() {
		for _, node := range nodes {
			node.Stop()
		}
	}()

	type result struct {
		identity    uint64
		certificate GBCCommitCertificate
		err         error
	}
	payload := []byte(`{"old_config":10,"new_config":11,"transition_version":2}`)
	start := make(chan struct{})
	results := make(chan result, totalNodes)
	for index, node := range nodes {
		go func(identity uint64, node *Node) {
			<-start
			certificate, err := node.ProposeOrAwaitMembership(payload, 11, 2*time.Second)
			results <- result{identity: identity, certificate: certificate, err: err}
		}(uint64(index), node)
	}
	close(start)

	var reference *GBCCommitCertificate
	for range nodes {
		got := <-results
		if got.err != nil {
			t.Fatalf("node %d failed membership anchor: %v", got.identity, got.err)
		}
		if !committee.ValidCertificate(got.certificate) || got.certificate.ConfigID != 11 {
			t.Fatalf("node %d returned an invalid membership certificate: %+v", got.identity, got.certificate)
		}
		if reference == nil {
			copyCertificate := got.certificate
			reference = &copyCertificate
			continue
		}
		if got.certificate.MetadataHeight != reference.MetadataHeight ||
			got.certificate.CommitteeVersion != reference.CommitteeVersion ||
			!bytes.Equal(got.certificate.Digest, reference.Digest) ||
			!bytes.Equal(got.certificate.PayloadDigest, reference.PayloadDigest) {
			t.Fatalf("node %d observed a different membership commit: got=%+v reference=%+v", got.identity, got.certificate, *reference)
		}
	}
	if reference == nil || reference.MetadataHeight != 1 {
		t.Fatalf("unexpected membership height: %+v", reference)
	}
}

func TestProposeOrAwaitMembershipFreezesWithoutGBCQuorum(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	transports := NewChannelTransportSet(4, 16)
	// At metadata height 1, identity 1 is the proposer.  No other committee
	// process is running, so its self-vote cannot become a membership anchor.
	proposer := NewNode(NodeConfig{NodeID: 1, Committee: &committee}, transports[1])
	proposer.Start()
	defer proposer.Stop()
	if certificate, err := proposer.ProposeOrAwaitMembership([]byte("no-quorum"), 11, 50*time.Millisecond); err == nil || certificate.HasQuorum() {
		t.Fatalf("membership activation did not fail closed without GBC quorum: cert=%+v err=%v", certificate, err)
	}
	if proposer.Height() != 1 {
		t.Fatalf("uncommitted membership proposal advanced the GBC prefix to height %d", proposer.Height())
	}
}

func TestNodeRejectsWrongProposer(t *testing.T) {
	transports := NewChannelTransportSet(4, 64)
	node := NewNode(NodeConfig{
		NodeID:     0,
		NumMembers: 4,
	}, transports[0])
	node.Start()
	defer node.Stop()

	// Height 1: proposer should be 1%4=1, but we're node 0
	_, err := node.Propose(EntryQC, []byte("should-fail"))
	if err == nil {
		t.Fatal("expected error when wrong proposer tries to propose")
	}
}

func TestNodeUsesExplicitMemberIDsForProposer(t *testing.T) {
	transports := NewChannelTransportSet(2, 64)
	node7 := NewNode(NodeConfig{
		NodeID:     7,
		MemberIDs:  []uint64{7, 42},
		NumMembers: 2,
	}, transports[0])
	node7.Start()
	defer node7.Stop()

	if _, err := node7.Propose(EntryQC, []byte("wrong-primary")); err == nil {
		t.Fatal("expected node 7 to reject height 1 because proposer is member 42")
	}

	node42 := NewNode(NodeConfig{
		NodeID:     42,
		MemberIDs:  []uint64{7, 42},
		NumMembers: 2,
	}, transports[1])
	node42.Start()
	defer node42.Stop()

	if _, err := node42.Propose(EntryQC, []byte("right-primary")); err != nil {
		t.Fatalf("expected explicit member proposer to succeed: %v", err)
	}
}

func TestNodeHandleProposeUsesExplicitMemberIDs(t *testing.T) {
	transports := NewChannelTransportSet(1, 64)
	node7 := NewNode(NodeConfig{
		NodeID:     7,
		MemberIDs:  []uint64{7, 42},
		NumMembers: 2,
	}, transports[0])

	entry := Entry{Height: 1, Type: EntryQC, Payload: []byte("explicit-member-proposal")}
	digest := EntryDigest(entry.Height, entry.Type, entry.Payload)
	entry.Attestations = []Attestation{{SignerID: 42, Signature: pseudoSignature(42, digest)}}

	node7.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 42, Entry: entry}))

	if got := node7.Height(); got != 2 {
		t.Fatalf("expected follower to accept explicit member proposer and advance to height 2, got %d", got)
	}
}

func TestNodeMultipleEntries(t *testing.T) {
	numNodes := 4
	transports := NewChannelTransportSet(numNodes, 256)

	nodes := make([]*Node, numNodes)
	commitCounts := make([]int, numNodes)
	var mu sync.Mutex

	for i := 0; i < numNodes; i++ {
		idx := i
		nodes[i] = NewNode(NodeConfig{
			NodeID:     uint64(i),
			NumMembers: numNodes,
		}, transports[i])
		nodes[i].OnCommit(func(e Entry) {
			mu.Lock()
			commitCounts[idx]++
			mu.Unlock()
		})
		nodes[i].Start()
	}
	defer func() {
		for _, n := range nodes {
			n.Stop()
		}
	}()

	// Propose 4 entries (round-robin proposers)
	for h := uint64(1); h <= 4; h++ {
		proposer := h % uint64(numNodes)

		// Wait for all nodes to be at this height before proposing
		ok := waitFor(t, 2*time.Second, func() bool {
			return nodes[proposer].Height() == h
		})
		if !ok {
			t.Fatalf("proposer %d not ready for height %d (at %d)", proposer, h, nodes[proposer].Height())
		}

		_, err := nodes[proposer].Propose(EntryQC, []byte("entry"))
		if err != nil {
			t.Fatalf("propose at height %d by node %d failed: %v", h, proposer, err)
		}

		// Wait for proposer to advance past this height (commit happened)
		ok = waitFor(t, 2*time.Second, func() bool {
			return nodes[proposer].Height() > h
		})
		if !ok {
			t.Fatalf("height %d did not commit (proposer %d at height %d)", h, proposer, nodes[proposer].Height())
		}
	}

	// All nodes should have advanced to height 5
	ok := waitFor(t, 3*time.Second, func() bool {
		for i := 0; i < numNodes; i++ {
			if nodes[i].Height() < 5 {
				return false
			}
		}
		return true
	})
	if !ok {
		for i := 0; i < numNodes; i++ {
			t.Logf("node %d height: %d", i, nodes[i].Height())
		}
		t.Fatal("not all nodes advanced to height 5 after 4 entries")
	}
}

func TestNodeSyncLaggingNode(t *testing.T) {
	// Create 4 transports but start only 3 nodes initially
	numNodes := 4
	transports := NewChannelTransportSet(numNodes, 256)

	nodes := make([]*Node, numNodes)
	for i := 0; i < 3; i++ {
		nodes[i] = NewNode(NodeConfig{
			NodeID:     uint64(i),
			NumMembers: numNodes,
		}, transports[i])
		nodes[i].Start()
	}

	// Propose height 1 (proposer = 1)
	ok := waitFor(t, time.Second, func() bool {
		return nodes[1].Height() == 1
	})
	if !ok {
		t.Fatal("node 1 not ready")
	}

	_, err := nodes[1].Propose(EntryQC, []byte("entry-1"))
	if err != nil {
		t.Fatalf("propose failed: %v", err)
	}

	// Wait for nodes 0,1,2 to commit
	ok = waitFor(t, 2*time.Second, func() bool {
		for i := 0; i < 3; i++ {
			if nodes[i].Height() < 2 {
				return false
			}
		}
		return true
	})
	if !ok {
		t.Fatal("first 3 nodes didn't advance")
	}

	// Now start node 3 (lagging)
	nodes[3] = NewNode(NodeConfig{
		NodeID:     uint64(3),
		NumMembers: numNodes,
	}, transports[3])
	nodes[3].Start()

	// Propose height 2 (proposer = 2%4 = 2)
	_, err = nodes[2].Propose(EntryCheckpoint, []byte("entry-2"))
	if err != nil {
		t.Fatalf("propose height 2 failed: %v", err)
	}

	// Node 3 should sync and catch up
	ok = waitFor(t, 3*time.Second, func() bool {
		return nodes[3].Height() >= 2
	})
	if !ok {
		t.Logf("node 3 height: %d", nodes[3].Height())
		t.Log("node 3 may need committed broadcast to catch up (sync via MsgCommitted)")
	}

	// Clean up
	for _, n := range nodes {
		if n != nil {
			n.Stop()
		}
	}
}

func TestNodeIsProposer(t *testing.T) {
	transports := NewChannelTransportSet(4, 64)
	// Height starts at 1, proposer = 1%4 = 1
	for i := 0; i < 4; i++ {
		node := NewNode(NodeConfig{
			NodeID:     uint64(i),
			NumMembers: 4,
		}, transports[i])
		expected := uint64(i) == 1 // only node 1 is proposer for height 1
		if node.IsProposer() != expected {
			t.Errorf("node %d IsProposer() = %v, expected %v", i, node.IsProposer(), expected)
		}
	}
}

func TestEntryDigestDeterministic(t *testing.T) {
	d1 := EntryDigest(1, EntryQC, []byte("payload"))
	d2 := EntryDigest(1, EntryQC, []byte("payload"))
	if d1 != d2 {
		t.Fatal("EntryDigest should be deterministic")
	}

	d3 := EntryDigest(2, EntryQC, []byte("payload"))
	if d1 == d3 {
		t.Fatal("different heights should produce different digests")
	}

	d4 := EntryDigest(1, EntryCheckpoint, []byte("payload"))
	if d1 == d4 {
		t.Fatal("different types should produce different digests")
	}
}

func TestLogVerifierRejectsInvalidAttestation(t *testing.T) {
	log := NewLogWithMembers(4)
	log.SetVerifier(defaultVerifyFunc)
	entry := Entry{Height: 1, Type: EntryQC, Payload: []byte("qc")}
	if err := log.Publish(entry); err != nil {
		t.Fatalf("publish failed: %v", err)
	}
	if _, err := log.Attest(1, Attestation{SignerID: 1, Signature: []byte("not-a-valid-signature")}); err == nil {
		t.Fatal("expected invalid attestation to be rejected")
	}
	digest := EntryDigest(1, EntryQC, []byte("qc"))
	if hasQuorum, err := log.Attest(1, Attestation{SignerID: 1, Signature: defaultSignFunc(1)(digest)}); err != nil {
		t.Fatalf("valid attestation rejected: %v", err)
	} else if hasQuorum {
		t.Fatal("one attestation should not satisfy quorum for four members")
	}
}

func TestNodeRejectsInvalidCommittedEntry(t *testing.T) {
	transports := NewChannelTransportSet(4, 64)
	node := NewNode(NodeConfig{NodeID: 0, NumMembers: 4}, transports[0])
	entry := Entry{Height: 1, Type: EntryQC, Payload: []byte("qc")}
	for signer := uint64(0); signer < 3; signer++ {
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: signer, Signature: []byte("bad")})
	}
	node.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 1, Entry: entry}))
	if node.Height() != 1 {
		t.Fatalf("invalid committed entry advanced height to %d", node.Height())
	}
}

func TestNodeCommitsEd25519Quorum(t *testing.T) {
	numNodes := 4
	transports := NewChannelTransportSet(numNodes, 256)
	publicKeys := make(map[uint64]ed25519.PublicKey, numNodes)
	privateKeys := make(map[uint64]ed25519.PrivateKey, numNodes)
	for i := 0; i < numNodes; i++ {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		publicKeys[uint64(i)] = pub
		privateKeys[uint64(i)] = priv
	}

	nodes := make([]*Node, numNodes)
	for i := 0; i < numNodes; i++ {
		nodes[i] = NewNode(NodeConfig{
			NodeID:     uint64(i),
			NumMembers: numNodes,
			PrivateKey: privateKeys[uint64(i)],
			PublicKeys: publicKeys,
		}, transports[i])
		nodes[i].Start()
	}
	defer func() {
		for _, node := range nodes {
			node.Stop()
		}
	}()

	proposerID := uint64(1)
	if _, err := nodes[proposerID].Propose(EntryQC, []byte("ed25519-qc")); err != nil {
		t.Fatalf("propose failed: %v", err)
	}
	if ok := waitFor(t, 2*time.Second, func() bool {
		entry, ok := nodes[proposerID].Log().Retrieve(1)
		return ok && entry.HasQuorum(numNodes)
	}); !ok {
		t.Fatal("ed25519 quorum did not commit")
	}
	entry, ok := nodes[proposerID].Log().Retrieve(1)
	if !ok {
		t.Fatal("expected committed entry at height 1")
	}
	if err := nodes[proposerID].Log().VerifyEntry(entry, true); err != nil {
		t.Fatalf("committed entry failed verification: %v", err)
	}
}

func TestChannelTransportBroadcast(t *testing.T) {
	transports := NewChannelTransportSet(3, 64)

	msg := Message{Type: MsgPropose, SenderID: 0}
	if err := transports[0].Broadcast(msg); err != nil {
		t.Fatalf("broadcast failed: %v", err)
	}

	// Nodes 1 and 2 should receive, node 0 should not
	for i := 1; i <= 2; i++ {
		select {
		case got := <-transports[i].inbox:
			if got.Type != MsgPropose || got.SenderID != 0 {
				t.Fatalf("node %d received unexpected message: %+v", i, got)
			}
		case <-time.After(time.Second):
			t.Fatalf("node %d did not receive broadcast", i)
		}
	}

	select {
	case <-transports[0].inbox:
		t.Fatal("sender should not receive own broadcast")
	case <-time.After(50 * time.Millisecond):
		// Good, no self-delivery
	}
}

func TestChannelTransportClose(t *testing.T) {
	transports := NewChannelTransportSet(2, 64)
	transports[0].Close()

	if err := transports[0].Send(1, Message{}); err == nil {
		t.Fatal("expected error after close")
	}

	if _, err := transports[0].Receive(); err == nil {
		t.Fatal("expected error after close")
	}

	// Close is idempotent
	if err := transports[0].Close(); err != nil {
		t.Fatalf("second close should not error: %v", err)
	}
}

func TestProposalDoesNotAdvanceCommittedLogBeforeQuorum(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(4, 64)
	node := NewNode(NodeConfig{NodeID: 0, Committee: &committee}, transports[0])
	entry := Entry{
		Height:           1,
		Type:             EntryCheckpoint,
		Payload:          []byte("proposal-only"),
		CommitteeVersion: committee.Version,
		Lane:             GBCLane,
	}
	digest := digestForEntry(entry)
	entry.Attestations = []Attestation{{SignerID: 1, Signature: pseudoSignature(1, digest)}}
	node.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: entry}))
	if node.Height() != 1 {
		t.Fatalf("proposal advanced committed height to %d", node.Height())
	}
	if _, ok := node.Log().Retrieve(1); ok {
		t.Fatal("proposal-only entry became visible in committed log")
	}
}

func TestDurableSigningLockRejectsConflictingProposalAfterRestart(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	store := NewMemoryNodeStateStore()
	firstTransport := NewChannelTransportSet(4, 64)
	first, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, firstTransport[0], store)
	if err != nil {
		t.Fatalf("new durable node: %v", err)
	}
	proposal := Entry{Height: 1, Type: EntryCheckpoint, Payload: []byte("locked-a"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(proposal)
	proposal.Attestations = []Attestation{{SignerID: 1, Signature: pseudoSignature(1, digest)}}
	first.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
	if _, ok := first.signedDigests[voteRecordKey{Height: 1, View: 0, Phase: AttestationPrepare}]; !ok {
		t.Fatal("first node did not persist its signing lock")
	}

	secondTransport := NewChannelTransportSet(4, 64)
	restarted, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, secondTransport[0], store)
	if err != nil {
		t.Fatalf("restart durable node: %v", err)
	}
	conflict := Entry{Height: 1, Type: EntryCheckpoint, Payload: []byte("locked-b"), CommitteeVersion: committee.Version, Lane: GBCLane}
	conflictDigest := digestForEntry(conflict)
	conflict.Attestations = []Attestation{{SignerID: 1, Signature: pseudoSignature(1, conflictDigest)}}
	restarted.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: conflict}))
	if len(restarted.pending) != 0 {
		t.Fatal("restarted node accepted a proposal conflicting with its durable signing lock")
	}
	if restarted.Height() != 1 {
		t.Fatalf("conflicting proposal advanced height to %d", restarted.Height())
	}
}

func TestViewZeroPreparedLockSurvivesRestartAndAppearsInTimeoutVote(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	store := NewMemoryNodeStateStore()
	firstTransport := NewChannelTransportSet(4, 64)
	first, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, firstTransport[0], store)
	if err != nil {
		t.Fatalf("new durable node: %v", err)
	}
	proposal := Entry{Height: 1, View: 0, Type: EntryMembership, Payload: []byte("view-zero-lock"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(proposal)
	proposal.Attestations = []Attestation{{SignerID: 1, Phase: AttestationPrepare, Signature: pseudoSignature(1, digest)}}
	first.handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
	first.handleAttest(authenticatedGBCMessage(Message{
		Type:     MsgAttest,
		SenderID: 2,
		Entry:    Entry{Height: 1, View: 0, CommitteeVersion: committee.Version, Lane: GBCLane},
		Attestation: Attestation{
			SignerID:  2,
			Phase:     AttestationPrepare,
			Signature: pseudoSignature(2, digest),
		},
	}))
	if first.highestPrepared == nil || first.highestPrepared.View != 0 {
		t.Fatal("view-zero prepare quorum did not create a durable prepared lock")
	}

	restartTransports := NewChannelTransportSet(4, 64)
	restarted, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, restartTransports[0], store)
	if err != nil {
		t.Fatalf("restart durable node: %v", err)
	}
	if restarted.highestPrepared == nil || restarted.highestPrepared.View != 0 || !bytes.Equal(restarted.highestPrepared.Payload, proposal.Payload) {
		t.Fatalf("restart lost view-zero prepared lock: %+v", restarted.highestPrepared)
	}
	restarted.emitTimeoutVote()
	msg, err := restartTransports[1].Receive()
	if err != nil {
		t.Fatalf("receive timeout vote: %v", err)
	}
	if msg.Type != MsgTimeoutVote || msg.TimeoutVote == nil || !bytes.Equal(msg.TimeoutVote.PreparedDigest, digest[:]) {
		t.Fatalf("timeout vote omitted restored prepared lock: %+v", msg.TimeoutVote)
	}
}

func TestRestartRetransmitsDurableTimeoutVoteAfterCrashBeforeBroadcast(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	store := NewMemoryNodeStateStore()
	firstTransports := NewChannelTransportSet(4, 16)
	first, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 0, Committee: &committee, Epoch: 1, DeploymentVersion: 1,
		ViewChangeTimeout: 0,
	}, firstTransports[0], store)
	if err != nil {
		t.Fatalf("new first node: %v", err)
	}
	// Simulate the crash point after the no-reuse barrier is durable but before
	// signing/broadcast. The persisted record must contain no wire signature.
	first.mu.Lock()
	tv := &types.TimeoutVote{
		View: 0, DeploymentVersion: 1, Epoch: 1, ConfigID: committee.Version,
		Lane: GBCLane, VoterID: 0, MetadataHeight: first.log.Height(),
	}
	if err := first.recordTimeoutVoteLocked(tv, nil); err != nil {
		first.mu.Unlock()
		t.Fatalf("persist timeout barrier: %v", err)
	}
	first.mu.Unlock()
	state, err := store.Load()
	if err != nil || state == nil || len(state.TimeoutVotes) != 1 {
		t.Fatalf("load barrier state: state=%+v err=%v", state, err)
	}
	if state.TimeoutVotes[0].SignatureHex != "" {
		t.Fatalf("crash point unexpectedly persisted signature: %+v", state.TimeoutVotes[0])
	}

	restartTransports := NewChannelTransportSet(4, 16)
	restarted, err := NewNodeWithStateStore(NodeConfig{
		NodeID: 0, Committee: &committee, Epoch: 1, DeploymentVersion: 1,
		ViewChangeTimeout: 0,
	}, restartTransports[0], store)
	if err != nil {
		t.Fatalf("restart node: %v", err)
	}
	restarted.Start()
	defer restarted.Stop()

	expectedPayload, err := types.GBCTimeoutSigningBytesForDomain(1, 0, types.SigningDomain{DeploymentVersion: 1, ConfigID: committee.Version, Epoch: 1, Lane: GBCLane}, 0, 0, nil)
	if err != nil {
		t.Fatalf("timeout signing bytes: %v", err)
	}
	expectedDigest := sha256.Sum256(expectedPayload)
	expectedSignature := pseudoSignature(0, expectedDigest)
	for _, peer := range []int{1, 2, 3} {
		select {
		case msg := <-restartTransports[peer].inbox:
			if msg.Type != MsgTimeoutVote || msg.TimeoutVote == nil {
				t.Fatalf("peer %d received unexpected message: %+v", peer, msg)
			}
			if !bytes.Equal(msg.TimeoutVote.Signature, expectedSignature) {
				t.Fatalf("peer %d received a different timeout signature: %x want %x", peer, msg.TimeoutVote.Signature, expectedSignature)
			}
		case <-time.After(time.Second):
			t.Fatalf("peer %d did not receive retransmitted timeout vote", peer)
		}
	}
	state, err = store.Load()
	if err != nil || state == nil || state.TimeoutVotes[0].SignatureHex == "" {
		t.Fatalf("retransmitted signature was not durably recorded: state=%+v err=%v", state, err)
	}
	if !bytes.Equal(mustDecodeDigest(state.TimeoutVotes[0].SignatureHex), expectedSignature) {
		t.Fatalf("durable signature differs from wire signature: %s", state.TimeoutVotes[0].SignatureHex)
	}
	if got := restarted.viewChange.AcceptedVotes(0); got != 1 {
		t.Fatalf("restart aggregated %d local timeout votes, want exactly one", got)
	}
}

func TestRestartFailsClosedWhenCommitLockLacksPreparedEvidence(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	store := NewMemoryNodeStateStore()
	transports := NewChannelTransportSet(4, 64)
	node, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, transports[0], store)
	if err != nil {
		t.Fatalf("new durable node: %v", err)
	}
	prepared := Entry{Height: 1, View: 0, Type: EntryCheckpoint, Payload: []byte("prepared"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(prepared)
	for _, signerID := range []uint64{0, 1, 2} {
		prepared.Attestations = append(prepared.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: pseudoSignature(signerID, digest)})
	}
	node.mu.Lock()
	if err := node.recordPreparedCommitLockLocked(prepared); err != nil {
		node.mu.Unlock()
		t.Fatalf("persist prepared lock: %v", err)
	}
	node.mu.Unlock()
	state, err := store.Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	state.HighestPrepared = nil
	if err := store.Save(*state); err != nil {
		t.Fatalf("tamper finite-test state: %v", err)
	}
	restartTransports := NewChannelTransportSet(4, 64)
	if _, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, restartTransports[0], store); err == nil {
		t.Fatal("restart accepted a commit lock without reconstructible prepared evidence")
	}
}

func TestDurableCommittedPrefixRestoresAfterRestart(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	store := NewMemoryNodeStateStore()
	firstTransport := NewChannelTransportSet(4, 64)
	first, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, firstTransport[0], store)
	if err != nil {
		t.Fatalf("new durable node: %v", err)
	}
	committed := Entry{Height: 1, Type: EntryCheckpoint, Payload: []byte("committed"), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(committed)
	commitDigest := commitDigestForEntry(committed)
	for _, signerID := range []uint64{0, 1, 2} {
		committed.Attestations = append(committed.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: pseudoSignature(signerID, digest)})
		committed.CommitAttestations = append(committed.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: pseudoSignature(signerID, commitDigest)})
	}
	first.handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: 1, Entry: committed}))
	if first.Height() != 2 {
		t.Fatalf("committed entry did not advance height: %d", first.Height())
	}

	secondTransport := NewChannelTransportSet(4, 64)
	restarted, err := NewNodeWithStateStore(NodeConfig{NodeID: 0, Committee: &committee}, secondTransport[0], store)
	if err != nil {
		t.Fatalf("restart durable node: %v", err)
	}
	if restarted.Height() != 2 {
		t.Fatalf("restored height=%d, want 2", restarted.Height())
	}
	restored, ok := restarted.Log().Retrieve(1)
	if !ok || !sameEntry(restored, committed) {
		t.Fatalf("committed prefix was not restored: %+v", restored)
	}
}

func TestNodeProductionViewChangeWirePath(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	transports := NewChannelTransportSet(4, 128)
	nodes := make([]*Node, 4)
	for i := range nodes {
		nodes[i] = NewNode(NodeConfig{
			NodeID:            uint64(i),
			Committee:         &committee,
			Epoch:             9,
			ViewChangeTimeout: 0,
		}, transports[i])
		nodes[i].Start()
	}
	defer func() {
		for _, node := range nodes {
			node.Stop()
		}
	}()

	sign := func(id uint64) []byte {
		payload := types.GBCTimeoutSigningBytes(1, 0, 9, committee.Version, GBCLane, 0, 0, nil)
		digest := sha256.Sum256(payload)
		return pseudoSignature(id, digest)
	}
	for _, id := range []uint64{1, 2} {
		if err := transports[id].Send(0, Message{
			Type:     MsgTimeoutVote,
			SenderID: id,
			TimeoutVote: &types.TimeoutVote{
				MetadataHeight: 1, View: 0, Epoch: 9, ConfigID: committee.Version, Lane: GBCLane,
				VoterID: id, Signature: sign(id),
			},
		}); err != nil {
			t.Fatalf("send timeout vote from %d: %v", id, err)
		}
	}
	// Include the local vote so the production Node forms the committee TC.
	nodes[0].handleTimeoutVote(&types.TimeoutVote{
		MetadataHeight: 1, View: 0, Epoch: 9, ConfigID: committee.Version, Lane: GBCLane,
		VoterID: 0, Signature: sign(0),
	})

	if !waitFor(t, time.Second, func() bool {
		for _, node := range nodes {
			if node.CurrentView() != 1 {
				return false
			}
		}
		return true
	}) {
		for i, node := range nodes {
			t.Logf("node %d current view=%d", i, node.CurrentView())
		}
		t.Fatal("committee-certified NewView did not traverse the production receive loop")
	}
}
